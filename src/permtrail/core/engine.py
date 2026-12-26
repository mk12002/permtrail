"""Orchestration: files -> parsed model -> graph -> rules -> paths -> report.

The engine is deliberately the only place that knows the order of operations,
and both ``permtrail scan`` and ``permtrail paths`` go through it. A second path
implementation would eventually disagree with the first, and the whole value of
the tool rests on the graph and the report describing the same cluster.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path as FsPath

from permtrail import __version__
from permtrail.core.graph import (
    PrivilegeGraph,
    TerminalPredicate,
    admin_equivalent_subjects,
    is_high_value_terminal,
)
from permtrail.core.models import NodeRef, NodeType, Path, Report, ScanStats
from permtrail.core.risk import assess_report
from permtrail.parsers import exposure, loader, network, rbac, workloads
from permtrail.rules import (
    custom,
    delegation,
    escalation,
    external,
    hygiene,
    isolation,
    podsec,
)
from permtrail.rules.context import AnalysisContext, AnalysisOptions


@dataclass
class ScanOptions:
    """Everything ``permtrail scan`` can be told to do."""

    target: FsPath
    analysis: AnalysisOptions = field(default_factory=AnalysisOptions)
    respect_gitignore: bool = True
    #: Overridden in tests to make output byte-comparable across runs.
    timestamp: str | None = None
    #: Organisation-specific rules from a configuration file.
    custom_rules: tuple[custom.CustomRule, ...] = ()
    #: Cloud configuration and CI jobs, when they were given.
    external: external.ExternalInput = field(default_factory=external.ExternalInput)


@dataclass
class ScanResult:
    """The report plus the artefacts that produced it, for the paths command."""

    report: Report
    graph: PrivilegeGraph
    context: AnalysisContext
    loaded: loader.LoadResult
    options: ScanOptions


def _utc_timestamp() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def scan(options: ScanOptions) -> ScanResult:
    """Run a full analysis. This is the only entry point that matters."""
    target = options.target.resolve()
    root = target if target.is_dir() else target.parent

    files = loader.discover_manifests(target, respect_gitignore=options.respect_gitignore)
    loaded = loader.load_documents(files, root)
    if len(files) >= loader.DEFAULT_MAX_FILES:
        loaded.warnings.append(
            f"Stopped after {loader.DEFAULT_MAX_FILES} files. Everything after that was not read, "
            "so scan a smaller directory or several in turn."
        )
        loaded.unread.append(f"everything after the first {loader.DEFAULT_MAX_FILES} files")
    return analyse(loaded, options)


def analyse(loaded: loader.LoadResult, options: ScanOptions) -> ScanResult:
    """Everything after parsing. Split out so a what-if - the same manifests
    minus one binding - runs the identical analysis instead of an estimate."""
    documents = loaded.documents
    parsed_workloads = workloads.parse_workloads(documents)
    rbac_index = rbac.build_rbac_index(
        documents,
        extra_namespaces={w.namespace for w in parsed_workloads},
        workload_accounts=[
            (w.namespace, w.service_account_name, w.evidence) for w in parsed_workloads
        ],
    )
    policies = network.parse_network_policies(documents)

    graph = PrivilegeGraph()
    context = AnalysisContext(
        graph=graph,
        rbac=rbac_index,
        workloads=parsed_workloads,
        policies=policies,
        coverage=network.policy_coverage(policies, parsed_workloads),
        admission=network.detect_admission_enforcement(documents),
        documents=documents,
        exposures=exposure.exposed_workloads(documents, parsed_workloads),
        options=options.analysis,
    )

    # Seed the graph with every in-scope subject, so a subject with no
    # escalation at all still appears in the node inventory.
    for subject_node in context.source_subjects():
        graph.add_node(subject_node)

    outside = external.External(context, options.external)
    delegation.prepare(context)
    escalation.derive_all(context)
    delegation.derive_all(context)
    outside.derive()
    podsec.derive_all(context)
    isolation.derive_all(context)
    hygiene.derive_all(context)
    custom.derive_all(context, options.custom_rules)
    delegation.c1_cloud_identity(context)
    external.c2_broad_trust(context, outside)

    exposed = delegation.exposed_sources(context)
    exposed_ids = {node.id for node in exposed}
    paths = graph.paths_to_terminals(
        [*context.source_subjects(), *exposed],
        is_high_value_terminal,
        max_depth=options.analysis.max_depth,
        alternates=options.analysis.alternates,
    )
    if options.external.jobs:
        # Two steps more, because the first two are outside the cluster.
        paths += graph.find_paths(
            NodeRef.outsider(),
            is_high_value_terminal,
            max_depth=options.analysis.max_depth + 2,
            alternates=options.analysis.alternates,
        )
        paths.sort(key=lambda p: p.sort_key)
    chains: dict[str, str] = {}
    for path in paths:  # shortest first, so the first chain per workload is the best
        if path.source.id in exposed_ids:
            chains.setdefault(path.source.id, path.narrative())
    delegation.x1_exposed_entry_point(context, chains)
    external.x2_pipeline_entry(context, outside, paths)

    stats = ScanStats(
        files_scanned=loaded.files_scanned,
        documents_parsed=len(documents),
        documents_failed=loaded.documents_failed,
        resources_by_kind=_count_kinds(documents),
        unknown_kinds=_count_unknown_kinds(documents),
        nodes=graph.node_count,
        edges=graph.edge_count,
        traversal_truncated=graph.truncated,
    )

    report = Report(
        target=_display_target(options.target),
        version=__version__,
        timestamp=options.timestamp or _utc_timestamp(),
        # Copied, because priorities are assigned in place and a what-if
        # analysis starts from the same loaded documents.
        findings=[replace(f) for f in loaded.findings] + list(context.findings),
        paths=paths,
        stats=stats,
        warnings=[*loaded.warnings, *rbac_index.warnings, *dict.fromkeys(outside.warnings)],
        max_depth=options.analysis.max_depth,
        source_prefix=_source_prefix(options.target),
        custom_rules=options.custom_rules,
        unread=[*loaded.unread, *options.external.cloud.unread],
    )
    if report.coverage == "none" and not report.unread:
        report.warnings.append(report.coverage_note())
    if graph.truncated:
        report.warnings.append(
            "The search for alternate paths hit its budget. The shortest path from every subject "
            "to every target is still reported; some longer alternates may be missing."
        )

    assess_report(
        report,
        sa_of_workload=context.sa_of_workload,
        admin_equivalent=admin_equivalent_subjects(graph),
    )
    return ScanResult(report=report, graph=graph, context=context, loaded=loaded, options=options)


def _source_prefix(target: FsPath) -> str:
    base = target if target.is_dir() else target.parent
    try:
        relative = base.resolve().relative_to(FsPath.cwd())
    except ValueError:  # outside the working directory: nothing useful to say
        return ""
    return "" if relative == FsPath(".") else relative.as_posix() + "/"


_OUTSIDE = (NodeType.OUTSIDER, NodeType.CI_JOB, NodeType.CLOUD_IDENTITY)


def query_paths(
    result: ScanResult,
    source: str | None,
    terminal: TerminalPredicate,
    max_depth: int | None = None,
    alternates: int | None = None,
) -> list[Path]:
    """Focused path query for ``permtrail paths``.

    Runs against the graph the scan already built, so ``paths`` can never
    disagree with ``scan``.
    """
    options = result.context.options
    sources = result.context.source_subjects()
    if source:
        # A workload is a perfectly good place to ask about: "what if this pod is
        # compromised?" It is just not a default source.
        sources = [
            *sources,
            *(w.to_node() for w in result.context.workloads),
            *(n for n in result.graph.nodes() if n.node_type in _OUTSIDE),
        ]
        sources = [n for n in sources if _matches_subject(n, source)]
    return result.graph.paths_to_terminals(
        sources,
        terminal,
        max_depth=max_depth if max_depth is not None else options.max_depth,
        alternates=alternates if alternates is not None else options.alternates,
    )


def _matches_subject(node: NodeRef, query: str) -> bool:
    """Match a ``--from`` argument against a subject node.

    Accepts ``name``, ``namespace/name``, ``ServiceAccount/namespace/name`` and
    the full node id, because people type whichever they have to hand.
    """
    query = query.strip()
    candidates = {
        node.id,
        node.name,
        f"{node.namespace}/{node.name}" if node.namespace else node.name,
        f"{node.subkind}/{node.namespace}/{node.name}" if node.namespace else f"{node.subkind}/{node.name}",
        node.label(),
    }
    if node.subkind == "ServiceAccount" and node.namespace:
        candidates.add(f"system:serviceaccount:{node.namespace}:{node.name}")
    return query in candidates


def _count_kinds(documents: list[loader.LoadedDocument]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for doc in documents:
        counts[doc.kind] = counts.get(doc.kind, 0) + 1
    return counts


#: Kinds Permtrail reasons about. Everything else is counted and skipped, which is
#: how CRDs and unknown resources stay harmless.
KNOWN_KINDS = frozenset(
    {
        "Role",
        "ClusterRole",
        "RoleBinding",
        "ClusterRoleBinding",
        "ServiceAccount",
        "Namespace",
        "Secret",
        "NetworkPolicy",
    }
    | set(workloads.WORKLOAD_KINDS)
    | set(network.KYVERNO_KINDS)
    | set(network.ADMISSION_PRESENT_KINDS)
    | set(exposure.EXPOSURE_KINDS)
)


def _count_unknown_kinds(documents: list[loader.LoadedDocument]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for doc in documents:
        if doc.kind in KNOWN_KINDS:
            continue
        counts[doc.kind] = counts.get(doc.kind, 0) + 1
    return counts


def _display_target(target: FsPath) -> str:
    """A stable, relative-looking target string, so reports diff cleanly."""
    try:
        return target.resolve().relative_to(FsPath.cwd()).as_posix()
    except ValueError:
        return target.as_posix()
