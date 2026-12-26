"""Command-line interface.

The command that matters most is the question people actually ask: ``permtrail
paths --from <subject> --to cluster-admin``. Everything routes through
:mod:`permtrail.core.engine`, so no two commands can disagree about the graph.

Exit codes: ``0`` clean (or below the gate), ``1`` a gate was tripped, including
``--require-complete``, ``2`` usage or configuration error, or input ``--strict``
refuses, ``130`` interrupted.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path as FsPath
from typing import NoReturn, TextIO, cast

from permtrail import __version__
from permtrail.core import diff, engine, plan
from permtrail.core.config import (
    Config,
    ConfigError,
    apply_suppressions,
    load_config,
    path_is_accepted,
    report_date,
)
from permtrail.core.display import InertStream
from permtrail.core.graph import terminal_predicate_for
from permtrail.core.models import Finding, FixStep, Path, Priority, Report
from permtrail.emitters.graph_emitter import GRAPH_FORMATS, render_graph
from permtrail.emitters.html_emitter import render_html
from permtrail.emitters.json_emitter import headline_sentence, render_json
from permtrail.emitters.markdown_emitter import render_diff_markdown, render_markdown
from permtrail.emitters.sarif_emitter import render_sarif
from permtrail.parsers import cloud, pipeline
from permtrail.parsers.loader import decode
from permtrail.rules import catalog
from permtrail.rules.context import AnalysisOptions
from permtrail.rules.external import ExternalInput

EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2
EXIT_INTERRUPT = 130

DEFAULT_OUT_DIR = "permtrail-report"
#: ``all`` is the three report files. Markdown is for comments, on request.
REPORT_FORMATS = ("json", "html", "sarif")
FORMATS = (*REPORT_FORMATS, "markdown", "all")
DEFAULT_SCAN_FIX_STEPS = 3


# --------------------------------------------------------------------------
# Terminal presentation
# --------------------------------------------------------------------------


class Style:
    """ANSI styling that disables itself when it would be noise."""

    def __init__(self, stream: TextIO, enabled: bool | None = None) -> None:
        if enabled is None:
            enabled = (
                hasattr(stream, "isatty")
                and stream.isatty()
                and os.environ.get("NO_COLOR") is None
                and os.environ.get("TERM") != "dumb"
            )
        self.enabled = bool(enabled)

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def blue(self, text: str) -> str:
        return self._wrap("34", text)

    def magenta(self, text: str) -> str:
        return self._wrap("35", text)

    def priority(self, priority: Priority) -> str:
        text = priority.value
        return {
            Priority.P0: self.magenta,
            Priority.P1: self.red,
            Priority.P2: self.yellow,
            Priority.P3: self.dim,
        }[priority](text)


def _print_paths(paths: Iterable[Path], style: Style, out: TextIO) -> None:
    """Every chain in full, but each distinct step explained only once."""
    explained: dict[str, str] = {}
    for path in paths:
        _print_path(path, style, out, explained)


def _print_path(path: Path, style: Style, out: TextIO, explained: dict[str, str]) -> None:
    """Render one chain the way a person would explain it out loud."""
    first_seen = f"{path.source.label()} -> {path.terminal.label()}"
    out.write(
        f"\n{style.bold(path.source.label())} "
        f"{style.dim('->')} {style.bold(path.terminal.label())}  "
        f"{style.dim(f'[{path.length} step(s), {path.confidence.value.lower()} confidence]')}\n"
    )
    for index, edge in enumerate(path.edges, start=1):
        out.write(
            f"  {style.bold(str(index) + '.')} {style.blue(edge.edge_type.value)} "
            f"{style.dim('->')} {edge.target.label()}\n"
        )
        earlier = explained.get(edge.justification)
        if earlier:
            out.write(f"     {style.dim('explained above, under ' + earlier)}\n")
        else:
            explained[edge.justification] = first_seen
            for line in _wrap(edge.justification, 92):
                out.write(f"     {line}\n")
        out.write(
            f"     {style.dim('evidence: ' + edge.evidence.location() + '  ' + edge.evidence.resource_ref)}\n"
        )


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


def _print_summary(report: Report, style: Style, out: TextIO) -> None:
    counts = report.counts_by_priority()
    critical = report.critical_paths()
    out.write(f"\n{style.bold('Permtrail')} {report.version}  target: {report.target}\n")
    out.write(
        style.dim(
            f"{report.stats.files_scanned} file(s), {report.stats.documents_parsed} document(s), "
            f"{report.stats.nodes} graph nodes, {report.stats.edges} edges\n"
        )
    )
    score = report.score
    if score is None:
        out.write(f"\nPosture score: {style.yellow(style.bold('not scored'))}\n")
    else:
        colour = style.green if score >= 80 else (style.yellow if score >= 50 else style.red)
        out.write(f"\nPosture score: {colour(style.bold(str(score) + '/100'))}\n")
    headline = headline_sentence(report)
    note = report.coverage_note()
    out.write(f"{style.bold(headline)}\n")
    if note and note != headline:
        out.write(style.yellow(f"{note}\n"))
    if report.coverage == "none" and not report.findings:
        return
    out.write(
        "\nFindings: "
        + "  ".join(f"{style.priority(Priority(p))} {counts[p]}" for p in ("P0", "P1", "P2", "P3"))
        + f"   critical paths: {style.bold(str(len(critical)))}\n"
    )


def _print_findings(report: Report, style: Style, out: TextIO, limit: int = 15) -> None:
    if not report.findings:
        if report.coverage != "none":
            out.write(f"\n{style.green('No findings.')}\n")
        return
    out.write(f"\n{style.bold('Top findings')}\n")
    for finding in report.findings[:limit]:
        on_path = ""
        if finding.path_context.on_path:
            marker = "cross-linked" if finding.path_context.cross_linked else "on path"
            on_path = style.red(
                f"  [{marker}: {finding.path_context.shortest_path_length} step(s) to "
                f"{finding.path_context.terminal_label}]"
            )
        out.write(
            f"  {style.priority(finding.priority)} {style.bold(finding.rule_id)} "
            f"{finding.resource_kind} {finding.place}"
            f"{on_path}\n"
            f"     {style.dim(finding.evidence.location())}  {finding.title}\n"
        )
    if len(report.findings) > limit:
        out.write(style.dim(f"  ... and {len(report.findings) - limit} more (see the report)\n"))


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    """An argument parser that suggests the nearest command for a mistyped one."""

    def error(self, message: str) -> NoReturn:
        wrong = re.search(r"invalid choice: '([^']*)' \(choose from (.*)\)", message)
        if wrong:
            typed, choices = wrong[1], re.findall(r"[\w-]+", wrong[2])
            near = difflib.get_close_matches(typed, choices, n=1)
            if near:
                message += f"\nDid you mean '{near[0]}'?"
            elif "scan" in choices and FsPath(typed).exists():
                message += f"\nTo scan it, run: {self.prog} scan {typed}"
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="permtrail",
        description=(
            "Kubernetes RBAC and pod-security attack-path analyzer. Reads manifests and "
            "cluster exports from disk; never contacts a cluster."
        ),
        epilog=(
            "Permtrail reports escalation paths. It never walks them. "
            "A clean scan is evidence, not proof."
        ),
    )
    parser.add_argument("--version", action="version", version=f"permtrail {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser(
        "scan", help="analyse a manifest tree and write a report", description="Analyse manifests."
    )
    scan.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    scan.add_argument("--format", choices=FORMATS, default="html", help="output format")
    scan.add_argument("--out", default=DEFAULT_OUT_DIR, help=f"output directory (default: {DEFAULT_OUT_DIR})")
    scan.add_argument(
        "--fail-on",
        choices=[p.value for p in Priority],
        default=None,
        help="exit 1 when a finding at or above this priority exists",
    )
    scan.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    scan.add_argument(
        "--baseline",
        metavar="REPORT.json",
        default=None,
        help="an earlier JSON report; --fail-on then counts only findings that are new or worse",
    )
    scan.add_argument(
        "--fix-plan",
        type=int,
        default=DEFAULT_SCAN_FIX_STEPS,
        metavar="N",
        help="suggest up to N bindings that close the most routes (default: 3, 0 to skip)",
    )
    _add_config_flag(scan)
    _add_strict_flag(scan)
    _add_common_analysis_flags(scan)
    detail = scan.add_mutually_exclusive_group()
    detail.add_argument(
        "--verbose", action="store_true", help="explain every step of the escalation paths"
    )
    detail.add_argument(
        "--quiet", action="store_true", help="only print errors and the gate result"
    )
    scan.add_argument(
        "--no-gitignore", action="store_true", help="do not honour .gitignore when discovering files"
    )
    scan.add_argument(
        "--stdout",
        action="store_true",
        help="write the report to stdout instead of files (single format only)",
    )

    paths = subparsers.add_parser(
        "paths",
        help="show how a subject reaches a high-value terminal",
        description="Answer 'how does this identity reach cluster-admin?'",
    )
    paths.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    paths.add_argument(
        "--from",
        dest="source",
        default=None,
        help="subject to start from, e.g. 'ci-runner', 'build/ci-runner' or a full node id",
    )
    paths.add_argument(
        "--to",
        dest="terminal",
        default="cluster-admin",
        help="terminal: cluster-admin, node, secrets, cloud, cloud-admin or any (default: cluster-admin)",
    )
    paths.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    paths.add_argument(
        "--alternates", type=int, default=2, help="alternate paths per terminal (default: 2)"
    )
    paths.add_argument("--json", action="store_true", help="emit the paths as JSON")
    _add_strict_flag(paths)
    _add_common_analysis_flags(paths)

    diff = subparsers.add_parser(
        "diff",
        help="compare two manifest trees and report newly introduced paths",
        description=(
            "Answer the question a reviewer actually has: does this change create a new "
            "route to cluster-admin? Compare the base branch against the pull request."
        ),
    )
    diff.add_argument("baseline", help="the manifest tree as it is today (e.g. the base branch)")
    diff.add_argument("candidate", help="the manifest tree as it would be (e.g. the PR)")
    diff.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    output = diff.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="emit the diff as JSON")
    output.add_argument(
        "--markdown", action="store_true", help="emit Markdown for a pull-request comment"
    )
    diff.add_argument(
        "--fail-on-new",
        choices=[p.value for p in Priority],
        default=None,
        help="exit 1 when a finding at or above this priority is new, or became that urgent",
    )
    diff.add_argument(
        "--fail-on-new-path",
        action="store_true",
        help="exit 1 when the change introduces any new path to a critical terminal",
    )
    _add_config_flag(diff)
    _add_strict_flag(diff)
    diff.add_argument(
        "--baseline-terraform",
        action="append",
        default=[],
        metavar="PATH",
        help="Terraform as it was before, when that changed too (default: same as --terraform)",
    )
    _add_common_analysis_flags(diff)

    fix = subparsers.add_parser(
        "fix",
        help="find the fewest bindings that close the most escalation routes",
        description=(
            "Rank RBAC bindings by how many routes to a critical target each one closes. Every "
            "figure is measured by running the analysis again without that binding. Nothing is "
            "changed on disk."
        ),
    )
    fix.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    fix.add_argument(
        "--steps",
        type=int,
        default=plan.DEFAULT_STEPS,
        help=f"most bindings to suggest (default: {plan.DEFAULT_STEPS})",
    )
    fix.add_argument("--max-depth", type=int, default=6, help="path search depth (default: 6)")
    fix.add_argument("--json", action="store_true", help="emit the plan as JSON")
    _add_strict_flag(fix)
    _add_common_analysis_flags(fix)

    graph = subparsers.add_parser(
        "graph",
        help="export the privilege graph for other tools",
        description="Write the whole privilege graph to stdout.",
    )
    graph.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    graph.add_argument(
        "--format",
        choices=GRAPH_FORMATS,
        default="json",
        help="bloodhound (OpenGraph), dot (Graphviz) or json (default)",
    )
    _add_strict_flag(graph)
    _add_common_analysis_flags(graph)

    rules = subparsers.add_parser("rules", help="print the rule catalog")
    rules.add_argument(
        "action", nargs="?", choices=["list"], default="list", help="only 'list' is supported"
    )
    rules.add_argument("--json", action="store_true", help="emit the catalog as JSON")
    _add_config_flag(rules)

    explain = subparsers.add_parser(
        "explain",
        help="(optional, opt-in) narrate a JSON report with an AI model of your choice",
        description=(
            "Explain a report Permtrail already produced, in plain English, using an AI "
            "provider you configure (OpenAI, Anthropic, Gemini, OpenRouter, Azure, or any "
            "OpenAI-compatible endpoint). This is the ONLY command that contacts the "
            "network, it is off unless you run it, and it never changes a finding, the "
            "posture score or the exit code. The already-redacted report is sent to the "
            "provider you choose; nothing else leaves your machine."
        ),
    )
    explain.add_argument(
        "report",
        nargs="?",
        default=f"{DEFAULT_OUT_DIR}/permtrail-report.json",
        help=f"a JSON report from 'permtrail scan --format json' (default: {DEFAULT_OUT_DIR}/permtrail-report.json; '-' for stdin)",
    )
    explain.add_argument(
        "--provider",
        default=None,
        help="openai, anthropic, gemini, openrouter or azure (or PERMTRAIL_AI_PROVIDER); no default",
    )
    explain.add_argument(
        "--model", default=None, help="model/deployment name (or PERMTRAIL_AI_MODEL)"
    )
    explain.add_argument(
        "--base-url",
        dest="base_url",
        default=None,
        help="override the endpoint, e.g. a local or self-hosted OpenAI-compatible server",
    )
    explain.add_argument(
        "--api-key-env",
        dest="api_key_env",
        default=None,
        metavar="NAME",
        help="name of the environment variable holding your key (keys are never passed on the command line)",
    )
    explain.add_argument(
        "--question",
        default=None,
        help="an extra question to ask about the report, e.g. 'what is the blast radius of the ci-runner?'",
    )
    explain.add_argument("--max-tokens", type=int, default=None, help="cap the response length")
    explain.add_argument(
        "--timeout", type=int, default=None, help="seconds to wait for the provider (default: 60)"
    )
    explain.add_argument(
        "--yes",
        action="store_true",
        help="skip the confirmation prompt (required when stdin is not a terminal, e.g. in CI)",
    )

    subparsers.add_parser("version", help="print the version")
    return parser


def _add_config_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        metavar="FILE",
        default=None,
        help="YAML file with suppressions and custom rules; never discovered automatically",
    )


def _add_strict_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 2 when a file could not be read in full or no Kubernetes resources were found",
    )
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help="finish as usual, then exit 1 when a file could not be read in full or nothing "
        "was analyzed",
    )


def _add_common_analysis_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--namespace",
        action="append",
        default=[],
        metavar="NS",
        help="restrict analysis to this namespace (repeatable)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--ignore-system",
        dest="ignore_system",
        action="store_true",
        default=True,
        help="skip system: subjects and roles (default)",
    )
    group.add_argument(
        "--no-ignore-system",
        dest="ignore_system",
        action="store_false",
        help="include system: subjects and roles",
    )
    outside = parser.add_argument_group("outside the cluster (optional)")
    outside.add_argument(
        "--terraform",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "folder with Terraform files, or the output of 'terraform show -json': read AWS "
            "trust policies, EKS access entries and administrator roles (repeatable)"
        ),
    )
    outside.add_argument(
        "--pipeline",
        metavar="FILE",
        help="JSON report of Pipeward: continue its attack paths into the cluster and the cloud",
    )
    outside.add_argument(
        "--repository",
        metavar="ORG/NAME",
        default="",
        help="GitHub repository of that report, to match it with trust policies",
    )
    outside.add_argument(
        "--deploy-account",
        action="append",
        default=[],
        metavar="NS/NAME",
        help="ServiceAccount the pipeline deploys with (repeatable)",
    )


def _analysis_options(args: argparse.Namespace) -> AnalysisOptions:
    return AnalysisOptions(
        include_system=not getattr(args, "ignore_system", True),
        namespaces=tuple(sorted(set(getattr(args, "namespace", []) or []))),
        max_depth=max(1, getattr(args, "max_depth", 6)),
        alternates=max(0, getattr(args, "alternates", 2)),
    )


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def _external(
    args: argparse.Namespace, target: FsPath, terraform: Sequence[str] | None = None
) -> ExternalInput:
    """Read what was given besides manifests. Its file names become relative to ``target``."""
    root = target if target.is_dir() else target.parent
    for name in args.deploy_account:
        if len([part for part in name.split("/") if part]) != 2 or name.count("/") != 1:
            raise ConfigError(f"--deploy-account needs NAMESPACE/NAME, not {name!r}")
    if args.repository and not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repository):
        raise ConfigError(f"--repository needs ORG/NAME, not {args.repository!r}")
    given = ExternalInput(
        repository=args.repository, deploy_accounts=tuple(dict.fromkeys(args.deploy_account))
    )
    try:
        for name in args.terraform if terraform is None else terraform:
            path = FsPath(name)
            base = path if path.is_dir() else path.parent
            given.cloud.add(cloud.read(path), partial(_placed, root, base))
        if args.pipeline:
            given.jobs = [
                replace(
                    job,
                    evidence=replace(
                        job.evidence, file=_seen_from(root, FsPath(job.evidence.file))
                    ),
                )
                for job in pipeline.read(FsPath(args.pipeline))
            ]
    except (cloud.CloudConfigError, pipeline.PipelineReportError) as exc:
        raise ConfigError(str(exc)) from exc
    return given


def _placed(root: FsPath, base: FsPath, file: str) -> str:
    return _seen_from(root, base / file)


def _seen_from(root: FsPath, path: FsPath) -> str:
    """``path`` relative to the scanned folder, like every other file in a report."""
    try:
        return FsPath(os.path.relpath(path, root)).as_posix()
    except ValueError:  # another drive on Windows
        return path.as_posix()


def _config(args: argparse.Namespace) -> Config:
    return load_config(FsPath(args.config)) if args.config else Config()


def _refused(args: argparse.Namespace, report: Report, err: TextIO) -> bool:
    """With --strict, input Permtrail could not fully read is an error, not a pass."""
    if not args.strict:
        return False
    if not report.stats.documents_parsed:
        err.write(f"permtrail: no Kubernetes resources found in {report.target}\n")
        return True
    if report.unread:
        err.write(
            f"permtrail: {len(report.unread)} file(s) in {report.target} could not be "
            f"read in full: {', '.join(report.unread[:10])}\n"
        )
        return True
    return False


def _finish(args: argparse.Namespace, report: Report, err: TextIO, code: int = EXIT_OK) -> int:
    """With --require-complete, a result that is not complete fails like a tripped gate."""
    if args.require_complete and report.coverage != "complete":
        err.write(
            f"permtrail: failed by --require-complete, because {report.target} was "
            f"{'not analyzed' if report.coverage == 'none' else 'only partly read'}\n"
        )
        return code or EXIT_GATE
    return code


def _warn(report: Report, err: TextIO) -> None:
    for warning in report.warnings:
        err.write(f"warning: {warning}\n")


def _load_baseline(path: FsPath) -> dict[str, Priority]:
    """Fingerprint to priority, from an earlier ``--format json`` report."""
    try:
        document = json.loads(decode(path.read_bytes()))
        known: dict[str, Priority] = {}
        for finding in document["findings"]:
            priority = Priority(finding["priority"])
            previous = known.get(finding["fingerprint"], priority)
            known[finding["fingerprint"]] = min(priority, previous, key=lambda p: p.rank)
        return known
    except OSError as exc:
        raise ConfigError(f"baseline {path}: {exc.strerror or exc}") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise ConfigError(
            f"baseline {path}: not a Permtrail JSON report (create one with: permtrail scan "
            "<path> --format json)"
        ) from exc


def _planted_link(target: FsPath, out_dir: FsPath, names: Iterable[str]) -> FsPath | None:
    """A link in the way of the report.

    A project can contain the output folder, or a file in it, as a link to somewhere
    else, so that scanning it would overwrite a file outside of it.
    """
    for name in names:
        if (out_dir / name).is_symlink():
            return out_dir / name
    root = FsPath(os.path.abspath(target))
    folder = FsPath(os.path.abspath(out_dir))
    while folder != root and root in folder.parents:
        if folder.is_symlink():
            return folder
        folder = folder.parent
    return None


def cmd_scan(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    target = FsPath(args.path)
    if not target.exists():
        err.write(f"permtrail: scan path does not exist: {target}\n")
        return EXIT_USAGE
    if args.stdout and args.format == "all":
        err.write("permtrail: --stdout requires a single --format (not 'all')\n")
        return EXIT_USAGE
    config = _config(args)
    known = _load_baseline(FsPath(args.baseline)) if args.baseline else {}

    style = Style(out)
    result = engine.scan(
        engine.ScanOptions(
            target=target,
            analysis=_analysis_options(args),
            respect_gitignore=not args.no_gitignore,
            custom_rules=config.rules,
            external=_external(args, target),
        )
    )
    report = result.report
    report.fix_plan = plan.build_fix_plan(result, max(0, args.fix_plan))
    apply_suppressions(report, config.suppressions)

    formats = REPORT_FORMATS if args.format == "all" else (args.format,)

    if args.stdout:
        out.write(_render(formats[0], report))
        if not args.quiet:
            _warn(report, err)
    else:
        out_dir = FsPath(args.out)
        written = []
        linked = _planted_link(
            FsPath(args.path), out_dir, [f"permtrail-report.{_suffix(f)}" for f in formats]
        )
        if linked is not None:
            err.write(
                f"permtrail: {linked} is a symbolic link, and the report would be written to where "
                "it points. Remove it or choose another --out.\n"
            )
            return EXIT_USAGE
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            for fmt in formats:
                destination = out_dir / f"permtrail-report.{_suffix(fmt)}"
                destination.write_text(_render(fmt, report), encoding="utf-8")
                written.append(destination)
        except OSError as exc:
            err.write(f"permtrail: cannot write reports to {out_dir}: {exc.strerror or exc}\n")
            return EXIT_USAGE
        if not args.quiet:
            _print_summary(report, style, out)
            _print_routes(report, style, out, verbose=args.verbose)
            _print_fix_plan(report.fix_plan, style, out)
            _print_findings(report, style, out)
            if report.suppressed:
                out.write(
                    style.dim(f"{len(report.suppressed)} finding(s) suppressed by {args.config}\n")
                )
            shown = report.coverage_note()
            for warning in report.warnings:
                if warning != shown:
                    out.write(style.yellow(f"warning: {warning}\n"))
            out.write("\nWrote:\n")
            for destination in written:
                out.write(f"  {destination}\n")

    if _refused(args, report, err):
        return EXIT_USAGE
    quiet = args.quiet or args.stdout
    code = _gate(report, args.fail_on, style, out, err, quiet=quiet, known=known)
    return _finish(args, report, err, code)


def _print_fix_plan(steps: list[FixStep], style: Style, out: TextIO) -> None:
    if not steps:
        return
    total = steps[0].routes_closed + steps[0].routes_remaining
    out.write(f"\n{style.bold('Where to start')} ({total} distinct route(s) to a critical target)\n")
    for index, step in enumerate(steps, start=1):
        out.write(
            f"  {style.bold(str(index) + '.')} {style.bold(step.binding)}  "
            f"{style.dim(step.evidence.location())}\n"
            f"     gives {step.role} to {', '.join(step.subjects)}\n"
            f"     without it: {style.green(str(step.routes_closed) + ' route(s) closed')}, "
            f"{step.routes_remaining} left, posture {step.score_after}/100\n"
        )
    out.write(
        style.dim("  Measured by re-analysis. Narrow the role where the subject still needs some of it.\n")
    )


def _print_routes(
    report: Report,
    style: Style,
    out: TextIO,
    verbose: bool = False,
    max_groups: int = 6,
    max_lines: int = 6,
) -> None:
    """Critical paths, one line each, grouped by the grant that completes them.

    Many paths usually end in the same few bindings. Grouping by that last step
    shows the cause once instead of repeating its explanation for every path.
    """
    critical = report.critical_paths()
    if not critical:
        return
    out.write(f"\n{style.bold('Escalation paths')} ({len(critical)})\n")
    if verbose:
        _print_paths(critical, style, out)
        return
    groups: dict[tuple[str, str, str], list[Path]] = {}
    for path in critical:
        last = path.edges[-1]
        key = (path.terminal.label(), last.evidence.resource_ref, last.evidence.location())
        groups.setdefault(key, []).append(path)
    for (terminal, cause, location), paths in list(groups.items())[:max_groups]:
        out.write(
            f"\n  to {style.bold(terminal)}, through {style.bold(cause)}  {style.dim(location)}\n"
        )
        for path in paths[:max_lines]:
            steps = f"{path.length} step{'' if path.length == 1 else 's'}"
            route = " > ".join(edge.edge_type.value for edge in path.edges)
            out.write(f"    {steps:<9}{path.source.label()}  {style.blue(route)}\n")
        if len(paths) > max_lines:
            out.write(style.dim(f"    ... and {len(paths) - max_lines} more\n"))
    if len(groups) > max_groups:
        left = sum(len(paths) for paths in list(groups.values())[max_groups:])
        out.write(style.dim(f"\n  ... and {left} path(s) with other causes\n"))
    out.write(style.dim("\n  Add --verbose to have every step explained, or open the report.\n"))


def _suffix(fmt: str) -> str:
    return {"json": "json", "html": "html", "sarif": "sarif.json", "markdown": "md"}[fmt]


def _render(fmt: str, report: Report) -> str:
    return {
        "json": render_json,
        "html": render_html,
        "sarif": render_sarif,
        "markdown": render_markdown,
    }[fmt](report)


def _gate(
    report: Report,
    fail_on: str | None,
    style: Style,
    out: TextIO,
    err: TextIO,
    quiet: bool = False,
    known: dict[str, Priority] | None = None,
) -> int:
    if not fail_on:
        return EXIT_OK
    threshold = Priority(fail_on)
    known = known or {}
    tripping: list[Finding] = [
        f
        for f in report.findings
        if f.priority.rank <= threshold.rank
        and not (f.fingerprint in known and known[f.fingerprint].rank <= f.priority.rank)
    ]
    if not tripping:
        if not quiet and report.coverage == "none":
            out.write(style.yellow("\nThe gate had nothing to check.\n"))
        elif not quiet:
            new = "new or worsened " if known else ""
            out.write(style.green(f"\nGate passed: no {new}findings at or above {threshold.value}.\n"))
        return EXIT_OK
    err.write(
        style.red(
            f"\nGate failed: {len(tripping)} finding(s) at or above {threshold.value}.\n"
        )
    )
    for finding in tripping[:10]:
        err.write(
            f"  {finding.priority.value} {finding.rule_id} {finding.resource_kind} "
            f"{finding.place}  {finding.evidence.location()}\n"
        )
    if len(tripping) > 10:
        err.write(f"  ... and {len(tripping) - 10} more\n")
    return EXIT_GATE


def cmd_paths(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    target = FsPath(args.path)
    if not target.exists():
        err.write(f"permtrail: scan path does not exist: {target}\n")
        return EXIT_USAGE
    try:
        predicate = terminal_predicate_for(args.terminal)
    except ValueError as exc:
        err.write(f"permtrail: {exc}\n")
        return EXIT_USAGE

    style = Style(out)
    result = engine.scan(
        engine.ScanOptions(
            target=target, analysis=_analysis_options(args), external=_external(args, target)
        )
    )
    if _refused(args, result.report, err):
        return EXIT_USAGE
    paths = engine.query_paths(
        result,
        source=args.source,
        terminal=predicate,
        max_depth=args.max_depth,
        alternates=args.alternates,
    )
    _warn(result.report, err)

    if args.json:
        out.write(
            json.dumps(
                {
                    "target": result.report.target,
                    "from": args.source,
                    "to": args.terminal,
                    "maxDepth": args.max_depth,
                    "coverage": result.report.coverage,
                    "pathCount": len(paths),
                    "paths": [p.to_dict() for p in paths],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        return _finish(args, result.report, err)

    if not paths and result.report.coverage == "none":
        out.write(f"\n{result.report.coverage_note()}\n")
        return _finish(args, result.report, err)

    if not paths:
        subject = args.source or "any subject"
        out.write(
            f"\nNo path from {style.bold(subject)} to {style.bold(args.terminal)} within "
            f"{args.max_depth} steps in the scanned manifests.\n"
        )
        if args.source and not _subject_exists(result, args.source):
            out.write(
                style.yellow(
                    f"note: no subject matching '{args.source}' is present in the scan. "
                    "Known subjects:\n"
                )
            )
            for node in result.context.source_subjects()[:20]:
                out.write(f"  {node.label()}\n")
        out.write(
            style.dim(
                "\nThis is evidence, not proof: RBAC that exists in the cluster but not in "
                "these manifests is invisible to Permtrail.\n"
            )
        )
        return _finish(args, result.report, err)

    out.write(
        f"\n{style.bold(str(len(paths)))} path(s) to {style.bold(args.terminal)} "
        f"within {args.max_depth} steps:\n"
    )
    _print_paths(paths, style, out)
    return _finish(args, result.report, err)


def _subject_exists(result: engine.ScanResult, query: str) -> bool:
    return any(
        engine._matches_subject(node, query) for node in result.context.source_subjects()
    )


def cmd_diff(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    baseline_path = FsPath(args.baseline)
    candidate_path = FsPath(args.candidate)
    for label, path in (("baseline", baseline_path), ("candidate", candidate_path)):
        if not path.exists():
            err.write(f"permtrail: {label} path does not exist: {path}\n")
            return EXIT_USAGE

    config = _config(args)
    style = Style(out)
    baseline, candidate = (
        engine.scan(
            engine.ScanOptions(
                target=path,
                analysis=_analysis_options(args),
                custom_rules=config.rules,
                external=_external(args, path, terraform),
            )
        )
        for path, terraform in (
            (baseline_path, args.baseline_terraform or args.terraform),
            (candidate_path, args.terraform),
        )
    )
    for scanned in (baseline, candidate):
        apply_suppressions(scanned.report, config.suppressions)
    result = diff.compare(
        baseline.report,
        candidate.report,
        baseline_graph=baseline.graph,
        candidate_graph=candidate.graph,
    )
    today = report_date(candidate.report)
    result.accepted_paths = [
        p for p in result.introduced_paths if path_is_accepted(p, config.suppressions, today)
    ]
    accepted = {p.id for p in result.accepted_paths}
    result.introduced_paths = [p for p in result.introduced_paths if p.id not in accepted]

    if args.json:
        out.write(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n")
    elif args.markdown:
        out.write(render_diff_markdown(result))
    else:
        _print_diff(result, style, out)
    for side, scanned in (("baseline", baseline), ("candidate", candidate)):
        for warning in scanned.report.warnings:
            err.write(f"warning ({side}): {warning}\n")

    if _refused(args, baseline.report, err) or _refused(args, candidate.report, err):
        return EXIT_USAGE
    code = _diff_gate(args, result, style, err)
    # An empty baseline is normal: a change may add the first manifests. One that
    # could not be read is not, because it makes old problems look new.
    if baseline.report.unread:
        code = _finish(args, baseline.report, err, code)
    return _finish(args, candidate.report, err, code)


def _diff_gate(
    args: argparse.Namespace, result: diff.DiffReport, style: Style, err: TextIO
) -> int:
    if args.fail_on_new_path and result.introduced_critical_paths:
        err.write(
            style.red(
                f"\nGate failed: {len(result.introduced_critical_paths)} new escalation "
                "path(s) to a critical terminal.\n"
            )
        )
        return EXIT_GATE
    if args.fail_on_new:
        threshold = Priority(args.fail_on_new)
        tripping = result.tripping(threshold)
        if tripping:
            err.write(
                style.red(
                    f"\nGate failed: {len(tripping)} new or worsened finding(s) at or above "
                    f"{threshold.value}.\n"
                )
            )
            for finding in tripping[:10]:
                err.write(
                    f"  {finding.priority.value} {finding.rule_id} {finding.resource_kind} "
                    f"{finding.place}  {finding.evidence.location()}\n"
                )
            return EXIT_GATE
    return EXIT_OK


def _print_diff(result: diff.DiffReport, style: Style, out: TextIO) -> None:
    out.write(
        f"\n{style.bold('Permtrail diff')}  {result.baseline_target} -> {result.candidate_target}\n"
    )
    delta = result.score_delta
    if delta is None:
        rendered = style.yellow("not comparable")
    elif delta > 0:
        rendered = style.green(f"+{delta}")
    elif delta < 0:
        rendered = style.red(str(delta))
    else:
        rendered = style.dim("no change")
    out.write(
        f"Posture score: {diff.score_text(result.baseline_score)} -> "
        f"{diff.score_text(result.candidate_score)}  ({rendered})\n"
    )
    out.write(f"\n{style.bold(result.headline())}\n")

    if result.introduced_paths:
        out.write(
            f"\n{style.red(style.bold('Introduced paths'))} "
            f"({len(result.introduced_paths)})\n"
        )
        _print_paths(result.introduced_paths, style, out)
    if result.introduced_findings:
        out.write(
            f"\n{style.bold('Introduced findings')} ({len(result.introduced_findings)})\n"
        )
        for finding in result.introduced_findings[:15]:
            out.write(
                f"  {style.priority(finding.priority)} {style.bold(finding.rule_id)} "
                f"{finding.resource_kind} {finding.place}\n"
                f"     {style.dim(finding.evidence.location())}  {finding.title}\n"
            )
    if result.worsened_findings:
        out.write(
            f"\n{style.bold('More urgent than before')} ({len(result.worsened_findings)})\n"
        )
        for before, finding in result.worsened_findings[:15]:
            out.write(
                f"  {before.value} -> {style.priority(finding.priority)} "
                f"{style.bold(finding.rule_id)} {finding.resource_kind} "
                f"{finding.place}\n"
            )
    if result.accepted_paths:
        out.write(f"\n{len(result.accepted_paths)} new path(s) accepted by configuration\n")
    if result.resolved_paths or result.resolved_findings:
        out.write(
            f"\n{style.green('Resolved')}: {len(result.resolved_paths)} path(s), "
            f"{len(result.resolved_findings)} finding(s)\n"
        )
    out.write(
        style.dim(
            f"\nUnchanged: {result.unchanged_path_count} path(s), "
            f"{result.unchanged_finding_count} finding(s)\n"
        )
    )


def cmd_fix(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    target = FsPath(args.path)
    if not target.exists():
        err.write(f"permtrail: scan path does not exist: {target}\n")
        return EXIT_USAGE
    result = engine.scan(
        engine.ScanOptions(
            target=target, analysis=_analysis_options(args), external=_external(args, target)
        )
    )
    if _refused(args, result.report, err):
        return EXIT_USAGE
    steps = plan.build_fix_plan(result, max(1, args.steps))
    _warn(result.report, err)
    if args.json:
        document = {
            "schema": "permtrail-fix-plan/1",
            "target": result.report.target,
            "postureScore": result.report.score,
            "coverage": result.report.coverage,
            "steps": [s.to_dict() for s in steps],
        }
        out.write(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    elif steps:
        _print_fix_plan(steps, Style(out), out)
    elif result.report.critical_paths():
        out.write("\nEscalation paths exist, but removing any single binding closes none of them.\n")
    elif result.report.coverage == "none":
        out.write(f"\n{result.report.coverage_note()}\n")
    else:
        out.write("\nNo escalation path to a critical target, so there is nothing to plan.\n")
    return _finish(args, result.report, err)


def cmd_graph(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    target = FsPath(args.path)
    if not target.exists():
        err.write(f"permtrail: scan path does not exist: {target}\n")
        return EXIT_USAGE
    result = engine.scan(
        engine.ScanOptions(
            target=target, analysis=_analysis_options(args), external=_external(args, target)
        )
    )
    if _refused(args, result.report, err):
        return EXIT_USAGE
    _warn(result.report, err)
    out.write(render_graph(result.graph, args.format))
    return _finish(args, result.report, err)


def cmd_rules(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    specs_by_family = {k: list(v) for k, v in catalog.rules_by_family().items()}
    custom = [rule.spec for rule in _config(args).rules]
    if custom:
        specs_by_family["custom"] = custom
    all_specs = [*catalog.ALL_RULES, *custom]
    if args.json:
        out.write(
            json.dumps(
                [
                    {
                        "id": spec.id,
                        "family": spec.family,
                        "title": spec.title,
                        "description": spec.description,
                        "severity": spec.severity.value,
                        "confidence": spec.confidence.value,
                        "remediation": spec.remediation,
                        "falsePositiveNote": spec.false_positive_note,
                    }
                    for spec in all_specs
                ],
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        return EXIT_OK

    style = Style(out)
    out.write(f"\n{style.bold('Permtrail rule catalog')} ({len(all_specs)} rules)\n")
    for family, specs in specs_by_family.items():
        out.write(f"\n{style.bold(catalog.FAMILY_TITLES.get(family, family))}\n")
        for spec in specs:
            out.write(
                f"\n  {style.bold(spec.id)}  {spec.title}\n"
                f"     {style.dim(f'severity {spec.severity.value} | confidence {spec.confidence.value}')}\n"
            )
            for line in _wrap(spec.description, 88):
                out.write(f"     {line}\n")
            out.write(f"     {style.yellow('False positives:')}\n")
            for line in _wrap(spec.false_positive_note, 88):
                out.write(f"       {line}\n")
            out.write(f"     {style.green('Fix:')}\n")
            for line in _wrap(spec.remediation, 88):
                out.write(f"       {line}\n")
    out.write("\n")
    return EXIT_OK


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def _tolerate_narrow_encoding(stream: TextIO) -> None:
    """Never let a legacy console encoding turn a report into a crash.

    Permtrail's own output is ASCII, but resource names come from the user's
    manifests and can be anything. On a cp1252 console an unencodable name would
    otherwise raise UnicodeEncodeError halfway through a report.
    """
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is None:
        return
    with contextlib.suppress(ValueError, OSError):  # non-reconfigurable stream
        if stream.isatty():
            reconfigure(errors="replace")
        else:
            # Redirected output is a file or a pipe, and JSON and SARIF are UTF-8
            # whatever the console code page happens to be.
            reconfigure(encoding="utf-8", errors="replace")


def cmd_explain(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    """Narrate a JSON report with a user-configured AI model (opt-in, networked).

    The AI layer is imported *here*, lazily, so that importing the CLI -- or
    running any other command -- never pulls in networked code. Everything the
    model sees is the already-redacted report the engine wrote.
    """
    # Lazy, local import: the only place in Permtrail that reaches a network.
    from permtrail.ai import AIConfigError, AIError, explain_report, resolve_settings

    # 1. Load the report (stdin or file), failing cleanly on anything unexpected.
    if args.report == "-":
        raw = sys.stdin.read()
        source = "stdin"
    else:
        report_path = FsPath(args.report)
        if not report_path.exists():
            err.write(
                f"permtrail: report not found: {report_path}\n"
                "Create one first with: permtrail scan <path> --format json\n"
            )
            return EXIT_USAGE
        try:
            raw = decode(report_path.read_bytes())
        except OSError as exc:
            err.write(f"permtrail: cannot read {report_path}: {exc.strerror or exc}\n")
            return EXIT_USAGE
        source = str(report_path)
    try:
        report = json.loads(raw)
    except ValueError:
        err.write(
            f"permtrail: {source} is not a Permtrail JSON report "
            "(create one with: permtrail scan <path> --format json)\n"
        )
        return EXIT_USAGE
    if not isinstance(report, dict) or "findings" not in report:
        err.write(f"permtrail: {source} does not look like a Permtrail JSON report\n")
        return EXIT_USAGE

    # 2. Resolve the provider/model/key from flags and environment.
    try:
        settings = resolve_settings(
            provider=args.provider,
            model=args.model,
            base_url=args.base_url,
            api_key_env=args.api_key_env,
            timeout=args.timeout,
            max_tokens=args.max_tokens,
        )
    except AIConfigError as exc:
        err.write(f"permtrail: {exc}\n")
        return EXIT_USAGE

    # 3. Informed consent: this is the one command that sends data off the box.
    finding_count = len(report.get("findings") or [])
    err.write(
        "permtrail explain will send this report to a third-party AI provider.\n"
        f"  provider : {settings.provider}\n"
        f"  model    : {settings.model}\n"
        f"  endpoint : {settings.endpoint_host}\n"
        f"  sending  : a redacted digest of {source} "
        f"({finding_count} finding(s); summary, paths and fix plan only -- no raw manifests)\n"
    )
    if not args.yes:
        if not sys.stdin.isatty():
            err.write(
                "permtrail: refusing to send without confirmation. Re-run with --yes to "
                "approve (required when stdin is not a terminal).\n"
            )
            return EXIT_USAGE
        err.write("Send it? [y/N] ")
        err.flush()
        answer = sys.stdin.readline().strip().lower()
        if answer not in ("y", "yes"):
            err.write("permtrail: not sent.\n")
            return EXIT_USAGE

    # 4. Call the provider and print the narrative. Advisory only: exit 0 on a
    #    successful call regardless of what the report said -- the gate is scan's job.
    try:
        response = explain_report(report, settings, question=args.question)
    except AIError as exc:
        err.write(f"permtrail: AI request failed: {exc}\n")
        return EXIT_USAGE

    out.write(response.text.rstrip("\n") + "\n")
    err.write(f"\n-- generated by {response.provider}/{response.model}; verify against the report above --\n")
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    _tolerate_narrow_encoding(out)
    _tolerate_narrow_encoding(err)
    out, err = cast(TextIO, InertStream(out)), cast(TextIO, InertStream(err))
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help(out)
        return EXIT_USAGE

    try:
        if args.command == "scan":
            return cmd_scan(args, out, err)
        if args.command == "paths":
            return cmd_paths(args, out, err)
        if args.command == "diff":
            return cmd_diff(args, out, err)
        if args.command == "fix":
            return cmd_fix(args, out, err)
        if args.command == "graph":
            return cmd_graph(args, out, err)
        if args.command == "rules":
            return cmd_rules(args, out, err)
        if args.command == "explain":
            return cmd_explain(args, out, err)
        if args.command == "version":
            out.write(f"permtrail {__version__}\n")
            return EXIT_OK
    except ConfigError as exc:
        err.write(f"permtrail: {exc}\n")
        return EXIT_USAGE
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        err.write("\npermtrail: interrupted\n")
        return EXIT_INTERRUPT
    except BrokenPipeError:  # pragma: no cover - piping into head, etc.
        return EXIT_OK

    parser.print_help(out)
    return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
