"""File discovery and multi-document YAML/JSON loading with line capture.

Every finding Permtrail emits must point at a real file and a real line, so the
loader's job is not just "give me a dict" - it is "give me a dict that still
knows where it came from". That is why ruamel's round-trip mode is used: its
``CommentedMap`` retains ``.lc`` line/column data through nested structures.

Robustness contract: one bad file never kills a scan. An unparseable document
produces a warning plus a LOW finding (rule ``L1``) and the scan continues.
"""

from __future__ import annotations

import contextlib
import fnmatch
import io
import json
import os
import re
import stat
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path as FsPath
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from permtrail.core.models import Confidence, Evidence, Finding, Severity

MANIFEST_SUFFIXES = (".yaml", ".yml", ".json")

#: Directories never worth walking into.
ALWAYS_SKIPPED_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
    # Permtrail's own output. Re-reading yesterday's JSON report finds nothing and
    # costs minutes on a large one.
    | {"permtrail-report"}
)

# --------------------------------------------------------------------------
# Resource bounds.
#
# Permtrail reads untrusted input, so every loop over that input is bounded. A
# hostile or merely enormous manifest tree must degrade into a truncated,
# clearly-labelled report — never an unbounded memory allocation or a hang.
# --------------------------------------------------------------------------

#: Largest single file Permtrail will read. A manifest larger than this is almost
#: certainly not a manifest; reading it is a denial-of-service invitation.
DEFAULT_MAX_FILE_BYTES = 20 * 1024 * 1024

#: Most manifest files Permtrail will enumerate in one scan. Bounds the memory of
#: discovery against a pathological directory tree. Hitting it is reported.
DEFAULT_MAX_FILES = 100_000

#: Unrendered Helm template markers. A file containing these is not a manifest
#: yet; parsing it would be guesswork.
_HELM_TEMPLATE = re.compile(r"\{\{[-\s]*[^}]*\}\}")


@dataclass
class LoadedDocument:
    """One Kubernetes document, with provenance."""

    kind: str
    api_version: str
    name: str
    namespace: str | None
    body: Any
    file: str
    line: int
    #: True when metadata.name or metadata.namespace parsed as a non-scalar,
    #: which only happens for unrendered chart templates.
    templated_identity: bool = False

    @property
    def resource_ref(self) -> str:
        if self.namespace:
            return f"{self.kind}/{self.namespace}/{self.name}"
        return f"{self.kind}/{self.name}"

    @property
    def evidence(self) -> Evidence:
        return Evidence(file=self.file, line=self.line, resource_ref=self.resource_ref)

    @property
    def labels(self) -> dict[str, str]:
        meta = self.body.get("metadata") if isinstance(self.body, dict) else None
        labels = meta.get("labels") if isinstance(meta, dict) else None
        if isinstance(labels, dict):
            return {str(k): str(v) for k, v in labels.items()}
        return {}


@dataclass
class LoadResult:
    """Everything the loader learned, including what it could not read."""

    documents: list[LoadedDocument] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    documents_failed: int = 0
    #: Files that were not read, or only in part, in scan order.
    unread: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# Line-number helpers
# --------------------------------------------------------------------------


def line_of(node: Any, *keys: str) -> int | None:
    """1-based line of ``node[keys[0]][keys[1]]...``, or None if unavailable.

    Falls back to the deepest ancestor whose position is known, which is far
    more useful than no location at all.
    """
    current = node
    best: int | None = _own_line(node)
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return best
        lc = getattr(current, "lc", None)
        if lc is not None:
            try:
                pos = lc.key(key)
            except (KeyError, AttributeError, TypeError):
                pos = None
            if pos is not None:
                best = int(pos[0]) + 1
        current = current[key]
        own = _own_line(current)
        if own is not None:
            best = own
    return best


def _own_line(node: Any) -> int | None:
    lc = getattr(node, "lc", None)
    if lc is None:
        return None
    line = getattr(lc, "line", None)
    if line is None:
        return None
    return int(line) + 1


def deep_line(node: Any, path: Sequence[str | int]) -> int | None:
    """1-based line of a nested location, where the path may mix keys and indices.

    Like :func:`line_of` but able to descend into lists, and like it, it returns
    the deepest position it could resolve rather than giving up entirely.
    """
    current = node
    best: int | None = _own_line(node)
    for step in path:
        if isinstance(step, int):
            if not isinstance(current, (list, tuple)) or not -len(current) <= step < len(current):
                return best
            lc = getattr(current, "lc", None)
            if lc is not None:
                try:
                    pos = lc.item(step)
                except (KeyError, AttributeError, TypeError, IndexError):
                    pos = None
                if pos is not None:
                    best = int(pos[0]) + 1
            current = current[step]
        else:
            if not isinstance(current, dict) or step not in current:
                return best
            lc = getattr(current, "lc", None)
            if lc is not None:
                try:
                    pos = lc.key(step)
                except (KeyError, AttributeError, TypeError):
                    pos = None
                if pos is not None:
                    best = int(pos[0]) + 1
            current = current[step]
        own = _own_line(current)
        if own is not None:
            best = own
    return best


def deep_get(node: Any, path: Sequence[str | int], default: Any = None) -> Any:
    """Read a nested value, tolerating missing or wrongly-typed intermediates."""
    current = node
    for step in path:
        if isinstance(step, int):
            if not isinstance(current, (list, tuple)) or not -len(current) <= step < len(current):
                return default
            current = current[step]
        else:
            if not isinstance(current, dict) or step not in current:
                return default
            current = current[step]
    return current


def index_line(sequence: Any, index: int, fallback: int) -> int:
    """1-based line of ``sequence[index]``, or ``fallback``."""
    try:
        item = sequence[index]
    except (IndexError, TypeError, KeyError):
        return fallback
    own = _own_line(item)
    if own is not None:
        return own
    lc = getattr(sequence, "lc", None)
    if lc is not None:
        try:
            pos = lc.item(index)
        except (KeyError, AttributeError, TypeError, IndexError):
            pos = None
        if pos is not None:
            return int(pos[0]) + 1
    return fallback


# --------------------------------------------------------------------------
# .gitignore
# --------------------------------------------------------------------------


class GitignoreFilter:
    """A deliberately small .gitignore matcher.

    Supports the subset that matters for manifest trees: comments, negation,
    directory-only patterns, anchored patterns and glob wildcards. It is not a
    reimplementation of git's matcher, and it errs towards *including* files -
    silently skipping a manifest would be worse than scanning one extra.
    """

    def __init__(self, root: FsPath, patterns: Iterable[str] | None = None) -> None:
        self.root = root
        #: (pattern, negated, directories only, anchored to the root)
        self.rules: list[tuple[str, bool, bool, bool]] = []
        for pattern in patterns or []:
            self._add(pattern)

    @classmethod
    def from_root(cls, root: FsPath) -> GitignoreFilter:
        gitignore = root / ".gitignore"
        patterns: list[str] = []
        if gitignore.is_file():
            try:
                patterns = gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                patterns = []
        return cls(root, patterns)

    def _add(self, raw: str) -> None:
        pattern = raw.strip()
        if not pattern or pattern.startswith("#"):
            return
        negated = pattern.startswith("!")
        if negated:
            pattern = pattern[1:]
        dir_only = pattern.endswith("/")
        pattern = pattern.rstrip("/")
        if not pattern:
            return
        # As in git, a slash at the start or in the middle ties it to the root.
        anchored = "/" in pattern
        self.rules.append((pattern.lstrip("/"), negated, dir_only, anchored))

    def ignored(self, path: FsPath, is_dir: bool) -> bool:
        try:
            rel = path.relative_to(self.root).as_posix()
        except ValueError:
            return False
        decision = False
        for pattern, negated, dir_only, anchored in self.rules:
            if dir_only and not is_dir:
                continue
            if self._matches(rel, pattern, anchored):
                decision = not negated
        return decision

    @staticmethod
    def _matches(rel: str, pattern: str, anchored: bool) -> bool:
        """Segment by segment, so ``*`` never crosses a ``/``; case-sensitive.

        Parents are tested on the way down, so only the path itself is matched.
        """
        parts = rel.split("/")
        if not anchored:
            return fnmatch.fnmatchcase(parts[-1], pattern)
        return _segments_match(parts, pattern.split("/"))


def _segments_match(parts: list[str], pattern: list[str]) -> bool:
    """Match path segments, where ``**`` stands for any number of them."""
    reachable = {0}
    for segment in pattern:
        if segment == "**":
            reachable = set(range(min(reachable, default=len(parts) + 1), len(parts) + 1))
        else:
            reachable = {
                i + 1
                for i in reachable
                if i < len(parts) and fnmatch.fnmatchcase(parts[i], segment)
            }
    return len(parts) in reachable


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------


def discover_manifests(
    target: FsPath,
    respect_gitignore: bool = True,
    max_files: int = DEFAULT_MAX_FILES,
) -> list[FsPath]:
    """Recursively find manifest files under ``target``, deterministically ordered.

    Directory symlinks are not followed (``os.walk`` default, made explicit),
    which prevents a symlink loop from hanging the walk and a symlink out of the
    tree from silently pulling in unrelated files. Enumeration stops at
    ``max_files`` so a pathological tree cannot exhaust memory during discovery.
    """
    target = target.resolve()
    if target.is_file():
        return [target]
    if not target.is_dir():
        return []

    ignore = GitignoreFilter.from_root(target) if respect_gitignore else GitignoreFilter(target)
    results: list[FsPath] = []
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        here = FsPath(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in ALWAYS_SKIPPED_DIRS and not ignore.ignored(here / d, is_dir=True)
        )
        for filename in sorted(filenames):
            path = here / filename
            if path.suffix.lower() not in MANIFEST_SUFFIXES:
                continue
            if ignore.ignored(path, is_dir=False):
                continue
            results.append(path)
            if len(results) >= max_files:
                return results
    return results


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def parse_yaml_text(text: str) -> Any:
    """YAML kept as text inside a manifest, or None when it is not valid."""
    if len(text) > DEFAULT_MAX_FILE_BYTES:
        return None
    try:
        return YAML(typ="safe", pure=True).load(text)
    except (YAMLError, ValueError, RecursionError):
        return None


def _yaml() -> YAML:
    """A round-trip YAML parser configured for safety on untrusted input.

    ``typ="rt"`` is a safe loader: it never constructs arbitrary Python objects,
    so there is no ``!!python/object`` remote-code-execution path (the class of
    bug that made ``yaml.load`` infamous). It does resolve anchors and aliases,
    but as *shared references*, so a billion-laughs alias bomb produces an
    in-memory structure whose size is linear in the source — and Permtrail only
    ever reads specific keys from it (``metadata.name``, ``rules[i].verbs``…),
    never deep-copies or fully serialises it, so the classic exponential blow-up
    on traversal cannot be triggered. ``test_hardening.py`` verifies both.

    Duplicate keys are tolerated rather than fatal, because real cluster exports
    occasionally contain them and a crashed scan helps nobody.
    """
    parser = YAML(typ="rt")
    parser.preserve_quotes = True
    parser.allow_duplicate_keys = True
    return parser


def decode(raw: bytes) -> str:
    """UTF-8, or the UTF-16 that Windows PowerShell 5.1 writes on ``kubectl ... >``.

    Read as UTF-8, such an export holds no recognisable resource, so a cluster
    with a wide-open binding would come out clean.
    """
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif raw[1:2] == b"\0":
        encoding = "utf-16-le"
    elif raw[:1] == b"\0":
        encoding = "utf-16-be"
    else:
        encoding = "utf-8-sig"
    return raw.decode(encoding, errors="replace")


def _relpath(path: FsPath, root: FsPath) -> str:
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def load_documents(
    paths: Iterable[FsPath],
    root: FsPath,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> LoadResult:
    """Parse every file, expanding ``List`` documents and recording failures.

    Every failure mode is contained: an over-size file, a non-regular file (a
    FIFO or device that would block a read), an unreadable file, a syntactically
    broken file, or a pathologically nested one all produce a warning and, where
    appropriate, a LOW finding — never an exception that stops the scan.
    """
    result = LoadResult()
    parser = _yaml()
    root = root.resolve()

    for path in paths:
        result.files_scanned += 1
        rel = _relpath(path, root)
        template_reported = False
        try:
            info = path.stat()
            # Read only regular files. A FIFO, socket or character device with a
            # manifest suffix would otherwise block the read indefinitely or
            # stream unbounded data; `stat` reports st_size 0 for them, so the
            # size check below would not catch it.
            if not stat.S_ISREG(info.st_mode):
                result.warnings.append(f"{rel}: skipped, not a regular file")
                result.unread.append(rel)
                continue
            if info.st_size > max_bytes:
                result.warnings.append(f"{rel}: skipped, larger than {max_bytes} bytes")
                result.unread.append(rel)
                continue
            text = decode(path.read_bytes())
        except OSError as exc:
            result.warnings.append(f"{rel}: unreadable ({exc.strerror or exc})")
            result.unread.append(rel)
            continue

        # Parse first, diagnose second.
        #
        # An earlier version searched the raw text for `{{` and skipped the file
        # outright. That is wrong, and dangerously so: a *correctly rendered*
        # chart routinely contains `{{ }}` inside string values - Grafana
        # dashboard JSON uses `{{instance}}` for legend formatting, Prometheus
        # alert annotations use `{{ $labels.pod }}`. Scanning
        # kube-prometheus-stack that way silently discarded 6,700 lines of real
        # RBAC and reported a perfect score. A false negative presented as a
        # clean scan is the worst failure this tool can have.
        #
        # An unrendered template fails to parse anyway, because `{{` opens a
        # flow mapping in YAML. So: try to parse, and only reach for the
        # template explanation when parsing actually failed.
        docs: list[Any]
        try:
            docs = _parse_all(parser, text)
        except (YAMLError, RecursionError, ValueError, Exception) as exc:  # noqa: B014 - ruamel raises broadly
            fallback = _json_fallback(text)
            if fallback is not None:
                docs = fallback
            else:
                result.documents_failed += 1
                result.unread.append(rel)
                # One bad document must not take its neighbours with it.
                docs = _salvage(parser, text)
                message = _first_line(str(exc))
                if _HELM_TEMPLATE.search(text):
                    result.warnings.append(
                        f"{rel}: could not be parsed and contains unrendered Helm template "
                        "markers. Render the chart first (helm template) and scan the output."
                    )
                    result.findings.append(_unrendered_template_finding(rel))
                else:
                    result.warnings.append(f"{rel}: could not be parsed ({message})")
                    result.findings.append(_malformed_finding(rel, message))

        for doc in docs:
            for loaded in _normalise(doc, rel):
                if _is_unrendered(loaded):
                    # A rendered manifest never has template markers in a
                    # resource's identity; an unrendered template always does.
                    # That is a far more precise signal than the presence of
                    # `{{` anywhere in the file, which real charts trip
                    # constantly through embedded dashboards and alert rules.
                    if not template_reported:
                        template_reported = True
                        if rel not in result.unread:
                            result.unread.append(rel)
                        result.warnings.append(
                            f"{rel}: contains unrendered Helm template markers in resource "
                            "identities; those documents were skipped. Render the chart first "
                            "(helm template) and scan the output."
                        )
                        result.findings.append(_unrendered_template_finding(rel))
                    continue
                result.documents.append(loaded)

    return result


def _is_unrendered(doc: LoadedDocument) -> bool:
    """Is this document a chart template rather than a manifest?

    Two signals, both looking only at the resource's *identity*:

    * The raw ``metadata.name`` is not a scalar. YAML reads
      ``name: {{ include "chart.fullname" . }}`` as a nested flow mapping, so an
      unrendered template yields a dict where a manifest always yields a string.
    * The identity contains literal template markers, which catches the quoted
      form ``name: "{{ .Values.name }}"``.

    Looking at identity rather than at the whole file is what makes this safe: a
    correctly rendered chart is full of ``{{ }}`` inside *values* - Grafana
    dashboards, Prometheus alert annotations - and skipping those files loses
    real RBAC silently.
    """
    if doc.templated_identity:
        return True
    identity = f"{doc.kind}{doc.name}{doc.namespace or ''}"
    return "{{" in identity or "}}" in identity


def _parse_all(parser: YAML, text: str) -> list[Any]:
    """Parse a multi-document string, materialising every document eagerly.

    Materialising here (``list(...)``) rather than yielding lazily means a
    parse error — including a ``RecursionError`` from a pathologically nested
    document — is raised *inside* the caller's ``try`` where it is handled as
    "malformed file", instead of surfacing later during rule evaluation. CPython
    raises ``RecursionError`` from its default recursion limit well before the C
    stack is exhausted, so deep nesting degrades to a reported error, not a crash.
    """
    return list(parser.load_all(io.StringIO(text)))


_DOCUMENT_START = re.compile(r"^---(?=\s|$)", re.MULTILINE)


def _salvage(parser: YAML, text: str) -> list[Any]:
    """Parse the documents of a broken multi-document file one at a time.

    Each is padded with the newlines that precede it, so line numbers still point
    at the real file.
    """
    starts = [0, *(m.start() for m in _DOCUMENT_START.finditer(text))]
    documents: list[Any] = []
    if len(starts) == 1:
        return documents
    line = 0
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(text)
        chunk = text[start:end]
        # The failure itself is already reported, once per file.
        with contextlib.suppress(Exception):
            documents.extend(_parse_all(parser, "\n" * line + chunk))
        line += chunk.count("\n")
    return documents


def _json_fallback(text: str) -> list[Any] | None:
    """Some exports are strict JSON that ruamel rejects; try json, lose lines.

    ``json.loads`` is recursive and will blow the stack on deeply nested input,
    so a ``RecursionError`` is caught here the same as a parse error. NaN and
    Infinity, which Python's json accepts by default, are rejected — they are
    not valid Kubernetes field values and only serve to surprise downstream code.
    """
    try:
        return [json.loads(text, parse_constant=_reject_constant)]
    except (ValueError, TypeError, RecursionError):
        return None


def _reject_constant(_: str) -> Any:  # pragma: no cover - defensive
    """Reject NaN/Infinity from JSON; they are not valid Kubernetes values."""
    raise ValueError("non-finite JSON constant")


def _first_line(message: str) -> str:
    return message.strip().splitlines()[0] if message.strip() else "unknown error"


def _malformed_finding(rel: str, message: str) -> Finding:
    return Finding(
        rule_id="L1",
        title="Manifest could not be parsed",
        description=(
            f"Permtrail could not parse this file in full, so RBAC or workloads in the broken "
            f"part are absent from the privilege graph. Parser message: {message}"
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        resource_kind="File",
        resource_name=rel,
        resource_namespace=None,
        evidence=Evidence(file=rel, line=1, resource_ref=rel),
        remediation=(
            "Fix the YAML/JSON syntax, or exclude the file from the scan path. "
            "Unparsed files are blind spots in the analysis."
        ),
    )


def _unrendered_template_finding(rel: str) -> Finding:
    """A template is a blind spot, and a blind spot is a finding."""
    return Finding(
        rule_id="L2",
        title="Unrendered Helm template could not be analysed",
        description=(
            "This file failed to parse and contains Helm template markers, so it is a chart "
            "template rather than a manifest. Any RBAC or workload it declares is absent from "
            "the privilege graph."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        resource_kind="File",
        resource_name=rel,
        resource_namespace=None,
        evidence=Evidence(file=rel, line=1, resource_ref=rel),
        remediation=(
            "Render the chart and scan the output: `helm template ./chart > rendered.yaml && "
            "permtrail scan rendered.yaml`. Permtrail does not guess at template values."
        ),
    )


def _normalise(doc: Any, rel: str) -> Iterator[LoadedDocument]:
    """Turn one parsed document into zero or more :class:`LoadedDocument`."""
    if not isinstance(doc, dict):
        return
    kind = doc.get("kind")
    if not isinstance(kind, str) or not kind:
        return
    api_version = str(doc.get("apiVersion", ""))

    # `kubectl get -o yaml` wraps results in a List.
    if kind.endswith("List") and isinstance(doc.get("items"), list):
        for index, item in enumerate(doc["items"]):
            if isinstance(item, dict) and "kind" not in item and kind != "List":
                # A raw API response names the kind once, on the list.
                item["kind"] = kind.removesuffix("List")
                item["apiVersion"] = api_version
            fallback = index_line(doc["items"], index, _own_line(doc) or 1)
            for nested in _normalise(item, rel):
                yield LoadedDocument(
                    kind=nested.kind,
                    api_version=nested.api_version,
                    name=nested.name,
                    namespace=nested.namespace,
                    body=nested.body,
                    templated_identity=nested.templated_identity,
                    file=rel,
                    line=nested.line if nested.line > 1 else fallback,
                )
        return

    metadata = doc.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    name_raw = metadata.get("name", "")
    namespace_raw = metadata.get("namespace")
    templated = not isinstance(name_raw, (str, int, float, type(None))) or not isinstance(
        namespace_raw, (str, int, float, type(None))
    )
    generated = metadata.get("generateName")
    name = str(name_raw or "") or (f"{generated}*" if isinstance(generated, str) else "<unnamed>")
    namespace = str(namespace_raw) if namespace_raw else None

    yield LoadedDocument(
        kind=kind,
        api_version=api_version,
        templated_identity=templated,
        name=name,
        namespace=namespace,
        body=doc,
        file=rel,
        line=_own_line(doc) or 1,
    )
