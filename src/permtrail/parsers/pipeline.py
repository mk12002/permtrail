"""CI jobs that an outsider can take over, from a Pipeward report.

Permtrail does not judge workflow files. Pipeward does, and its JSON report lists the
complete routes from an outsider to a job. This reads those routes, so that they can be
continued into the cluster and the cloud. The report is optional input: Permtrail neither
needs Pipeward nor runs it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path as FsPath
from typing import Any

from permtrail.core.models import Confidence, Evidence

MAX_REPORT_BYTES = 100 * 1024 * 1024
MAX_JOBS = 1_000
_TITLE_JOB = re.compile(r"^[\w -]+ in '(.+)' -> ")
_EVENT = re.compile(r"'([\w-]+)' event")


class PipelineReportError(ValueError):
    """The file given with --pipeline cannot be used."""


@dataclass(frozen=True)
class CIJob:
    """A job that runs an outsider's code or commands."""

    name: str
    file: str
    entry: str
    foothold: str
    event: str
    confidence: Confidence
    evidence: Evidence
    #: Can ask GitHub for a token that a cloud accepts (``id-token: write``).
    oidc: bool = False
    #: Holds secrets, or runs on a machine that outlives the job.
    credentials: bool = False
    #: (provider, role) that a login step names in plain text.
    identities: tuple[tuple[str, str], ...] = ()
    environment: str = ""

    @property
    def label(self) -> str:
        return f"{self.file}: {self.name}"


def read(path: FsPath) -> list[CIJob]:
    try:
        if path.stat().st_size > MAX_REPORT_BYTES:
            raise PipelineReportError(f"{path.name} is too large")
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise PipelineReportError(f"cannot read {path.as_posix()}: {exc.strerror}") from exc
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, PipelineReportError):
            raise
        raise PipelineReportError(f"{path.name} is not JSON") from exc
    routes = document.get("attack_paths") if isinstance(document, dict) else None
    tool = document.get("tool") if isinstance(document, dict) else None
    if not isinstance(routes, list) or not isinstance(tool, dict) or tool.get("name") != "pipeward":
        raise PipelineReportError(
            f"{path.name} is not a Pipeward JSON report. Make one with "
            "'pipeward scan . --format json --out pipeward-report'."
        )
    listed = document.get("findings")
    names = {
        str(f.get("fingerprint")): f.get("job_name")
        for f in (listed if isinstance(listed, list) else [])
        if isinstance(f, dict) and isinstance(f.get("fingerprint"), str)
    }
    jobs = [job for route in routes[:MAX_JOBS] if (job := _job(route, names)) is not None]
    return sorted(jobs, key=lambda j: (j.file, j.name, j.evidence))


def _job(route: Any, names: dict[str, Any]) -> CIJob | None:
    if not isinstance(route, dict) or not isinstance(route.get("hops"), list):
        return None
    hops = [h for h in route["hops"] if isinstance(h, dict)]
    where = next((h for h in reversed(hops) if h.get("label") == "capability"), None)
    if where is None:
        return None
    name = _text(route.get("job"))
    if not name:  # a report of an older version
        prints = route.get("finding_fingerprints")
        known = (names.get(p) for p in (prints if isinstance(prints, list) else []) if _text(p))
        title = _TITLE_JOB.match(_text(route.get("title")))
        name = next((n for n in known if _text(n)), "") or (title[1] if title else "")
    file = _text(where.get("file_path"))
    if not name or not file:
        return None
    entry = _text(route.get("entry"))
    event = _EVENT.search(entry)
    first = next((h for h in hops if h.get("label") == "foothold"), hops[0])
    does = [_text(h.get("description")) for h in hops if h.get("label") == "capability"]
    given = route.get("cloud_identities")
    identities = tuple(
        (_text(i.get("provider")), _text(i.get("identity")))
        for i in (given if isinstance(given, list) else [])
        if isinstance(i, dict) and _text(i.get("provider")) and _text(i.get("identity"))
    )
    confidence = _text(route.get("confidence")).upper()
    line = first.get("line")
    return CIJob(
        name=name,
        file=file,
        entry=entry,
        foothold=_text(first.get("description")),
        event=event[1] if event else "",
        confidence=Confidence(confidence) if confidence in ("HIGH", "MEDIUM") else Confidence.LOW,
        evidence=Evidence(
            file=_text(first.get("file_path")) or file,
            line=line if isinstance(line, int) and line > 0 else 1,
            resource_ref=f"job/{name}",
        ),
        oidc=any("OIDC" in d for d in does),
        credentials=any(d.startswith(("Reads secrets", "Runs on a self-hosted")) for d in does),
        identities=identities,
        environment=_text(route.get("environment")),
    )


def _text(value: Any) -> str:
    return value.strip()[:500] if isinstance(value, str) else ""
