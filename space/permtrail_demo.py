"""The Python side of the browser demo: manifest text in, Permtrail's own HTML report out.

``worker.js`` runs this inside Pyodide, using the released package from PyPI.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from permtrail.core import engine, plan
from permtrail.emitters.html_emitter import render_html

MAX_INPUT_BYTES = 2_000_000


def _message(text: str) -> str:
    return json.dumps({"message": text})


def scan_text(text: str) -> str:
    """Return JSON with the report as ``html``, a ``message`` about a problem, or both."""
    if not text.strip():
        return _message("Paste some manifests first, or load an example.")
    data = text.encode("utf-8", "replace")
    if len(data) > MAX_INPUT_BYTES:
        return _message("That is over 2 MB. Run Permtrail locally for input this large.")

    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary).resolve()
        manifest = folder / "manifests.yaml"
        manifest.write_bytes(data)
        # Reports show paths relative to the working directory.
        os.chdir(folder)
        try:
            result = engine.scan(engine.ScanOptions(target=manifest))
            report = result.report
            if not result.loaded.documents and not report.stats.documents_failed:
                return _message("No Kubernetes resources found. Paste YAML or JSON manifests.")
            report.fix_plan = plan.build_fix_plan(result)
            answer = {"html": render_html(report)}
            if report.stats.documents_failed:
                answer["message"] = (
                    "Part of this input could not be parsed, so the result is incomplete. "
                    "See the L1 finding in the report."
                )
            return json.dumps(answer)
        finally:
            os.chdir(previous)
