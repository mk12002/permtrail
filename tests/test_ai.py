"""Tests for the optional, opt-in AI layer (``permtrail explain``).

Two things are proved here:

1. **The boundary holds.** The AI layer is the only networked code, and a scan
   never imports it. The core-engine network ban lives in ``test_edgecases.py``;
   these tests guard the other side of the line.
2. **The layer works, offline.** Every provider's request shaping, the digest
   builder, the consent flow and the CLI are exercised with a fake transport, so
   the suite never opens a real socket.
"""

from __future__ import annotations

import ast
import io
import json
import os
import pathlib

import pytest

import permtrail
from permtrail.ai import providers
from permtrail.ai.explain import build_digest, build_prompt, explain_report
from permtrail.ai.providers import (
    AIConfigError,
    AIRequestError,
    AIResponse,
    Settings,
    complete,
    resolve_settings,
)
from permtrail.cli import main

# --------------------------------------------------------------------------
# Boundary: the AI layer is the only networked code, and scan never imports it
# --------------------------------------------------------------------------

_NETWORK_IMPORTS = {"urllib", "urllib.request", "urllib.error", "socket", "ssl", "http"}


def _ai_dir() -> pathlib.Path:
    return pathlib.Path(permtrail.__file__).resolve().parent / "ai"


def _package_dir() -> pathlib.Path:
    return pathlib.Path(permtrail.__file__).resolve().parent


def test_the_ai_layer_is_the_only_networked_code():
    """No module outside permtrail/ai/ may import a network module."""
    ai_marker = f"{os.sep}ai{os.sep}"
    offenders: list[str] = []
    for module in sorted(_package_dir().rglob("*.py")):
        if ai_marker in str(module):
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in _NETWORK_IMPORTS:
                        offenders.append(f"{module.name}:{node.lineno} import {alias.name}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.split(".")[0] in _NETWORK_IMPORTS
            ):
                offenders.append(f"{module.name}:{node.lineno} from {node.module}")
    assert offenders == [], f"networked import outside permtrail/ai/: {offenders}"


def test_a_scan_never_imports_the_ai_layer(tmp_path, monkeypatch):
    """Running a scan must not drag in permtrail.ai or any socket module.

    This is the runtime counterpart to the structural ban: even if someone adds
    a lazy import in the wrong place, a plain scan would light up sys.modules.
    """
    import sys

    manifest = tmp_path / "sa.yaml"
    manifest.write_text(
        "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app\n  namespace: default\n",
        encoding="utf-8",
    )

    # Drop anything the AI layer or a socket lib may have left loaded by earlier tests.
    for name in list(sys.modules):
        if name.startswith("permtrail.ai") or name in {"socket", "ssl", "urllib.request"}:
            monkeypatch.delitem(sys.modules, name, raising=False)

    out, err = io.StringIO(), io.StringIO()
    main(["scan", str(manifest), "--stdout", "--format", "json"], out=out, err=err)

    leaked = [n for n in sys.modules if n.startswith("permtrail.ai")]
    assert leaked == [], f"scan imported the AI layer: {leaked}"
    assert "urllib.request" not in sys.modules
    assert "socket" not in sys.modules


# --------------------------------------------------------------------------
# resolve_settings: provider/model/key precedence, and refusal without a key
# --------------------------------------------------------------------------


def test_resolve_requires_a_provider():
    with pytest.raises(AIConfigError, match="no AI provider"):
        resolve_settings(environ={})


def test_resolve_rejects_unknown_provider():
    with pytest.raises(AIConfigError, match="unknown AI provider"):
        resolve_settings(provider="hal9000", environ={"PERMTRAIL_AI_API_KEY": "k"})


def test_resolve_requires_a_key_and_never_invents_one():
    with pytest.raises(AIConfigError, match="no API key"):
        resolve_settings(provider="openai", environ={})


def test_generic_key_and_provider_defaults():
    s = resolve_settings(provider="openai", environ={"PERMTRAIL_AI_API_KEY": "sk-test"})
    assert s.provider == "openai"
    assert s.model == "gpt-4o-mini"
    assert s.base_url == "https://api.openai.com/v1"
    assert s.api_key == "sk-test"
    assert s.key_source == "PERMTRAIL_AI_API_KEY"
    assert s.endpoint_host == "api.openai.com"


def test_native_env_key_is_picked_up():
    s = resolve_settings(provider="anthropic", environ={"ANTHROPIC_API_KEY": "sk-ant"})
    assert s.api_key == "sk-ant"
    assert s.key_source == "ANTHROPIC_API_KEY"


def test_flags_override_environment():
    s = resolve_settings(
        provider="openrouter",
        model="meta-llama/llama-3.1-70b",
        environ={"PERMTRAIL_AI_MODEL": "ignored", "OPENROUTER_API_KEY": "or-key"},
    )
    assert s.model == "meta-llama/llama-3.1-70b"
    assert s.base_url == "https://openrouter.ai/api/v1"


def test_api_key_env_names_the_variable():
    s = resolve_settings(
        provider="openai", api_key_env="MY_CORP_KEY", environ={"MY_CORP_KEY": "corp"}
    )
    assert s.api_key == "corp"


def test_azure_needs_an_endpoint():
    with pytest.raises(AIConfigError, match="no endpoint"):
        resolve_settings(
            provider="azure", model="my-deploy", environ={"AZURE_OPENAI_API_KEY": "az"}
        )


def test_azure_endpoint_from_env():
    s = resolve_settings(
        provider="azure",
        model="my-deploy",
        environ={
            "AZURE_OPENAI_API_KEY": "az",
            "AZURE_OPENAI_ENDPOINT": "https://x.openai.azure.com",
        },
    )
    assert s.base_url == "https://x.openai.azure.com"


def test_custom_base_url_for_a_local_server():
    s = resolve_settings(
        provider="openai",
        model="llama3",
        base_url="http://localhost:11434/v1",
        environ={"PERMTRAIL_AI_API_KEY": "none"},
    )
    assert s.base_url == "http://localhost:11434/v1"
    assert s.endpoint_host == "localhost:11434"


# --------------------------------------------------------------------------
# Request shaping and response parsing, per protocol family (no real socket)
# --------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def _capturing_opener(payload: dict, sink: dict):
    def opener(request, timeout):  # noqa: ANN001
        sink["url"] = request.full_url
        sink["headers"] = dict(request.header_items())
        sink["body"] = json.loads(request.data.decode("utf-8"))
        sink["timeout"] = timeout
        return _FakeResponse(payload)

    return opener


def _capturing_opener_list():
    """An opener whose body is a JSON array, not an object."""

    class _ListResponse:
        def read(self):
            return b"[1, 2, 3]"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    return lambda request, timeout: _ListResponse()


def test_openai_request_shape_and_parse():
    sink: dict = {}
    settings = Settings("openai", "gpt-4o-mini", "https://api.openai.com/v1", "sk", "x")
    payload = {"choices": [{"message": {"content": "hello"}}]}
    resp = complete(settings, "sys", "user", opener=_capturing_opener(payload, sink))
    assert resp.text == "hello"
    assert sink["url"] == "https://api.openai.com/v1/chat/completions"
    assert sink["headers"]["Authorization"] == "Bearer sk"
    assert sink["body"]["model"] == "gpt-4o-mini"
    assert sink["body"]["messages"][0]["role"] == "system"


def test_anthropic_request_shape_and_parse():
    sink: dict = {}
    settings = Settings("anthropic", "claude-x", "https://api.anthropic.com", "sk-ant", "x")
    payload = {"content": [{"type": "text", "text": "answer"}]}
    resp = complete(settings, "sys", "user", opener=_capturing_opener(payload, sink))
    assert resp.text == "answer"
    assert sink["url"] == "https://api.anthropic.com/v1/messages"
    assert sink["headers"]["X-api-key"] == "sk-ant"
    assert sink["headers"]["Anthropic-version"] == "2023-06-01"
    assert sink["body"]["system"] == "sys"


def test_gemini_keeps_the_key_out_of_the_url():
    sink: dict = {}
    settings = Settings(
        "gemini", "gemini-2.0-flash", "https://generativelanguage.googleapis.com", "secret", "x"
    )
    payload = {"candidates": [{"content": {"parts": [{"text": "g"}]}}]}
    resp = complete(settings, "sys", "user", opener=_capturing_opener(payload, sink))
    assert resp.text == "g"
    assert "secret" not in sink["url"]
    assert sink["headers"]["X-goog-api-key"] == "secret"
    assert sink["body"]["systemInstruction"]["parts"][0]["text"] == "sys"


def test_azure_uses_deployment_url_and_api_key_header():
    sink: dict = {}
    settings = Settings("azure", "my-deploy", "https://x.openai.azure.com", "az", "x")
    payload = {"choices": [{"message": {"content": "a"}}]}
    complete(settings, "sys", "user", opener=_capturing_opener(payload, sink))
    assert "/openai/deployments/my-deploy/chat/completions" in sink["url"]
    assert "api-version=" in sink["url"]
    assert sink["headers"]["Api-key"] == "az"


def test_empty_content_raises():
    settings = Settings("openai", "m", "https://api.openai.com/v1", "sk", "x")
    with pytest.raises(AIRequestError, match="no message content"):
        complete(settings, "s", "u", opener=_capturing_opener({"choices": []}, {}))


def test_anthropic_empty_content_raises():
    settings = Settings("anthropic", "m", "https://api.anthropic.com", "sk", "x")
    with pytest.raises(AIRequestError, match="no message content"):
        complete(settings, "s", "u", opener=_capturing_opener({"content": []}, {}))


def test_gemini_empty_content_raises():
    settings = Settings("gemini", "m", "https://g.example", "sk", "x")
    with pytest.raises(AIRequestError, match="no message content"):
        complete(settings, "s", "u", opener=_capturing_opener({"candidates": []}, {}))


def test_non_json_response_raises():
    class _Bad:
        def read(self):
            return b"<html>gateway error</html>"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    settings = Settings("openai", "m", "https://api.openai.com/v1", "sk", "x")
    with pytest.raises(AIRequestError, match="not JSON"):
        complete(settings, "s", "u", opener=lambda request, timeout: _Bad())


def test_non_dict_json_response_raises():
    settings = Settings("openai", "m", "https://api.openai.com/v1", "sk", "x")
    with pytest.raises(AIRequestError, match="unexpected response shape"):
        complete(settings, "s", "u", opener=_capturing_opener_list())


def test_azure_missing_model_hints_at_deployment():
    with pytest.raises(AIConfigError, match="deployment name"):
        resolve_settings(
            provider="azure",
            base_url="https://x.openai.azure.com",
            environ={"AZURE_OPENAI_API_KEY": "az"},
        )


# --------------------------------------------------------------------------
# Digest and prompt: offline, and minimal
# --------------------------------------------------------------------------

_REPORT = {
    "scan": {"target": "./manifests"},
    "summary": {
        "postureScore": 42,
        "headlineSentence": "ci-runner can reach cluster-admin in 2 hops",
        "findingCount": 2,
        "pathCount": 1,
        "criticalPathCount": 1,
        "findingsByPriority": {"P0": 1, "P2": 1},
    },
    "findings": [
        {
            "ruleId": "E1",
            "title": "wildcard verbs",
            "severity": "high",
            "confidence": "high",
            "priority": "P2",
            "resource": {"namespace": "build", "kind": "Role", "name": "ci"},
            "remediation": "scope the verbs",
        },
        {
            "ruleId": "C1",
            "title": "cluster-admin binding",
            "severity": "critical",
            "confidence": "high",
            "priority": "P0",
            "resource": {"namespace": "", "kind": "ClusterRoleBinding", "name": "oops"},
            "remediation": "remove the binding",
        },
    ],
    "escalationPaths": [
        {"sentence": "ci-runner -> cluster-admin", "terminal": "cluster-admin", "priority": "P0"}
    ],
    "fixPlan": [
        {
            "binding": "oops",
            "role": "cluster-admin",
            "subjects": ["ci-runner"],
            "routesClosed": 3,
            "routesRemaining": 0,
            "postureScoreAfter": 95,
        }
    ],
}


def test_digest_sorts_findings_worst_first_and_keeps_only_safe_fields():
    digest = build_digest(_REPORT)
    assert digest["postureScore"] == 42
    assert digest["findings"][0]["priority"] == "P0"  # C1 sorted ahead of E1
    assert digest["findings"][0]["resource"] == "ClusterRoleBinding/oops"
    # No raw manifest, no evidence blobs leak into the digest.
    assert "evidence" not in json.dumps(digest)
    assert digest["fixPlan"][0]["routesClosed"] == 3


def test_prompt_includes_the_digest_and_an_optional_question():
    prompt = build_prompt(_REPORT, question="what is the blast radius?")
    assert "ci-runner" in prompt
    assert "what is the blast radius?" in prompt
    assert "```json" in prompt


def test_explain_report_calls_the_provider():
    sink: dict = {}
    settings = Settings("openai", "gpt-4o-mini", "https://api.openai.com/v1", "sk", "x")
    payload = {"choices": [{"message": {"content": "Fix the C1 binding first."}}]}
    resp = explain_report(_REPORT, settings, opener=_capturing_opener(payload, sink))
    assert isinstance(resp, AIResponse)
    assert "C1" in resp.text
    assert "ci-runner" in sink["body"]["messages"][1]["content"]


# --------------------------------------------------------------------------
# CLI: consent, refusal, and the happy path (provider patched out)
# --------------------------------------------------------------------------


def _write_report(tmp_path) -> pathlib.Path:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_REPORT), encoding="utf-8")
    return path


def test_explain_cli_missing_report(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["explain", str(tmp_path / "nope.json"), "--provider", "openai", "--yes"],
        out=out,
        err=err,
    )
    assert code == 2
    assert "report not found" in err.getvalue()


def test_explain_cli_requires_provider(tmp_path, monkeypatch):
    monkeypatch.delenv("PERMTRAIL_AI_PROVIDER", raising=False)
    report = _write_report(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    code = main(["explain", str(report), "--yes"], out=out, err=err)
    assert code == 2
    assert "no AI provider" in err.getvalue()


def test_explain_cli_refuses_without_consent_when_not_a_tty(tmp_path, monkeypatch):
    report = _write_report(tmp_path)
    monkeypatch.setenv("PERMTRAIL_AI_API_KEY", "sk")
    out, err = io.StringIO(), io.StringIO()
    # No --yes, stdin is not a tty (StringIO), so it must refuse to send.
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    code = main(["explain", str(report), "--provider", "openai"], out=out, err=err)
    assert code == 2
    assert "refusing to send without confirmation" in err.getvalue()


def test_explain_cli_happy_path(tmp_path, monkeypatch):
    report = _write_report(tmp_path)
    monkeypatch.setenv("PERMTRAIL_AI_API_KEY", "sk")
    payload = {"choices": [{"message": {"content": "## Summary\nFix C1 first."}}]}

    # Patch the single socket seam so no real request is made.
    def fake_urlopen(request, timeout):  # noqa: ANN001
        return _FakeResponse(payload)

    monkeypatch.setattr(providers, "_open", fake_urlopen)
    out, err = io.StringIO(), io.StringIO()
    code = main(["explain", str(report), "--provider", "openai", "--yes"], out=out, err=err)
    assert code == 0
    assert "Fix C1 first." in out.getvalue()
    assert "will send this report to a third-party AI provider" in err.getvalue()
    assert "openai/gpt-4o-mini" in err.getvalue()


def test_explain_cli_reads_a_report_from_stdin(tmp_path, monkeypatch):
    monkeypatch.setenv("PERMTRAIL_AI_API_KEY", "sk")
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_REPORT)))
    payload = {"choices": [{"message": {"content": "ok"}}]}
    monkeypatch.setattr(
        providers, "_open", lambda request, timeout: _FakeResponse(payload)
    )
    out, err = io.StringIO(), io.StringIO()
    code = main(["explain", "-", "--provider", "openai", "--yes"], out=out, err=err)
    assert code == 0
    assert "ok" in out.getvalue()


def test_explain_cli_rejects_non_report_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"hello": "world"}', encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = main(["explain", str(bad), "--provider", "openai", "--yes"], out=out, err=err)
    assert code == 2
    assert "does not look like a Permtrail JSON report" in err.getvalue()
