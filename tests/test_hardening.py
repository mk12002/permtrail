"""Security hardening: Permtrail reads untrusted input, so these are load-bearing.

Every test here defends a property an attacker would try to break: no code
execution, no unbounded resource use, no injection into the output, no path
escaping the scan. They run in CI on every commit. If one fails, a hardening
guarantee has regressed, not merely a feature.
"""

from __future__ import annotations

import io
import json
import os
import time
from pathlib import Path

import pytest

from permtrail.core import engine
from permtrail.core.redaction import REDACTED, redact_text, redact_value
from permtrail.emitters.html_emitter import esc, render_html
from permtrail.emitters.json_emitter import render_json
from permtrail.emitters.sarif_emitter import render_sarif
from permtrail.parsers import loader
from permtrail.rules.context import AnalysisOptions


def scan_dir(path: Path) -> object:
    return engine.scan(
        engine.ScanOptions(
            target=path, analysis=AnalysisOptions(), timestamp="2026-01-01T00:00:00Z"
        )
    ).report


# --------------------------------------------------------------------------
# No code execution from input
# --------------------------------------------------------------------------


def test_yaml_object_tags_do_not_execute_code(tmp_path):
    """The `yaml.load` RCE class: `!!python/object` must be inert.

    ruamel's round-trip loader is a safe loader, but this asserts it, because
    the day someone switches it to an unsafe loader this test must fail.
    """
    sentinel = tmp_path / "pwned.txt"
    payload = tmp_path / "evil.yaml"
    # A classic object-construction gadget. On an unsafe loader this would run.
    payload.write_text(
        "kind: ConfigMap\n"
        "metadata:\n  name: x\n"
        "data:\n"
        "  a: !!python/object/apply:os.system ['touch " + str(sentinel).replace("\\", "/") + "']\n",
        encoding="utf-8",
    )
    result = loader.load_documents([payload], tmp_path)
    # Either it refused the tag (failed doc) or ignored it — but it never ran.
    assert not sentinel.exists(), "an object tag executed code — the loader is unsafe"
    assert isinstance(result.documents, list)


def test_no_unsafe_yaml_loader_is_configured():
    from ruamel.yaml import YAML

    from permtrail.parsers.loader import _yaml

    parser = _yaml()
    assert isinstance(parser, YAML)
    # typ must be a safe/round-trip mode, never "unsafe".
    assert parser.typ in (["rt"], ["safe"]), f"unexpected loader type {parser.typ}"


# --------------------------------------------------------------------------
# Resource exhaustion is bounded
# --------------------------------------------------------------------------


def test_yaml_alias_bomb_is_bounded(tmp_path):
    """A billion-laughs alias bomb must not exhaust memory or hang.

    ruamel resolves aliases as shared references, so the in-memory structure is
    linear in the source. This asserts the whole load stays fast.
    """
    lines = ["l0: &l0 [x,x,x,x,x,x,x,x,x]"]
    for i in range(1, 8):
        lines.append(f"l{i}: &l{i} [" + ",".join([f"*l{i - 1}"] * 9) + "]")
    lines += ["kind: ConfigMap", "metadata:", "  name: x"]
    (tmp_path / "bomb.yaml").write_text("\n".join(lines), encoding="utf-8")

    start = time.monotonic()
    result = loader.load_documents([tmp_path / "bomb.yaml"], tmp_path)
    assert time.monotonic() - start < 10, "alias bomb was not bounded"
    assert len(result.documents) == 1  # it parses, it just doesn't explode


def test_deeply_nested_document_is_caught_not_crashed(tmp_path):
    """A document nested past the recursion limit is a reported malformed file,
    never a hard crash."""
    deep = "kind: ConfigMap\nmetadata: {name: x}\ndata: {k: " + "[" * 4000 + "]" * 4000 + "}\n"
    (tmp_path / "deep.yaml").write_text(deep, encoding="utf-8")
    start = time.monotonic()
    result = loader.load_documents([tmp_path / "deep.yaml"], tmp_path)
    assert time.monotonic() - start < 15
    # Caught: either it failed to parse, or produced no usable resource.
    assert result.documents_failed >= 1 or result.documents == []


def test_oversize_file_is_skipped(tmp_path):
    big = tmp_path / "big.yaml"
    big.write_text("kind: ConfigMap\nmetadata: {name: x}\n" + "# padding\n" * 1000, encoding="utf-8")
    result = loader.load_documents([big], tmp_path, max_bytes=200)
    assert result.documents == []
    assert any("larger than" in w for w in result.warnings)


def test_discovery_is_capped(tmp_path):
    for i in range(50):
        (tmp_path / f"m{i}.yaml").write_text("kind: Role\n", encoding="utf-8")
    found = loader.discover_manifests(tmp_path, max_files=10)
    assert len(found) == 10, "discovery must stop at the file cap"


def test_nan_and_infinity_json_do_not_crash(tmp_path):
    """A JSON file with non-finite constants is handled without a crash.

    In practice ruamel parses ``.json`` as YAML (a superset) and treats
    ``Infinity`` as a harmless string scalar; the strict-JSON fallback, when
    reached, rejects it via parse_constant. Either way the scan completes.
    """
    (tmp_path / "nan.json").write_text(
        '{"kind":"ConfigMap","metadata":{"name":"x"},"data":{"v":Infinity}}', encoding="utf-8"
    )
    result = loader.load_documents([tmp_path / "nan.json"], tmp_path)
    assert isinstance(result.documents, list)  # no crash, scan produced a result


@pytest.mark.skipif(os.name == "nt", reason="FIFOs are a POSIX concept")
def test_non_regular_files_are_not_read(tmp_path):
    """A FIFO with a manifest suffix would block a naive read forever."""
    fifo = tmp_path / "trap.yaml"
    os.mkfifo(fifo)  # type: ignore[attr-defined]
    start = time.monotonic()
    result = loader.load_documents([fifo], tmp_path)
    assert time.monotonic() - start < 5, "reading a FIFO blocked"
    assert any("not a regular file" in w for w in result.warnings)


# --------------------------------------------------------------------------
# No path escapes the scan
# --------------------------------------------------------------------------


def test_directory_symlinks_are_not_followed(tmp_path):
    """A symlink loop must not hang discovery, and a symlink out of the tree
    must not silently pull in unrelated files."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.yaml").write_text("kind: Role\n", encoding="utf-8")
    scanned = tmp_path / "scanned"
    scanned.mkdir()
    (scanned / "real.yaml").write_text("kind: Role\n", encoding="utf-8")
    try:
        os.symlink(outside, scanned / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted in this environment")

    found = {p.name for p in loader.discover_manifests(scanned)}
    assert found == {"real.yaml"}, "followed a directory symlink out of the tree"


def test_scanning_does_not_write_into_the_scanned_tree(tmp_path):
    (tmp_path / "role.yaml").write_text(
        "kind: ClusterRole\nmetadata: {name: r}\n"
        "rules: [{apiGroups: [''], resources: ['secrets'], verbs: ['get']}]\n",
        encoding="utf-8",
    )
    before = sorted(p.name for p in tmp_path.iterdir())
    scan_dir(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_evidence_paths_are_relative_not_absolute(tmp_path):
    (tmp_path / "role.yaml").write_text(
        "kind: ClusterRole\nmetadata: {name: r}\n"
        "rules: [{apiGroups: [''], resources: ['secrets'], verbs: ['get','list']}]\n"
        "---\nkind: ClusterRoleBinding\nmetadata: {name: b}\n"
        "subjects: [{kind: ServiceAccount, name: a, namespace: ns}]\n"
        "roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: r}\n",
        encoding="utf-8",
    )
    report = scan_dir(tmp_path)
    for finding in report.findings:
        assert not os.path.isabs(finding.evidence.file), (
            f"report leaked an absolute path: {finding.evidence.file}"
        )


# --------------------------------------------------------------------------
# No injection into the output
# --------------------------------------------------------------------------

HOSTILE_NAMES = [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "'; DROP TABLE findings;--",
    "</title></svg><script>evil()</script>",
    "name with separators",
    "]]><!--",
]


@pytest.mark.parametrize("hostile", HOSTILE_NAMES)
def test_hostile_resource_names_cannot_inject_html(tmp_path, hostile):
    """A manifest may legally contain a name that looks like markup. The HTML
    report must escape it, never render it."""
    doc = io.StringIO()
    from ruamel.yaml import YAML

    YAML().dump(
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": hostile, "namespace": "ns"},
        },
        doc,
    )
    (tmp_path / "evil.yaml").write_text(doc.getvalue(), encoding="utf-8")
    # A wildcard role bound to it, so the name reaches a finding.
    (tmp_path / "rbac.yaml").write_text(
        "kind: ClusterRole\nmetadata: {name: admin}\n"
        "rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]\n"
        "---\nkind: ClusterRoleBinding\nmetadata: {name: b}\n"
        f"subjects: [{{kind: ServiceAccount, name: {json.dumps(hostile)}, namespace: ns}}]\n"
        "roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin}\n",
        encoding="utf-8",
    )
    report = scan_dir(tmp_path)
    html = render_html(report)

    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "<script>evil()</script>" not in html
    # The dangerous substrings, if present at all, are only in escaped form.
    if "alert(1)" in html:
        assert "&lt;script&gt;" in html or "&lt;img" in html


def test_esc_escapes_every_html_metacharacter():
    assert esc("<>&\"'") == "&lt;&gt;&amp;&quot;&#x27;"


@pytest.mark.parametrize("render", [render_html, render_json, render_sarif])
def test_hostile_name_never_appears_raw_in_any_format(tmp_path, render):
    """No format may emit a name that can break out of an HTML embedding.

    HTML entity-escapes it; JSON and SARIF unicode-escape the HTML-significant
    characters (still valid JSON) so the output is safe even inside a
    ``<script>`` block in a web UI.
    """
    hostile = "</script><svg onload=alert(1)>"
    (tmp_path / "m.yaml").write_text(
        "kind: ClusterRole\nmetadata: {name: admin}\n"
        "rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]\n"
        "---\nkind: ClusterRoleBinding\nmetadata: {name: b}\n"
        f"subjects: [{{kind: ServiceAccount, name: {json.dumps(hostile)}, namespace: ns}}]\n"
        "roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin}\n",
        encoding="utf-8",
    )
    out = render(scan_dir(tmp_path))
    assert "<svg onload=alert(1)>" not in out
    assert "</script><svg" not in out
    # The `<` did survive, but only in an escaped form (&lt; or <).
    assert "<script" not in out.lower().replace("&lt;script", "").replace("\\u003cscript", "")


def test_json_and_sarif_remain_valid_after_html_escaping(tmp_path):
    """The HTML-safe escaping must not break JSON validity."""
    (tmp_path / "m.yaml").write_text(
        'kind: ServiceAccount\nmetadata: {name: "a<b>&c", namespace: ns}\n', encoding="utf-8"
    )
    report = scan_dir(tmp_path)
    json.loads(render_json(report))  # raises if invalid
    json.loads(render_sarif(report))


# --------------------------------------------------------------------------
# Redaction is a hard boundary
# --------------------------------------------------------------------------


def test_redaction_survives_hostile_depth():
    """Redaction runs on every report and must never crash on nesting."""
    nested: object = "leaf-secret-QWxhZGRpbjpvcGVuIHNlc2FtZQABCDEF" * 2
    for _ in range(500):
        nested = {"child": nested}
    result = redact_value(nested)
    # It returned something, didn't recurse to death, and truncated deep tails.
    assert result is not None


def test_redaction_replaces_sensitive_keys_wholesale():
    assert redact_value({"data": {"tls.key": "anything"}}) == {"data": REDACTED}
    assert redact_value({"stringData": "x"}) == {"stringData": REDACTED}


def test_redaction_catches_tokens_and_blobs_but_keeps_identifiers():
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
    assert redact_text(jwt) == REDACTED
    blob = "QWxhZGRpbjpvcGVuIHNlc2FtZQ" * 3
    assert REDACTED in redact_text(f"token={blob}")
    for keep in ("kube-system", "pods/exec", "rbac.authorization.k8s.io", "ci-runner"):
        assert redact_text(keep) == keep


def test_redaction_regexes_are_not_catastrophic():
    """A pathological input must not cause exponential regex backtracking."""
    evil = "A" * 20000 + "!"  # long run that almost-but-never matches base64 end
    start = time.monotonic()
    redact_text(evil)
    redact_text("eyJ" + "a" * 20000)
    assert time.monotonic() - start < 2, "possible ReDoS in a redaction regex"


# --------------------------------------------------------------------------
# The offline guarantee, at the package boundary
# --------------------------------------------------------------------------


def test_package_imports_nothing_that_opens_a_socket():
    """A focused re-assertion of the files-only guarantee, next to the other
    hardening properties so it is read as one set.

    The analysis engine is covered here. The opt-in ``ai/`` layer -- the single,
    isolated exception that powers ``permtrail explain`` -- is excluded, and
    ``tests/test_ai.py`` proves it is the only networked code and that a scan
    never imports it.
    """
    import ast
    import os
    import pathlib

    banned = {"socket", "http", "urllib", "requests", "httpx", "subprocess", "kubernetes"}
    import permtrail

    # Derive the package directory from the import, so this holds under any
    # layout (src/ or flat) and against whatever is actually installed.
    pkg = pathlib.Path(permtrail.__file__).resolve().parent
    ai_marker = f"{os.sep}ai{os.sep}"
    offenders = []
    for module in pkg.rglob("*.py"):
        if ai_marker in str(module):
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                offenders += [a.name for a in node.names if a.name.split(".")[0] in banned]
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.split(".")[0] in banned
            ):
                offenders.append(node.module)
    assert offenders == [], f"forbidden import: {offenders}"


# --------------------------------------------------------------------------
# What a hostile project tries against Permtrail itself
# --------------------------------------------------------------------------


def _hostile_name_manifest(folder):  # noqa: ANN001, ANN202
    import json

    name = json.dumps("x\x1b[2J\x1b]0;t\x07\u202e\n::error::fake\n##vso[task.x]y")
    (folder / "k.yaml").write_text(
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\n"
        f"metadata: {{name: {name}}}\n"
        'rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]\n---\n'
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\n"
        f"metadata: {{name: {name}}}\n"
        f"roleRef: {{kind: ClusterRole, name: {name}, apiGroup: rbac.authorization.k8s.io}}\n"
        f"subjects: [{{kind: ServiceAccount, name: {name}, namespace: default}}]\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize("extra", [[], ["--format", "markdown", "--stdout"], ["--format", "html", "--stdout"]])
def test_names_do_not_act_on_a_terminal_or_a_runner(tmp_path, extra):  # noqa: ANN001, ANN201
    import io

    from permtrail.cli import main

    _hostile_name_manifest(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    main(["scan", str(tmp_path), "--out", str(tmp_path / "o"), *extra], out=out, err=err)
    text = out.getvalue()
    assert "x" in text
    assert not any(c in text for c in "\x1b\x07\u202e") and "##vso[" not in text
    assert not any(line.lstrip().startswith("::error") for line in text.splitlines())


def test_the_colours_of_the_command_line_survive():  # noqa: ANN201
    from permtrail.core.display import inert

    assert inert("\x1b[31mred\x1b[0m \x1b[8mhidden", colours=True) == "\x1b[31mred\x1b[0m \\u001b[8mhidden"
    assert "\x1b" not in inert("\x1b[31mred")


@pytest.mark.parametrize("folder", [False, True])
def test_a_planted_link_does_not_make_the_report_overwrite_a_file(tmp_path, folder):  # noqa: ANN001, ANN201
    import io

    from permtrail.cli import main

    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "permtrail-report.json").write_text("mine", encoding="utf-8")
    try:
        if folder:
            (repo / "out").symlink_to(outside, target_is_directory=True)
        else:
            (repo / "out").mkdir()
            (repo / "out" / "permtrail-report.json").symlink_to(outside / "permtrail-report.json")
    except OSError:
        pytest.skip("this system does not allow symbolic links here")
    err = io.StringIO()
    code = main(["scan", str(repo), "--format", "json", "--out", str(repo / "out")], out=io.StringIO(), err=err)
    assert code == 2 and "symbolic link" in err.getvalue()
    assert (outside / "permtrail-report.json").read_text(encoding="utf-8") == "mine"


def test_the_action_trusts_neither_the_checkout_nor_a_stranger():  # noqa: ANN201
    """`python -m` would import from the checkout; anybody can write the marker in a comment."""
    from pathlib import Path

    text = (Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8")
    calls = [ln for ln in text.splitlines() if " -m venv" in ln or " -m pip" in ln]
    assert len(calls) == 3 and all(" -I -m" in c for c in calls)
    assert '.user.type == \\"Bot\\"' in text


def test_the_ai_key_does_not_follow_a_redirect():  # noqa: ANN201
    from permtrail.ai.providers import _NoRedirect

    assert _NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example") is None
