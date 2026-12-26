"""Cases reported while writing the learning guide for 0.1.0.

Each expectation follows the Kubernetes source: ``ResourceNameMatches`` in the
RBAC authoriser, the patch handler for server-side apply, and the
CertificateSubjectRestriction admission plugin. The three facts were also checked
against kube-apiserver 1.38.0; see docs/VALIDATION.md.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from permtrail.core import engine
from permtrail.core.models import Confidence, Report, Severity

TARGET = """
apiVersion: v1
kind: ServiceAccount
metadata: {name: tester, namespace: lab}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: strong, namespace: lab}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: strong}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: strong, namespace: lab}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: tester}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: tester}
subjects: [{kind: ServiceAccount, name: tester, namespace: lab}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: tester}
rules:
"""


def analyzed(tmp_path: Path, *rules: str) -> Report:
    (tmp_path / "rbac.yaml").write_text(
        TARGET + "".join(f"  - {{{rule}}}\n" for rule in rules), encoding="utf-8"
    )
    return engine.scan(engine.ScanOptions(target=tmp_path)).report


def fired(report: Report) -> set[str]:
    return {f.rule_id for f in report.findings if f.resource_name == "tester"}


POD = 'apiGroups: [""], resources: [pods], '


def test_a_named_create_rule_alone_creates_nothing(tmp_path):
    report = analyzed(tmp_path, POD + "verbs: [create], resourceNames: [only-this]")
    assert not fired(report) & {"E1", "E2"}
    assert not [p for p in report.paths if p.source.name == "tester"]


@pytest.mark.parametrize(
    ("rules", "reported"),
    [
        ([POD + "verbs: [create]"], True),
        ([POD + "verbs: [create, patch], resourceNames: [a]"], True),
        (
            [
                POD + "verbs: [create], resourceNames: [a]",
                POD + "verbs: [patch], resourceNames: [a]",
            ],
            True,
        ),
        (
            [
                POD + "verbs: [create], resourceNames: [a]",
                POD + "verbs: [patch], resourceNames: [b]",
            ],
            False,
        ),
        ([POD + "verbs: [create, get, update], resourceNames: [a]"], False),
    ],
)
def test_a_named_create_rule_needs_patch_for_server_side_apply(tmp_path, rules, reported):
    assert ("E1" in fired(analyzed(tmp_path, *rules))) is reported


def test_a_named_token_request_still_counts(tmp_path):
    rule = (
        'apiGroups: [""], resources: [serviceaccounts/token], verbs: [create], '
        "resourceNames: [strong]"
    )
    assert "E9" in fired(analyzed(tmp_path, rule))


WEBHOOK = "apiGroups: [admissionregistration.k8s.io], verbs: [update], resources: "


def test_a_validating_webhook_leads_to_secrets_only(tmp_path):
    report = analyzed(tmp_path, WEBHOOK + "[validatingwebhookconfigurations]")
    (finding,) = [f for f in report.findings if f.rule_id == "E12" and f.resource_name == "tester"]
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.MEDIUM
    terminals = {p.terminal.node_type.value for p in report.paths if p.source.name == "tester"}
    assert terminals == {"Secret"}
    # It never sees a Secret that nobody writes again, so this is not "all secrets" and not P0.
    assert finding.priority.name == "P1"
    labels = {p.terminal.label() for p in report.paths if p.source.name == "tester"}
    assert labels == {"secrets(cluster-wide): <secrets written from now on>"}
    assert not [p for p in report.critical_paths() if p.source.name == "tester"]


def test_a_mutating_webhook_still_leads_to_cluster_admin(tmp_path):
    report = analyzed(
        tmp_path, WEBHOOK + "[validatingwebhookconfigurations, mutatingwebhookconfigurations]"
    )
    (finding,) = [f for f in report.findings if f.rule_id == "E12" and f.resource_name == "tester"]
    assert finding.severity is Severity.CRITICAL


def test_certificate_approval_does_not_claim_system_masters_is_accepted(tmp_path):
    report = analyzed(
        tmp_path,
        "apiGroups: [certificates.k8s.io], verbs: [create, update], "
        "resources: [certificatesigningrequests, certificatesigningrequests/approval]",
    )
    (path,) = [
        p for p in report.paths if p.edges[-1].rule_id == "E11" and p.source.name == "tester"
    ]
    assert "refuses the system:masters group" in path.edges[-1].justification
