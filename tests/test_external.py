"""Paths that begin in CI and end in the cloud account (C1, C2, X2)."""

from __future__ import annotations

import contextlib
import io
import json
import random
import time
from pathlib import Path

import pytest

from permtrail.cli import main
from permtrail.parsers import cloud, hcl, pipeline, tfeval
from permtrail.parsers.cloud import CloudConfigError, Trust

EXAMPLE = Path(__file__).parent.parent / "examples" / "pipeline-to-cloud"
GITHUB = "token.actions.githubusercontent.com"


def run(*args: object) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main([str(a) for a in args], out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def scan(tmp_path: Path, manifests: Path, *args: object) -> dict:
    code, _, err = run("scan", manifests, *args, "--format", "json", "--out", tmp_path / "out")
    assert code == 0, err
    return json.loads((tmp_path / "out" / "permtrail-report.json").read_text(encoding="utf-8"))


def terraform(tmp_path: Path, text: str, **files: str) -> cloud.CloudConfig:
    folder = tmp_path / "tf"
    folder.mkdir(exist_ok=True)
    (folder / "main.tf").write_text(text, encoding="utf-8")
    for name, content in files.items():
        path = folder / name.replace("__", "/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return cloud.read(folder)


def role(statement: str, extra: str = "", name: str = "ci") -> str:
    return (
        f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n'
        f"  assume_role_policy = jsonencode({{ Statement = [{statement}] }})\n{extra}\n}}\n"
    )


def github(test: str, subject: str, more: str = "") -> str:
    return (
        '{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity",'
        f' Principal = {{ Federated = "arn:aws:iam::1:oidc-provider/{GITHUB}" }},'
        f' Condition = {{ {test} = {{ "{GITHUB}:sub" = {subject} }} {more} }} }}'
    )


def rules(report: dict, rule_id: str) -> list[dict]:
    return [f for f in report["findings"] if f["ruleId"] == rule_id]


def chains(report: dict) -> list[str]:
    return [p["summary"] for p in report["escalationPaths"]]


# -- the whole route -------------------------------------------------------


def test_outsider_reaches_the_aws_account(tmp_path: Path) -> None:
    report = scan(
        tmp_path,
        EXAMPLE / "k8s",
        "--terraform",
        EXAMPLE / "infra",
        "--pipeline",
        EXAMPLE / "pipeward-report.json",
    )
    route = next(p for p in report["escalationPaths"] if p["terminal"]["type"] == "CloudAdmin"
                 and p["source"]["type"] == "Outsider")
    assert [e["to"]["type"] for e in route["edges"]] == [
        "CIJob", "CloudIdentity", "Subject", "Subject", "CloudIdentity", "CloudAdmin",
    ]
    files = [e["evidence"]["file"] for e in route["edges"]]
    assert files[0].endswith(".github/workflows/preview.yml")
    assert files[2].endswith("infra/iam.tf")
    finding = rules(report, "X2")[0]
    assert (finding["severity"], finding["priority"]) == ("CRITICAL", "P0")
    assert rules(report, "C1")[0]["severity"] == "CRITICAL"


def test_without_the_options_nothing_changes(tmp_path: Path) -> None:
    report = scan(tmp_path, EXAMPLE / "k8s")
    assert not rules(report, "X2") and not rules(report, "C2")
    assert all("AWS account" not in c and "outsider" not in c for c in chains(report))
    assert rules(report, "C1")[0]["priority"] == "P1"


@pytest.mark.parametrize("fmt", ["html", "markdown", "sarif"])
def test_every_format_renders_the_route(fmt: str) -> None:
    code, out, _ = run(
        "scan", EXAMPLE / "k8s", "--terraform", EXAMPLE / "infra", "--pipeline",
        EXAMPLE / "pipeward-report.json", "--stdout", "--format", fmt,
    )
    assert code == 0
    assert "AWS account administrator" in out
    if fmt == "sarif":
        uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in json.loads(out)["runs"][0]["results"]
        ]
        assert not any("../" in uri.replace("../", "", uri.count("../")) for uri in uris)


def test_paths_from_outsider_and_graph_export() -> None:
    outside = ("--terraform", EXAMPLE / "infra", "--pipeline", EXAMPLE / "pipeward-report.json")
    code, out, _ = run(
        "paths", EXAMPLE / "k8s", *outside, "--from", "outsider", "--to", "cloud-admin"
    )
    assert code == 0 and "CAN_TRIGGER" in out and "repo:example-shop/storefront:*" in out
    for fmt in ("bloodhound", "dot", "json"):
        code, out, _ = run("graph", EXAMPLE / "k8s", *outside, "--format", fmt)
        assert code == 0 and "deploy-preview" in out


def test_reports_are_identical_between_runs(tmp_path: Path) -> None:
    outside = ("--terraform", EXAMPLE / "infra", "--pipeline", EXAMPLE / "pipeward-report.json")
    first, second = (
        scan(tmp_path / str(i), EXAMPLE / "k8s", *outside) for i in range(2)
    )
    first["scan"].pop("timestamp", None), second["scan"].pop("timestamp", None)
    assert first == second


def test_diff_sees_a_terraform_change(tmp_path: Path) -> None:
    after = EXAMPLE / "infra"
    before = tmp_path / "before"
    before.mkdir()
    text = (after / "iam.tf").read_text(encoding="utf-8")
    kept = text[: text.index('resource "aws_iam_role_policy_attachment"')]
    (before / "iam.tf").write_text(kept, encoding="utf-8")
    diff = ("diff", EXAMPLE / "k8s", EXAMPLE / "k8s", "--terraform", after, "--fail-on-new-path")
    assert run(*diff)[0] == 0
    code, out, _ = run(*diff, "--baseline-terraform", before)
    assert code == 1 and "AWS account administrator" in out


# -- the trust policy decides ----------------------------------------------

SA = """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app
  namespace: shop
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/team/app
"""


def irsa(subject: str, test: str = "StringEquals") -> str:
    issuer = "oidc.eks.eu-west-1.amazonaws.com/id/X"
    return role(
        '{ Effect = "Allow", Principal = '
        f'{{ Federated = "arn:aws:iam::123456789012:oidc-provider/{issuer}" }}, '
        f'Condition = {{ {test} = {{ "{issuer}:sub" = "{subject}" }} }} }}',
        'path = "/team/"\nmanaged_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]',
        name="app",
    )


def test_annotation_and_trust_agree(tmp_path: Path) -> None:
    (tmp_path / "sa.yaml").write_text(SA, encoding="utf-8")
    terraform(tmp_path, irsa("system:serviceaccount:shop:app"))
    report = scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf")
    path = report["escalationPaths"][0]
    assert path["terminal"]["type"] == "CloudAdmin" and path["confidence"] == "HIGH"


def test_trust_that_names_another_account_draws_no_path(tmp_path: Path) -> None:
    (tmp_path / "sa.yaml").write_text(SA, encoding="utf-8")
    terraform(tmp_path, irsa("system:serviceaccount:shop:other"))
    report = scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf")
    assert report["escalationPaths"] == []
    assert any("does not accept it" in w for w in report["warnings"])


def test_unreadable_trust_is_not_taken_for_a_refusal(tmp_path: Path) -> None:
    (tmp_path / "sa.yaml").write_text(SA, encoding="utf-8")
    text = irsa("x").replace("jsonencode(", "provider_function(")
    terraform(tmp_path, text)
    report = scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf")
    assert report["escalationPaths"][0]["confidence"] == "MEDIUM"
    assert any("depend on values" in w for w in report["warnings"])


def test_wildcard_in_stringequals_is_a_plain_character(tmp_path: Path) -> None:
    (tmp_path / "sa.yaml").write_text(SA, encoding="utf-8")
    terraform(tmp_path, irsa("system:serviceaccount:shop:*"))
    assert scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf")[
        "escalationPaths"
    ] == []
    terraform(tmp_path, irsa("system:serviceaccount:shop:*", "StringLike"))
    report = scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf")
    assert report["escalationPaths"] and rules(report, "C2")[0]["severity"] == "MEDIUM"


def test_pod_identity_needs_no_annotation(tmp_path: Path) -> None:
    (tmp_path / "sa.yaml").write_text(SA.split("  annotations")[0], encoding="utf-8")
    terraform(
        tmp_path,
        role(
            '{ Effect = "Allow", Principal = { Service = "pods.eks.amazonaws.com" } }',
            'managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]',
        )
        + 'resource "aws_eks_pod_identity_association" "x" {\n namespace = "shop"\n'
        ' service_account = "app"\n role_arn = aws_iam_role.ci.arn\n}\n',
    )
    report = scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf")
    assert chains(report) == [
        "ServiceAccount shop/app -> AWS IAM role ci -> AWS account administrator (2 steps)"
    ]


# -- what the cluster accepts ----------------------------------------------


def test_aws_auth_in_the_manifests(tmp_path: Path) -> None:
    (tmp_path / "m.yaml").write_text(
        SA + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: aws-auth\n"
        "  namespace: kube-system\ndata:\n  mapRoles: |\n"
        "    - rolearn: arn:aws:iam::123456789012:role/app\n      username: app\n"
        "      groups: [system:masters]\n",
        encoding="utf-8",
    )
    assert chains(scan(tmp_path, tmp_path / "m.yaml")) == [
        "ServiceAccount shop/app -> AWS IAM role arn:aws:iam::123456789012:role/team/app -> "
        "cluster-admin (2 steps)"
    ]


@pytest.mark.parametrize(
    ("policy", "scope", "ends"),
    [
        ("AmazonEKSClusterAdminPolicy", 'type = "cluster"', "cluster-admin"),
        ("AmazonEKSAdminPolicy", 'type = "cluster"', "secrets(cluster-wide): <all secrets>"),
        ("AmazonEKSViewPolicy", 'type = "cluster"', None),
        ("AmazonEKSClusterAdminPolicy", 'type = "namespace"\n namespaces = ["shop"]', None),
    ],
)
def test_access_policies(tmp_path: Path, policy: str, scope: str, ends: str | None) -> None:
    (tmp_path / "sa.yaml").write_text(SA, encoding="utf-8")
    terraform(
        tmp_path,
        f'''resource "aws_eks_access_policy_association" "x" {{
          principal_arn = "arn:aws:iam::123456789012:role/team/app"
          policy_arn    = "arn:aws:eks::aws:cluster-access-policy/{policy}"
          access_scope {{
            {scope}
          }}
        }}''',
    )
    found = chains(scan(tmp_path, tmp_path / "sa.yaml", "--terraform", tmp_path / "tf"))
    assert (found == []) if ends is None else (len(found) == 1 and ends in found[0])


# -- which jobs GitHub vouches for -----------------------------------------


def report_file(tmp_path: Path, **changes: object) -> Path:
    document = json.loads((EXAMPLE / "pipeward-report.json").read_text(encoding="utf-8"))
    document["attack_paths"][0].update(changes)
    path = tmp_path / "pipeward.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


ADMIN = 'managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]'


@pytest.mark.parametrize(
    ("subject", "test", "environment", "reached"),
    [
        ('"repo:example-shop/storefront:*"', "StringLike", "", True),
        ('"repo:example-shop@12/storefront@34:*"', "StringLike", "", True),
        ('"repo:example-shop/storefront:ref:refs/heads/main"', "StringEquals", "", True),
        ('"repo:example-shop/storefront:ref:refs/heads/develop"', "StringEquals", "", True),
        ('"repo:example-shop/other:*"', "StringLike", "", False),
        ('"repo:example-shop/storefront:ref:refs/tags/*"', "StringLike", "", False),
        ('"repo:example-shop/storefront:environment:prod"', "StringEquals", "", False),
        ('"repo:example-shop/storefront:environment:prod"', "StringEquals", "prod", True),
        ('"repo:example-shop/storefront:ref:refs/heads/main"', "StringEquals", "prod", False),
        ('["repo:a/b:*", "repo:example-shop/storefront:*"]', "StringLike", "", True),
    ],
)
def test_role_the_workflow_does_not_name(
    tmp_path: Path, subject: str, test: str, environment: str, reached: bool
) -> None:
    terraform(tmp_path, role(github(test, subject), ADMIN))
    found = scan(
        tmp_path,
        EXAMPLE / "k8s",
        "--terraform",
        tmp_path / "tf",
        "--repository",
        "example-shop/storefront",
        "--pipeline",
        report_file(tmp_path, cloud_identities=[], environment=environment),
    )
    assert any(c.startswith("outsider") and "AWS account" in c for c in chains(found)) is reached


def test_named_role_that_refuses_the_job(tmp_path: Path) -> None:
    terraform(
        tmp_path,
        role(github("StringEquals", '"repo:someone/else:ref:refs/heads/main"'), ADMIN)
        .replace('name = "ci"', 'name = "shop-deploy"'),
    )
    report = scan(
        tmp_path, EXAMPLE / "k8s", "--terraform", tmp_path / "tf", "--pipeline",
        report_file(tmp_path), "--repository", "example-shop/storefront",
    )
    assert not rules(report, "X2")
    assert any("does not accept what this job presents" in w for w in report["warnings"])


def test_report_alone_still_names_the_role(tmp_path: Path) -> None:
    report = scan(tmp_path, EXAMPLE / "k8s", "--pipeline", EXAMPLE / "pipeward-report.json")
    finding = rules(report, "X2")[0]
    assert finding["severity"] == "HIGH" and "shop-deploy" in finding["description"]


def test_deploy_account(tmp_path: Path) -> None:
    reads = report_file(
        tmp_path,
        cloud_identities=[],
        hops=[
            {"label": "entry", "description": "x", "file_path": "ci.yml", "line": 1},
            {"label": "capability", "description": "Reads secrets: KUBECONFIG",
             "file_path": "ci.yml", "line": 2},
        ],
    )
    known = scan(
        tmp_path, EXAMPLE / "k8s", "--terraform", EXAMPLE / "infra", "--pipeline", reads,
        "--deploy-account", "platform/provisioner",
    )
    assert any(c.startswith("outsider -> CI job deploy-preview (ci.yml) -> ServiceAccount "
                            "platform/provisioner") for c in chains(known))
    lost = scan(tmp_path, EXAMPLE / "k8s", "--pipeline", reads, "--deploy-account", "a/b")
    assert any("not in the manifests" in w for w in lost["warnings"])
    assert any("nothing given here shows where it leads" in w for w in lost["warnings"])


def test_report_of_an_older_pipeward(tmp_path: Path) -> None:
    document = json.loads((EXAMPLE / "pipeward-report.json").read_text(encoding="utf-8"))
    for key in ("job", "environment", "cloud_identities"):
        document["attack_paths"][0].pop(key)
    path = tmp_path / "old.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert [j.name for j in pipeline.read(path)] == ["deploy-preview"]


@pytest.mark.parametrize(
    "text", ["", "[]", "{}", '{"attack_paths": []}', '{"attack_paths": {}, "tool": 1}', "[" * 99999],
    ids=range(6),
)
def test_other_files_are_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "x.json"
    path.write_text(text, encoding="utf-8")
    code, _, err = run("scan", EXAMPLE / "k8s", "--pipeline", path, "--out", tmp_path / "o")
    assert code == 2 and "x.json" in err


@pytest.mark.parametrize(
    "args",
    [
        ("--terraform", "no-such-folder"),
        ("--terraform", str(EXAMPLE / "k8s")),
        ("--terraform", str(EXAMPLE / "pipeward-report.json")),
        ("--pipeline", "no-such-file.json"),
        ("--repository", "only-a-name"),
        ("--deploy-account", "name-without-namespace"),
    ],
)
def test_wrong_options_are_usage_errors(tmp_path: Path, args: tuple[str, str]) -> None:
    code, _, err = run("scan", EXAMPLE / "k8s", *args, "--out", tmp_path / "o")
    assert code == 2 and err.startswith("permtrail: ")


# -- C2 --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("statement", "severity"),
    [
        (github("StringLike", '"repo:*"'), "CRITICAL"),
        (github("StringLike", '"*"'), "CRITICAL"),
        (github("StringLike", '"repo:org*/app:*"'), "CRITICAL"),
        (github("StringLike", '"repo:org/*"'), "MEDIUM"),
        (github("StringLike", '"repo:org/app:*"'), None),
        (github("StringEquals", '"repo:*"'), None),
        ('{ Effect = "Allow", Principal = { AWS = "*" } }', "CRITICAL"),
        ('{ Effect = "Allow", Principal = "*" }', "CRITICAL"),
        ('{ Effect = "Deny", Principal = "*" }', None),
        ('{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::1:root" } }', None),
        ('{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" } }', None),
    ],
)
def test_broad_trust(tmp_path: Path, statement: str, severity: str | None) -> None:
    terraform(tmp_path, role(statement))
    found = rules(scan(tmp_path, EXAMPLE / "k8s", "--terraform", tmp_path / "tf"), "C2")
    assert [f["severity"] for f in found] == ([severity] if severity else [])


def test_missing_subject_condition_and_extra_conditions(tmp_path: Path) -> None:
    aud = (
        f'{{ Effect = "Allow", Principal = {{ Federated = "arn:x:oidc-provider/{GITHUB}" }},'
        f' Condition = {{ StringEquals = {{ "{GITHUB}:aud" = "sts.amazonaws.com" }} %s }} }}'
    )
    terraform(tmp_path, role(aud % ""))
    found = rules(scan(tmp_path, EXAMPLE / "k8s", "--terraform", tmp_path / "tf"), "C2")
    assert (found[0]["severity"], found[0]["confidence"]) == ("CRITICAL", "HIGH")
    limit = f', StringLike = {{ "{GITHUB}:job_workflow_ref" = "org/x/.github/workflows/y@*" }}'
    terraform(tmp_path, role(aud % limit))
    found = rules(scan(tmp_path, EXAMPLE / "k8s", "--terraform", tmp_path / "tf"), "C2")
    assert found[0]["confidence"] == "LOW"
    named = f', StringEquals = {{ "{GITHUB}:repository" = "org/x" }}'
    terraform(tmp_path, role((aud % named).replace("StringEquals", "StringLike", 1)))
    assert not rules(scan(tmp_path, EXAMPLE / "k8s", "--terraform", tmp_path / "tf"), "C2")


# -- reading Terraform -----------------------------------------------------


def test_plan_and_state_give_the_same_as_the_files(tmp_path: Path) -> None:
    """The shape is that of ``terraform show -json``; checked against a real state."""
    policy = {
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": f"arn:aws:iam::1:oidc-provider/{GITHUB}"},
            "Condition": {"StringLike": {f"{GITHUB}:sub": "repo:org/app:*"},
                          "ForAllValues:StringEquals": {f"{GITHUB}:iss": "https://x"}},
        }]
    }
    resource = {
        "address": "module.x.aws_iam_role.this[0]", "mode": "managed", "type": "aws_iam_role",
        "values": {"name": "ci", "assume_role_policy": json.dumps(policy)},
    }
    attachment = {
        "address": "aws_iam_role_policy_attachment.a", "type": "aws_iam_role_policy_attachment",
        "values": {"role": "ci", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    }
    root = {"resources": [attachment], "child_modules": [{"resources": [resource]}]}
    for key in ("values", "planned_values"):
        path = tmp_path / f"{key}.json"
        path.write_text(json.dumps({key: {"root_module": root}}), encoding="utf-8")
        found = cloud.read(path).roles[0]
        assert found.trusts == (Trust("github", "repo:org/app:*"),)
        assert "AdministratorAccess" in found.admin and found.trust_known


def test_values_are_followed_through_modules(tmp_path: Path) -> None:
    config = terraform(
        tmp_path,
        """
        locals {
          repos  = ["org/a", "org/b"]
          trust  = { for r in local.repos : r => "repo:${r}:*" if r != "org/b" }
        }
        module "ci" {
          for_each = toset(["blue", "green"])
          source   = "./modules/ci"
          name     = "ci-${each.key}"
          subjects = values(local.trust)
          admin    = each.key == "blue"
        }
        resource "aws_eks_access_entry" "x" {
          principal_arn     = module.ci["green"].arn
          kubernetes_groups = ["deployers"]
        }
        """,
        **{
            "modules/ci/main.tf": f"""
            variable "name" {{}}
            variable "subjects" {{ type = list(string) }}
            variable "admin" {{ default = false }}
            data "aws_iam_policy_document" "trust" {{
              statement {{
                principals {{
                  type        = "Federated"
                  identifiers = [aws_iam_openid_connect_provider.gh.arn]
                }}
                dynamic "condition" {{
                  for_each = length(var.subjects) > 0 ? [1] : []
                  content {{
                    test     = "StringLike"
                    variable = "{GITHUB}:sub"
                    values   = var.subjects
                  }}
                }}
              }}
            }}
            resource "aws_iam_openid_connect_provider" "gh" {{ url = "https://{GITHUB}" }}
            resource "aws_iam_role" "this" {{
              name               = var.name
              assume_role_policy = data.aws_iam_policy_document.trust.json
            }}
            resource "aws_iam_role_policy" "all" {{
              count  = var.admin ? 1 : 0
              role   = aws_iam_role.this.id
              policy = <<-EOT
                {{"Statement": {{"Effect": "Allow", "Action": "*", "Resource": "*"}}}}
              EOT
            }}
            output "arn" {{ value = aws_iam_role.this.arn }}
            """
        },
    )
    assert [r.name for r in config.roles] == ["ci-blue", "ci-green"]
    assert all(r.trusts == (Trust("github", "repo:org/a:*"),) for r in config.roles)
    assert [bool(r.admin) for r in config.roles] == [True, False]
    assert [(a.role, a.groups) for a in config.access] == [("ci-green", ("deployers",))]


def test_well_known_modules(tmp_path: Path) -> None:
    config = terraform(
        tmp_path,
        """
        module "irsa" {
          source    = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
          role_name = "dns"
          role_policy_arns = { all = "arn:aws:iam::aws:policy/AdministratorAccess" }
          oidc_providers = {
            main = { provider_arn = module.eks.oidc_provider_arn
                     namespace_service_accounts = ["kube-system:external-dns"] }
          }
        }
        module "gh" {
          source   = "terraform-aws-modules/iam/aws//modules/iam-github-oidc-role"
          name     = "gh"
          subjects = ["org/app:ref:refs/heads/main"]
        }
        module "eks" {
          source = "terraform-aws-modules/eks/aws"
          access_entries = {
            gh = {
              principal_arn = module.gh.arn
              policy_associations = {
                all = { policy_arn = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"
                        access_scope = { type = "cluster" } }
              }
            }
          }
        }
        """,
    )
    dns, gh = config.roles
    assert dns.trusts == (Trust("accounts", "kube-system:external-dns", wildcards=False),)
    assert dns.admin and gh.trusts == (Trust("github", "repo:org/app:ref:refs/heads/main"),)
    assert [(a.role, a.policies) for a in config.access] == [("gh", (("AmazonEKSAdminPolicy", ()),))]


def test_condition_nobody_can_evaluate_is_unknown_not_open(tmp_path: Path) -> None:
    config = terraform(
        tmp_path,
        f"""
        variable "limit" {{}}
        data "aws_iam_policy_document" "t" {{
          statement {{
            principals {{
              type        = "Federated"
              identifiers = ["arn:aws:iam::1:oidc-provider/{GITHUB}"]
            }}
            dynamic "condition" {{
              for_each = var.limit
              content {{
                test     = "StringLike"
                variable = "{GITHUB}:sub"
                values   = condition.value
              }}
            }}
          }}
        }}
        resource "aws_iam_role" "r" {{
          name = "r"
          assume_role_policy = data.aws_iam_policy_document.t.json
        }}
        """,
    )
    assert config.roles[0].trusts == () and not config.roles[0].trust_known
    assert config.unresolved == ["aws_iam_role.r"]


def test_files_outside_the_folder_are_never_read(tmp_path: Path) -> None:
    (tmp_path / "secret.json").write_text(
        '{"Statement": {"Effect": "Allow", "Principal": "*"}}', encoding="utf-8"
    )
    text = 'resource "aws_iam_role" "r" {\n name = "r"\n assume_role_policy = file("%s")\n}'
    assert not terraform(tmp_path, text % "../secret.json").roles[0].trust_known
    inside = terraform(tmp_path, text % "${path.module}/in.json", **{
        "in.json": (tmp_path / "secret.json").read_text(encoding="utf-8")
    })
    assert inside.roles[0].trusts == (Trust("anyone"),)


def test_broken_file_makes_the_result_partial(tmp_path: Path) -> None:
    terraform(tmp_path, 'resource "aws_iam_role" {{{')
    report = scan(tmp_path, EXAMPLE / "k8s", "--terraform", tmp_path / "tf")
    assert report["scan"]["coverage"] == "partial"


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("a = 1 + 2 == 3 && true", hcl.Operation),
        ('a = "x${b.c[0].d}y"', hcl.Template),
        ('a = "$${x}"', "${x}"),
        ("a = [1, 2,\n 3,]", [1, 2, 3]),
        ("a = (b\n  .c\n  .d)", hcl.Ref(("b", "c", "d"))),
        ("a = <<E\nline\nE\n", "line\n"),
        ("a = f(b...) # c", hcl.Call),
        ('/* x */ a = { "k" : 1, l = 2 }', {"k": 1, "l": 2}),
    ],
)
def test_syntax(text: str, value: object) -> None:
    found = hcl.parse(text).attributes["a"]
    assert isinstance(found, value) if isinstance(value, type) else found == value


@pytest.mark.parametrize(
    "text",
    [
        "a = " + "[" * 5000,
        'a = "' + "${" * 5000,
        "a = b" + ".c" * 100_000,
        "a {" * 9999,
        "a = " + "!" * 9999 + "b",
        "a = 1" + " + 1" * 50_000,
        "a = <<E\n" + "$" * 200_000 + "\nE\n",
        "/*",
    ],
    ids=range(8),
)
def test_hostile_text_ends_quickly(text: str) -> None:
    start = time.monotonic()
    with contextlib.suppress(hcl.HclError):
        hcl.parse(text)
    assert time.monotonic() - start < 10


def test_hostile_values_end_quickly(tmp_path: Path) -> None:
    doubling = "\n".join(f'  a{i} = "${{local.a{i + 1}}}${{local.a{i + 1}}}"' for i in range(60))
    chain = "\n".join(f"  c{i} = local.c{i + 1}" for i in range(3000))
    lists = "\n".join(f"  l{i} = concat(local.l{i + 1}, local.l{i + 1})" for i in range(60))
    start = time.monotonic()
    config = terraform(
        tmp_path,
        f'locals {{\n{doubling}\n  a60 = "xxxxxxxxxx"\n{chain}\n  c3000 = "x"\n{lists}\n'
        '  l60 = [1, 2]\n  self = local.self\n}\n'
        'module "me" {\n source = "./"\n name = local.a0\n}\n'
        'resource "aws_iam_role" "r" {\n for_each = toset(local.l0)\n name = local.c0\n'
        " assume_role_policy = local.self\n}\n",
    )
    assert time.monotonic() - start < 20
    assert all(not r.trust_known for r in config.roles)


def test_damaged_files_never_crash(tmp_path: Path) -> None:
    source = (EXAMPLE / "infra" / "iam.tf").read_text(encoding="utf-8")
    generator = random.Random(7)
    folder = tmp_path / "tf"
    folder.mkdir()
    for _ in range(150):
        text = list(source)
        for _ in range(generator.randint(1, 12)):
            at = generator.randrange(len(text))
            text[at] = generator.choice(['"', "{", "}", "[", "]", "$", "\n", "*", "=", "", "?"])
        (folder / "main.tf").write_text("".join(text), encoding="utf-8")
        cloud.read(folder)
    with pytest.raises(CloudConfigError):
        cloud.read(EXAMPLE / "k8s")


# -- values ----------------------------------------------------------------

NOT_KNOWN = hcl.UNKNOWN


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ('var.unset == "a" ? 1 : 2', NOT_KNOWN),
        ("!(1 > 2)", True),
        ("!var.unset", NOT_KNOWN),
        ("-(1)", NOT_KNOWN),
        ("true || var.unset", True),
        ("var.unset && false", False),
        ("true && var.unset", NOT_KNOWN),
        ("true && true", True),
        ("1 <= 1 && 2 >= 1 && 1 < 2 && 1 != 2", True),
        ('1 < "a"', NOT_KNOWN),
        ("1 + 2", NOT_KNOWN),
        ('[var.unset] == ["a"]', NOT_KNOWN),
        ('{ a = ["x${var.unset}"] } == { a = ["xy"] }', NOT_KNOWN),
        ('"${true}-${3}-${var.unset}"', "true-3-${var.unset}"),
        ("[var.unset] != null", True),
        ("[var.unset] == [1, 2]", False),
        ('[var.unset, 1] == ["a", 2]', False),
        ("{ a = var.unset } == {}", False),
        ("{ a = var.unset } != { a = 1 }", NOT_KNOWN),
        ("var.unset == null", NOT_KNOWN),
        ("1 == true", False),
        ("path.module", "."),
        ("path.root", NOT_KNOWN),
        ("local.missing", NOT_KNOWN),
        ("local.itself", NOT_KNOWN),
        ("var", NOT_KNOWN),
        ("local.map.a", 1),
        ("local.map.nothing", NOT_KNOWN),
        ("local.list[1]", "b"),
        ("local.list[9]", NOT_KNOWN),
        ("module.none.arn", NOT_KNOWN),
        ("aws_iam_role.none.arn", NOT_KNOWN),
        ('[for k, v in local.map : "${k}${v}" if v > 1]', ["b2"]),
        ("[for i, v in local.list : i]", [0, 1]),
        ('{ for v in local.list : v => upper(v) if v != "a" }', {"b": "B"}),
        ("[for v in var.unset : v]", NOT_KNOWN),
        ("[for v in local.list : v if var.unset]", NOT_KNOWN),
        ("{ for v in local.list : var.unset => v }", NOT_KNOWN),
        ('concat(["a"], var.unset)', ["a", NOT_KNOWN]),
        ('flatten([["a", ["b"]], "c"])', ["a", "b", "c"]),
        ("merge(local.map, { b = 3 })", {"a": 1, "b": 3}),
        ("merge(var.unset)", NOT_KNOWN),
        ('try(var.unset, "x")', "x"),
        ('coalesce("", null, "x")', "x"),
        ('coalesce("", null)', NOT_KNOWN),
        ('compact(["", "a", null])', ["a"]),
        ('format("%s-%d-%%-%s", "a", 2, var.unset)', "a-2-%-${...}"),
        ('join(",", ["a", 1, var.unset])', "a,1,${...}"),
        ('replace("a-b", "-", "_")', "a_b"),
        ('replace("a-b", "/-/", "_")', NOT_KNOWN),
        ('lookup(local.map, "a", 9)', 1),
        ('lookup(local.map, "z", 9)', 9),
        ('jsondecode("{\\"a\\": 1}").a', NOT_KNOWN),
        ('jsondecode("not json")', NOT_KNOWN),
        ('tostring(5) == "5"', True),
        ("tostring(true)", "true"),
        ('length(toset(["a", "a", "b"]))', 2),
        ('contains(["a"], "a")', True),
        ('contains(["a"], "b")', False),
        ('contains([var.unset], "b")', NOT_KNOWN),
        ('contains(["${var.unset}x"], "bx")', NOT_KNOWN),
        ('startswith("repo:a", "repo:")', True),
        ('startswith("${var.unset}a", "repo:")', NOT_KNOWN),
        ('startswith("org${var.unset}", "repo:")', False),
        ('startswith("repo:${var.unset}", "repo:")', True),
        ('endswith("${var.unset}", "a")', NOT_KNOWN),
        ('endswith("${var.unset}:main", ":main")', True),
        ('endswith("${var.unset}:main", ":dev")', False),
        ('trimsuffix(trimprefix(lower("HTTPS://X/"), "https://"), "/")', "x"),
        ('split("/", "a/b")', ["a", "b"]),
        ("keys(local.map)", ["a", "b"]),
        ("element(local.list, 3)", "b"),
        ('one(["a"])', "a"),
        ("one([])", NOT_KNOWN),
        ("lower(5)", NOT_KNOWN),
        ("uuid()", NOT_KNOWN),
        ('file("policy.json")', '{"n": "${name}"}'),
        ('templatefile("policy.json", { name = "x" })', '{"n": "x"}'),
        ('file("../secret.txt")', NOT_KNOWN),
    ],
)
def test_expressions(tmp_path: Path, text: str, value: object) -> None:
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    terraform(
        tmp_path,
        'locals {\n itself = local.itself\n map = { a = 1, b = 2 }\n list = ["a", "b"]\n}\n'
        'variable "unset" {}\n',
        **{"policy.json": '{"n": "${name}"}'},
    )
    folder = (tmp_path / "tf").resolve()
    module = tfeval.Module(tfeval.read_tree(folder), folder, {})
    found = module.value(hcl.parse(f"x = {text}\n").attributes["x"], {})
    assert found == value and type(found) is type(value)


def test_count_and_loops_that_are_not_known(tmp_path: Path) -> None:
    """A role that perhaps exists is kept, because leaving it out would hide a path."""
    trust = github("StringEquals", '"repo:org/a:ref:refs/heads/main"')
    config = terraform(
        tmp_path,
        'variable "on" {}\nvariable "names" {}\n'
        + role(trust, "count = var.on ? 1 : 0", "maybe")
        + role(trust, "count = 0", "never")
        + role(trust, "for_each = var.names", "each"),
    )
    assert [r.name for r in config.roles] == ["each", "maybe"]


def test_tfvars_and_folders_that_are_skipped(tmp_path: Path) -> None:
    config = terraform(
        tmp_path,
        'variable "name" { default = "plain" }\n'
        'resource "aws_iam_role" "r" {\n  name = var.name\n}\n',
        **{
            "terraform.tfvars": 'name = "chosen"\n',
            "other.tfvars": 'name = "not-loaded"\n',
            ".terraform/x.tf": 'resource "aws_iam_role" "hidden" { name = "hidden" }\n',
            "more.tf.json": "{}",
        },
    )
    assert [r.name for r in config.roles] == ["chosen"]
    assert config.unread == ["more.tf.json"]


# -- roles, policies and access --------------------------------------------


@pytest.mark.parametrize(
    ("more", "admin"),
    [
        ('managed_policy_arns = ["arn:aws:iam::aws:policy/IAMFullAccess"]', True),
        ('managed_policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"]', False),
        ('managed_policy_arns = ["arn:aws-cn:iam::aws:policy/AdministratorAccess"]', True),
        ("managed_policy_arns = [var.x]", False),
        ("managed_policy_arns = [aws_iam_policy.own.arn]", True),
        ("managed_policy_arns = [aws_iam_policy.guarded.arn]", False),
        ("inline_policy {\n policy = aws_iam_policy.own.policy\n}", True),
    ],
)
def test_who_administers_the_account(tmp_path: Path, more: str, admin: bool) -> None:
    allow = '{ Effect = "Allow", Action = ["iam:*"], Resource = "*"'
    config = terraform(
        tmp_path,
        'variable "x" {}\n'
        f'resource "aws_iam_policy" "own" {{\n name = "own"\n'
        f" policy = jsonencode({{ Statement = {allow} }} }})\n}}\n"
        f'resource "aws_iam_policy" "guarded" {{\n name = "guarded"\n'
        f" policy = jsonencode({{ Statement = {allow}, Condition = {{ Bool = {{}} }} }} }})\n}}\n"
        + role(github("StringEquals", '"repo:org/a:ref:refs/heads/main"'), more),
    )
    assert bool(config.roles[0].admin) is admin


@pytest.mark.parametrize(
    "attachment",
    [
        (
            'resource "aws_iam_role_policy_attachment" "a" {\n role = aws_iam_role.ci.name\n'
            ' policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}'
        ),
        (
            'resource "aws_iam_role_policy_attachments_exclusive" "a" {\n role_name = "ci"\n'
            ' policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]\n}'
        ),
        (
            'resource "aws_iam_policy_attachment" "a" {\n roles = ["ci"]\n'
            ' policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}'
        ),
    ],
)
def test_every_way_to_attach_a_policy(tmp_path: Path, attachment: str) -> None:
    trust = github("StringEquals", '"repo:org/a:ref:refs/heads/main"')
    config = terraform(tmp_path, role(trust) + role(trust, name="other") + attachment + "\n")
    assert [(r.name, bool(r.admin)) for r in config.roles] == [("ci", True), ("other", False)]


def test_policy_documents_built_on_others(tmp_path: Path) -> None:
    document = (
        'data "aws_iam_policy_document" "{0}" {{\n {1}\n statement {{\n'
        ' principals {{\n type = "AWS"\n identifiers = ["{2}"]\n }}\n }}\n}}\n'
        'resource "aws_iam_role" "{0}" {{\n name = "{0}"\n'
        " assume_role_policy = data.aws_iam_policy_document.{0}.json\n}}\n"
    )
    config = terraform(
        tmp_path,
        'variable "x" {}\n'
        + document.format("base", "", "*")
        + document.format(
            "built",
            "source_policy_documents = [data.aws_iam_policy_document.base.json]",
            "arn:aws:iam::1:role/team/caller",
        )
        + document.format("half", "source_policy_documents = [var.x]", "arn:aws:iam::1:user/me")
        + document.format("open", "override_policy_documents = var.x", "arn:aws:iam::1:root"),
    )
    found = {r.name: r for r in config.roles}
    assert found["base"].trusts == (Trust("anyone"),) and found["base"].trust_known
    assert set(found["built"].trusts) == {
        Trust("anyone"),
        Trust("role", "caller", wildcards=False),
    }
    assert not found["half"].trust_known and not found["open"].trust_known
    assert config.unresolved == ["aws_iam_role.half", "aws_iam_role.open"]


def test_eks_and_pod_identity_modules(tmp_path: Path) -> None:
    config = terraform(
        tmp_path,
        """
        module "auth" {
          source = "terraform-aws-modules/eks/aws//modules/aws-auth"
          aws_auth_roles = [
            { rolearn = "arn:aws:iam::1:role/ops", username = "ops", groups = ["system:masters"] },
            { rolearn = "arn:aws:iam::1:role/nothing" },
          ]
        }
        module "pods" {
          source                 = "terraform-aws-modules/eks-pod-identity/aws"
          name                   = "backup"
          use_name_prefix        = false
          additional_policy_arns = { all = "arn:aws:iam::aws:policy/AdministratorAccess" }
          association_defaults   = { namespace = "velero" }
          associations           = { one = { service_account = "server" } }
        }
        module "off" {
          source      = "terraform-aws-modules/iam/aws//modules/iam-github-oidc-role"
          create_role = false
          name        = "off"
          subjects    = ["org/app:*"]
        }
        module "oidc" {
          source                       = "terraform-aws-modules/iam/aws//modules/iam-assumable-role-with-oidc"
          role_name                    = "assumable"
          provider_url                 = "https://oidc.eks.eu-west-1.amazonaws.com/id/1"
          oidc_subjects_with_wildcards = ["system:serviceaccount:web:*"]
        }
        module "unknown" {
          source           = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts"
          name             = "guess"
          oidc_providers   = var.providers_
        }
        """,
    )
    found = {r.name: r for r in config.roles}
    assert [(a.role, a.groups) for a in config.access] == [("ops", ("system:masters",))]
    assert found["backup"].admin and found["backup"].trusts == (Trust("pods"),)
    assert [(p.role, p.namespace, p.account) for p in config.pod_identities] == [
        ("backup", "velero", "server")
    ]
    assert "off" not in found
    assert found["assumable"].trusts == (Trust("accounts", "web:*"),)
    guess = next(r for name, r in found.items() if name.startswith("guess"))
    assert not guess.trust_known


def test_config_map_in_terraform(tmp_path: Path) -> None:
    config = terraform(
        tmp_path,
        """
        resource "kubernetes_config_map_v1_data" "auth" {
          metadata {
            name      = "aws-auth"
            namespace = "kube-system"
          }
          data = {
            mapRoles = yamlencode([{ rolearn = "arn:aws:iam::1:role/ci", groups = ["deployers"] }])
          }
        }
        """,
    )
    assert [(a.role, a.groups) for a in config.access] == [("ci", ("deployers",))]


def test_deny_makes_the_rest_less_certain(tmp_path: Path) -> None:
    allow = github("StringLike", '"repo:org/*"')
    deny = '{ Effect = "Deny", Principal = "*" }'
    config = terraform(tmp_path, role(f"{allow}, {deny}"))
    assert config.roles[0].trusts == (Trust("github", "repo:org/*", limited=True),)


def test_names_known_in_part() -> None:
    assert cloud.same_name("shop-deploy", "${var.env}-deploy")
    assert not cloud.same_name("shop-deploy", "${var.a}y")  # too little to compare
    assert not cloud.same_name("shop-read", "${var.env}-deploy")
    assert cloud.role_name("arn:aws:sts::1:assumed-role/team/session") == "team"
    assert cloud.role_name("arn:aws:iam::1:role/path/to/team") == "team"
    assert cloud.role_name(None) == ""


@pytest.mark.parametrize(
    "text",
    [
        "a = /* never closed",
        "a {",
        "a = b c\n!",
        "a = f(1 2)",
        "a = b.",
        "a = { [1] 2 }",
        "a = [1 2]",
        "a = [for in x : x]",
        "a = [for x of y : x]",
        "a = [for x, y, z in b : x]",
        'a = "open',
        'a = "%{ if',
        "a = <x",
        "a = <<EOT\nnever closed",
        "a = ",
    ],
)
def test_broken_syntax_is_an_error_with_a_line(text: str) -> None:
    with pytest.raises(hcl.HclError, match=r"line \d"):
        hcl.parse(text)
