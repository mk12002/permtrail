"""AWS IAM and EKS configuration: who may become which role, and what the role reaches.

Reads a folder of Terraform files, or the JSON of ``terraform show -json`` for a plan or a
state. Both give the same resources, and only what matters for a path is kept: the trust
policy of each role, whether a role administers the account, which roles are mapped into a
cluster, and which ServiceAccounts get a role through EKS Pod Identity.

Nothing is asked of AWS. A name or a policy that cannot be read is reported as such.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path as FsPath
from typing import Any

from permtrail.core.models import Evidence
from permtrail.parsers.hcl import UNKNOWN
from permtrail.parsers.tfeval import COMPUTED, Module, Resource, read_tree

MAX_PLAN_BYTES = 200 * 1024 * 1024
GITHUB = "token.actions.githubusercontent.com"
ACCOUNT_PREFIX = "system:serviceaccount:"
_NOT_KNOWN = re.compile(r"\$\{[^}]*\}")


class CloudConfigError(ValueError):
    """The path given with --terraform cannot be used."""


@dataclass(frozen=True)
class Trust:
    """One way into a role, from its trust policy.

    ``kind`` is ``github`` (``subject`` is a pattern such as ``repo:org/app:*``),
    ``accounts`` (``namespace:name`` pattern), ``pods`` (EKS Pod Identity), ``role``
    (``subject`` is a role's name) or ``anyone``.
    """

    kind: str
    subject: str = "*"
    #: ``*`` and ``?`` are wildcards (StringLike) and not plain characters.
    wildcards: bool = True
    #: Another condition limits it further, and is not evaluated here.
    limited: bool = False

    def accepts(self, value: str) -> bool:
        return _pattern(self.subject, self.wildcards).fullmatch(value) is not None


@dataclass
class CloudRole:
    """An IAM role, as far as the configuration shows it."""

    name: str
    address: str
    evidence: Evidence
    trusts: tuple[Trust, ...] = ()
    #: False when the trust policy, or a part of it, could not be read.
    trust_known: bool = True
    #: Why the role administers the AWS account; empty when nothing says so.
    admin: str = ""

    def ways_in(self, kind: str) -> list[Trust]:
        return [t for t in self.trusts if t.kind == kind]


@dataclass(frozen=True)
class ClusterAccess:
    """A role that the cluster accepts, from an access entry or the aws-auth ConfigMap."""

    role: str
    evidence: Evidence
    username: str = ""
    groups: tuple[str, ...] = ()
    policies: tuple[tuple[str, tuple[str, ...]], ...] = ()  # (name, namespaces or all)


@dataclass(frozen=True)
class PodIdentity:
    """An EKS Pod Identity association."""

    role: str
    namespace: str
    account: str
    evidence: Evidence


@dataclass
class CloudConfig:
    """Everything read from Terraform."""

    roles: list[CloudRole] = field(default_factory=list)
    access: list[ClusterAccess] = field(default_factory=list)
    pod_identities: list[PodIdentity] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)
    #: Addresses of roles and access entries that depend on a value nobody can see here.
    unresolved: list[str] = field(default_factory=list)
    files: int = 0

    def add(self, other: CloudConfig, place: Callable[[str], str]) -> None:
        """Take in another folder; ``place`` turns its file names into this report's."""
        for role in other.roles:
            self.roles.append(replace(role, evidence=_placed(role.evidence, place)))
        for access in other.access:
            self.access.append(replace(access, evidence=_placed(access.evidence, place)))
        for pod in other.pod_identities:
            self.pod_identities.append(replace(pod, evidence=_placed(pod.evidence, place)))
        self.unread.extend(place(name) for name in other.unread)
        self.unresolved.extend(other.unresolved)
        self.files += other.files

    def find(self, name: str) -> list[CloudRole]:
        """Roles with this name. A name with an unknown part counts if it is the only one."""
        exact = [r for r in self.roles if r.name == name]
        if exact:
            return exact
        possible = [r for r in self.roles if same_name(r.name, name)]
        return possible if len({r.name for r in possible}) == 1 else []


def _placed(evidence: Evidence, place: Callable[[str], str]) -> Evidence:
    return replace(evidence, file=place(evidence.file))


def same_name(first: str, second: str) -> bool:
    """Equal, or possibly equal where one has a part that is not known."""
    if first == second:
        return True
    for known, unknown in ((first, second), (second, first)):
        literal = _NOT_KNOWN.sub("", unknown)
        if "${" in unknown and "${" not in known and len(literal) >= 5:
            return _pattern(unknown, wildcards=False).fullmatch(known) is not None
    return False


def role_name(identity: Any) -> str:
    """The name in a role ARN, or the name itself."""
    text = identity if isinstance(identity, str) else ""
    text = text.split(":assumed-role/")[-1].split("/")[0] if ":assumed-role/" in text else text
    return text.rsplit(":role/", 1)[-1].rsplit("/", 1)[-1]


def _pattern(text: str, wildcards: bool) -> re.Pattern[str]:
    made: list[str] = []
    for part in re.split(r"(\$\{[^}]*\}|[*?])", text):
        if part.startswith("${") or (part == "*" and wildcards):
            if made[-1:] != [".*"]:
                made.append(".*")
        elif part == "?" and wildcards:
            made.append(".")
        else:
            made.append(re.escape(part))
    return re.compile("".join(made), re.IGNORECASE)


# --------------------------------------------------------------------------
# Reading
# --------------------------------------------------------------------------


def read(path: FsPath) -> CloudConfig:
    """``path`` is a folder with ``.tf`` files, or a JSON file of ``terraform show``."""
    if path.is_dir():
        tree = read_tree(path)
        if not tree.files and not tree.unread:
            raise CloudConfigError(f"no Terraform files in {path.as_posix()}")
        called = set()
        roots = []
        for folder in tree.folders:
            module = Module(tree, folder, {})
            roots.append(module)
            for name in module.calls:
                called |= {
                    child.folder for child in module.children(name).values()
                    if isinstance(child, Module)
                }
        # A folder that is only called as a module is seen with the caller's values.
        resources = [r for m in roots if m.folder not in called for r in m.resources()]
        config = _config(resources)
        config.files, config.unread = tree.files, sorted(tree.unread)
        return config
    if not path.is_file():
        raise CloudConfigError(f"{path.as_posix()} does not exist")
    config = _config(_plan_resources(path))
    config.files = 1
    return config


def _plan_resources(path: FsPath) -> list[Resource]:
    if path.stat().st_size > MAX_PLAN_BYTES:
        raise CloudConfigError(f"{path.name} is too large")
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise CloudConfigError(
            f"{path.name} is not JSON. Give a folder with .tf files, or the output of "
            "'terraform show -json PLANFILE'."
        ) from exc
    document = document if isinstance(document, dict) else {}
    values = document.get("planned_values") or document.get("values")
    if not isinstance(values, dict):
        raise CloudConfigError(f"{path.name} is not the output of 'terraform show -json'")
    prior = document.get("prior_state")  # a plan keeps the data sources here
    found: dict[str, Resource] = {}
    pending = [values.get("root_module")]
    known = prior.get("values") if isinstance(prior, dict) else None
    if isinstance(known, dict):
        pending.append(known.get("root_module"))
    while pending:
        module = pending.pop(0)
        if not isinstance(module, dict):
            continue
        pending.extend(_list(module.get("child_modules")))
        for item in _list(module.get("resources")):
            if not _is(item) or not _is(item.get("values")):
                continue
            address, type_ = str(item.get("address", "")), str(item.get("type", ""))
            if item.get("mode") == "data":
                type_ = "data." + type_
            evidence = Evidence(file=path.name, line=1, resource_ref=address)
            found.setdefault(address, Resource(type_, address, item["values"], evidence))
    return list(found.values())


def _is(value: Any) -> bool:
    return isinstance(value, dict)


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [] if value is None or value is UNKNOWN else [value]


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


# --------------------------------------------------------------------------
# What AWS would fill in
# --------------------------------------------------------------------------


def _name(resource: Resource, *keys: str) -> str:
    """The name in the configuration, with ``${...}`` for the part that is not known."""
    for key in keys or ("name",):
        name = resource.values.get(key)
        if isinstance(name, str) and name:
            return name
    prefix = _text(resource.values.get("name_prefix"))
    return f"{prefix}${{{resource.address}}}"


def _role_arn(resource: Resource) -> str:
    path = _text(resource.values.get("path")) or "/"
    return f"arn:aws:iam::${{account}}:role{path}{_name(resource)}"


def _policy_arn(resource: Resource) -> str:
    given = _text(resource.values.get("arn"))
    return given or f"arn:aws:iam::${{account}}:policy/{_name(resource)}"


def _provider_arn(resource: Resource) -> str:
    host = _text(resource.values.get("url")).removeprefix("https://") or "${...}"
    return f"arn:aws:iam::${{account}}:oidc-provider/{host}"


def _document(resource: Resource) -> dict[str, Any]:
    """An ``aws_iam_policy_document`` data source as the policy it stands for."""
    values = resource.values
    statements: list[Any] = []
    for key in ("source_policy_documents", "override_policy_documents", "source_json"):
        for source in _list(values.get(key)):
            policy = _policy(source)
            statements.extend(_list(policy.get("Statement")) if policy else [UNKNOWN])
        if key in values and values[key] is UNKNOWN:
            statements.append(UNKNOWN)
    for block in _list(values.get("statement")):
        if not _is(block):
            statements.append(UNKNOWN)
            continue
        principal: dict[str, list[Any]] = {}
        for item in _list(block.get("principals")):
            if not _is(item):
                principal["Unknown"] = [UNKNOWN]
            else:
                kind = item.get("type") if isinstance(item.get("type"), str) else "Unknown"
                given = item.get("identifiers")
                principal.setdefault(str(kind), []).extend(
                    [UNKNOWN] if given is UNKNOWN else _list(given)
                )
        condition: dict[str, dict[str, Any]] = {}
        for item in _list(block.get("condition")):
            if not _is(item):
                condition["Unknown"] = {"": UNKNOWN}
            else:
                test, variable = _text(item.get("test")), _text(item.get("variable"))
                condition.setdefault(test or "Unknown", {})[variable] = item.get("values")
        statements.append(
            {
                "Effect": block.get("effect") or "Allow",
                "Action": block.get("actions"),
                "NotAction": block.get("not_actions"),
                "Resource": block.get("resources"),
                "Principal": principal,
                "Condition": condition,
            }
        )
    return {"Statement": statements}


COMPUTED.update(
    {
        ("aws_iam_role", "arn"): _role_arn,
        ("aws_iam_role", "name"): _name,
        ("aws_iam_role", "id"): _name,
        ("aws_iam_policy", "arn"): _policy_arn,
        ("aws_iam_policy", "id"): _policy_arn,
        ("aws_iam_openid_connect_provider", "arn"): _provider_arn,
        ("aws_iam_user", "arn"): lambda r: f"arn:aws:iam::${{account}}:user/{_name(r)}",
        ("aws_iam_policy_document", "json"): _document,
        ("aws_iam_policy_document", "minified_json"): _document,
    }
)
for _attribute in ("arn", "iam_role_arn", "role_arn"):
    COMPUTED["module", _attribute] = lambda m: _module_role(m, arn=True)
for _attribute in ("name", "iam_role_name"):
    COMPUTED["module", _attribute] = lambda m: _module_role(m, arn=False)


def _policy(value: Any) -> dict[str, Any] | None:
    """A policy document from an object or from its JSON text."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
    return value if isinstance(value, dict) else None


# --------------------------------------------------------------------------
# Well-known modules
# --------------------------------------------------------------------------

_IAM_MODULE = re.compile(r"terraform-aws-(?:modules/)?iam(?:\.git)?(?:/aws)?//modules/([\w-]+)")
_REGISTRY_IAM = re.compile(r"^(?:registry\.terraform\.io/)?terraform-aws-modules/iam/aws//modules/([\w-]+)")
_EKS_MODULE = re.compile(r"terraform-aws-modules/(?:terraform-aws-)?eks(?:\.git)?(?:/aws)?(//modules/aws-auth)?(?:$|\?)")
_POD_IDENTITY_MODULE = re.compile(r"terraform-aws-modules/(?:terraform-aws-)?eks-pod-identity")
_ROLE_MODULES = {
    "iam-role",
    "iam-role-for-service-accounts",
    "iam-role-for-service-accounts-eks",
    "iam-github-oidc-role",
    "iam-assumable-role-with-oidc",
}


def _iam_module(source: str) -> str:
    match = _REGISTRY_IAM.search(source) or _IAM_MODULE.search(source)
    return match[1] if match and match[1] in _ROLE_MODULES else ""


def _module_name(module: Resource) -> str:
    """The role's name. These modules add a random ending unless told not to."""
    values = module.values
    if values.get("role_name"):
        return _name(module, "role_name")
    name = _text(values.get("name")) or _text(values.get("role_name_prefix"))
    source = _text(values.get("source"))
    fixed = _iam_module(source) == "iam-github-oidc-role" or values.get("use_name_prefix") is False
    if name and fixed:
        return name
    return f"{name}${{{module.address}}}"


def _module_role(module: Resource, *, arn: bool) -> Any:
    source = _text(module.values.get("source"))
    if not _iam_module(source) and not _POD_IDENTITY_MODULE.search(source):
        return UNKNOWN
    name = _module_name(module)
    return f"arn:aws:iam::${{account}}:role/{name}" if arn else name


def _expand(module: Resource) -> Iterator[Resource]:
    """The resources a well-known module creates, from its arguments."""
    values, source = module.values, _text(module.values.get("source"))
    if values.get("create") is False or values.get("create_role") is False:
        return
    kind = _iam_module(source)

    def make(type_: str, made: dict[str, Any]) -> Resource:
        return Resource(type_, module.address, made, module.evidence)

    if kind:
        trust: dict[str, Any] | Any = {"Statement": list(_module_trust(kind, values))}
        extra = values.get("source_trust_policy_documents") or values.get("trust_policy_permissions")
        if extra or not trust["Statement"]:
            trust = UNKNOWN
        policies = values.get("role_policy_arns") or values.get("policies")
        yield make(
            "aws_iam_role",
            {
                "name": _module_name(module),
                "assume_role_policy": trust,
                "managed_policy_arns": (
                    list(policies.values()) if isinstance(policies, dict) else policies
                ),
            },
        )
    elif _EKS_MODULE.search(source):
        for entry in _values(values.get("access_entries")):
            if _is(entry):
                yield make("aws_eks_access_entry", entry)
                for item in _values(entry.get("policy_associations")):
                    if _is(item):
                        yield make(
                            "aws_eks_access_policy_association",
                            {**item, "principal_arn": entry.get("principal_arn")},
                        )
        mapped = values.get("aws_auth_roles") or values.get("map_roles")
        if mapped:
            yield make("aws_auth", {"roles": mapped})
    elif _POD_IDENTITY_MODULE.search(source):
        name = _module_name(module)
        yield make(
            "aws_iam_role",
            {
                "name": name,
                "assume_role_policy": {
                    "Statement": {"Effect": "Allow", "Principal": {"Service": _POD_SERVICE}}
                },
                "managed_policy_arns": list(_values(values.get("additional_policy_arns"))),
            },
        )
        defaults = values.get("association_defaults")
        defaults = defaults if isinstance(defaults, dict) else {}
        for item in _values(values.get("associations")):
            if _is(item):
                merged = {**defaults, **item, "role_arn": name}
                yield make("aws_eks_pod_identity_association", merged)


def _values(items: Any) -> Iterable[Any]:
    return items.values() if isinstance(items, dict) else _list(items)


def _module_trust(kind: str, values: dict[str, Any]) -> Iterator[dict[str, Any]]:
    def statement(provider: Any, key: str, test: str, subjects: Any) -> dict[str, Any]:
        return {
            "Effect": "Allow",
            "Principal": {"Federated": provider},
            "Condition": {test: {f"{key}:sub": subjects}},
        }

    if kind.startswith("iam-role-for-service-accounts"):
        test = _text(values.get("assume_role_condition_test") or values.get("trust_condition_test"))
        for provider in _values(values.get("oidc_providers")):
            if not _is(provider):
                yield {"Effect": "Allow", "Principal": UNKNOWN}
                continue
            accounts = provider.get("namespace_service_accounts")
            subjects = (
                [ACCOUNT_PREFIX + a if isinstance(a, str) else UNKNOWN for a in accounts]
                if isinstance(accounts, list)
                else UNKNOWN
            )
            yield statement(
                provider.get("provider_arn"), "oidc.eks", test or "StringEquals", subjects
            )
        return
    github = kind == "iam-github-oidc-role" or values.get("enable_github_oidc") is True
    plain = values.get("subjects") if kind == "iam-github-oidc-role" else None
    lists = (
        ("StringLike", plain),
        ("StringEquals", values.get("oidc_subjects") or values.get("oidc_fully_qualified_subjects")),
        ("StringLike", values.get("oidc_wildcard_subjects") or values.get("oidc_subjects_with_wildcards")),
    )
    for test, given in lists:
        if not given:
            continue
        subjects = given
        if github and isinstance(given, list):
            subjects = [
                "repo:" + s.removeprefix("repo:") if isinstance(s, str) else UNKNOWN for s in given
            ]
        urls = values.get("provider_url") or values.get("provider_urls") or values.get("oidc_provider_urls")
        provider = GITHUB if github else (_list(urls) or UNKNOWN)
        yield statement(provider, GITHUB if github else "${...}", test, subjects)


# --------------------------------------------------------------------------
# Meaning
# --------------------------------------------------------------------------

_POD_SERVICE = "pods.eks.amazonaws.com"
_EQUALS = {"stringequals", "stringequalsignorecase"}


def _config(resources: list[Resource]) -> CloudConfig:
    config = CloudConfig()
    expanded: list[Resource] = []
    for resource in resources:
        if resource.type == "module":
            expanded.extend(_expand(resource))
        else:
            expanded.append(resource)
    policies = {_policy_arn(r): r for r in expanded if r.type == "aws_iam_policy"}
    grants: list[tuple[str, str]] = []  # (role name, why it administers the account)
    policy_access: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    entries: list[ClusterAccess] = []

    def attach(role: Any, arn: Any) -> None:
        reason = _admin_policy(arn, policies)
        if reason and role_name(role):
            grants.append((role_name(role), reason))

    for r in expanded:
        v = r.values
        if r.type == "aws_iam_role":
            config.roles.append(_role(r, policies))
        elif r.type == "aws_iam_role_policy_attachment":
            attach(v.get("role"), v.get("policy_arn"))
        elif r.type == "aws_iam_role_policy_attachments_exclusive":
            for arn in _list(v.get("policy_arns")):
                attach(v.get("role_name"), arn)
        elif r.type == "aws_iam_policy_attachment":
            for role in _list(v.get("roles")):
                attach(role, v.get("policy_arn"))
        elif r.type == "aws_iam_role_policy":
            if _administers(_policy(v.get("policy"))) and role_name(v.get("role")):
                grants.append((role_name(v.get("role")), "an inline policy allows every action"))
        elif r.type == "aws_eks_access_entry":
            entries.append(
                ClusterAccess(
                    role=role_name(v.get("principal_arn")),
                    evidence=r.evidence,
                    username=_text(v.get("user_name")),
                    groups=tuple(g for g in _list(v.get("kubernetes_groups")) if isinstance(g, str)),
                )
            )
        elif r.type == "aws_eks_access_policy_association":
            scope: dict[str, Any] = next((s for s in _list(v.get("access_scope")) if _is(s)), {})
            namespaced = scope.get("type") == "namespace"
            names = tuple(n for n in _list(scope.get("namespaces")) if isinstance(n, str))
            policy = _text(v.get("policy_arn")).rsplit("/", 1)[-1]
            if policy and (names or not namespaced):
                access = (policy, names if namespaced else ())
                policy_access.setdefault(role_name(v.get("principal_arn")), []).append(access)
                entries.append(ClusterAccess(role_name(v.get("principal_arn")), r.evidence, policies=(access,)))
        elif r.type == "aws_eks_pod_identity_association":
            role, namespace = role_name(v.get("role_arn")), _text(v.get("namespace"))
            account = _text(v.get("service_account"))
            if role and namespace and account:
                config.pod_identities.append(PodIdentity(role, namespace, account, r.evidence))
        elif r.type == "aws_auth":
            entries.extend(mapped_roles(v.get("roles"), r.evidence))
        elif r.type in _CONFIG_MAPS:
            meta: dict[str, Any] = next((m for m in _list(v.get("metadata")) if _is(m)), {})
            if meta.get("name") == "aws-auth" and _is(v.get("data")):
                entries.extend(mapped_roles(v["data"].get("mapRoles"), r.evidence))

    config.unresolved = sorted(
        {r.address for r in config.roles if not r.trust_known}
        | {e.evidence.resource_ref for e in entries if not e.role}
    )
    config.access = [e for e in entries if e.role and (e.username or e.groups or e.policies)]
    for role in config.roles:
        if not role.admin:
            role.admin = next((why for name, why in grants if name == role.name), "")
    config.roles.sort(key=lambda r: (r.name, r.evidence))
    config.access.sort(key=lambda a: (a.role, a.evidence, a.groups, a.policies))
    config.pod_identities.sort(key=lambda p: (p.namespace, p.account, p.role))
    return config


_CONFIG_MAPS = {
    "kubernetes_config_map",
    "kubernetes_config_map_v1",
    "kubernetes_config_map_v1_data",
}


def mapped_roles(value: Any, evidence: Evidence) -> list[ClusterAccess]:
    """The ``mapRoles`` list of the aws-auth ConfigMap."""
    found = []
    for item in _list(value):
        if not _is(item):
            continue
        name = role_name(item.get("rolearn"))
        groups = tuple(g for g in _list(item.get("groups")) if isinstance(g, str))
        if name and (groups or item.get("username")):
            found.append(ClusterAccess(name, evidence, _text(item.get("username")), groups))
    return found


def _role(resource: Resource, policies: dict[str, Resource]) -> CloudRole:
    values = resource.values
    trusts, known = _trusts(values.get("assume_role_policy"))
    admin = ""
    for arn in _list(values.get("managed_policy_arns")):
        admin = admin or _admin_policy(arn, policies)
    for inline in _list(values.get("inline_policy")):
        if _is(inline) and _administers(_policy(inline.get("policy"))):
            admin = admin or "an inline policy allows every action"
    return CloudRole(_name(resource), resource.address, resource.evidence, trusts, known, admin)


_ADMIN_POLICIES = {
    "AdministratorAccess": "the AWS policy AdministratorAccess is attached",
    "IAMFullAccess": "the AWS policy IAMFullAccess is attached, which can grant the rest",
}


def _admin_policy(arn: Any, policies: dict[str, Resource]) -> str:
    if not isinstance(arn, str):
        return ""
    if arn.startswith("arn:aws") and ":iam::aws:policy/" in arn or "}:iam::aws:policy/" in arn:
        return _ADMIN_POLICIES.get(arn.rsplit("/", 1)[-1], "")
    own = policies.get(arn)
    if own is not None and _administers(_policy(own.values.get("policy"))):
        return f"the policy {_name(own)} allows every action"
    return ""


def _administers(policy: dict[str, Any] | None) -> bool:
    """Every action, or every IAM action, on every resource, without a condition."""
    for item in _list(policy.get("Statement")) if policy else []:
        if (
            _is(item)
            and item.get("Effect") == "Allow"
            and not item.get("Condition")
            and any(a in ("*", "*:*", "iam:*") for a in _list(item.get("Action")))
            and "*" in _list(item.get("Resource"))
        ):
            return True
    return False


def _trusts(document: Any) -> tuple[tuple[Trust, ...], bool]:
    """The ways into a role, and whether the whole policy could be read."""
    policy = _policy(document)
    if policy is None:
        return (), False
    found: list[Trust] = []
    known, denied = True, False
    for item in _list(policy.get("Statement")):
        if not _is(item) or not isinstance(item.get("Principal"), dict | str):
            known = False
            continue
        if item.get("Effect") != "Allow":
            denied = True
            continue
        condition = item.get("Condition")
        condition = condition if _is(condition) else {}
        principal = item["Principal"]
        principal = principal if _is(principal) else {"AWS": principal}
        for kind, given in principal.items():
            for identity in [given] if given is UNKNOWN else _list(given):
                made = _principal(kind, identity, condition)
                if made is None:
                    known = False
                else:
                    found.extend(made)
    if denied:  # a Deny is not evaluated, so what remains is less certain
        found = [replace(t, limited=True) for t in found]
    return tuple(dict.fromkeys(found)), known


def _principal(kind: str, identity: Any, condition: dict[str, Any]) -> list[Trust] | None:
    """The trusts one principal gives, or None when it is not known."""
    if kind == "Service":
        return [Trust("pods")] if identity == _POD_SERVICE else []
    if kind == "Federated":
        return _federated(identity, condition)
    if kind != "AWS":
        return None if kind == "Unknown" else []
    if not isinstance(identity, str):
        return None
    if identity == "*":
        return [Trust("anyone", limited=bool(condition))]
    if ":role/" in identity or ":assumed-role/" in identity:
        return [Trust("role", role_name(identity), wildcards=False, limited=bool(condition))]
    return []  # a user, or a whole account, whose own policies decide


def _federated(identity: Any, condition: dict[str, Any]) -> list[Trust] | None:
    subjects: list[tuple[str, bool]] = []
    limited = unknown = False
    github = isinstance(identity, str) and GITHUB in identity
    for test, block in condition.items():
        if test == "Unknown":  # a condition is there, but not what it says
            unknown = True
            continue
        operator = str(test).split(":")[-1].lower()
        for key, given in block.items() if _is(block) else ():
            claim = str(key).rsplit(":", 1)[-1].lower()
            github = github or GITHUB in str(key)
            if claim in ("aud", "iss"):  # who the token is for and from, not whose it is
                continue
            if operator not in _EQUALS and operator != "stringlike":
                limited = True
                continue
            if claim not in ("sub", "repository"):
                limited = True
                continue
            for value in [given] if given is UNKNOWN else _list(given):
                if not isinstance(value, str):
                    unknown = True
                elif claim == "sub":
                    subjects.append((value, operator == "stringlike"))
                else:
                    subjects.append((f"repo:{value}:*", True))
    if github and not subjects and not unknown:
        return [Trust("github", limited=limited)]
    made = []
    for subject, wildcards in subjects:
        if subject.startswith(ACCOUNT_PREFIX):
            account = subject.removeprefix(ACCOUNT_PREFIX)
            made.append(Trust("accounts", account, wildcards, limited))
        elif github or subject.startswith("repo:"):
            # Since 2026 a subject may carry the ids of the owner and the repository.
            plain = re.sub(r"@\d+(?=[/:]|$)", "", subject)
            made.append(Trust("github", plain, wildcards, limited))
        elif wildcards and subject.startswith("*") and "oidc.eks" in str(identity):
            made.append(Trust("accounts", "*", True, limited))
    if unknown or not isinstance(identity, str) or (not made and "${" in identity.split("/")[-1]):
        return made or None
    if not made and "oidc.eks" in identity and not subjects:
        return [Trust("accounts", limited=limited)]
    return made
