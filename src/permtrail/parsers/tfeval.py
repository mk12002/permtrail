"""Work out plain values from Terraform configuration, without running Terraform.

A folder becomes a :class:`Module`. Variables take the value of the module call, then of a
``.tfvars`` file, then their default. Locals, module outputs, loops over known collections
and a short list of functions are followed. Everything else is :data:`~hcl.UNKNOWN`, or
``${name}`` inside a string, so that a reader of the result can see what is missing.

The input is untrusted. Files outside the folder that was given are never read, and the
size of strings, lists, loops and the number of modules are limited.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path as FsPath
from typing import Any

from permtrail.core.models import Evidence
from permtrail.parsers import hcl
from permtrail.parsers.hcl import UNKNOWN, Block, Call, For, HclError, Operation, Ref, Template

MAX_FILES = 20_000
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TEXT = 200_000
MAX_ITEMS = 5_000
MAX_INSTANCES = 500
MAX_MODULES = 2_000
MAX_MODULE_DEPTH = 8

#: Values that ``each``, ``count`` or a loop variable have at this point.
Names = dict[str, Any]


@dataclass(frozen=True)
class Resource:
    """One resource or data source, with its values worked out."""

    type: str
    address: str
    values: dict[str, Any]
    evidence: Evidence


@dataclass
class Folder:
    """The parsed ``.tf`` files of one directory."""

    blocks: list[tuple[Block, str]] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)


@dataclass
class Tree:
    """All Terraform folders below the one that was given."""

    root: FsPath
    folders: dict[FsPath, Folder] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)
    files: int = 0
    modules: int = 0

    def text(self, path: FsPath) -> str | None:
        """A file below the root, or None."""
        with suppress(OSError, ValueError):
            path = path.resolve()
            if path.is_relative_to(self.root) and path.stat().st_size <= MAX_FILE_BYTES:
                return path.read_text(encoding="utf-8", errors="replace")
        return None


def read_tree(root: FsPath) -> Tree:
    root = root.resolve()
    tree = Tree(root)
    seen = 0
    for path in sorted(_walk(root)):
        if not path.name.endswith((".tf", ".tfvars", ".tf.json", ".tfvars.json")):
            continue
        seen += 1
        name = path.relative_to(root).as_posix()
        if seen > MAX_FILES:
            tree.unread.append(f"every Terraform file after the first {MAX_FILES}")
            break
        text = tree.text(path)
        if text is None or path.name.endswith(".json"):
            tree.unread.append(name)
            continue
        try:
            body = hcl.parse(text)
        except (HclError, RecursionError):
            tree.unread.append(name)
            continue
        tree.files += 1
        folder = tree.folders.setdefault(path.parent, Folder())
        if path.suffix == ".tf":
            folder.blocks.extend((block, name) for block in body.blocks)
        elif path.name == "terraform.tfvars" or path.name.endswith(".auto.tfvars"):
            folder.settings.update(body.attributes)
    return tree


def _walk(folder: FsPath) -> Iterator[FsPath]:
    """Files below ``folder``; no links, no hidden folders, no downloaded providers."""
    pending = [folder]
    while pending:
        with suppress(OSError):
            for entry in pending.pop().iterdir():
                if entry.is_symlink() or entry.name in ("node_modules",):
                    continue
                if entry.is_dir():
                    if not entry.name.startswith("."):
                        pending.append(entry)
                elif entry.is_file():
                    yield entry


class Module:
    """One folder with the arguments of one call."""

    def __init__(
        self, tree: Tree, folder: FsPath, arguments: dict[str, Any], prefix: str = "", depth: int = 0
    ) -> None:
        self.tree = tree
        self.folder = folder
        self.prefix = prefix
        self.depth = depth
        tree.modules += 1
        source = tree.folders.get(folder, Folder())
        self.variables: dict[str, Any] = {}
        self.locals: dict[str, Any] = {}
        self.outputs: dict[str, Any] = {}
        self.blocks: dict[tuple[str, str], tuple[Block, str]] = {}
        self.calls: dict[str, tuple[Block, str]] = {}
        for block, file in source.blocks:
            labels = block.labels
            if block.kind == "variable" and labels:
                self.variables[labels[0]] = block.attributes.get("default", UNKNOWN)
            elif block.kind == "locals":
                self.locals.update(block.attributes)
            elif block.kind == "output" and labels:
                self.outputs[labels[0]] = block.attributes.get("value", UNKNOWN)
            elif block.kind == "module" and labels:
                self.calls[labels[0]] = (block, file)
            elif block.kind == "resource" and len(labels) == 2:
                self.blocks[labels[0], labels[1]] = (block, file)
            elif block.kind == "data" and len(labels) == 2:
                self.blocks["data." + labels[0], labels[1]] = (block, file)
        self.arguments = arguments
        if not depth:
            self.variables.update(source.settings)
        self._memo: dict[tuple[str, str], Any] = {}
        self._children: dict[str, dict[Any, Module | Resource]] = {}

    # -- resources ---------------------------------------------------------

    def resources(self) -> Iterator[Resource]:
        """Every resource of this module and of the local modules it calls."""
        for type_, name in self.blocks:
            yield from self.instances(type_, name).values()
        for name in self.calls:
            for child in self.children(name).values():
                if isinstance(child, Resource):
                    yield child
                else:
                    yield from child.resources()

    def instances(self, type_: str, name: str) -> dict[Any, Resource]:
        """The instances of one resource block by their ``for_each`` key."""
        return self._once(("resource", f"{type_}.{name}"), lambda: self._instances(type_, name), {})

    def _instances(self, type_: str, name: str) -> dict[Any, Resource]:
        entry = self.blocks.get((type_, name))
        if entry is None:
            return {}
        block, file = entry
        found = {}
        for key, names in self.loop(block):
            address = self.prefix + f"{type_}.{name}" + (f'["{key}"]' if key is not None else "")
            evidence = Evidence(file=file, line=block.line, resource_ref=address)
            found[key] = Resource(type_, address, self.body(block, names), evidence)
        return found

    def loop(self, block: Block) -> list[tuple[Any, Names]]:
        """(key, names) for each instance of a block with ``for_each`` or ``count``."""
        if self.value(block.attributes.get("count"), {}) == 0:
            return []
        if "for_each" not in block.attributes:
            return [(None, {})]
        items = self.value(block.attributes["for_each"], {})
        pairs = _pairs(items, keyed=True)
        if pairs is None or len(pairs) > MAX_INSTANCES:
            return [(None, {})]
        return [(key, {"each": {"key": key, "value": value}}) for key, value in pairs]

    def body(self, block: Block, names: Names) -> dict[str, Any]:
        """Attributes and nested blocks as plain data, as in ``terraform show -json``."""
        values = {k: self.value(v, names) for k, v in block.attributes.items()}
        for child in block.blocks:
            if child.kind != "dynamic":
                values.setdefault(child.kind, [])
                if isinstance(values[child.kind], list):
                    values[child.kind].append(self.body(child, names))
                continue
            contents = [b for b in child.blocks if b.kind == "content"]
            if not child.labels or not contents:
                continue
            kind = child.labels[0]
            iterator = child.attributes.get("iterator")
            variable = iterator.parts[0] if isinstance(iterator, Ref) else kind
            pairs = _pairs(self.value(child.attributes.get("for_each"), names), keyed=False)
            made = values.setdefault(kind, [])
            if not isinstance(made, list):
                continue
            if pairs is None or len(pairs) > MAX_INSTANCES:
                made.append(UNKNOWN)  # perhaps no such block, perhaps several
            else:
                for key, value in pairs:
                    inner = {**names, variable: {"key": key, "value": value}}
                    made.append(self.body(contents[0], inner))
        return values

    # -- modules -----------------------------------------------------------

    def children(self, name: str) -> dict[Any, Module | Resource]:
        """The called module, once for each instance.

        A module that is not in the tree becomes a :class:`Resource` of type ``module``
        with its arguments, so well-known modules can still be understood.
        """
        if name not in self._children:
            self._children[name] = {}  # a module that calls itself finds nothing
            self._children[name] = self._load(name)
        return self._children[name]

    def _load(self, name: str) -> dict[Any, Module | Resource]:
        block, file = self.calls[name]
        source = self.value(block.attributes.get("source"), {})
        folder = None
        if isinstance(source, str) and source.startswith(("./", "../")):
            with suppress(OSError, ValueError):
                folder = (self.folder / source).resolve()
        found: dict[Any, Module | Resource] = {}
        for key, names in self.loop(block):
            address = self.prefix + f"module.{name}" + (f'["{key}"]' if key is not None else "")
            arguments = {
                k: self.value(v, names)
                for k, v in block.attributes.items()
                if k not in ("for_each", "count", "providers", "depends_on", "version")
            }
            if folder in self.tree.folders and self.depth < MAX_MODULE_DEPTH:
                if self.tree.modules >= MAX_MODULES:
                    return found
                found[key] = Module(self.tree, folder, arguments, address + ".", self.depth + 1)
            else:
                evidence = Evidence(file=file, line=block.line, resource_ref=address)
                found[key] = Resource("module", address, arguments, evidence)
        return found

    # -- values ------------------------------------------------------------

    def _once(self, key: tuple[str, str], work: Callable[[], Any], in_progress: Any) -> Any:
        """Each named value is worked out once; one that needs itself is not known."""
        if key not in self._memo:
            self._memo[key] = in_progress
            with suppress(RecursionError):  # a very long chain of locals: not known
                self._memo[key] = work()
        return self._memo[key]

    def value(self, expression: Any, names: Names) -> Any:
        if isinstance(expression, Ref):
            return self.reference(expression, names)
        if isinstance(expression, Template):
            return self.text(expression, names)
        if isinstance(expression, list):
            return [self.value(item, names) for item in expression]
        if isinstance(expression, dict):
            made = {}
            for key, item in expression.items():
                key = self.text(key, names) if isinstance(key, Template) else key
                if isinstance(key, str | int):
                    made[key] = self.value(item, names)
            return made
        if isinstance(expression, For):
            return self.comprehension(expression, names)
        if isinstance(expression, Call):
            return self.call(expression, names)
        if isinstance(expression, Operation):
            return self.operation(expression, names)
        return expression

    def text(self, template: Template, names: Names) -> Any:
        parts, size = [], 0
        for piece in template.pieces:
            value = self.value(piece, names)
            if isinstance(value, bool):
                value = "true" if value else "false"
            elif isinstance(value, int | float):
                value = str(value)
            elif not isinstance(value, str):
                name = ".".join(piece.parts) if isinstance(piece, Ref) else "..."
                value = "${" + name + "}"
            size += len(value)
            if size > MAX_TEXT:
                return UNKNOWN
            parts.append(value)
        return "".join(parts)

    def comprehension(self, loop: For, names: Names) -> Any:
        pairs = _pairs(self.value(loop.items, names), keyed=False)
        if pairs is None or len(pairs) > MAX_ITEMS:
            return UNKNOWN
        items: list[Any] = []
        made: dict[Any, Any] = {}
        for key, value in pairs:
            inner = dict(names)
            if len(loop.names) == 2:
                inner[loop.names[0]], inner[loop.names[1]] = key, value
            else:
                inner[loop.names[0]] = value
            wanted = self.value(loop.test, inner)
            if wanted is False:
                continue
            if wanted is not True:
                return UNKNOWN
            result = self.value(loop.result, inner)
            if loop.key is None:
                items.append(result)
            else:
                name = self.value(loop.key, inner)
                if not isinstance(name, str | int):
                    return UNKNOWN
                made[name] = result
        return items if loop.key is None else made

    def operation(self, operation: Operation, names: Names) -> Any:
        name = operation.name
        first = self.value(operation.args[0], names)
        if name == "?":
            if not isinstance(first, bool):
                return UNKNOWN
            return self.value(operation.args[1 if first else 2], names)
        if name == "!":
            return not first if isinstance(first, bool) else UNKNOWN
        if len(operation.args) == 1:
            return UNKNOWN
        if name in ("&&", "||"):
            decisive = name == "||"  # true || anything, false && anything
            second = self.value(operation.args[1], names)
            if first is decisive or second is decisive:
                return decisive
            return second if isinstance(first, bool) and isinstance(second, bool) else UNKNOWN
        second = self.value(operation.args[1], names)
        if name in ("==", "!="):
            same = _equal(first, second)
            return same if same is UNKNOWN or name == "==" else not same
        if _has_unknown(first) or _has_unknown(second):
            return UNKNOWN
        try:
            return _OPERATIONS[name](first, second) if name in _OPERATIONS else UNKNOWN
        except TypeError:
            return UNKNOWN

    def reference(self, ref: Ref, names: Names) -> Any:
        head, rest = ref.parts[0], ref.parts[1:]
        if head in names:
            return _step_into(names[head], rest)
        if not rest:
            return UNKNOWN
        if head == "var":
            return _step_into(self.variable(rest[0]), rest[1:])
        if head == "local":
            name = rest[0]
            if name not in self.locals:
                return UNKNOWN
            found = self._once(
                ("local", name), lambda: self.value(self.locals[name], {}), UNKNOWN
            )
            return _step_into(found, rest[1:])
        if head == "path":
            return "." if rest[0] == "module" else UNKNOWN
        if head == "module":
            return self._select(self.children(rest[0]) if rest[0] in self.calls else {}, rest[1:])
        if head == "data" and len(rest) >= 2:
            return self._select(self.instances("data." + rest[0], rest[1]), rest[2:])
        return self._select(self.instances(head, rest[0]), rest[1:])

    def variable(self, name: str) -> Any:
        if name in self.arguments:
            return self.arguments[name]
        return self._once(
            ("var", name), lambda: self.value(self.variables.get(name, UNKNOWN), {}), UNKNOWN
        )

    def _select(self, instances: dict[Any, Any], rest: tuple[str, ...]) -> Any:
        """``["key"].arn``, ``[0].arn`` or ``.arn`` on the instances of a block."""
        if not instances or not rest:
            return UNKNOWN
        if rest[0] == "*":
            return [attribute(i, rest[1:]) for i in instances.values()]
        by_name = {str(key): i for key, i in instances.items()}
        if rest[0] in by_name:
            return attribute(by_name[rest[0]], rest[1:])
        first = next(iter(instances.values()))
        if rest[0].isdigit():
            return attribute(first, rest[1:])
        return attribute(first, rest) if len(instances) == 1 else UNKNOWN

    # -- functions ---------------------------------------------------------

    def call(self, call: Call, names: Names) -> Any:
        args = [self.value(a, names) for a in call.args]
        if call.name in ("file", "templatefile") and args and isinstance(args[0], str):
            return self._file(args)
        function = _FUNCTIONS.get(call.name)
        if function is None or not args:
            return UNKNOWN
        try:
            result = function(*args)
        except (TypeError, ValueError, AttributeError, LookupError, ArithmeticError):
            return UNKNOWN
        too_long = (isinstance(result, str) and len(result) > MAX_TEXT) or (
            isinstance(result, list | dict) and len(result) > MAX_ITEMS
        )
        return UNKNOWN if too_long else result

    def _file(self, args: list[Any]) -> Any:
        text = self.tree.text(self.folder / args[0])
        if text is None:
            return UNKNOWN
        given = args[1] if len(args) > 1 and isinstance(args[1], dict) else {}
        for name, value in list(given.items())[:50]:
            if isinstance(value, str) and len(text) <= MAX_TEXT:
                text = text.replace("${" + str(name) + "}", value)
        return text if len(text) <= MAX_TEXT else UNKNOWN


def attribute(owner: Module | Resource, rest: tuple[str, ...]) -> Any:
    """What ``rest`` names on a resource or a module."""
    if not rest:
        return UNKNOWN
    if isinstance(owner, Module):
        if rest[0] not in owner.outputs:
            return UNKNOWN
        found = owner._once(
            ("output", rest[0]), lambda: owner.value(owner.outputs[rest[0]], {}), UNKNOWN
        )
        return _step_into(found, rest[1:])
    computed = COMPUTED.get((owner.type.removeprefix("data."), rest[0]))
    if computed is not None:
        return computed(owner)
    return _step_into(owner.values.get(rest[0], UNKNOWN), rest[1:])


#: Attributes AWS fills in, that can still be told from the configuration. The IAM reader
#: registers its own here: (resource type, attribute) -> value.
COMPUTED: dict[tuple[str, str], Callable[[Resource], Any]] = {}


_OPERATIONS: dict[str, Callable[[Any, Any], Any]] = {
    "<": lambda a, b: a < b,
    ">": lambda a, b: a > b,
    "<=": lambda a, b: a <= b,
    ">=": lambda a, b: a >= b,
}


def _has_unknown(value: Any) -> bool:
    return "${" in value if isinstance(value, str) else value is UNKNOWN


def _equal(first: Any, second: Any) -> Any:
    """True, False or UNKNOWN. A list with an unknown item is still not null."""
    if first is UNKNOWN or second is UNKNOWN:
        return UNKNOWN
    if isinstance(first, str) and isinstance(second, str):
        return UNKNOWN if _has_unknown(first) or _has_unknown(second) else first == second
    if isinstance(first, list) and isinstance(second, list):
        if len(first) != len(second):
            return False
        pairs = list(zip(first, second, strict=True))
    elif isinstance(first, dict) and isinstance(second, dict):
        if first.keys() != second.keys():
            return False
        pairs = [(value, second[key]) for key, value in first.items()]
    else:
        return isinstance(first, bool) == isinstance(second, bool) and bool(first == second)
    answers = [_equal(a, b) for a, b in pairs]
    if any(answer is False for answer in answers):
        return False
    return UNKNOWN if any(answer is UNKNOWN for answer in answers) else True


def _step_into(value: Any, parts: Iterable[str]) -> Any:
    for part in parts:
        if isinstance(value, dict):
            value = value.get(part, value.get(int(part), UNKNOWN) if part.isdigit() else UNKNOWN)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        elif isinstance(value, list) and part == "*":
            continue
        else:
            return UNKNOWN
    return value


def _pairs(items: Any, *, keyed: bool) -> list[tuple[Any, Any]] | None:
    """(key, value) of a collection. ``keyed``: a set's keys are its own values."""
    if isinstance(items, dict):
        return list(items.items())
    if isinstance(items, list):
        if not keyed:
            return list(enumerate(items))
        if all(isinstance(item, str) for item in items):
            return [(item, item) for item in dict.fromkeys(items)]
    return None


# -- the functions that IAM configuration uses -----------------------------


def _same(value: Any, *_: Any) -> Any:
    return value


def _tostring(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, int | float) else value


def _distinct(items: list[Any]) -> list[Any]:
    found: list[Any] = []
    for item in items[: MAX_INSTANCES + 1]:
        if item is UNKNOWN or item not in found:
            found.append(item)
    return found if len(items) <= MAX_INSTANCES else items


def _contains(items: list[Any], item: Any) -> Any:
    if not isinstance(items, list):
        return UNKNOWN
    answers = [_equal(each, item) for each in items]
    if any(answer is True for answer in answers):
        return True
    return UNKNOWN if any(answer is UNKNOWN for answer in answers) else False


def _begins(text: str, start: str) -> Any:
    known = text.partition("${")[0]  # what follows is only known in part
    if _has_unknown(start) or (known != text and known.startswith(start[: len(known)]) and len(start) > len(known)):
        return UNKNOWN
    return text.startswith(start)


def _ends(text: str, end: str) -> Any:
    known = text.rpartition("}")[2] if "${" in text else text
    if _has_unknown(end) or (known != text and end.endswith(known) and len(end) > len(known)):
        return UNKNOWN
    return text.endswith(end)


def _concat(*lists: Any) -> list[Any]:
    return [item for part in lists for item in (part if isinstance(part, list) else [UNKNOWN])]


def _flatten(items: list[Any]) -> list[Any]:
    found: list[Any] = []
    pending = list(reversed(items))
    while pending and len(found) <= MAX_ITEMS:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(reversed(item[: MAX_ITEMS + 1]))
        else:
            found.append(item)
    return found


def _merge(*maps: Any) -> Any:
    made: dict[Any, Any] = {}
    for part in maps:
        if isinstance(part, dict):
            made.update(part)
    return made if made or all(isinstance(m, dict) for m in maps) else UNKNOWN


def _first(*values: Any) -> Any:
    return next((v for v in values if v is not UNKNOWN), UNKNOWN)


def _coalesce(*values: Any) -> Any:
    for value in values:
        if value is UNKNOWN or value not in (None, "", []):
            return value
    return UNKNOWN


def _format(pattern: str, *values: Any) -> str:
    given = iter(values)

    def fill(match: re.Match[str]) -> str:
        if match[0] == "%%":
            return "%"
        value = next(given, UNKNOWN)
        return str(value) if isinstance(value, str | int) else "${...}"

    return re.sub(r"%%|%[sdvq]", fill, pattern)


def _join(separator: str, items: list[Any]) -> Any:
    if len(items) > MAX_ITEMS or sum(len(i) for i in items if isinstance(i, str)) > MAX_TEXT:
        return UNKNOWN
    return separator.join(str(i) if isinstance(i, str | int) else "${...}" for i in items)


def _replace(text: str, old: str, new: str) -> Any:
    if (old.startswith("/") and old.endswith("/")) or len(text) * len(new) > MAX_TEXT * 10:
        return UNKNOWN  # a regular expression
    return text.replace(old, new)


def _lookup(items: dict[Any, Any], key: Any, default: Any = UNKNOWN) -> Any:
    return items.get(key, default)


def _json(text: Any) -> Any:
    if not isinstance(text, str):
        return text
    try:
        return json.loads(text)
    except RecursionError:
        return UNKNOWN


_FUNCTIONS: dict[str, Callable[..., Any]] = {
    **dict.fromkeys(
        ("jsonencode", "yamlencode", "yamldecode", "tolist", "tomap", "sensitive", "nonsensitive"),
        _same,
    ),
    "tostring": _tostring,
    "toset": _distinct,
    "distinct": _distinct,
    "jsondecode": _json,
    "concat": _concat,
    "setunion": _concat,
    "flatten": _flatten,
    "merge": _merge,
    "try": _first,
    "coalesce": _coalesce,
    "compact": lambda items: [i for i in items if i not in (None, "")],
    "format": _format,
    "join": _join,
    "replace": _replace,
    "lookup": _lookup,
    "length": len,
    "contains": _contains,
    "startswith": _begins,
    "endswith": _ends,
    "lower": lambda text: text.lower(),
    "upper": lambda text: text.upper(),
    "trimprefix": lambda text, prefix: text.removeprefix(prefix),
    "trimsuffix": lambda text, suffix: text.removesuffix(suffix),
    "split": lambda separator, text: text.split(separator),
    "keys": lambda items: list(items.keys()),
    "values": lambda items: list(items.values()),
    "element": lambda items, index: items[index % len(items)],
    "one": lambda items: items[0],
}
