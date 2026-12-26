"""A small reader for Terraform's configuration language.

It understands what IAM configuration is made of: blocks, attributes, strings with
``${...}``, here-documents, lists, objects, loops, conditions, function calls and
references. It only reads; :mod:`permtrail.parsers.tfeval` works out the values.

The input is untrusted: reading is linear, nesting is limited, and a file that does not
parse raises :class:`HclError` instead of giving half an answer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_DEPTH = 60
MAX_OPERATORS = 100
_IDENT = re.compile(r"[^\W\d][\w-]*")
_NUMBER = re.compile(r"\d+(\.\d+)?([eE][+-]?\d+)?")
_HEREDOC = re.compile(r"<<(-?)[ \t]*([^\W\d][\w-]*)[ \t]*\r?\n")
_OPERATOR = re.compile(r"&&|\|\||[=!<>]=|[<>+\-*/%]")
_PRECEDENCE = (("||",), ("&&",), ("==", "!="), ("<", ">", "<=", ">="), ("+", "-"), ("*", "/", "%"))
_LEVEL = {operator: i + 1 for i, group in enumerate(_PRECEDENCE) for operator in group}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}


class HclError(ValueError):
    """The text is not Terraform configuration this reader understands."""


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


#: A value that depends on something only Terraform can work out.
UNKNOWN = _Unknown()


@dataclass(frozen=True)
class Ref:
    """``aws_iam_role.ci.arn``: a reference, as its dotted parts."""

    parts: tuple[str, ...]


@dataclass(frozen=True, eq=False)
class Template:
    """A string with references in it: text and values in turn."""

    pieces: tuple[Any, ...]


@dataclass(frozen=True)
class Call:
    """``jsonencode({...})``"""

    name: str
    args: tuple[Any, ...]


@dataclass(frozen=True)
class Operation:
    """``a == b``, ``!a`` or ``a ? b : c`` (named ``?``)."""

    name: str
    args: tuple[Any, ...]


@dataclass(frozen=True)
class For:
    """``[for name, value in items : result if test]``; ``key`` is set for an object."""

    names: tuple[str, ...]
    items: Any
    result: Any
    key: Any = None
    test: Any = True


@dataclass
class Block:
    """``resource "aws_iam_role" "ci" { ... }``"""

    kind: str
    labels: tuple[str, ...]
    line: int
    attributes: dict[str, Any] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)


class _Reader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.at = 0
        self.depth = 0
        self._line = 1
        self._line_at = 0

    # -- small steps -------------------------------------------------------

    def line(self) -> int:
        """The current line. Counted from the last answer, so the total stays linear."""
        if self.at >= self._line_at:
            self._line += self.text.count("\n", self._line_at, self.at)
        else:
            self._line = self.text.count("\n", 0, self.at) + 1
        self._line_at = self.at
        return self._line

    def error(self, what: str) -> HclError:
        return HclError(f"line {self.line()}: {what}")

    def skip(self, newlines: bool) -> None:
        """Skip blanks and comments, and line ends where they mean nothing."""
        text, size = self.text, len(self.text)
        while self.at < size:
            char = text[self.at]
            if char in " \t\r\ufeff" or (char == "\n" and newlines):
                self.at += 1
            elif char == "#" or text.startswith("//", self.at):
                end = text.find("\n", self.at)
                self.at = size if end < 0 else end
            elif text.startswith("/*", self.at):
                end = text.find("*/", self.at + 2)
                if end < 0:
                    raise self.error("comment without an end")
                self.at = end + 2
            else:
                return

    def peek(self) -> str:
        return self.text[self.at] if self.at < len(self.text) else ""

    def take(self, expected: str) -> None:
        if not self.text.startswith(expected, self.at):
            raise self.error(f"expected {expected!r}")
        self.at += len(expected)

    def identifier(self) -> str | None:
        match = _IDENT.match(self.text, self.at)
        if match is None:
            return None
        self.at = match.end()
        return match[0]

    def nested(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise self.error("nested too deeply")

    # -- blocks ------------------------------------------------------------

    def body(self, block: Block, closing: bool) -> None:
        self.nested()
        while True:
            self.skip(newlines=True)
            if self.at >= len(self.text):
                if closing:
                    raise self.error(f"block {block.kind!r} without an end")
                break
            if closing and self.peek() == "}":
                self.at += 1
                break
            line = self.line()
            name = self.identifier()
            if name is None:
                raise self.error(f"unexpected {self.peek()!r}")
            self.skip(newlines=False)
            if self.peek() == "=" and not self.text.startswith("==", self.at):
                self.at += 1
                block.attributes[name] = self.expression()
                continue
            labels = []
            while self.peek() != "{":
                label = self.string() if self.peek() == '"' else self.identifier()
                if not isinstance(label, str):
                    raise self.error(f"unexpected text after {name!r}")
                labels.append(label)
                self.skip(newlines=False)
            self.at += 1
            child = Block(name, tuple(labels), line)
            self.body(child, closing=True)
            block.blocks.append(child)
        self.depth -= 1

    # -- expressions -------------------------------------------------------

    def expression(self, newlines: bool = False) -> Any:
        """One value, with ``a ? b : c`` as the loosest operator."""
        self.nested()
        value = self.operation(newlines, 1)
        if self.peek() == "?":
            self.at += 1
            yes = self.expression(newlines=True)
            self.skip(newlines=True)
            self.take(":")
            no = self.expression(newlines)
            value = Operation("?", (value, yes, no))
        self.depth -= 1
        return value

    def operation(self, newlines: bool, loosest: int) -> Any:
        """Operators from ``loosest`` on, by precedence climbing."""
        self.skip(newlines)
        sign = self.peek()
        if sign and sign in "!-":
            self.nested()
            self.at += 1
            value = Operation(sign, (self.operation(newlines, len(_PRECEDENCE)),))
            self.depth -= 1
        else:
            value = self.primary()
        for _ in range(MAX_OPERATORS):
            self.skip(newlines)
            if newlines and self.peek() == "." and not self.text.startswith("...", self.at):
                value = self.traversal(value)  # a chain broken over several lines
                continue
            operator = _OPERATOR.match(self.text, self.at)
            level = _LEVEL.get(operator[0], 0) if operator else 0
            if operator is None or level < loosest:
                return value
            self.at = operator.end()
            self.skip(newlines=True)
            self.nested()
            value = Operation(operator[0], (value, self.operation(newlines, level + 1)))
            self.depth -= 1
        raise self.error("too many operators in one expression")

    def primary(self) -> Any:
        char = self.peek()
        if char == '"':
            return self.traversal(self.string())
        if char == "<":
            return self.heredoc()
        if char == "[":
            return self.traversal(self.collection("]"))
        if char == "{":
            return self.traversal(self.collection("}"))
        if char == "(":
            self.at += 1
            value = self.expression(newlines=True)
            self.skip(newlines=True)
            self.take(")")
            return self.traversal(value)
        number = _NUMBER.match(self.text, self.at)
        if number:
            self.at = number.end()
            return float(number[0]) if re.search(r"[.eE]", number[0]) else int(number[0])
        name = self.identifier()
        if name is None:
            raise self.error(f"unexpected {char!r}" if char else "unexpected end")
        if name in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[name]
        while self.text.startswith("::", self.at):  # provider::name::function
            self.at += 2
            name += "::" + (self.identifier() or "")
        if self.peek() == "(":
            return self.traversal(self.call(name))
        return self.traversal(Ref((name,)))

    def call(self, name: str) -> Any:
        self.at += 1
        args: list[Any] = []
        while True:
            self.skip(newlines=True)
            if self.peek() == ")":
                self.at += 1
                return Call(name, tuple(args))
            args.append(self.expression(newlines=True))
            self.skip(newlines=True)
            if self.text.startswith("...", self.at):
                self.at += 3
                args[-1] = UNKNOWN
                self.skip(newlines=True)
            if self.peek() == ",":
                self.at += 1
            elif self.peek() != ")":
                raise self.error("expected ',' or ')'")

    def traversal(self, value: Any) -> Any:
        """``.name``, ``[0]``, ``["key"]`` and ``[*]`` after a value."""
        parts: list[str] = []
        while True:
            char = self.peek()
            if char == "." and not self.text.startswith("...", self.at):
                self.at += 1
                if self.peek() == "*":
                    self.at += 1
                    part = "*"
                else:
                    index = _NUMBER.match(self.text, self.at)
                    found = index[0] if index else None
                    if index:
                        self.at = index.end()
                    part = found or self.identifier() or ""
                    if not part:
                        raise self.error("expected a name after '.'")
            elif char == "[":
                self.at += 1
                self.skip(newlines=True)
                if self.peek() == "*":
                    self.at += 1
                    part = "*"
                else:
                    key = self.expression(newlines=True)
                    part = str(key) if isinstance(key, str | int) else "*"
                self.skip(newlines=True)
                self.take("]")
            elif not parts:
                return value
            else:
                return Ref((*value.parts, *parts)) if isinstance(value, Ref) else UNKNOWN
            parts.append(part)

    def collection(self, end: str) -> Any:
        """A list, an object or a ``for`` expression."""
        self.at += 1
        items: list[Any] = []
        pairs: dict[Any, Any] = {}
        known = True
        while True:
            self.skip(newlines=True)
            if self.peek() == end:
                self.at += 1
                if not known:
                    return UNKNOWN
                return items if end == "]" else pairs
            if re.compile(r"for\s").match(self.text, self.at):
                return self.for_expression(end)
            value = self.expression(newlines=end == "]")
            if end == "}":
                self.skip(newlines=True)
                if self.peek() not in ("=", ":"):
                    raise self.error("expected '=' in an object")
                self.at += 1
                key = value.parts[0] if isinstance(value, Ref) and len(value.parts) == 1 else value
                if isinstance(key, str | int | Template):
                    pairs[key] = self.expression()
                else:
                    self.expression()
                    known = False
            else:
                items.append(value)
            self.skip(newlines=end == "]")
            if self.peek() == ",":
                self.at += 1
            elif self.peek() not in (end, "\n"):
                raise self.error(f"expected ',' or {end!r}")

    def for_expression(self, end: str) -> Any:
        """After the opening bracket: ``for a, b in items : result if test``."""
        self.at += 3
        names = []
        while True:
            self.skip(newlines=True)
            name = self.identifier()
            if name is None:
                raise self.error("expected a name after 'for'")
            names.append(name)
            self.skip(newlines=True)
            if self.peek() != ",":
                break
            self.at += 1
        if self.identifier() != "in":
            raise self.error("expected 'in'")
        items = self.expression(newlines=True)
        self.skip(newlines=True)
        self.take(":")
        test: Any = True
        key, result = None, self.expression(newlines=True)
        self.skip(newlines=True)
        if self.text.startswith("=>", self.at):
            self.at += 2
            key, result = result, self.expression(newlines=True)
            self.skip(newlines=True)
        if self.text.startswith("...", self.at):  # groups the results into lists
            self.at += 3
            result = UNKNOWN
            self.skip(newlines=True)
        if re.compile(r"if\b").match(self.text, self.at):
            self.at += 2
            test = self.expression(newlines=True)
            self.skip(newlines=True)
        self.take(end)
        if len(names) > 2:
            raise self.error("too many names after 'for'")
        return For(tuple(names), items, result, key, test)

    # -- strings -----------------------------------------------------------

    def string(self) -> Any:
        self.take('"')
        pieces: list[Any] = []
        text: list[str] = []
        while True:
            char = self.peek()
            if char in ("", "\n"):
                raise self.error("string without an end")
            if char == '"':
                self.at += 1
                return _joined(pieces, text)
            if char == "\\":
                following = self.text[self.at + 1 : self.at + 2]
                text.append(_ESCAPES.get(following, "\\" + following))
                self.at += 2
            elif not self.interpolation(pieces, text):
                text.append(char)
                self.at += 1

    def interpolation(self, pieces: list[Any], text: list[str]) -> bool:
        """``${value}`` or ``%{if ...}`` at this position; ``$${`` is plain text."""
        if self.text.startswith(("$${", "%%{"), self.at):
            text.append(self.text[self.at + 1 : self.at + 3])
            self.at += 3
            return True
        if self.text.startswith("${", self.at):
            self.at += 2
            if self.peek() == "~":
                self.at += 1
            value = self.expression(newlines=True)
            self.skip(newlines=True)
            if self.peek() == "~":
                self.at += 1
            self.take("}")
        elif self.text.startswith("%{", self.at):
            end = self.text.find("}", self.at)
            if end < 0:
                raise self.error("'%{' without an end")
            self.at, value = end + 1, UNKNOWN
        else:
            return False
        pieces.append("".join(text))
        pieces.append(value)
        text.clear()
        return True

    def heredoc(self) -> Any:
        match = _HEREDOC.match(self.text, self.at)
        if match is None:
            raise self.error("unexpected '<'")
        end = re.compile(rf"^[ \t]*{re.escape(match[2])}[ \t]*\r?$", re.MULTILINE).search(
            self.text, match.end()
        )
        if end is None:
            raise self.error(f"no closing {match[2]}")
        inner = _Reader(self.text[: end.start()])
        inner.at, inner.depth = match.end(), self.depth
        pieces: list[Any] = []
        text: list[str] = []
        while inner.at < len(inner.text):
            if inner.peek() not in "$%" or not inner.interpolation(pieces, text):
                following = re.compile(r"[$%]").search(inner.text, inner.at + 1)
                stop = following.start() if following else len(inner.text)
                text.append(inner.text[inner.at : stop])
                inner.at = stop
        self.at = end.end()
        return _joined(pieces, text)


def _joined(pieces: list[Any], text: list[str]) -> Any:
    rest = "".join(text)
    if not pieces:
        return rest
    if len(pieces) == 2 and pieces[0] == "" and not rest:
        return pieces[1]  # "${x}" is x
    return Template((*pieces, rest))


def parse(text: str) -> Block:
    """The whole file as one block without a kind."""
    root = Block("", (), 1)
    _Reader(text).body(root, closing=False)
    return root
