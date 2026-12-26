"""Showing names from a manifest without letting them act on the reader.

A resource name in a pull request is whatever its author typed. On a terminal an
escape sequence can hide or rewrite lines, in a CI log a line can be a command to the
runner, and a text-direction override can make a name read differently from what it is.
"""

from __future__ import annotations

import re
from typing import Any, TextIO

# Tab and line feed stay. The colours are the ones the command line itself uses.
_CONTROLS = "".join(
    chr(code)
    for code in (
        *(c for c in range(0x20) if chr(c) not in "\t\n"),
        *range(0x7F, 0xA0),
        *(0x200E, 0x200F),
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    )
)
_ACTS = re.compile(rf"(\x1b\[(?:0|1|2|3[1-6])m)|[{_CONTROLS}]")
_COMMAND = re.compile(
    r"(?mi)^([ \t]*):(?=:(?:error|warning|notice|debug|(?:end)?group|add-mask|add-path|set-env"
    r"|set-output|save-state|stop-commands|echo|(?:add|remove)-matcher)\b)"
)
_AZURE = re.compile(r"##(?=(?:vso)?\[)", re.IGNORECASE)


def _spell(match: re.Match[str], colours: bool) -> str:
    if match.group(1):
        return match.group(1) if colours else "\\u001b" + match.group(1)[1:]
    return f"\\u{ord(match.group()):04x}"


def inert(text: str, *, colours: bool = False) -> str:
    """``text`` with everything that acts on a terminal or a CI runner spelled out."""
    text = _ACTS.sub(lambda m: _spell(m, colours), text.replace("\r\n", "\n"))
    return _AZURE.sub("# #", _COMMAND.sub(r"\1: ", text))


class InertStream:
    """A text stream that passes everything written to it through :func:`inert`."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write(inert(text, colours=True))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)
