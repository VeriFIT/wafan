"""wafan's character model: one character is one byte.

ModSecurity works on raw bytes. PCRE runs without UTF mode (neither v2 nor
v3 sets ``PCRE2_UTF``/``PCRE2_UCP``), ``@validateByteRange`` and
``t:length`` count bytes, and the decoding transforms emit single bytes.
wafan mirrors this:

* Rule and data files are read with :func:`read_bytes_text`, which decodes
  them as Latin-1. Every Python ``str`` inside wafan is therefore a byte
  string: each character is a byte value 0x00-0xFF, and ``é`` in a UTF-8
  conf file becomes the two characters ``\\xc3\\xa9``.
* The solver sees one SMT character per byte. :data:`ENCODING_OPTION` limits
  every string variable to ``\\u{0}``-``\\u{ff}``.
* Only ASCII text ever reaches the solver. :func:`smt_string_literal` writes
  plain literals and :func:`smt_regex_literal` writes ``re.from_ecma2020``
  patterns.

Two solver details make the escaping necessary:

* SMT-LIB decodes ``\\uXXXX`` and ``\\u{X…}`` *inside* string literals, so a
  rule that matches the text ``\\u0041`` would otherwise be read as ``A``.
  Every backslash is therefore written as ``\\u{5c}``.
* z3-noodler re-reads a ``re.from_ecma2020`` pattern as UTF-8, so a byte
  0x80-0xFF in the pattern text is merged with its neighbours into one code
  point. Such bytes must reach the pattern as ECMA ``\\xHH`` escapes, which
  :func:`wafan.regex_conv.pcre_to_ecma2020` produces.
"""

from __future__ import annotations

import re
from pathlib import Path

_ASCII_WS_RE = re.compile("[ \t\n\r\x0b\x0c]+")

#: Highest character value in the byte model.
BYTE_MAX = 0xFF

#: Solver option restricting every SMT string to characters 0x00-0xFF.
#: z3's ``encoding=ascii`` is an 8-bit alphabet despite its name.
ENCODING_OPTION = "(set-option :encoding ascii)"


def read_bytes_text(path: str | Path) -> str:
    """Read *path* as a byte string: one ``str`` character per file byte."""
    return Path(path).read_bytes().decode("latin-1")


def display_text(s: str, invalid: str = "replace") -> str:
    """Return byte string *s* as human-readable text.

    Rule text is held as Latin-1 (see :func:`read_bytes_text`). Decoding it
    back as UTF-8 shows ``é`` instead of ``Ã©``. Bytes that are not valid
    UTF-8 are handled by the codec error handler *invalid*: replacement
    characters by default, ``"backslashreplace"`` for ``\\xHH``.
    """
    try:
        raw = s.encode("latin-1")
    except UnicodeEncodeError:
        return s  # not a byte string, e.g. built directly in Python
    return raw.decode("utf-8", errors=invalid)


def ascii_lower(s: str) -> str:
    """Lowercase only ASCII letters, as ModSecurity's ``tolower`` (C locale)
    and the solver's ``str.to_lower`` do. Python's ``str.lower`` would also
    fold Latin-1 bytes such as 0xC0."""
    return s.translate(_ASCII_LOWER)


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}

#: Whitespace as ModSecurity's C-locale ``isspace`` sees it. Python's
#: ``str.split()``/``str.strip()`` also treat the Latin-1 characters 0x1C-0x1F,
#: 0x85 and 0xA0 as whitespace, which would cut UTF-8 text apart: ``à`` is
#: the bytes C3 A0 and ``Å`` is C3 85.
ASCII_WHITESPACE = " \t\n\r\x0b\x0c"


def ascii_strip(s: str, chars: str = ASCII_WHITESPACE) -> str:
    """``str.strip`` that removes only *chars* (default: ASCII whitespace)."""
    return s.strip(chars)


def ascii_split(s: str) -> list[str]:
    """``str.split()`` that splits only on ASCII whitespace."""
    return [part for part in _ASCII_WS_RE.split(s) if part]


def ascii_lines(s: str) -> list[str]:
    """``str.splitlines()`` that breaks only at LF, CR LF and CR.

    Python also breaks at 0x1C-0x1E and 0x85, which in a UTF-8 data file are
    bytes inside a character.
    """
    return s.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _check_byte(ch: str, what: str) -> int:
    code = ord(ch)
    if code > BYTE_MAX:
        raise ValueError(
            f"{what} contains {ch!r} (U+{code:04X}), which is not a byte; "
            "wafan strings must hold one byte per character "
            "(read rule files with wafan.charset.read_bytes_text)"
        )
    return code


def smt_string_literal(s: str) -> str:
    """Return byte string *s* as a quoted SMT-LIB string literal.

    Printable ASCII is written as is, ``"`` is doubled, and everything else
    (backslash, control characters, bytes 0x80-0xFF) becomes ``\\u{hh}``.
    """
    out = []
    for ch in s:
        code = _check_byte(ch, "string literal")
        if ch == '"':
            out.append('""')
        elif 0x20 <= code <= 0x7E and ch != "\\":
            out.append(ch)
        else:
            out.append(f"\\u{{{code:x}}}")
    return '"' + "".join(out) + '"'


def smt_regex_literal(pattern: str) -> str:
    """Return ECMA *pattern* as a quoted SMT-LIB literal for ``re.from_ecma2020``.

    *pattern* must be ASCII: bytes 0x80-0xFF have to be ``\\xHH`` escapes
    already (see :func:`wafan.regex_conv.pcre_to_ecma2020`). Backslashes are
    written as ``\\u{5c}`` so that SMT-LIB's own ``\\u`` escapes cannot
    rewrite the pattern before the regex parser sees it.
    """
    out = []
    for ch in pattern:
        code = _check_byte(ch, "regex pattern")
        if code > 0x7F:
            raise ValueError(
                f"regex pattern {pattern!r} contains the raw byte 0x{code:02x}; "
                "it must be written as an ECMA \\x escape"
            )
        if ch == '"':
            out.append('""')
        elif 0x20 <= code <= 0x7E and ch != "\\":
            out.append(ch)
        else:
            out.append(f"\\u{{{code:x}}}")
    return '"' + "".join(out) + '"'


def decode_smt_string(body: str) -> str:
    """Decode the body of an SMT-LIB string literal printed by the solver.

    Handles ``""`` (a quote) and the ``\\u{X…}`` / ``\\uXXXX`` escapes; any
    other text is taken literally.
    """
    out = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == '"' and i + 1 < n and body[i + 1] == '"':
            out.append('"')
            i += 2
            continue
        if ch == "\\" and i + 1 < n and body[i + 1] == "u":
            if i + 2 < n and body[i + 2] == "{":
                end = body.find("}", i + 3)
                digits = body[i + 3:end] if end != -1 else ""
                if digits and len(digits) <= 5 and all(c in "0123456789abcdefABCDEF" for c in digits):
                    out.append(chr(int(digits, 16)))
                    i = end + 1
                    continue
            else:
                digits = body[i + 2:i + 6]
                if len(digits) == 4 and all(c in "0123456789abcdefABCDEF" for c in digits):
                    out.append(chr(int(digits, 16)))
                    i += 6
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def format_bytes(s: str) -> str:
    """Render byte string *s* for display, quoted.

    Printable ASCII is shown as is (``'`` and ``\\`` escaped), every other
    byte as ``\\xHH``, so a witness shows exactly which bytes to send.
    """
    out = []
    for ch in s:
        code = ord(ch)
        if ch in "'\\":
            out.append("\\" + ch)
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= BYTE_MAX:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{{{code:x}}}")
    return "'" + "".join(out) + "'"
