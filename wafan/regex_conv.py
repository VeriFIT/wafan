"""Convert ModSecurity (PCRE) regex patterns to ECMA2020.

ModSecurity rules use a PCRE dialect; the SMT-LIB2 ``re.from_ecma2020``
function expects ECMA2020 syntax.  This module performs a best-effort,
source-level translation of the constructs that commonly appear in OWASP CRS
and similar rule sets.

ModSecurity compiles patterns without PCRE's UTF mode, so a pattern works on
bytes; wafan keeps that model (see :mod:`wafan.charset`). Before the syntax
conversions below, the pattern is put into byte form:

  a. ``\\Q…\\E`` literal-escape blocks → each character individually escaped,
     POSIX bracket expressions ``[[:class:]]`` → ECMA2020 ranges, and inline
     comments ``(?#…)`` removed.
  b. Every byte 0x80-0xFF, written raw or as an identity escape, becomes the
     ECMA escape ``\\xHH``. A raw ``é`` (``\\xC3\\xA9``) therefore stays two
     bytes, exactly as in PCRE byte mode, also inside a class and before a
     quantifier. ``\\x{H…}`` and short ``\\xH`` become ``\\xHH``; above
     0xFF raises ``UnsupportedPatternError``, as PCRE does without UTF mode.
  c. ``\\s``, ``\\h``, ``\\v`` and their negations → explicit byte classes,
     ``\\R`` → a newline-sequence group, ``\\cX`` → ``\\xHH``. ECMA reads all
     of these differently (its ``\\s`` also matches ``\\xA0``, its ``\\v`` is VT
     only, and it has no ``\\h`` or ``\\R``).
  d. An escaped backslash ``\\\\`` becomes ``\\x5C`` (z3-noodler v1.6.1
     misreads ``\\\\u``).
  e. A ``]`` right after ``[`` or ``[^`` (literal in PCRE, an empty class in
     ECMA) is escaped.

Conversions applied (in order):
  1. Inline flag groups ``(?flags)`` → expanded in-place:
       ``i`` (case-insensitive) — each ASCII letter, written plainly or as
           a ``\\xHH`` escape, is replaced by a two-element character class,
           e.g. ``a`` → ``[aA]``, ``[a-z]`` → ``[a-zA-Z]``.
       ``m`` / ``s`` — no syntactic change needed (ECMA2020 supports these as
           flags, but since ``re.from_ecma2020_flags`` is not available we
           leave them implicit; the solver sees the pattern without the flag,
           which may affect ``^``/``$`` and ``.`` semantics).
       ``x`` (verbose) — raises ``UnsupportedPatternError``.
  2. Named capture groups ``(?P<name>…)`` → ``(?<name>…)``.
  3. Atomic groups ``(?>…)`` → ``(?:…)`` (semantics approximated; warning).
  4. Possessive quantifiers ``*+``, ``++``, ``?+``, ``{n}+`` → greedy
     equivalents (semantics approximated; warning).
  5. ``\\A`` → ``^``, ``\\Z`` / ``\\z`` → ``$``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# POSIX character-class table
# ---------------------------------------------------------------------------

_POSIX: dict[str, str] = {
    "alpha":  "a-zA-Z",
    "digit":  "0-9",
    "alnum":  "a-zA-Z0-9",
    "lower":  "a-z",
    "upper":  "A-Z",
    "space":  r"\x09-\x0D\x20",   # \v would be read as PCRE's vertical space
    "blank":  r" \t",
    "punct":  r"""!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~""",
    "print":  r"\x20-\x7e",
    "graph":  r"\x21-\x7e",
    "cntrl":  r"\x00-\x1f\x7f",
    "xdigit": "0-9a-fA-F",
    "word":   r"a-zA-Z0-9_",
    "ascii":  r"\x00-\x7f",
}

_SUPPORTED_FLAGS = frozenset("ims")


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------

@dataclass
class ConversionResult:
    """Result of converting a PCRE pattern to ECMA2020."""
    pattern: str
    warnings: list[str] = field(default_factory=list)


class UnsupportedPatternError(Exception):
    """Raised for PCRE constructs that cannot be safely converted."""


# ---------------------------------------------------------------------------
# Case-insensitive expansion
# ---------------------------------------------------------------------------

def _escape_span(s: str, i: int) -> int:
    """Return the number of characters consumed by the escape sequence at *s[i]*.

    *i* must point to the leading backslash. The pattern is in byte form (see
    :func:`_to_byte_form`), so ``\\x`` is always followed by two hex digits;
    every other escape is a backslash and one character.
    """
    if i + 1 >= len(s):
        return 1
    return 4 if s[i + 1] == "x" else 2


def _escape_codepoint(text: str) -> "int | None":
    """Byte denoted by the byte-form escape *text*, or None for a class
    escape or assertion (``\\d``, ``\\b``, ...), which denotes no single byte."""
    if text.startswith("\\x") and len(text) == 4:
        return int(text[2:], 16)
    if len(text) == 2 and not text[1].isalnum():
        return ord(text[1])
    return None


def _is_ascii_letter(code: int) -> bool:
    return 0x41 <= code <= 0x5A or 0x61 <= code <= 0x7A


def _class_items(inner: str) -> list[tuple[str, "int | None"]]:
    """Split a byte-form class body into ``(text, codepoint)`` items."""
    items = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\":
            span = _escape_span(inner, i)
            text = inner[i:i + span]
            items.append((text, _escape_codepoint(text)))
            i += span
        else:
            items.append((inner[i], ord(inner[i])))
            i += 1
    return items


def _ci_expand_class(inner: str) -> str:
    """Add the opposite case of every ASCII letter a class body matches.

    *inner* is the text between ``[``/``[^`` and the closing ``]``. Range
    endpoints may be literals or escapes (``a-\\x7A``), and escapes that
    denote a letter (``\\x41``) count as that letter.

    Examples::

        "a-z"     → "a-zA-Z"
        "abc"     → "abcA-C"
        "0-9"     → "0-9"          (digits unchanged)
        "\\x41"    → "\\x41a"
    """
    items = _class_items(inner)
    covered: set[int] = set()
    i = 0
    while i < len(items):
        _, lo = items[i]
        if (lo is not None and i + 2 < len(items)
                and items[i + 1][0] == "-" and items[i + 2][1] is not None):
            hi = items[i + 2][1]
            covered.update(c for c in range(lo, hi + 1) if _is_ascii_letter(c))
            i += 3
            continue
        if lo is not None and _is_ascii_letter(lo):
            covered.add(lo)
        i += 1

    needed = sorted({c ^ 0x20 for c in covered} - covered)
    additions: list[str] = []
    k = 0
    while k < len(needed):
        j = k
        while j + 1 < len(needed) and needed[j + 1] == needed[j] + 1:
            j += 1
        a, b = chr(needed[k]), chr(needed[j])
        additions.append(a if j == k else f"{a}{b}" if j == k + 1 else f"{a}-{b}")
        k = j + 1
    return inner + "".join(additions)


def _make_case_insensitive(pattern: str) -> str:
    """Rewrite byte-form *pattern* so that every ASCII letter matches both cases.

    * Outside a character class: ``a`` → ``[aA]``, ``\\x41`` → ``[\\x41a]``
    * Inside a character class:  ``[abc]`` → ``[abcA-C]``,
                                  ``[a-z]`` → ``[a-zA-Z]``

    Other escapes (``\\d``, ``\\b``, ...) are passed through verbatim.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)

    while i < n:
        c = pattern[i]

        # ── Escape sequence ────────────────────────────────────────────────
        if c == '\\':
            span = _escape_span(pattern, i)
            text = pattern[i:i + span]
            code = _escape_codepoint(text)
            if code is not None and _is_ascii_letter(code):
                out.append(f"[{text}{chr(code ^ 0x20)}]")
            else:
                out.append(text)
            i += span
            continue

        # ── Character class ────────────────────────────────────────────────
        if c == '[':
            j = i + 1
            class_prefix = '['          # '[' or '[^'
            if j < n and pattern[j] == '^':
                class_prefix = '[^'
                j += 1
            # Advance to the closing ']'. A leading ']' is already escaped
            # by _to_byte_form.
            while j < n:
                if pattern[j] == '\\':
                    j += _escape_span(pattern, j)
                    continue
                if pattern[j] == ']':
                    j += 1
                    break
                j += 1

            inner = pattern[i + len(class_prefix):j - 1]
            out.append(class_prefix + _ci_expand_class(inner) + ']')
            i = j
            continue

        # ── Plain letter outside a class ───────────────────────────────────
        if c.isascii() and c.isalpha():
            out.append(f'[{c}{c.swapcase()}]')
            i += 1
            continue

        out.append(c)
        i += 1

    return ''.join(out)


# ---------------------------------------------------------------------------
# Byte form
# ---------------------------------------------------------------------------

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# PCRE's whitespace escapes without UTF/UCP, as byte sets written as class
# items: (items for the escape, items for its complement over 0x00-0xFF).
#   \s  tab, LF, VT, FF, CR, space          (ECMA's \s also matches 0xA0)
#   \h  tab, space, NBSP 0xA0               (no ECMA equivalent)
#   \v  LF, VT, FF, CR, NEL 0x85            (ECMA's \v is VT only)
_SPACE_ITEMS = r"\x09-\x0D\x20"
_NOT_SPACE_ITEMS = r"\x00-\x08\x0E-\x1F\x21-\xFF"
_HSPACE_ITEMS = r"\x09\x20\xA0"
_NOT_HSPACE_ITEMS = r"\x00-\x08\x0A-\x1F\x21-\x9F\xA1-\xFF"
_VSPACE_ITEMS = r"\x0A-\x0D\x85"
_NOT_VSPACE_ITEMS = r"\x00-\x09\x0E-\x84\x86-\xFF"

_CLASS_ESCAPES: dict[str, tuple[str, bool]] = {
    # letter: (positive items, negated?)
    "s": (_SPACE_ITEMS, False),
    "S": (_SPACE_ITEMS, True),
    "h": (_HSPACE_ITEMS, False),
    "H": (_HSPACE_ITEMS, True),
    "v": (_VSPACE_ITEMS, False),
    "V": (_VSPACE_ITEMS, True),
}
_COMPLEMENT_ITEMS = {
    _SPACE_ITEMS: _NOT_SPACE_ITEMS,
    _HSPACE_ITEMS: _NOT_HSPACE_ITEMS,
    _VSPACE_ITEMS: _NOT_VSPACE_ITEMS,
}

# PCRE's \R (any newline sequence) in byte mode.
_NEWLINE_SEQUENCE = r"(?:\x0D\x0A|[\x0A-\x0D\x85])"


def _byte_escape(code: int) -> str:
    return f"\\x{code:02X}"


def _to_byte_form(pattern: str) -> str:
    """Rewrite *pattern* so every character it denotes is a byte.

    See steps b-d in the module docstring. The result is pure ASCII, which
    :func:`wafan.charset.smt_regex_literal` requires.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False

    while i < n:
        c = pattern[i]

        if c == "\\" and i + 1 < n:
            nc = pattern[i + 1]
            if nc == "x":
                if i + 2 < n and pattern[i + 2] == "{":
                    end = pattern.find("}", i + 3)
                    digits = pattern[i + 3:end] if end != -1 else ""
                    if not digits or not set(digits) <= _HEX_DIGITS:
                        raise UnsupportedPatternError(
                            f"malformed hex escape in pattern {pattern!r}"
                        )
                    code = int(digits, 16)
                    if code > 0xFF:
                        raise UnsupportedPatternError(
                            f"\\x{{{digits}}} is above 0xFF; ModSecurity runs PCRE "
                            "without UTF mode, where such escapes are rejected"
                        )
                    out.append(_byte_escape(code))
                    i = end + 1
                    continue
                # PCRE's \x takes up to two hex digits (\x7 is 0x07, a bare
                # \x is NUL); ECMA needs exactly two.
                j = i + 2
                while j < n and j < i + 4 and pattern[j] in _HEX_DIGITS:
                    j += 1
                digits = pattern[i + 2:j]
                out.append(_byte_escape(int(digits, 16) if digits else 0))
                i = j
                continue
            if nc == "c" and i + 2 < n:
                # \cX is the control character X ^ 0x40, X uppercased.
                ctl = pattern[i + 2]
                if ord(ctl) > 0x7F:
                    raise UnsupportedPatternError(
                        f"\\c{ctl} in pattern {pattern!r} is not a valid control escape"
                    )
                out.append(_byte_escape(ord(ctl.upper()) ^ 0x40))
                i += 3
                continue
            if nc == "R":
                if in_class:
                    raise UnsupportedPatternError(
                        f"\\R inside a character class in pattern {pattern!r}"
                    )
                out.append(_NEWLINE_SEQUENCE)
                i += 2
                continue
            if nc in _CLASS_ESCAPES:
                items, negated = _CLASS_ESCAPES[nc]
                if not in_class:
                    out.append(f"[^{items}]" if negated else f"[{items}]")
                    i += 2
                    continue
                # Inside a class the expansion is a list of ranges, so a '-'
                # next to it must stay a literal hyphen: in PCRE a class
                # escape cannot be a range endpoint. Escaping a '-' that is
                # already literal (e.g. right after '[') is harmless.
                if out and out[-1] == "-":
                    out[-1] = "\\-"
                out.append(_COMPLEMENT_ITEMS[items] if negated else items)
                i += 2
                if i < n and pattern[i] == "-" and i + 1 < n and pattern[i + 1] != "]":
                    out.append("\\-")
                    i += 1
                continue
            if nc == "\\":
                # An escaped backslash. Written as \x5C because z3-noodler
                # v1.6.1 misparses \\ followed by 'u' (CRS 941330 matches the
                # text \u006C); \x5C means the same in every version.
                out.append(_byte_escape(0x5C))
                i += 2
                continue
            if ord(nc) > 0x7F:
                # An identity escape of a byte is that byte.
                out.append(_byte_escape(ord(nc)))
                i += 2
                continue
            out.append(c + nc)
            i += 2
            continue

        if ord(c) > 0x7F:
            if ord(c) > 0xFF:
                raise UnsupportedPatternError(
                    f"pattern {pattern!r} contains {c!r}, which is not a byte"
                )
            out.append(_byte_escape(ord(c)))
            i += 1
            continue

        if not in_class and c == "[":
            in_class = True
            out.append(c)
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < n and pattern[i] == "]":
                out.append("\\]")
                i += 1
            continue

        if in_class and c == "]":
            in_class = False

        out.append(c)
        i += 1

    return "".join(out)


# ---------------------------------------------------------------------------
# Remaining conversion helpers
# ---------------------------------------------------------------------------

def _extract_inline_flags(pattern: str, warnings: list[str]) -> tuple[str, str]:
    """Remove standalone ``(?flags)`` groups and return ``(new_pattern, flags)``."""
    flags: set[str] = set()

    def _replace(m: re.Match) -> str:  # type: ignore[type-arg]
        flag_chars = m.group(1)
        if flag_chars.startswith("-"):
            warnings.append(
                f"flag removal '(?{flag_chars})' has no ECMA2020 equivalent — left as-is"
            )
            return m.group(0)
        unsupported = [ch for ch in flag_chars if ch not in _SUPPORTED_FLAGS]
        if unsupported:
            raise UnsupportedPatternError(
                f"PCRE inline flag(s) {''.join(unsupported)!r} have no ECMA2020 equivalent"
            )
        flags.update(flag_chars)
        return ""

    converted = re.sub(r"\(\?([a-zA-Z]+)\)", _replace, pattern)

    if re.search(r"\(\?[a-zA-Z]+:", converted):
        warnings.append(
            "scoped inline flags '(?flags:…)' are not supported in ECMA2020 — "
            "pattern left as-is; results may be incorrect"
        )

    return converted, "".join(sorted(flags))


def _convert_posix_classes(pattern: str, warnings: list[str]) -> str:
    def _replace_posix(m: re.Match) -> str:  # type: ignore[type-arg]
        name = m.group(1)
        replacement = _POSIX.get(name)
        if replacement is None:
            warnings.append(f"unknown POSIX class '[:{name}:]' — left as-is")
            return m.group(0)
        return replacement

    return re.sub(r"\[:([a-z]+):\]", _replace_posix, pattern)


def _convert_quoted_blocks(pattern: str) -> str:
    def _escape_literal(m: re.Match) -> str:  # type: ignore[type-arg]
        return re.escape(m.group(1))

    return re.sub(r"\\Q(.*?)\\E", _escape_literal, pattern, flags=re.DOTALL)


def _convert_atomic_groups(pattern: str, warnings: list[str]) -> str:
    if re.search(r"\(\?>", pattern):
        warnings.append(
            "atomic group '(?>…)' has no ECMA2020 equivalent — "
            "converted to '(?:…)'; possessive semantics are lost"
        )
        pattern = re.sub(r"\(\?>", "(?:", pattern)
    return pattern


_BOUNDED_REPEAT_RE = re.compile(r"\{\d+(?:,\d*)?\}")


def _convert_possessive_quantifiers(pattern: str, warnings: list[str]) -> str:
    """Turn possessive quantifiers (``*+``, ``++``, ``?+``, ``{n,m}+``) greedy.

    The scan skips escapes and character classes, so an escaped quantifier
    character is a literal: in ``\\?+`` the ``+`` is a real quantifier.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    after_quantifier = False
    changed = False

    while i < n:
        c = pattern[i]
        if c == "\\":
            span = _escape_span(pattern, i)
            out.append(pattern[i:i + span])
            i += span
            after_quantifier = False
            continue
        if in_class:
            in_class = c != "]"
            out.append(c)
            i += 1
            continue
        if c == "[":
            in_class = True
            out.append(c)
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            after_quantifier = False
            continue
        if c == "+" and after_quantifier:
            changed = True
            after_quantifier = False
            i += 1
            continue
        if c == "{":
            m = _BOUNDED_REPEAT_RE.match(pattern, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                after_quantifier = True
                continue
        if c in "*+":
            after_quantifier = True
        elif c == "?":
            # '(?' opens a group; '*?' is lazy and cannot be made possessive.
            after_quantifier = not (out and (out[-1] == "(" or after_quantifier))
        else:
            after_quantifier = False
        out.append(c)
        i += 1

    if changed:
        warnings.append(
            "possessive quantifier (e.g. '*+') has no ECMA2020 equivalent — "
            "converted to greedy; backtracking semantics may differ"
        )
    return "".join(out)


def _strip_comments(pattern: str) -> str:
    """Remove ``(?#…)`` comments.

    The scan skips escapes and character classes (where ``(?#`` is literal),
    and must run before :func:`_to_byte_form`, whose class tracking would
    otherwise see a ``[`` inside a comment.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False

    while i < n:
        c = pattern[i]
        if c == "\\":
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = c != "]"
            out.append(c)
            i += 1
            continue
        if c == "[":
            out.append(c)
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < n and pattern[i] == "]":   # a leading ']' is literal
                out.append("]")
                i += 1
            in_class = True
            continue
        if pattern.startswith("(?#", i):
            end = pattern.find(")", i + 3)
            i = n if end == -1 else end + 1
            continue
        out.append(c)
        i += 1

    return "".join(out)


def _convert_anchors(pattern: str) -> str:
    pattern = re.sub(r"\\A", "^", pattern)
    pattern = re.sub(r"\\[Zz]", "$", pattern)
    return pattern


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def pcre_to_ecma2020(pattern: str) -> ConversionResult:
    """Convert a ModSecurity (PCRE) regex *pattern* to an ECMA2020 pattern.

    Returns a :class:`ConversionResult` with:

    * ``pattern``  – converted pattern string for ``re.from_ecma2020``.
    * ``warnings`` – list of human-readable conversion notes.

    Raises :class:`UnsupportedPatternError` for PCRE constructs that cannot
    be safely approximated (e.g. ``(?x)`` verbose mode).
    """
    warnings: list[str] = []

    # a. Literal blocks, POSIX classes and comments first, so the byte pass
    #    below sees plain characters, no nested brackets and no comment text.
    pattern = _convert_quoted_blocks(pattern)
    pattern = _convert_posix_classes(pattern, warnings)
    pattern = _strip_comments(pattern)

    # b-e. Byte form: high bytes and \x{..} as \xHH, PCRE's \s, a leading ].
    pattern = _to_byte_form(pattern)

    # 1. Extract inline flags; expand (?i) in-place.
    pattern, flags = _extract_inline_flags(pattern, warnings)

    if 'i' in flags:
        pattern = _make_case_insensitive(pattern)

    if set(flags) - {'i'}:
        remaining = "".join(sorted(set(flags) - {'i'}))
        warnings.append(
            f"flag(s) '{remaining}' extracted but re.from_ecma2020_flags is unavailable — "
            "flag effect is not encoded; results may differ for multiline/dotAll patterns"
        )

    # 2. Named capture groups (?P<name>…) → (?<name>…)
    pattern = re.sub(r"\(\?P<([^>]+)>", r"(?<\1>", pattern)

    # 3. Atomic groups
    pattern = _convert_atomic_groups(pattern, warnings)

    # 4. Possessive quantifiers
    pattern = _convert_possessive_quantifiers(pattern, warnings)

    # 5. PCRE-only anchors
    pattern = _convert_anchors(pattern)

    return ConversionResult(pattern=pattern, warnings=warnings)
