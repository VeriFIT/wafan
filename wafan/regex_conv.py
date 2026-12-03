"""Convert ModSecurity (PCRE) regex patterns to ECMA2020.

ModSecurity rules use a PCRE dialect; the SMT-LIB2 ``re.from_ecma2020``
function expects ECMA2020 syntax.  This module performs a best-effort,
source-level translation of the constructs that commonly appear in OWASP CRS
and similar rule sets.

ModSecurity compiles patterns without PCRE's UTF mode, so a pattern works on
bytes; wafan keeps that model (see :mod:`wafan.charset`). Before the syntax
conversions below, the pattern is put into byte form:

  a. ``\\Q…\\E`` literal-escape blocks → each character individually escaped,
     and POSIX bracket expressions ``[[:class:]]`` → ECMA2020 ranges.
  b. Every byte 0x80-0xFF, written raw or as an identity escape, becomes the
     ECMA escape ``\\xHH``. A raw ``é`` (``\\xC3\\xA9``) therefore stays two
     bytes, exactly as in PCRE byte mode, also inside a class and before a
     quantifier. ``\\x{H…}`` and short ``\\xH`` become ``\\xHH``; above
     0xFF raises ``UnsupportedPatternError``, as PCRE does without UTF mode.
  c. ``\\s`` / ``\\S`` → explicit ASCII whitespace classes. ECMA's ``\\s``
     also matches ``\\xA0``, PCRE's does not.
  d. An escaped backslash ``\\\\`` becomes ``\\x5C`` (z3-noodler v1.6.1
     misreads ``\\\\u``).
  e. A ``]`` right after ``[`` or ``[^`` (literal in PCRE, an empty class in
     ECMA) is escaped.

Conversions applied (in order):
  1. Inline flag groups ``(?flags)`` → expanded in-place:
       ``i`` (case-insensitive) — each letter is replaced by a two-element
           character class, e.g. ``a`` → ``[aA]``, ``[a-z]`` → ``[a-zA-Z]``.
       ``m`` / ``s`` — no syntactic change needed (ECMA2020 supports these as
           flags, but since ``re.from_ecma2020_flags`` is not available we
           leave them implicit; the solver sees the pattern without the flag,
           which may affect ``^``/``$`` and ``.`` semantics).
       ``x`` (verbose) — raises ``UnsupportedPatternError``.
  2. Named capture groups ``(?P<name>…)`` → ``(?<name>…)``.
  3. Atomic groups ``(?>…)`` → ``(?:…)`` (semantics approximated; warning).
  4. Possessive quantifiers ``*+``, ``++``, ``?+``, ``{n}+`` → greedy
     equivalents (semantics approximated; warning).
  5. Inline comments ``(?#…)`` → removed.
  6. ``\\A`` → ``^``, ``\\Z`` / ``\\z`` → ``$``.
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
    "space":  r" \t\r\n\f\v",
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

    *i* must point to the leading backslash.  Handles ``\\xHH``, ``\\uHHHH``,
    ``\\u{…}``, ``\\UHHHHHHHH``; falls back to 2 for all other sequences.
    """
    if i + 1 >= len(s):
        return 1
    nc = s[i + 1]
    if nc in 'xX':
        return 4           # \xHH
    if nc == 'u':
        if i + 2 < len(s) and s[i + 2] == '{':
            j = i + 3
            while j < len(s) and s[j] != '}':
                j += 1
            return j - i + 1   # \u{…}
        return 6               # \uHHHH
    if nc == 'U':
        return 10              # \UHHHHHHHH
    return 2                   # \c — single escaped char


def _ci_expand_class(inner: str) -> str:
    """Add the opposite-case version of every letter/range inside a character
    class body (the text between ``[``/``[^`` and the closing ``]``).

    Examples::

        "a-z"  → "a-zA-Z"
        "abc"  → "abcABC"
        "0-9"  → "0-9"          (digits unchanged)
        "a-f"  → "a-fA-F"
        "\\\\x5c/"  → "\\\\x5c/"     (hex escape — not a letter, unchanged)
    """
    additions: list[str] = []
    i = 0
    n = len(inner)

    while i < n:
        c = inner[i]

        if c == '\\':
            # Skip the full escape sequence — never expand escape-encoded chars.
            i += _escape_span(inner, i)
            continue

        # Range x-y
        if (i + 2 < n
                and inner[i + 1] == '-'
                and inner[i + 2] not in (']', '')):
            d = inner[i + 2]
            if (c.isascii() and c.isalpha()
                    and d.isascii() and d.isalpha()
                    and c.islower() == d.islower()):
                c2, d2 = c.swapcase(), d.swapcase()
                swapped = f'{c2}-{d2}'
                if swapped not in inner and swapped not in ''.join(additions):
                    additions.append(swapped)
            i += 3
            continue

        if c.isascii() and c.isalpha():
            other = c.swapcase()
            if other not in inner and other not in ''.join(additions):
                additions.append(other)

        i += 1

    return inner + ''.join(additions)


def _make_case_insensitive(pattern: str) -> str:
    """Rewrite *pattern* so that every letter matches both cases.

    Operates character-by-character with a simple state machine that tracks
    whether the current position is inside a character class.  Escape
    sequences are passed through verbatim.

    * Outside a character class: ``a`` → ``[aA]``
    * Inside a character class:  ``[abc]`` → ``[abcABC]``,
                                  ``[a-z]`` → ``[a-zA-Z]``
    """
    out: list[str] = []
    i = 0
    n = len(pattern)

    while i < n:
        c = pattern[i]

        # ── Escape sequence ────────────────────────────────────────────────
        if c == '\\':
            span = _escape_span(pattern, i)
            out.append(pattern[i:i + span])
            i += span
            continue

        # ── Character class ────────────────────────────────────────────────
        if c == '[':
            # Collect the full character class span.
            j = i + 1
            class_prefix = '['          # '[' or '[^'

            if j < n and pattern[j] == '^':
                class_prefix = '[^'
                j += 1

            # A ']' immediately after '[' or '[^' is treated as a literal ']'.
            if j < n and pattern[j] == ']':
                j += 1

            # Advance to the closing ']'.
            while j < n:
                if pattern[j] == '\\':
                    j += 2
                    continue
                if pattern[j] == ']':
                    j += 1
                    break
                j += 1

            raw_class = pattern[i:j]
            # Extract inner content (between prefix and closing ']')
            inner = raw_class[len(class_prefix):-1]
            expanded_inner = _ci_expand_class(inner)
            out.append(class_prefix + expanded_inner + ']')
            i = j
            continue

        # ── Plain letter outside a class ───────────────────────────────────
        if c.isascii() and c.isalpha():
            other = c.swapcase()
            out.append(f'[{c}{other}]')
            i += 1
            continue

        out.append(c)
        i += 1

    return ''.join(out)


# ---------------------------------------------------------------------------
# Byte form
# ---------------------------------------------------------------------------

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# PCRE's \s without UCP: tab, LF, VT, FF, CR and space (bytes 09-0D, 20).
_SPACE_ITEMS = r"\x09-\x0D\x20"
# Its complement over the byte alphabet, for \S inside a class.
_NOT_SPACE_ITEMS = r"\x00-\x08\x0E-\x1F\x21-\xFF"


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
            if nc in "sS":
                if not in_class:
                    out.append(f"[{_SPACE_ITEMS}]" if nc == "s" else f"[^{_SPACE_ITEMS}]")
                    i += 2
                    continue
                # Inside a class the expansion is a list of ranges, so a '-'
                # next to it must stay a literal hyphen: in PCRE a class
                # escape cannot be a range endpoint.
                if out and out[-1] == "-" and len(out) >= 2 and out[-2] not in ("[", "^"):
                    out[-1] = "\\-"
                out.append(_SPACE_ITEMS if nc == "s" else _NOT_SPACE_ITEMS)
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


def _convert_possessive_quantifiers(pattern: str, warnings: list[str]) -> str:
    if re.search(r"(?<=[*+?}])\+", pattern):
        warnings.append(
            "possessive quantifier (e.g. '*+') has no ECMA2020 equivalent — "
            "converted to greedy; backtracking semantics may differ"
        )
        pattern = re.sub(r"([*+?}])\+", r"\1", pattern)
    return pattern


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

    # a. Literal blocks and POSIX classes first, so the byte pass below sees
    #    plain characters and no nested brackets.
    pattern = _convert_quoted_blocks(pattern)
    pattern = _convert_posix_classes(pattern, warnings)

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

    # 5. Inline comments (?#…)
    pattern = re.sub(r"\(\?#[^)]*\)", "", pattern)

    # 6. PCRE-only anchors
    pattern = _convert_anchors(pattern)

    return ConversionResult(pattern=pattern, warnings=warnings)
