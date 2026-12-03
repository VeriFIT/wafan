"""t:urlDecode — modelled as str.replace_all / str.replace_re_all passes.

ModSecurity's urlDecode decodes application/x-www-form-urlencoded input
in a single left-to-right scan:
  1. '+' → space (ASCII 0x20)
  2. '%XX' (case-insensitive hex) → the corresponding byte value (0x00–0xFF)
  3. Invalid or incomplete '%' sequences pass through unchanged

The transform is modelled as 257 passes:
  Pass 1:   str.replace_all '+' → space (first so '%2B' → '+' is not
            re-decoded to space)
  Pass 2..N-1: str.replace_re_all with regex covering all case variants
            of '%XX', one pass per byte value (except 0x25)
  Pass N:   str.replace_re_all for '%25' → '%' (last to prevent the
            multi-pass chain from double-decoding '%25XX' → '%XX' → char,
            which would diverge from ModSecurity's single-pass scan)

Using str.replace_re_all instead of enumerating each case variant with
str.replace_all reduces the pass count from ~485 to 257: each nibble that is
a hex letter (a-f / A-F) is covered by a (re.union …) term, so one regex
per byte value handles all upper/lower-case combinations.

Pass-ordering correctness argument
  - Pass 1 must precede passes 2-N so that a literal '+' in the input becomes
    a space, while '%2B' (percent-encoded '+') later becomes '+' (not space).
  - No replacement in passes 2..N-1 can produce a '%' character because 0x25
    is excluded from those passes. Therefore no pass-2 result can interact
    with adjacent characters to synthesise a new '%XX' pattern that a later
    pass would then decode—each '%XX' in the original input is decoded at
    most once.
  - Placing '%25' last ensures: if the input contains '%25XX', passes 2..N-1
    leave '%25XX' intact (there is no matching '%XX' pattern at that position
    for XX ≠ 25), then pass N decodes '%25' → '%', yielding '%XX' that the
    earlier passes have already consumed. ModSecurity's single-pass result is
    identical ('%XX' passes through as literal suffix after '%25').

Known limitation (shared with htmlEntityDecode): the multi-pass chain is not
an exact model of ModSecurity's single left-to-right scan. The pass ordering
above handles the known '%25XX' corner case correctly.

Both ``_url_decode_body`` and ``url_decode_fun_decl`` accept an optional
``relevant`` set of codepoints (see :mod:`wafan.regex_alphabet`): the bytes
the pattern the result feeds can consume. A string holding any other byte
cannot match, so every irrelevant byte has the same effect on the outcome.
When *relevant* is given, each relevant byte keeps its own pass, and the
irrelevant ``%XX`` sequences are handled so that the match outcome is the
same as with the full definition:

* If ``%`` is irrelevant, their passes are dropped. A leftover ``%41`` holds
  the irrelevant ``%`` and cannot match, just like the real output's
  irrelevant byte.
* If ``%`` is relevant, a leftover ``%41`` could match by itself
  (``@rx ^%41$``) where the real output ``A`` does not. They are therefore
  decoded by one shared pass to a single irrelevant stand-in byte (see
  :func:`irrelevant_byte`). This costs one pass, but is far cheaper for the
  solver than the full definition.

The ``+`` → space pass is dropped only if neither ``+`` nor space is
relevant. Pass relative order is preserved, with the shared pass in place of
the passes it replaces, so the correctness argument above still holds.
``relevant=None`` (the default) keeps the full 0-255 range.
"""

from __future__ import annotations


def _smt_char_literal(byte: int) -> str:
    return f"\\u{{{byte:02x}}}"


def _nibble_re(nibble: int) -> str:
    """Return an SMT-LIB2 regex term matching both case variants of a hex nibble.

    For decimal digits (0–9) there is only one variant; for letters (a–f /
    A–F) both lower- and upper-case forms are covered by a re.union term.
    """
    if nibble < 10:
        return f'(str.to_re "{nibble}")'
    lo = chr(ord("a") + nibble - 10)
    hi = lo.upper()
    return f'(re.union (str.to_re "{lo}") (str.to_re "{hi}"))'


def _percent_re(byte: int) -> str:
    """Return an SMT-LIB2 regex matching all case variants of '%XX' for *byte*."""
    hi, lo = byte >> 4, byte & 0x0F
    return f'(re.++ (str.to_re "%") {_nibble_re(hi)} {_nibble_re(lo)})'


def irrelevant_byte(relevant: "set[int] | None") -> "int | None":
    """The byte that stands in for every byte outside *relevant*.

    None when nothing is irrelevant (or *relevant* is None), i.e. when the
    full definition must be used.
    """
    if relevant is None:
        return None
    return next((b for b in range(256) if b not in relevant), None)


def stand_in_byte(relevant: "set[int] | None") -> "int | None":
    """The stand-in for irrelevant decoded bytes, or None if they can simply
    be left undecoded (``%`` is irrelevant) or nothing is restricted."""
    if relevant is None or 0x25 not in relevant:
        return None
    return irrelevant_byte(relevant)


def hex_pair_re(byte: int) -> str:
    """SMT-LIB2 regex matching both cases of the two hex digits of *byte*."""
    return f"(re.++ {_nibble_re(byte >> 4)} {_nibble_re(byte & 0x0F)})"


def hex_pairs_re(byte_values: "list[int]") -> str:
    """SMT-LIB2 regex matching the hex digits of any of *byte_values*."""
    pairs = [hex_pair_re(b) for b in byte_values]
    return pairs[0] if len(pairs) == 1 else f"(re.union {' '.join(pairs)})"


def _url_decode_body(inner: str, relevant: "set[int] | None" = None) -> str:
    """Build the urlDecode pass chain applied to *inner*, returning an SMT expression.

    If *relevant* is given, a '%XX' whose byte is outside it is left alone or
    decoded by one shared pass to :func:`stand_in_byte` (see the module
    docstring).
    """
    if irrelevant_byte(relevant) is None:
        relevant = None
    stand_in = stand_in_byte(relevant)

    def own_pass(byte: int) -> bool:
        return relevant is None or byte in relevant

    body = inner
    if own_pass(0x20) or own_pass(0x2B):
        body = f'(str.replace_all {body} "+" "{_smt_char_literal(0x20)}")'
    for byte in range(256):
        if byte != 0x25 and own_pass(byte):
            body = (
                f'(str.replace_re_all {body} {_percent_re(byte)}'
                f' "{_smt_char_literal(byte)}")'
            )
    if stand_in is not None:
        # Runs before the '%25' pass, like the passes it replaces.
        others = [b for b in range(256) if b not in relevant]
        body = (
            f'(str.replace_re_all {body} (re.++ (str.to_re "%") {hex_pairs_re(others)})'
            f' "{_smt_char_literal(stand_in)}")'
        )
    if own_pass(0x25):
        body = (
            f'(str.replace_re_all {body} {_percent_re(0x25)}'
            f' "{_smt_char_literal(0x25)}")'
        )
    return body


def url_decode_fun_decl(relevant: "set[int] | None" = None) -> str:
    """Return the (define-fun t_urlDecode ...) SMT-LIB2 declaration.

    See ``_url_decode_body`` for the meaning of *relevant*.
    """
    return (
        f"(define-fun t_urlDecode ((s String)) String "
        f"{_url_decode_body('s', relevant)})"
    )
