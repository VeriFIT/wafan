"""t:urlDecodeUni — str.replace_all / str.replace_re_all chain.

urlDecodeUni is a strict superset of urlDecode. In addition to standard
application/x-www-form-urlencoded decoding it handles IIS's '%uXXXX' form.
Like everything in wafan (see :mod:`wafan.charset`) it works on bytes, and
mirrors ModSecurity's src/actions/transformations/url_decode_uni.cc:

  1. '+' → space (0x20)                                  — same as urlDecode
  2. '%XX'    → byte 0xXX (case-insensitive)             — same as urlDecode
  3. '%uXXXX' → the low byte 0xXX; the high byte is dropped
  4. '%uFFXX' with XX in 01–5E → byte XX + 0x20 (full-width ASCII
     U+FF01–U+FF5E becomes ASCII '!'–'~')

ModSecurity can instead map '%uXXXX' through a ``SecUnicodeMapFile`` table.
That is not modelled: wafan assumes no map is configured.

For (3) and (4) there is one str.replace_re_all pass per output byte. The
'%u' regex covers both 'u'/'U' and every case of the hex digits; for output
bytes 01–5E the generic pass excludes the 'FF' high byte, which the
full-width pass for that byte handles instead. That is about 350 passes in
place of one per BMP code point.

Pass ordering
  Pass 1   : '+' → space
  Passes 2–N: '%XX' ≠ '%25' — standard percent decoding
  Pass N+1  : '%25' → '%'   — last among '%XX', prevents '%25XX' double-decode
  Passes N+2–M: '%uXXXX' and full-width '%uFFXX' whose output is not '%'
  Last      : one pass for both '%u' forms that output '%' ('%u..25' and
              '%uFF05'). As two passes, the '%' the first emits could
              complete a match for the second.

  Running '%uXXXX' after '%XX' ensures '%u002541' → '%41', not 'A': once
  '%u0025' decodes to '%' the '%41' suffix is never re-decoded because the
  '%XX' passes have already completed. The '%'-producing '%u' passes run
  last for the same reason within the '%u' group.

  Known limitation: '%25u0025' → '%u0025' → '%'. ModSecurity's single-pass
  would give '%u0025' (after decoding '%25' to '%', the characters 'u0025'
  are emitted as-is without re-scanning). This edge case is structurally
  identical to the '&amp;lt;' → '<;' limitation in htmlEntityDecode and is
  accepted as an unavoidable consequence of the multi-pass model.

``url_decode_uni_fun_decl`` accepts an optional ``relevant`` set of byte
values (see :mod:`wafan.regex_alphabet` and :mod:`wafan.transforms.url_decode`):
when given, a byte in it keeps its own passes, and every '%XX' or '%u' form
whose output is outside it is either left undecoded (if '%' is irrelevant)
or decoded by one shared pass per group to a single irrelevant stand-in
byte; both give the same match outcome. The shared pass takes the place of
the passes it replaces, so the pass-ordering rules above still apply.
"""

from __future__ import annotations

from .url_decode import (
    _nibble_re,
    _smt_char_literal,
    _url_decode_body,
    hex_pairs_re,
    irrelevant_byte,
    stand_in_byte,
)


_U_RE = '(re.union (str.to_re "u") (str.to_re "U"))'
_HEX_RE = '(re.union (re.range "0" "9") (re.range "a" "f") (re.range "A" "F"))'
_HEX_NOT_F_RE = '(re.union (re.range "0" "9") (re.range "a" "e") (re.range "A" "E"))'
_F_RE = '(re.union (str.to_re "f") (str.to_re "F"))'
# Any two hex digits except 'FF' (in any case).
_HIGH_NOT_FF_RE = f'(re.union (re.++ {_HEX_NOT_F_RE} {_HEX_RE}) (re.++ {_F_RE} {_HEX_NOT_F_RE}))'
_HIGH_ANY_RE = f'(re.++ {_HEX_RE} {_HEX_RE})'
_HIGH_FF_RE = f'(re.++ {_F_RE} {_F_RE})'

# '%uFFXX' with XX in this range is full-width ASCII and decodes to XX + 0x20.
_FULLWIDTH_LOW_FIRST = 0x01
_FULLWIDTH_LOW_LAST = 0x5E
_FULLWIDTH_SHIFT = 0x20

_PERCENT = 0x25


def _is_fullwidth_low(low: int) -> bool:
    return _FULLWIDTH_LOW_FIRST <= low <= _FULLWIDTH_LOW_LAST


def _percent_u_re(high_re: str, low: int) -> str:
    """SMT-LIB2 regex for '%u' + a high byte matching *high_re* + low byte *low*."""
    return (f'(re.++ (str.to_re "%") {_U_RE} {high_re} '
            f'{_nibble_re(low >> 4)} {_nibble_re(low & 0xF)})')


def _generic_pass(body: str, low: int) -> str:
    """'%uHHLL' → byte LL, for every high byte that is not full-width."""
    high_re = _HIGH_NOT_FF_RE if _is_fullwidth_low(low) else _HIGH_ANY_RE
    return (f'(str.replace_re_all {body} {_percent_u_re(high_re, low)}'
            f' "{_smt_char_literal(low)}")')


def _fullwidth_pass(body: str, low: int) -> str:
    """'%uFFLL' → byte LL + 0x20 (full-width ASCII)."""
    return (f'(str.replace_re_all {body} {_percent_u_re(_HIGH_FF_RE, low)}'
            f' "{_smt_char_literal(low + _FULLWIDTH_SHIFT)}")')


def url_decode_uni_fun_decl(relevant: "set[int] | None" = None) -> str:
    """Return the (define-fun t_urlDecodeUni ...) SMT-LIB2 declaration.

    See the module docstring for the meaning of *relevant*.
    """
    if irrelevant_byte(relevant) is None:
        relevant = None
    stand_in = stand_in_byte(relevant)

    def own_pass(byte: int) -> bool:
        return relevant is None or byte in relevant

    # --- Group 1: standard urlDecode passes (shared with url_decode.py) ---
    body = _url_decode_body("s", relevant)

    # --- Group 2: IIS '%uXXXX' → one byte ---
    # Runs after '%XX' so that '%u002541' → '%41' (not 'A'). Passes whose
    # output is '%' come last (see the module docstring).
    for low in range(256):
        if low != _PERCENT and own_pass(low):
            body = _generic_pass(body, low)
    for low in range(_FULLWIDTH_LOW_FIRST, _FULLWIDTH_LOW_LAST + 1):
        out = low + _FULLWIDTH_SHIFT
        if out != _PERCENT and own_pass(out):
            body = _fullwidth_pass(body, low)

    if stand_in is not None:
        # Every '%u' form whose output is irrelevant, in one pass to the
        # stand-in byte (see url_decode.py). '%' is relevant here, so it is
        # not the stand-in, which therefore cannot complete a later match.
        irrelevant = [b for b in range(256) if b not in relevant]
        generic_fw = [b for b in irrelevant if _is_fullwidth_low(b)]
        generic_any = [b for b in irrelevant if not _is_fullwidth_low(b)]
        fullwidth = [b - _FULLWIDTH_SHIFT for b in irrelevant
                     if _is_fullwidth_low(b - _FULLWIDTH_SHIFT)]
        forms = [
            f'(re.++ (str.to_re "%") {_U_RE} {high} {hex_pairs_re(lows)})'
            for high, lows in ((_HIGH_NOT_FF_RE, generic_fw),
                               (_HIGH_ANY_RE, generic_any),
                               (_HIGH_FF_RE, fullwidth))
            if lows
        ]
        either = forms[0] if len(forms) == 1 else f"(re.union {' '.join(forms)})"
        body = (f'(str.replace_re_all {body} {either}'
                f' "{_smt_char_literal(stand_in)}")')

    if own_pass(_PERCENT):
        # One pass for both '%u..25' and '%uFF05': as two passes, the '%' the
        # first one emits could complete a match for the second, decoding
        # '%u0025uFF05' to '%' instead of '%uFF05'.
        high_re = _HIGH_NOT_FF_RE if _is_fullwidth_low(_PERCENT) else _HIGH_ANY_RE
        either = (f'(re.union {_percent_u_re(high_re, _PERCENT)} '
                  f'{_percent_u_re(_HIGH_FF_RE, _PERCENT - _FULLWIDTH_SHIFT)})')
        body = (f'(str.replace_re_all {body} {either}'
                f' "{_smt_char_literal(_PERCENT)}")')

    return f"(define-fun t_urlDecodeUni ((s String)) String {body})"
