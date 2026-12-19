"""Encoding the @validateUtf8Encoding operator as an SMT-LIB regular expression.

The operator matches when the input is NOT valid UTF-8.

What is considered valid is based on the detect_utf8_character function in ModSecurity (libmodsecurity v3):

https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/src/operators/validate_utf8_encoding.cc

What is accepted:

    1 byte    00-7F
    2 bytes   C2-DF 80-BF
    3 bytes   E0 A0-BF 80-BF
              E1-EC 80-BF 80-BF
              ED 80-9F 80-BF
              EE-EF 80-BF 80-BF
    4 bytes   F0 90-BF 80-BF 80-BF
              F1-F4 80-BF 80-BF 80-BF
"""

from __future__ import annotations

from .transforms.url_decode import _smt_char_literal

def valid_utf8_string_regex() -> str:
    """An SMT-LIB regex that matches the strings ModSecurity considers as valid UTF-8 encoded."""
    #UTF-8 continuation bytes start with 10 (binary): the range is from 10000000 (80) to 10111111 (BF)
    continuation_byte = f'(re.range "{_smt_char_literal(0x80)}" "{_smt_char_literal(0xBF)}")'

    #a valid character can have 1 to 4 bytes
    #if more than 1 byte is used, then the others are continuation bytes (starting with 10 binary)
    one_B_char = f'(re.range "{_smt_char_literal(0x00)}" "{_smt_char_literal(0x7F)}")'
    two_B_char = f'(re.++ (re.range "{_smt_char_literal(0xC2)}" "{_smt_char_literal(0xDF)}") {continuation_byte})'
    three_B_char = (
        "(re.union"
        f' (re.++ (str.to_re "{_smt_char_literal(0xE0)}") (re.range "{_smt_char_literal(0xA0)}" "{_smt_char_literal(0xBF)}") {continuation_byte})'
        f' (re.++ (re.range "{_smt_char_literal(0xE1)}" "{_smt_char_literal(0xEC)}") {continuation_byte} {continuation_byte})'
        f' (re.++ (str.to_re "{_smt_char_literal(0xED)}") (re.range "{_smt_char_literal(0x80)}" "{_smt_char_literal(0x9F)}") {continuation_byte})'
        f' (re.++ (re.range "{_smt_char_literal(0xEE)}" "{_smt_char_literal(0xEF)}") {continuation_byte} {continuation_byte}))'
    )
    four_B_char = (
        "(re.union"
        f' (re.++ (str.to_re "{_smt_char_literal(0xF0)}") (re.range "{_smt_char_literal(0x90)}" "{_smt_char_literal(0xBF)}") {continuation_byte} {continuation_byte})'
        f' (re.++ (re.range "{_smt_char_literal(0xF1)}" "{_smt_char_literal(0xF4)}") {continuation_byte} {continuation_byte} {continuation_byte}))'
    )
    return f"(re.* (re.union {one_B_char} {two_B_char} {three_B_char} {four_B_char}))"


def validate_utf8_encoding(var_expr: str) -> str:
    """True if var_expr is NOT in valid UTF-8 encoding."""
    return f"(not (str.in_re {var_expr} {valid_utf8_string_regex()}))"