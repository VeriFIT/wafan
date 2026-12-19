"""Encoding the @validateUrlEncoding operator as a SMT-LIB regular expression.

Every '%' must be followed by exactly 2 hexadecimal digits.
The operator matches (the rule fires) when the encoding is invalid.
What leads to the operator matching:

- '%' followed with fewer than two characters
- at least one of the 2 characters is not a valid hexadecimal digit

An empty input is ok.
"""

from __future__ import annotations

#highest code of an SMT-LIB string character.
MAX_CHAR_CODE = "\\u{2ffff}"

#includes valid hexadecimal digits
HEX = '(re.union (re.range "0" "9") (re.range "a" "f") (re.range "A" "F"))'

#includes every character that is not [0-9a-fA-F] using explicit ranges
NOT_HEX = (
    '(re.union'
    ' (re.range "\\u{0}" "/")'        #0x00-0x2F
    ' (re.range ":" "@")'             #0x3A-0x40
    ' (re.range "G" "`")'             #0x47-0x60
    f' (re.range "g" "{MAX_CHAR_CODE}"))' #0x67-
)

#any number of any characters
ANY_STRING = "(re.* re.allchar)"

def invalid_url_encoding_regex() -> str:
    """SMT-LIB regex that matches every string, where an invalid '%' escape is found."""

    #it is enough to find 1 invalid place in the string
    after_per_cent_char = (
        "(re.union"
        ' (str.to_re "")'                              #'%' is the last character - no hexadecimal digits after it
        f" {HEX}"                                      #only one hex. digit and it is the end
        f" (re.++ {NOT_HEX} {ANY_STRING})"             #not a hex. digit
        f" (re.++ {HEX} {NOT_HEX} {ANY_STRING}))"      #only 1 hex. digit (must be 2)
    )
    return f'(re.++ {ANY_STRING} (str.to_re "%") {after_per_cent_char})'


def validate_url_encoding(var_expr: str) -> str:
    """True if var_expr contains invalid URL encoding"""
    return f"(str.in_re {var_expr} {invalid_url_encoding_regex()})"