"""Tests for wafan's byte character model (wafan.charset and its users).

ModSecurity works on bytes, and so does wafan: one SMT character is one byte.
The unit tests check the emitters and the regex byte form; the solver-backed
tests (set WAFAN_Z3_PATH) check verdicts that used to be wrong because
literals, regexes and decoders disagreed on what a character is.
"""

from __future__ import annotations

import os
import textwrap
from pathlib import Path

import pytest

from wafan.analyses import (
    IntersectionChecker,
    SolverResult,
    SubprocessSolver,
    WitnessChecker,
)
from wafan.charset import (
    ascii_lines,
    ascii_lower,
    ascii_split,
    ascii_strip,
    decode_smt_string,
    display_text,
    format_bytes,
    read_bytes_text,
    smt_regex_literal,
    smt_string_literal,
)
from wafan.parser import parse_file
from wafan.regex_conv import UnsupportedPatternError, pcre_to_ecma2020


# ---------------------------------------------------------------------------
# Emitters and helpers
# ---------------------------------------------------------------------------

class TestSmtStringLiteral:
    def test_printable_ascii_unchanged(self):
        assert smt_string_literal("select * from") == '"select * from"'

    def test_quote_doubled(self):
        assert smt_string_literal('a"b') == '"a""b"'

    def test_backslash_escaped_so_backslash_u_text_survives(self):
        # SMT-LIB would read A inside a literal as "A".
        assert smt_string_literal(r"\u0041") == r'"\u{5c}u0041"'

    def test_high_and_control_bytes_escaped(self):
        assert smt_string_literal("\xc3\xa9\x00\t") == r'"\u{c3}\u{a9}\u{0}\u{9}"'

    def test_non_byte_rejected(self):
        with pytest.raises(ValueError):
            smt_string_literal("€")


class TestSmtRegexLiteral:
    def test_every_backslash_escaped(self):
        assert smt_regex_literal(r"\d+\.x") == r'"\u{5c}d+\u{5c}.x"'

    def test_quote_doubled(self):
        assert smt_regex_literal('a"') == '"a"""'

    def test_raw_high_byte_rejected(self):
        # It must arrive as an ECMA \xHH escape (see pcre_to_ecma2020).
        with pytest.raises(ValueError):
            smt_regex_literal("caf\xe9")


class TestHelpers:
    def test_decode_smt_string(self):
        assert decode_smt_string(r'a""b\u{e9}\u00ff \ \u{5c}u{41}') == 'a"b\xe9\xff \\ \\u{41}'

    def test_format_bytes(self):
        assert format_bytes("a\xc3\xa9\x00'\\") == r"'a\xc3\xa9\x00\'\\'"

    def test_ascii_lower_leaves_latin1_alone(self):
        assert ascii_lower("ABC\xc0") == "abc\xc0"

    def test_ascii_whitespace_helpers_keep_latin1_bytes(self):
        # 'à' is C3 A0, 'Å' is C3 85: Python's own split/strip would cut them.
        assert ascii_split(" x\xc3\xa0 \ty\xc3\x85z ") == ["x\xc3\xa0", "y\xc3\x85z"]
        assert ascii_strip("\t\xc3\xa0 ") == "\xc3\xa0"
        assert ascii_lines("a\xc3\x85b\r\nc\rd") == ["a\xc3\x85b", "c", "d"]

    def test_display_text_decodes_utf8(self):
        assert display_text("caf\xc3\xa9") == "café"

    def test_read_bytes_text_one_char_per_byte(self, tmp_path):
        path = tmp_path / "r.conf"
        path.write_bytes("é".encode("utf-8") + b"\xff")
        assert read_bytes_text(path) == "\xc3\xa9\xff"


# ---------------------------------------------------------------------------
# Regex byte form
# ---------------------------------------------------------------------------

def conv(pattern: str) -> str:
    return pcre_to_ecma2020(pattern).pattern


class TestRegexByteForm:
    @pytest.mark.parametrize("pattern, expected", [
        ("caf\xc3\xa9", r"caf\xC3\xA9"),          # é read from a UTF-8 conf
        ("[\xc3\xa9]", r"[\xC3\xA9]"),            # PCRE byte mode: two members
        ("\xc3\xa9+", r"\xC3\xA9+"),              # quantifier binds to last byte
        ("\\\xe9", r"\xE9"),                      # identity escape of a byte
        (r"\x{e9}", r"\xE9"),
        (r"\x7", r"\x07"),
        (r"\xbc[^\xbe>]*", r"\xBC[^\xBE>]*"),     # CRS 941310
        (r"[]a]", r"[\]a]"),                      # leading ] is literal in PCRE
    ])
    def test_bytes(self, pattern, expected):
        assert conv(pattern) == expected

    def test_wide_escape_above_byte_range_rejected(self):
        with pytest.raises(UnsupportedPatternError):
            conv(r"\x{100}")

    @pytest.mark.parametrize("pattern, expected", [
        (r"\s+", r"[\x09-\x0D\x20]+"),
        (r"\S", r"[^\x09-\x0D\x20]"),
        (r"[^\s]", r"[^\x09-\x0D\x20]"),
        (r"[^\S]", r"[^\x00-\x08\x0E-\x1F\x21-\xFF]"),
        (r"[\s-x]", r"[\x09-\x0D\x20\-x]"),       # '-' stays a literal hyphen
        (r"[a-\s]", r"[a\-\x09-\x0D\x20]"),
    ])
    def test_pcre_whitespace(self, pattern, expected):
        # ECMA's \s also matches \xA0; PCRE's (no UCP) does not.
        assert conv(pattern) == expected

    def test_quoted_block_with_backslash(self):
        assert conv(r"\Q\x\E") == r"\x5Cx"

    def test_escaped_backslash_written_as_hex(self):
        # z3-noodler v1.6.1 misreads an escaped backslash before 'u'.
        assert conv(r"\\u006C") == r"\x5Cu006C"
        assert conv(r"[\\a]") == r"[\x5Ca]"

    def test_case_insensitive_skips_non_letter_byte_escapes(self):
        assert conv(r"(?i)a\xAB") == r"[aA]\xAB"

    @pytest.mark.parametrize("pattern, expected", [
        (r"(?i)\x41", r"[\x41a]"),
        (r"(?i)\x{61}b", r"[\x61A][bB]"),
        (r"(?i)[a-\x7a]", r"[a-\x7AA-Z]"),
        (r"(?i)[\x41-\x43]", r"[\x41-\x43a-c]"),
        (r"(?i)[0-9]", r"[0-9]"),
    ])
    def test_case_insensitive_letter_escapes(self, pattern, expected):
        assert conv(pattern) == expected

    @pytest.mark.parametrize("pattern, expected", [
        (r"\h", r"[\x09\x20\xA0]"),
        (r"\v", r"[\x0A-\x0D\x85]"),
        (r"\V", r"[^\x0A-\x0D\x85]"),
        (r"[^\H]", r"[^\x00-\x08\x0A-\x1F\x21-\x9F\xA1-\xFF]"),
        (r"a\Rb", r"a(?:\x0D\x0A|[\x0A-\x0D\x85])b"),
        (r"[[:space:]]", r"[\x09-\x0D\x20]"),
        (r"\c[\cj", r"\x1B\x0A"),
    ])
    def test_pcre_only_escapes(self, pattern, expected):
        assert conv(pattern) == expected

    def test_newline_sequence_in_class_rejected(self):
        with pytest.raises(UnsupportedPatternError):
            conv(r"[\R]")

    @pytest.mark.parametrize("pattern, expected", [
        (r"(?#[)\s+", r"[\x09-\x0D\x20]+"),       # '[' in a comment
        (r"[(?#]x", r"[(?#]x"),                   # '(?#' in a class is literal
        (r"\c[\s", r"\x1B[\x09-\x0D\x20]"),       # \c[ is ESC, not a class
    ])
    def test_comments_and_control_escapes(self, pattern, expected):
        assert conv(pattern) == expected

    @pytest.mark.parametrize("pattern, expected", [
        (r"a\?+b", r"a\?+b"),                     # escaped '?' then a real '+'
        (r"x\Q+\E+", r"x\++"),
        (r"a++b*+c?+d{2}+", r"a+b*c?d{2}"),       # possessive → greedy
        (r"[+]+", r"[+]+"),
        (r"(?:a)?+", r"(?:a)?"),
    ])
    def test_possessive_quantifiers(self, pattern, expected):
        assert conv(pattern) == expected

    def test_literal_caret_before_hyphen_class_escape(self):
        assert conv(r"[a^-\s]") == r"[a^\-\x09-\x0D\x20]"


# ---------------------------------------------------------------------------
# Solver-backed verdicts
# ---------------------------------------------------------------------------

Z3_PATH = os.environ.get("WAFAN_Z3_PATH")
_Z3_AVAILABLE = Z3_PATH is not None and os.path.exists(Z3_PATH)
needs_solver = pytest.mark.skipif(
    not _Z3_AVAILABLE, reason="WAFAN_Z3_PATH not set or binary not found"
)


def _rules(tmp_path: Path, text: str) -> dict:
    path = tmp_path / "rules.conf"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return {r.rule_id: r for r in parse_file(path)}


def _solver() -> SubprocessSolver:
    return SubprocessSolver(argv=[Z3_PATH, "-in"], timeout=30)


def _intersects(rules: dict, a: str, b: str) -> SolverResult:
    return IntersectionChecker(_solver()).check_pair(rules[a], rules[b]).result


@needs_solver
class TestByteModelVerdicts:
    def test_streq_and_rx_agree_on_non_ascii(self, tmp_path):
        # Both match the bytes C3 A9. Before: the literal was two bytes but
        # the regex one code point, so the pair looked disjoint.
        rules = _rules(tmp_path, '''
            SecRule ARGS:q "@streq é" "id:1,phase:2,deny"
            SecRule ARGS:q "@rx ^é$" "id:2,phase:2,deny"
        ''')
        assert _intersects(rules, "1", "2") == SolverResult.SAT

    def test_rx_non_ascii_matches_url_encoded_utf8(self, tmp_path):
        rules = _rules(tmp_path, '''
            SecRule ARGS:q "@rx ^é$" "id:1,phase:2,deny,t:urlDecode"
            SecRule ARGS:q "@streq %C3%A9" "id:2,phase:2,deny"
        ''')
        assert _intersects(rules, "1", "2") == SolverResult.SAT

    def test_backslash_u_text_is_not_a_unicode_escape(self, tmp_path):
        rules = _rules(tmp_path, r'''
            SecRule ARGS:q "@contains \u0041" "id:1,phase:2,deny"
            SecRule ARGS:q "@streq A" "id:2,phase:2,deny"
            SecRule ARGS:q "@streq x\u0041" "id:3,phase:2,deny"
        ''')
        assert _intersects(rules, "1", "2") == SolverResult.UNSAT
        assert _intersects(rules, "1", "3") == SolverResult.SAT

    def test_crs_941330_escaped_backslash_u(self, tmp_path):
        # 941330 matches the text \\u006C; the SMT lexer used to turn it into l.
        rules = _rules(tmp_path, r'''
            SecRule ARGS:q "@rx ^\\\\u006C$" "id:1,phase:2,deny"
            SecRule ARGS:q "@streq \\u006C" "id:2,phase:2,deny"
            SecRule ARGS:q "@streq \\l" "id:3,phase:2,deny"
        ''')
        assert _intersects(rules, "1", "2") == SolverResult.SAT
        assert _intersects(rules, "1", "3") == SolverResult.UNSAT

    def test_variables_hold_only_bytes(self, tmp_path):
        # Every byte string matches ^[\x00-\xff]*$, so its negation has no
        # witness. Before, the solver produced \u{100}.
        rules = _rules(tmp_path, r'''
            SecRule ARGS:q "!@rx ^[\x00-\xff]*$" "id:1,phase:2,deny"
        ''')
        [result] = WitnessChecker(_solver()).find_witnesses([rules["1"]])
        assert result.result == SolverResult.UNSAT

    @pytest.mark.parametrize("encoded, decoded, expected", [
        ("%u0041", "A", SolverResult.SAT),
        ("%uFF21", "A", SolverResult.SAT),       # full-width A
        ("%u0141", "A", SolverResult.SAT),       # high byte dropped: Ł → 0x41
        ("%u00E9", "é", SolverResult.UNSAT),     # one byte E9, not UTF-8 C3 A9
    ])
    def test_url_decode_uni_emits_low_byte(self, tmp_path, encoded, decoded, expected):
        rules = _rules(tmp_path, f'''
            SecRule ARGS:q "@streq {decoded}" "id:1,phase:2,deny,t:urlDecodeUni"
            SecRule ARGS:q "@streq {encoded}" "id:2,phase:2,deny"
        ''')
        assert _intersects(rules, "1", "2") == expected
