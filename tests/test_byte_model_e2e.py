"""End-to-end regression tests for the byte-model review findings.

Each test runs a real analysis (the CLI, a checker, or the stateful
reachability check) on a tiny inline ruleset and asserts the verdict
ModSecurity's semantics give. Every test failed, or crashed, before its fix.
The ``@rx`` patterns are anchored on purpose: wafan encodes ``@rx`` as a full
match rather than a search, and an unanchored pattern would hide the effect
under test.

Requires a z3 build with re.from_ecma2020 support; set WAFAN_Z3_PATH.
"""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

import pytest

from wafan.__main__ import main
from wafan.analyses import (
    IntersectionChecker,
    SolverResult,
    SubprocessSolver,
    WitnessChecker,
)
from wafan.analyses.reachability import IMPOSSIBLE_MATCH, OK, ReachabilityChecker
from wafan.parser import parse_file
from wafan.state import encode_ruleset

Z3_PATH = os.environ.get("WAFAN_Z3_PATH")
_Z3_AVAILABLE = Z3_PATH is not None and os.path.exists(Z3_PATH)

pytestmark = pytest.mark.skipif(
    not _Z3_AVAILABLE,
    reason="WAFAN_Z3_PATH not set or binary not found",
)

SAT, UNSAT = SolverResult.SAT, SolverResult.UNSAT


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _solver() -> SubprocessSolver:
    return SubprocessSolver(argv=[Z3_PATH, "-in"], timeout=60)


def _write(tmp_path: Path, text: str | bytes, name: str = "rules.conf") -> Path:
    path = tmp_path / name
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
    return path


def _rules(tmp_path: Path, text: str | bytes) -> dict:
    return {r.rule_id: r for r in parse_file(_write(tmp_path, text))}


def _intersects(tmp_path: Path, text: str | bytes, a: str = "1", b: str = "2") -> SolverResult:
    rules = _rules(tmp_path, text)
    return IntersectionChecker(_solver()).check_pair(rules[a], rules[b]).result


def _witness(tmp_path: Path, text: str | bytes, rule_id: str = "1"):
    rules = _rules(tmp_path, text)
    [result] = WitnessChecker(_solver()).find_witnesses([rules[rule_id]])
    return result


def _reachability(tmp_path: Path, text: str | bytes) -> dict:
    encoding = encode_ruleset(_write(tmp_path, text))
    results = ReachabilityChecker(_solver()).find_dead(encoding, include_actions=True)
    return {r.rule_id: r for r in results}


def _cli(conf: Path, analysis: str, *extra: str) -> int:
    return main(["--solver", Z3_PATH, "--timeout", "60", "--analysis", analysis,
                 *extra, str(conf)])


def _pair(rule1: str, rule2: str) -> str:
    """Two rules on ARGS:q, given as 'OPERATOR' or 'OPERATOR @@ t:x,t:y'."""
    def line(rule_id: int, spec: str) -> str:
        op, _, transforms = spec.partition(" @@ ")
        extra = "," + transforms if transforms else ""
        return f'SecRule ARGS:q "{op}" "id:{rule_id},phase:2,deny{extra}"\n'
    return line(1, rule1) + line(2, rule2)


# ---------------------------------------------------------------------------
# 1. A pattern rejected by the byte model is skipped, not a crash
# ---------------------------------------------------------------------------

class TestWideHexEscapeIsSkipped:
    RULES = _pair(r"@rx \x{263a}", "@rx abc")

    @pytest.mark.parametrize("analysis", ["intersection", "subsumption", "witness", "contradiction"])
    def test_cli_analysis_completes(self, tmp_path, capsys, analysis):
        conf = _write(tmp_path, self.RULES)
        assert _cli(conf, analysis) == 0
        assert "Traceback" not in capsys.readouterr().err

    def test_checker_skips_the_pair(self, tmp_path):
        rules = _rules(tmp_path, self.RULES)
        res = IntersectionChecker(_solver()).check_pair(rules["1"], rules["2"])
        assert res.skipped and res.result == SolverResult.UNKNOWN

    def test_stateful_selector_is_abstracted(self, tmp_path):
        got = _reachability(tmp_path, r'''
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1"
            SecRule ARGS:/\x{100}/ "@streq a" "id:2,phase:2,deny"
        ''')
        assert got["2"].abstracted
        assert got["2"].verdict == OK


# ---------------------------------------------------------------------------
# 2. Dropped decoder passes cannot leave text that matches by itself
# ---------------------------------------------------------------------------

class TestDecoderRestrictionIsSound:
    @pytest.mark.parametrize("rule1, rule2", [
        # '%41' decodes to 'A'.
        (r"@rx ^%41$ @@ t:urlDecode", r"@rx ^%41$"),
        # 'a+b' decodes to 'a b'.
        (r"@rx ^a\+b$ @@ t:urlDecode", r"@rx ^a\+b$"),
    ])
    def test_undecoded_text_does_not_match(self, tmp_path, rule1, rule2):
        assert _intersects(tmp_path, _pair(rule1, rule2)) == UNSAT

    @pytest.mark.parametrize("rule1, rule2", [
        # The only shared input is 'a %41', which decodes to 'a A'. The
        # review's counterexample; the solver needs ~90 s to prove UNSAT.
        (r"@rx ^a\s%41$ @@ t:urlDecode", r"@rx ^a %41$"),
        (r"@rx ^%41$ @@ t:urlDecodeUni", r"@rx ^%41$"),
        # '&#65;' decodes to 'A'; '&' is relevant, so the full definition.
        (r"@rx ^&#65;$ @@ t:htmlEntityDecode", r"@rx ^&#65;$"),
    ])
    def test_never_a_false_intersection(self, tmp_path, rule1, rule2):
        # These used to be SAT. The correct answer is UNSAT, which the
        # solver may not reach in time; UNKNOWN is sound, SAT is not.
        assert _intersects(tmp_path, _pair(rule1, rule2)) != SAT

    def test_decoded_text_still_matches(self, tmp_path):
        # '%25%41' decodes to '%A' ('%25' is decoded last, once).
        rules = _pair(r"@rx ^%A$ @@ t:urlDecode", r"@rx ^%25%41$")
        assert _intersects(tmp_path, rules) == SAT


# ---------------------------------------------------------------------------
# 3. Setvar values and computed keys are byte-exact SMT literals
# ---------------------------------------------------------------------------

class TestSetvarLiterals:
    def test_non_ascii_value_matches_same_text(self, tmp_path):
        got = _reachability(tmp_path, '''
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.w=é"
            SecRule TX:w "@streq é" "id:2,phase:2,deny"
        ''')
        assert got["2"].verdict == OK

    def test_backslash_u_value_is_not_an_escape(self, tmp_path):
        # The six characters backslash, u, 0, 0, 4, 1 (built from parts so no
        # tool on the way can turn them into an escape).
        text = "\\" + "u0041"
        got = _reachability(tmp_path, f'''
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.v={text}"
            SecRule TX:v "@streq A" "id:2,phase:2,pass"
            SecRule TX:v "@streq {text}" "id:3,phase:2,pass"
        ''')
        assert got["2"].verdict == IMPOSSIBLE_MATCH
        assert got["3"].verdict == OK

    def test_computed_key_with_non_ascii_text(self, tmp_path):
        got = _reachability(tmp_path, '''
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.n=x"
            SecAction "id:2,phase:1,pass,nolog,setvar:tx.é_%{tx.n}=1"
            SecRule TX:é_x "@eq 1" "id:3,phase:2,pass"
            SecRule TX:é_y "@eq 1" "id:4,phase:2,pass"
        ''')
        assert got["3"].verdict == OK
        assert got["4"].verdict == IMPOSSIBLE_MATCH


# ---------------------------------------------------------------------------
# 4. Only ASCII whitespace separates phrases and trims arguments
# ---------------------------------------------------------------------------

class TestAsciiWhitespace:
    # 'à' is C3 A0 and 'Å' is C3 85; Python treats A0 and 85 as whitespace.

    def test_pm_phrase_with_a0_byte(self, tmp_path):
        assert _intersects(tmp_path, _pair("@pm à", "@streq é")) == UNSAT
        assert _intersects(tmp_path, _pair("@pm à", "@streq xày")) == SAT

    def test_within_value_with_a0_byte(self, tmp_path):
        assert _intersects(tmp_path, _pair("@within xàb", "@streq àb")) == SAT

    def test_pm_from_file_line_with_85_byte(self, tmp_path):
        _write(tmp_path, "abÅcd\n# comment\nzzà\n", name="phrases.data")
        rules = _pair("@pmFromFile phrases.data", "@streq cd")
        assert _intersects(tmp_path, rules) == UNSAT
        rules = _pair("@pmFromFile phrases.data", "@streq -abÅcd-")
        assert _intersects(tmp_path, rules) == SAT
        rules = _pair("@pmFromFile phrases.data", "@streq zzÃ")
        assert _intersects(tmp_path, rules) == UNSAT

    def test_setvar_value_ending_in_a0_byte(self, tmp_path):
        got = _reachability(tmp_path, '''
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.w=à"
            SecRule TX:w "@streq à" "id:2,phase:2,deny"
        ''')
        assert got["2"].verdict == OK


# ---------------------------------------------------------------------------
# 5. urlDecodeUni decodes each sequence once
# ---------------------------------------------------------------------------

class TestUrlDecodeUniSinglePass:
    def test_percent_from_first_pass_does_not_feed_second(self, tmp_path):
        rules = _pair("@streq % @@ t:urlDecodeUni", "@streq %u0025uFF05")
        assert _intersects(tmp_path, rules) == UNSAT
        rules = _pair("@streq %uFF05 @@ t:urlDecodeUni", "@streq %u0025uFF05")
        assert _intersects(tmp_path, rules) == SAT

    @pytest.mark.parametrize("encoded", ["%u0025", "%uFF05", "%U0025", "%uff05"])
    def test_both_forms_still_decode_to_percent(self, tmp_path, encoded):
        rules = _pair("@streq % @@ t:urlDecodeUni", f"@streq {encoded}")
        assert _intersects(tmp_path, rules) == SAT


# ---------------------------------------------------------------------------
# 6. A '[' inside a comment does not open a class
# ---------------------------------------------------------------------------

class TestCommentBracket:
    def test_comment_bracket(self, tmp_path):
        assert _intersects(tmp_path, _pair(r"@rx ^x(?#[)\s+y$", "@streq x y")) == SAT

    def test_control_escape_bracket(self, tmp_path):
        # \c[ is ESC (0x1B), not the start of a class.
        rules = _pair(r"@rx ^\c[\s$ @@ t:urlDecode", "@streq %1B%20")
        assert _intersects(tmp_path, rules) == SAT


# ---------------------------------------------------------------------------
# 7. An escaped quantifier character keeps the quantifier after it
# ---------------------------------------------------------------------------

class TestEscapedQuantifier:
    def test_escaped_question_mark_plus(self, tmp_path):
        assert _intersects(tmp_path, _pair(r"@rx ^a\?+b$", "@streq a??b")) == SAT
        assert _intersects(tmp_path, _pair(r"@rx ^a\?+b$", "@streq ab")) == UNSAT

    def test_quoted_plus_then_quantifier(self, tmp_path):
        assert _intersects(tmp_path, _pair(r"@rx ^x\Q+\E+$", "@streq x+++")) == SAT


# ---------------------------------------------------------------------------
# 8. PCRE's \h, \v and \R mean their PCRE byte sets
# ---------------------------------------------------------------------------

class TestPcreSpaceEscapes:
    def test_h_is_horizontal_space(self, tmp_path):
        assert _intersects(tmp_path, _pair(r"@rx ^a\hb$", "@streq a b")) == SAT
        assert _intersects(tmp_path, _pair(r"@rx ^a\hb$", "@streq ahb")) == UNSAT

    def test_v_includes_nel_byte(self, tmp_path):
        rules = (b'SecRule ARGS:q "@rx ^a\\vb$" "id:1,phase:2,deny"\n'
                 b'SecRule ARGS:q "@streq a\x85b" "id:2,phase:2,deny"\n')
        assert _intersects(tmp_path, rules) == SAT

    def test_v_excludes_letter_v(self, tmp_path):
        assert _intersects(tmp_path, _pair(r"@rx ^a\vb$", "@streq avb")) == UNSAT

    def test_newline_sequence(self, tmp_path):
        rules = _pair(r"@rx ^a\Rb$ @@ t:urlDecode", "@streq a%0D%0Ab")
        assert _intersects(tmp_path, rules) == SAT

    def test_posix_space_excludes_nel_byte(self, tmp_path):
        rules = (b'SecRule ARGS:q "@rx ^a[[:space:]]b$" "id:1,phase:2,deny"\n'
                 b'SecRule ARGS:q "@streq a\x85b" "id:2,phase:2,deny"\n')
        assert _intersects(tmp_path, rules) == UNSAT


# ---------------------------------------------------------------------------
# 9. Selector regexes are case-insensitive
# ---------------------------------------------------------------------------

class TestCaselessSelector:
    def test_header_selector_with_uppercase(self, tmp_path):
        result = _witness(tmp_path, '''
            SecRule REQUEST_HEADERS:/^X-Forwarded/ "@streq 1" "id:1,phase:1,deny"
        ''')
        assert result.result == SAT

    def test_header_selector_meets_exact_header(self, tmp_path):
        rules = '''
            SecRule REQUEST_HEADERS:/^X-Forwarded/ "@streq 1" "id:1,phase:1,deny"
            SecRule REQUEST_HEADERS:x-forwarded-for "@streq 1" "id:2,phase:1,deny"
        '''
        assert _intersects(tmp_path, rules) == SAT

    def test_args_selector_with_uppercase(self, tmp_path):
        rules = '''
            SecRule ARGS:/^ID$/ "@streq 1" "id:1,phase:2,deny"
            SecRule ARGS:id "@streq 1" "id:2,phase:2,deny"
        '''
        assert _intersects(tmp_path, rules) == SAT


# ---------------------------------------------------------------------------
# 10. (?i) applies to letters written as hex escapes
# ---------------------------------------------------------------------------

class TestCaselessHexEscape:
    @pytest.mark.parametrize("pattern, value", [
        (r"(?i)^\x41$", "a"),
        (r"(?i)^\x{61}b$", "AB"),
        (r"(?i)^[a-\x7a]$", "Q"),
        (r"(?i)^[\x41-\x43]$", "b"),
    ])
    def test_matches_other_case(self, tmp_path, pattern, value):
        assert _intersects(tmp_path, _pair(f"@rx {pattern}", f"@streq {value}")) == SAT

    def test_range_does_not_grow_beyond_letters(self, tmp_path):
        assert _intersects(tmp_path, _pair(r"@rx (?i)^[a-\x7a]$", "@streq 5")) == UNSAT


# 11. The normalizePathWin axiom is covered by
# tests/test_smt.py::TestTransformPreamble::test_normalizepathwin_no_dotdot_axiom
# only: z3-noodler rejects every query with an uninterpreted transform ("logic
# does not support uninterpreted functions"), so no solver verdict exists.


# ---------------------------------------------------------------------------
# 12. Collection names fold ASCII letters only
# ---------------------------------------------------------------------------

class TestTxNameFolding:
    def test_latin1_bytes_are_not_folded(self, tmp_path):
        # E3 A9 and C3 A9 ('é') differ; Python's lower() maps C3 to E3.
        rules = (b'SecAction "id:1,phase:1,pass,nolog,setvar:tx.\xc3\xa9=1"\n'
                 b'SecRule TX:\xe3\xa9 "@eq 1" "id:2,phase:2,deny"\n'
                 b'SecRule TX:\xc3\xa9 "@eq 1" "id:3,phase:2,deny"\n')
        got = _reachability(tmp_path, rules)
        assert got["2"].verdict == IMPOSSIBLE_MATCH
        assert got["3"].verdict == OK

    def test_ascii_letters_are_folded(self, tmp_path):
        got = _reachability(tmp_path, '''
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.Foo=1"
            SecRule TX:fOO "@eq 1" "id:2,phase:2,deny"
        ''')
        assert got["2"].verdict == OK


# ---------------------------------------------------------------------------
# 13. A literal '^' before '-\s' in a class
# ---------------------------------------------------------------------------

class TestCaretHyphenClass:
    @pytest.mark.parametrize("value, expected", [
        ("^", SAT), ("-", SAT), ("a", SAT), ("b", UNSAT),
    ])
    def test_members(self, tmp_path, value, expected):
        assert _intersects(tmp_path, _pair(r"@rx ^[a^-\s]$", f"@streq {value}")) == expected


# ---------------------------------------------------------------------------
# 14. Output shows text, not Latin-1 bytes
# ---------------------------------------------------------------------------

class TestReadableOutput:
    def test_json_witness_model_and_label(self, tmp_path, capsys):
        conf = _write(tmp_path, '''
            SecRule ARGS:é "@streq é" "id:1,phase:2,deny"
        ''')
        assert _cli(conf, "witness", "--json") == 0
        records = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
        [result] = [r for r in records if r.get("kind") == "result"]
        assert result["result"] == "sat"
        assert result["model"]["ARGS"] == "é"
        assert result["model_hex"]["ARGS"] == "c3a9"
        assert "ARGS:é" in result["label"]

    def test_text_label(self, tmp_path, capsys):
        conf = _write(tmp_path, '''
            SecRule ARGS:é "@streq é" "id:1,phase:2,deny"
        ''')
        assert _cli(conf, "witness") == 0
        out = capsys.readouterr().out
        assert "ARGS:é" in out and "Ã" not in out
