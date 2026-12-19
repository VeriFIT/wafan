"""t:removeCommentsChar — model of libmodsecurity's single scan in SMT-LIB.

Libmodsecurity (src/actions/transformations/remove_comments_char.cc) scans the input
once (from left to right) and at each position, it checks these comment delimiters (in this order):

    /*    
    */    
    <!--    
    --> 
    --   
    #

When a sequence (delimiter) matches, it is removed and the scanning then continues right after it.
All other characters remain unchanged including the text between them (the comment), and removed characters are never re-read
(e.g. -/*- would stay -- and /--* would stay as /*). Replacing "-->" first and "--" afterwards would give wrong results (e.g. for "--->"). 
Therefore "--" is first replaced by the helper character _B, and only then it is decided whether it was followed by ">"."

A naive chain of str.replace_all for each token would not match this behavior
(for example ---> or /--* could produce a different result than ModSecurity would). 
Two helper characters are used, _A and _B - thus removing 1 sequence can not accidentally form a new one.
The steps are the following:

  1. "<!--" -> _A          marks HTML comment openings
  2. "--"   -> _B          marks "--" pairs ... "-->" can be distinguished from "--" alone
  3. _B + ">" -> _A        marks closing "-->" sequences
  4. _B     -> _A          marks remaining "--" pairs that are not part of "-->"
  5. /*, */, # -> _A       replaced in a single str.replace_re_all (re.union)
                           this way, overlapping tokens like /*/ resolve left to right
  6. _A     -> ""          removes all _A markers at the end

The helper characters use values existing outside of the standard byte range 
(U+2FFFE and U+2FFFF) and they should not collide with normal input characters of the string.
"""

from __future__ import annotations

#helper characters that should not be found in the text itself - their meaning is "a comment start or end sequence was here"
_A = "\\u{2fffe}"
#special helper character for "--" that was found - this sequence must be distinguished, since it can also form --> in the end
_B = "\\u{2ffff}"

#each tuple consists of the sequence to be removed (e.g. "<!--") and the new character to replace it with (e.g. _A)
_REPLACE_STRINGS = [("<!--", _A), ("--", _B), (_B + ">", _A), (_B, _A)]

def remove_comments_char_fun_decl() -> str:
    """Returns a string with the definition of a SMT-lib function t_removeCommentsChar.
    
    This function removes the following sequences: <!--, -->, --, /*, */, #."""

    #the processed string
    body = "s"
    #using the tuples for replacement
    for old, new in _REPLACE_STRINGS:
        body = f'(str.replace_all {body} "{old}" "{new}")'

    #replaces the /*, */ and # sequences
    body = (f'(str.replace_re_all {body} (re.union (str.to_re "/*")'
            f' (str.to_re "*/") (str.to_re "#")) "{_A}")')

    #getting rid of the temporary helper characters
    body = f'(str.replace_all {body} "{_A}" "")'
    #returning the final definition of the SMT-lib function (t_removeCommentsChar)
    return f"(define-fun t_removeCommentsChar ((s String)) String {body})"