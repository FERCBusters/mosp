"""Characters that draw as nothing, and the one table of them.

mosp.security.invisible.drawn keeps of text from outside only the characters
that visibly change how the text around them is drawn, and spaced turns blank
characters into spaces first. The cases below pin the rules, so a change to
them is a deliberate one. Unicode's default-ignorable code points are listed
once, in mosp.security.names, which compares usernames with them; the sweep
below refuses a second copy and proves it would catch one.
"""

import ast

import pytest

from mosp.security import invisible, names
from mosp.security.invisible import BLANKS, drawn, spaced
from tests.source_tree import SOURCES, name_in

FAMILY = "\U0001f468\u200d\U0001f469"
FIRE = "\u2764\ufe0f\u200d\U0001f525"
TONED = "\U0001f44b\U0001f3fd\u200d\u2642"
PERSIAN = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"
DEVANAGARI = "\u0915\u094d\u200d\u0937"


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        # What emoji and joining scripts need is kept.
        (
            f"\u2764\ufe0f {FAMILY} {FIRE} {TONED}",
            f"\u2764\ufe0f {FAMILY} {FIRE} {TONED}",
        ),
        (
            f"\u203c\ufe0f {PERSIAN} {DEVANAGARI}",
            f"\u203c\ufe0f {PERSIAN} {DEVANAGARI}",
        ),
        # A selector or joiner after an ordinary letter, or interleaved with
        # others, is removed, so it cannot carry text.
        ("Q\ufe05u\ufe03it", "Quit"),
        ("a\u034f\ufe01b\u200dc\u200cd", "abcd"),
        ("\u2764\ufe0f\ufe00\ufe01", "\u2764\ufe0f"),
        # A joiner between two letters of scripts that do not join goes too.
        ("a\u200cb \u0645\u200cb", "ab \u0645b"),
        # Nothing is kept at the start or a joiner at the end.
        ("\u200d\ufe0fstart end\u200d", "start end"),
        # Format characters that are not default-ignorable go too.
        ("a\ufff9\ufffa\ufffbb\U00013430c\u0600d", "abcd"),
        ("tag\U000e0048\U000e0069", "tag"),
        # Bidirectional overrides and isolates, and the byte order mark.
        ("safe\u202egnp.exe\u2066\u200b\ufeff", "safegnp.exe"),
    ],
)
def test_text_keeps_only_what_changes_how_it_is_drawn(text, kept):
    assert drawn(text) == kept
    assert drawn(kept) == kept


def test_blank_characters_become_spaces_before_anything_is_kept_for_them():
    # The fillers drawn() removes stay blank characters for spaced(); the
    # others become spaces, so a selector after one is not kept.
    assert spaced("a\u2800b\ufffcc\U0001d159d") == "a b c d"
    assert spaced("\u115f\u3164") == "\u115f\u3164"
    assert drawn(spaced("\u2800\ufe0fa\ufffc\u200db")) == " a b"
    assert drawn("\u115f\u1160\u3164\uffa0x") == "x"
    assert BLANKS == frozenset("\u115f\u1160\u3164\uffa0\u2800\ufffc\U0001d159")


def test_usernames_and_drawn_text_share_the_default_ignorable_table():
    """Every default-ignorable code point is removed by drawn() after a
    letter, and ignored when usernames compare; the object replacement
    character is ignored by the comparison only, since text keeps it as a
    space."""
    for low, high in names.DEFAULT_IGNORABLE:
        for code in range(low, high + 1):
            assert drawn("a" + chr(code)) == "a", hex(code)
            assert names._ignorable(chr(code)), hex(code)
    assert names._ignorable("\ufffc")
    assert drawn("a\ufffc") == "a\ufffc"
    assert invisible.spaced("a\ufffc") == "a "


def _ignorable_tables(source: str) -> list[int]:
    """The lines that list the tag characters, the last default-ignorable
    range, as a number or inside a string."""
    return sorted(
        {
            node.lineno
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Constant)
            and (
                (isinstance(node.value, int) and node.value in (0xE0000, 0xE0FFF))
                or (isinstance(node.value, str) and "\U000e0000" in node.value)
            )
        }
    )


def test_the_default_ignorable_code_points_are_listed_once():
    found = {
        str(name_in(path, SOURCES))
        for path in sorted(SOURCES.rglob("*.py"))
        if _ignorable_tables(path.read_text(encoding="utf-8"))
    }
    assert found == {"security/names.py"}


def test_the_sweep_finds_a_second_table():
    source = """
TABLE = ((0x00AD, 0x00AD), (0xE0000, 0xE0FFF))
PATTERN = "[\\u00ad\\U000e0000-\\U000e0fff]"
TAGS = range(0xE0000, 0xE0080)
"""
    assert _ignorable_tables(source) == [2, 3, 4]
