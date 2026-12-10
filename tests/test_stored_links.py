"""Every link an application stores or draws is held to one check.

mosp.security.urls.external_url decides what a stored link may be: an HTTP or
HTTPS URL without credentials, backslashes or any character ``misleading``
names (one shown as something it is not). checked_link refuses a request's
link with 400, and shown_link leaves out a link drawn from text nobody
checked. The contracts below hold each to the same refusals. Characters are
judged in three modules (usernames, text that draws as nothing, and links);
the sweep below refuses a fourth and proves it would catch one.
"""

import ast

import pytest

from mosp.security.urls import checked_link, external_url, misleading, shown_link
from mosp.services.errors import DomainError
from tests.source_tree import SOURCES, name_in

REFUSED = "Use an HTTP or HTTPS URL without embedded credentials or control characters"

# Links that lead somewhere other than they appear to.
HOSTILE = [
    "javascript:alert(1)",
    "ftp://files.example/x",
    "//outside.example/x",
    "/\\outside.example/x",
    "https://trusted.example\\@outside.example/",
    "https://user:secret@trusted.example/",
    "https://trusted.example/\tx",
]
# Characters shown as something they are not, each placed in a path.
MISLEADING = {
    "right-to-left override": "\u202e",
    "C1 control": "\x85",
    "zero width space": "\u200b",
    "unassigned": "\u0378",
    "private use": "\ue000",
    "lone surrogate": "\ud800",
    "line separator": "\u2028",
    "paragraph separator": "\u2029",
    "combining mark": "e\u0301",
    "variation selector": "\ufe0f",
    "enclosing mark": "\u20dd",
    "no-break space": "\u00a0",
    "ideographic space": "\u3000",
    "blank Braille pattern": "\u2800",
    "Hangul filler": "\u3164",
    "tag character": "\U000e0041",
}

ENTRY_POINTS = {
    "external_url": external_url,
    "external_url, paths allowed": lambda v: external_url(v, allow_relative=True),
    "checked_link": checked_link,
    "checked_link, paths allowed": lambda v: checked_link(v, allow_relative=True),
}


def _refuses(check, value) -> bool:
    try:
        check(value)
    except (ValueError, DomainError):
        return True
    return False


@pytest.mark.parametrize("name", sorted(ENTRY_POINTS))
def test_every_entry_point_refuses_a_link_that_misleads(name):
    check = ENTRY_POINTS[name]
    for url in HOSTILE:
        assert _refuses(check, url), url
        assert shown_link(url) is None
    for label, character in MISLEADING.items():
        for url in (
            f"https://trusted.example/a{character}b",
            f"/a{character}b",
            f"https://trusted{character}.example/",
        ):
            assert misleading(url), label
            assert _refuses(check, url), (label, url)
            assert shown_link(url) is None


def test_a_host_may_hold_letters_and_digits_beyond_ascii_and_nothing_else():
    assert (
        external_url("https://b\u00fccher.example/") == "https://b\u00fccher.example/"
    )
    assert external_url("https://\u0645\u062b\u0627\u0644.example/") is not None
    # A division slash draws like "/". (A fullwidth solidus, which NFKC folds
    # to "/", is refused when the link is read.)
    assert misleading("https://trusted.example\u2215evil.example/")
    for host in ("trusted.example\u2215evil.example", "trusted.example\uff0fevil"):
        assert _refuses(external_url, f"https://{host}/")


def test_a_path_keeps_letters_beyond_ascii_but_not_combining_marks():
    # A precomposed letter is one character, drawn as itself; the same letter
    # composed from a mark is refused with every other mark, in any script.
    assert (
        external_url("https://example.org/caf\u00e9") == "https://example.org/caf\u00e9"
    )
    for path in ("cafe\u0301", "\u0e01\u0e34"):
        assert _refuses(external_url, f"https://example.org/{path}")


def test_an_unreadable_host_is_not_called_misleading_but_is_still_refused():
    assert not misleading("https://[::1/")
    with pytest.raises(ValueError, match="HTTP or HTTPS URL"):
        external_url("https://[::1/")


def test_a_requests_link_is_refused_with_400_and_the_callers_words():
    with pytest.raises(DomainError) as refused:
        checked_link("javascript:alert(1)")
    assert (refused.value.status_code, refused.value.detail) == (400, REFUSED)
    with pytest.raises(DomainError) as refused:
        checked_link("https://trusted.example/\u202e", refusal="Invalid diary link")
    assert (refused.value.status_code, refused.value.detail) == (
        400,
        "Invalid diary link",
    )
    assert checked_link("  ") is None and checked_link(None) is None
    assert checked_link(" https://trusted.example/a ") == "https://trusted.example/a"
    assert checked_link("/event.html?id=1", allow_relative=True) == "/event.html?id=1"
    with pytest.raises(DomainError):
        checked_link("/event.html?id=1")


def test_a_link_drawn_from_unchecked_text_is_kept_only_when_fit_to_draw():
    assert shown_link(" https://trusted.example/a ") == "https://trusted.example/a"
    for value in (7, None, b"https://trusted.example/", "", "/event.html"):
        assert shown_link(value) is None


def _classifies(source: str) -> list[int]:
    """The lines that ask for a character's Unicode category."""
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Attribute) and node.func.attr == "category")
            or (isinstance(node.func, ast.Name) and node.func.id == "category")
        )
    )


def test_characters_are_judged_only_by_the_shared_modules():
    found = {
        str(name_in(path, SOURCES))
        for path in sorted(SOURCES.rglob("*.py"))
        if _classifies(path.read_text(encoding="utf-8"))
    }
    assert found == {"security/invisible.py", "security/names.py", "security/urls.py"}


def test_the_sweep_finds_a_character_judged_by_hand():
    source = """
import unicodedata
from unicodedata import category


def plain(text):
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def marks(text):
    return [c for c in text if category(c) == "Mn"]
"""
    assert _classifies(source) == [7, 11]
