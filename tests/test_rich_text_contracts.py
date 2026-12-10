"""Authoritative stored rich-text sanitisation: preserve formatting, remove executable markup.

mosp.services.text.clean_rich_text is how a request's rich text is kept:
trimmed, bounded and sanitised. The sweep below refuses the sanitiser called
anywhere else in mosp, and proves it would catch a call.
"""

import ast
from html.parser import HTMLParser

import pytest

from mosp.security.rich_text import plain_text_html, sanitize_rich_text_html
from mosp.services.errors import DomainError
from mosp.services.text import clean_rich_text
from tests.source_tree import SOURCES, name_in


class Tags(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "jav&#x61;script:alert(1)",
        "data:text/html,x",
        "vbscript:x",
        "//outside.test",
        "file:///etc/passwd",
        "https://a.test/" + "x" * 2050,
    ],
)
def test_dangerous_links_have_no_href(url):
    result = sanitize_rich_text_html(f'<a href="{url}" onclick="alert(1)">text</a>')
    assert Tags(result).tags == [("a", {})]


@pytest.mark.parametrize(
    "url",
    [
        "https://example.test",
        "http://example.test",
        "mailto:me@example.test",
        "tel:123",
        "/events.html",
        "#section",
    ],
)
def test_safe_links_preserve_destinations(url):
    tags = Tags(sanitize_rich_text_html(f'<a href="{url}">text</a>')).tags
    assert tags[0][1]["href"] == url
    if url.startswith("http"):
        assert tags[0][1]["rel"] == "noopener noreferrer"


@pytest.mark.parametrize(
    "tag",
    [
        "p",
        "h1",
        "h2",
        "strong",
        "em",
        "ul",
        "ol",
        "li",
        "pre",
        "code",
        "blockquote",
        "div",
        "u",
    ],
)
def test_formatting_survives_without_arbitrary_attributes(tag):
    assert (
        sanitize_rich_text_html(f'<{tag} style="bad" id="x" onclick="bad">text</{tag}>')
        == f"<{tag}>text</{tag}>"
    )


@pytest.mark.parametrize(
    "markup",
    [
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>bad</svg>",
        '<iframe srcdoc="bad">x</iframe>',
        "<script>alert(1)</script>",
    ],
)
def test_active_elements_are_removed(markup):
    assert Tags(sanitize_rich_text_html(markup)).tags == []


def test_entities_strike_void_tags_and_plain_text():
    assert (
        sanitize_rich_text_html("<p>&lt;script&gt; &amp; text</p>")
        == "<p>&lt;script&gt; &amp; text</p>"
    )
    assert sanitize_rich_text_html("<strike>x</strike><br/><hr/>") == "<s>x</s><br><hr>"
    assert sanitize_rich_text_html("plain & text") == "plain & text"
    assert sanitize_rich_text_html(None) == ""


def test_plain_text_becomes_rich_text_the_sanitiser_keeps_unchanged():
    text = (
        "# Access control\r\n"
        "Who may reach what,\n"
        "and why <script>alert(1)</script> & how.\n"
        "\n"
        "- Least privilege\n"
        "* Reviewed quarterly\n"
        "1. Request\n"
        "2) Approve\n"
        "Closing words\r"
        "####### Not a heading\n"
        "\n\n"
        "-not an item"
    )
    html = plain_text_html(text)
    assert html == (
        "<h1>Access control</h1>"
        "<p>Who may reach what,<br>"
        "and why &lt;script&gt;alert(1)&lt;/script&gt; &amp; how.</p>"
        "<ul><li>Least privilege</li><li>Reviewed quarterly</li></ul>"
        "<ol><li>Request</li><li>Approve</li></ol>"
        "<p>Closing words<br>####### Not a heading</p>"
        "<p>-not an item</p>"
    )
    assert sanitize_rich_text_html(html) == html
    assert plain_text_html("") == ""
    assert plain_text_html("###### Six") == "<h6>Six</h6>"


# -- rich text a request supplies ---------------------------------------------


def test_rich_text_is_sanitised_and_bounded_before_and_after():
    assert clean_rich_text(
        "  <p>a</p><script>x</script> ", max_len=100, label="notes"
    ) == ("<p>a</p>x")
    assert clean_rich_text(None, max_len=10, label="notes") == ""
    # Escaping lengthens "&" to "&amp;", past the limit the value met as sent.
    for value, limit in (("x" * 11, 10), ("<p>a & b</p>", 12)):
        with pytest.raises(DomainError) as refused:
            clean_rich_text(value, max_len=limit, label="notes")
        assert (refused.value.status_code, refused.value.detail) == (
            400,
            "notes is too long",
        )


def _sanitises(source: str) -> list[int]:
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and (
            (
                isinstance(node.func, ast.Name)
                and node.func.id == "sanitize_rich_text_html"
            )
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "sanitize_rich_text_html"
            )
        )
    )


def test_rich_text_is_sanitised_only_through_the_shared_helper():
    found = {
        str(name_in(path, SOURCES))
        for path in sorted(SOURCES.rglob("*.py"))
        if _sanitises(path.read_text(encoding="utf-8"))
    }
    assert found == {"services/text.py"}


def test_the_sweep_finds_the_sanitiser_called_by_hand():
    source = """
from mosp.security import rich_text


def save(payload):
    body = sanitize_rich_text_html(payload.body)
    notes = rich_text.sanitize_rich_text_html(payload.notes)
"""
    assert _sanitises(source) == [6, 7]
