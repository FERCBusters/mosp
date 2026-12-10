"""Links and paths users store or pages navigate to (no network request)."""

from __future__ import annotations

import unicodedata
from urllib.parse import urlsplit

from mosp.security.invisible import BLANKS
from mosp.services.errors import DomainError

# Controls, format characters, unassigned, private-use and surrogate code
# points, separators and marks (variation selectors and the combining
# grapheme joiner among them): none is drawn as what it is.
_HIDDEN = frozenset({"Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp", "Mn", "Me"})
_REFUSED = "Use an HTTP or HTTPS URL without embedded credentials or control characters"


def misleading(text: str) -> bool:
    """Whether a link holds a character that is shown as something it is not:
    a control (C1 included), a format character such as the right-to-left
    override, a line or paragraph separator, a space other than the ASCII
    one, a blank letter, a combining mark or variation selector, or any other
    character that draws as nothing; or, in its host, any character outside
    ASCII that is not a letter or digit (a division slash drawn like "/")."""
    if any(
        c in BLANKS
        or unicodedata.category(c) in _HIDDEN
        or (unicodedata.category(c) == "Zs" and c != " ")
        for c in text
    ):
        return True
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        return False
    return any(not c.isascii() and not c.isalnum() for c in host)


def external_url(value: str | None, *, allow_relative: bool = False) -> str | None:
    """A stored link: an HTTP or HTTPS URL without credentials, or (with
    ``allow_relative``) a path on this site. Backslashes, ASCII controls and
    every character ``misleading`` names are refused anywhere: a browser reads
    "/\\host" as "//host"."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        if (
            len(value) > 2048
            or "\\" in value
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or misleading(value)
        ):
            raise ValueError()
        if allow_relative and same_site_path(value) == value:
            return value
        url = urlsplit(value)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or url.username
            or url.password
        ):
            raise ValueError()
        _ = url.port
    except ValueError:
        raise ValueError(_REFUSED) from None
    return value


def checked_link(
    value: str | None, *, refusal: str | None = None, allow_relative: bool = False
) -> str | None:
    """``external_url`` for a value a request supplies: a link it refuses is
    refused with 400 and ``refusal``, or the check's own reason. Blank is
    None."""
    try:
        return external_url(value, allow_relative=allow_relative)
    except ValueError as exc:
        raise DomainError(400, refusal or str(exc)) from None


def shown_link(value: object) -> str | None:
    """A web link fit to draw, from text the application did not check as it
    arrived (imported guidance, fields of collected evidence), or None for
    anything ``external_url`` refuses."""
    if not isinstance(value, str):
        return None
    try:
        return external_url(value)
    except ValueError:
        return None


def same_site_path(value: str | None) -> str | None:
    """``value`` when it is a path on this site a browser cannot read as
    another site's, otherwise None (the caller falls back to a fixed page).

    Browsers resolve dot segments, including percent-encoded ones, before they
    navigate, so a path such as ``/.//host`` would become the network-path
    reference ``//host``; such paths, encoded separators and backslashes are
    refused.
    """
    raw = (value or "").strip()
    if not raw:
        return None
    path = raw.split("?", 1)[0].split("#", 1)[0]
    if (
        raw.startswith("/")
        and not raw.startswith("//")
        and "://" not in raw
        and "\\" not in raw
        and not any(ord(c) < 32 or ord(c) == 127 for c in raw)
        and not any(code in path.lower() for code in ("%2e", "%2f", "%5c"))
        and not any(segment in {".", ".."} for segment in path.split("/"))
    ):
        return raw
    return None
