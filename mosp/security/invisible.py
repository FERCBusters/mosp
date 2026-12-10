"""Characters that draw as nothing.

Unicode's default-ignorable code points and format characters (joiners,
variation selectors, tag characters, fillers, bidirectional and annotation
controls) show as nothing by themselves, yet a run of them can spell text a
model reads, or pad a name so that what follows it is pushed out of sight.
Text an application keeps from outside and shows to people keeps only those
that change how the visible text around them is drawn, where they change it
visibly: a text or emoji presentation selector right after a symbol, a zero
width joiner between two symbols (as emoji sequences need), and a joiner or
non-joiner between two letters of a script whose letters join (Arabic, Syriac,
N'Ko, Mongolian and the Indic scripts). Everything else is removed, so no run
of them, and no choice among them after an ordinary letter, can carry text.
"""

from __future__ import annotations

import re
import sys
import unicodedata

from mosp.security.names import DEFAULT_IGNORABLE
from mosp.security.regex import scan_pattern


def _ranges(codes: list[int]) -> str:
    """A character class body for the given code points, as ranges."""
    parts: list[str] = []
    start = previous = codes[0]
    for code in codes[1:] + [-1]:
        if code != previous + 1:
            parts.append(
                re.escape(chr(start))
                + ("" if start == previous else "-" + re.escape(chr(previous)))
            )
            start = code
        previous = code
    return "".join(parts)


_IGNORABLE = _ranges(
    [code for low, high in DEFAULT_IGNORABLE for code in range(low, high + 1)]
)
# Every format character (Cf) as well, such as the interlinear annotation and
# Egyptian hieroglyph format controls, which are not default-ignorable.
_FORMAT = _ranges(
    [c for c in range(sys.maxunicode + 1) if unicodedata.category(chr(c)) == "Cf"]
)
_RUN = scan_pattern(f"[{_IGNORABLE}{_FORMAT}]+")
_PRESENTATION = frozenset("\ufe0e\ufe0f")
_ZERO_WIDTH_JOINER = "\u200d"
_JOINERS = frozenset({"\u200c", _ZERO_WIDTH_JOINER})
# Skin tone modifiers, which an emoji sequence may join after.
_MODIFIERS = range(0x1F3FB, 0x1F400)
# Scripts whose letters join or form conjuncts, where a joiner or non-joiner
# between two letters changes how they are drawn.
_JOINING = (
    range(0x0600, 0x0900),
    range(0x0900, 0x0E00),
    range(0x0F00, 0x1000),
    range(0x1800, 0x18B0),
    range(0xA840, 0xA880),
    range(0xFB50, 0xFE00),
    range(0xFE70, 0xFF00),
)
# Characters that draw as blank space without being one (Hangul fillers, the
# blank Braille pattern, the object replacement character and a blank musical
# symbol); text keeps them only as a space.
BLANKS = frozenset("\u115f\u1160\u3164\uffa0\u2800\ufffc\U0001d159")
# Those that are not default-ignorable, which drawn() would otherwise keep.
_SPACED = {ord(c): " " for c in "\u2800\ufffc\U0001d159"}


def spaced(text: str) -> str:
    """``text`` with each blank character that :func:`drawn` keeps as a space
    (the fillers it removes). Applied before :func:`drawn`, so a selector or
    joiner kept for a blank character before it became a space cannot
    survive it."""
    return text.translate(_SPACED)


def _symbol(c: str) -> bool:
    """Whether a presentation selector after ``c`` may change how it is drawn:
    a symbol (most emoji are), or a punctuation mark with an emoji form."""
    return unicodedata.category(c) in ("So", "Sm") or c in "\u203c\u2049"


def _joins(c: str) -> bool:
    return any(ord(c) in block for block in _JOINING)


def _kept(run: re.Match[str]) -> str:
    text, start, end = run.string, run.start(), run.end()
    if start == 0:
        return ""
    before, after = text[start - 1], text[end : end + 1]
    kept = run.group()
    shown = ""
    if kept[0] in _PRESENTATION and _symbol(before):
        shown, kept = kept[0], kept[1:]
    joiner = next((c for c in kept if c in _JOINERS), None)
    if joiner and after:
        emoji = (
            joiner == _ZERO_WIDTH_JOINER
            and _symbol(after)
            and (shown or _symbol(before) or ord(before) in _MODIFIERS)
        )
        if emoji or (_joins(before) and _joins(after)):
            shown += joiner
    return shown


def drawn(text: str) -> str:
    """``text`` without the characters that draw as nothing, bar those that
    visibly change how the characters around them are drawn."""
    return _RUN.sub(_kept, text)
