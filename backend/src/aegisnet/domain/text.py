"""Characters that change what a text says without appearing in it (T-4.4).

There are two answers, for two kinds of text. Evidence is not edited: a note, a hostname or a
report shows each of these written out as its own code point, because a case about somebody who
used one has to show that they did. What a model wrote is evidence of nothing, so there they are
taken out before anything else reads it, and what the filter read is what the reader gets.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Final

INVISIBLE: Final = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    "\u3164\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)
"""What Unicode calls default-ignorable, less U+FE00 to U+FE0F, which every other emoji carries and
which change nothing but its colour. Among the rest are the overrides that reverse the reading
order, the spaces of no width, and the tag characters, which spell out whole sentences unseen."""

_DASHES: Final = frozenset("\u2010\u2011\u2012\u2212")
# The Turkish two. Unicode has no plainer form for them, and to a pattern that ignores case either
# of them is an "i".
_LETTERS: Final = str.maketrans("\u0130\u0131", "Ii")
_BREAKS: Final = frozenset("\n\u0085\u2028\u2029")


def written_out(text: str) -> str:
    """``text`` with every invisible character replaced by its code point, such as ``<U+202E>``."""
    return INVISIBLE.sub(lambda match: f"<U+{ord(match.group()):04X}>", text)


def plain(text: str) -> str:
    """``text`` in the letters it looks as if it is written in, and nothing that cannot be seen.

    A letter can be drawn as a mathematical symbol, stand full width, or carry a stroke through it,
    and still be read as the letter. A list of phrases reads none of those, so they are folded into
    the letter first. What is left that takes no room on the page is dropped.
    """
    shown = []
    for character in unicodedata.normalize("NFKC", text).translate(_LETTERS):
        category = unicodedata.category(character)
        if character in _BREAKS:
            shown.append("\n")
        elif character in _DASHES:
            shown.append("-")
        elif category == "Zs" or character == "\t":
            shown.append(" ")
        elif category[0] not in "CMZ" and not INVISIBLE.match(character):
            shown.append(character)
    return "".join(shown)


__all__ = ["INVISIBLE", "plain", "written_out"]
