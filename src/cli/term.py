"""Terminal output that untrusted text cannot take over.

Repository files, package metadata, scanner output, advisory text and git/gh error messages all reach the terminal. A
control character in any of them could move the cursor, clear the screen, retitle the window, write to the clipboard
(OSC 52) or hide a line; a bidirectional-override character can make code read differently from what it does ("Trojan
Source"). ``SafeConsole`` rewrites the text of every rendered segment so such characters are shown as visible symbols
(``␛`` for ESC, ``<U+202E>`` for a right-to-left override) while Rich's own styling and cursor control still work. The
reviewer therefore sees that something unusual is in the content instead of having it silently removed.
"""
from __future__ import annotations

import re

from rich.console import Console
from rich.segment import Segment

_C0 = {i: chr(0x2400 + i) for i in range(0x20) if i not in (0x09, 0x0A)}   # ␀ ... ␟ (tab and newline stay)
_C0[0x7F] = "␡"                                                         # ␡
_BIDI = "؜‎‏‪‫‬‭‮⁦⁧⁨⁩"
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f\x80-\x9f" + _BIDI + "]")


def _visible(m: re.Match) -> str:
    c = m.group(0)
    o = ord(c)
    if o in _C0:
        return _C0[o]
    if 0x80 <= o <= 0x9F:
        return f"\\x{o:02x}"
    return f"<U+{o:04X}>"


def visible(text) -> str:
    """``text`` with terminal control, C1 and bidi-override characters replaced by visible markers."""
    return _UNSAFE.sub(_visible, "" if text is None else str(text))


class SafeConsole(Console):
    """A Rich console whose rendered text can never carry raw control sequences from the content being printed."""

    def _render_buffer(self, buffer):  # noqa: D401 - Rich internal hook, stable across Rich 13-15
        return super()._render_buffer(
            seg if seg.control or not _UNSAFE.search(seg.text) else Segment(visible(seg.text), seg.style, seg.control)
            for seg in buffer)
