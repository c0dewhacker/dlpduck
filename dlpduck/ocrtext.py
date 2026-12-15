"""Matching views of extracted text: what rules run against, as opposed to
what is stored.

OCR output is noisy in ways a regex cannot reasonably anticipate one rule
at a time: a scanner renders a hyphen as an en dash, a space as a
no-break space, a 1 as a lower-case l. Rather than make every pattern
tolerate every variant, the engine matches against normalised views.

Every view here is LENGTH-PRESERVING — one character in, one character
out. That is what lets a hit found in a view keep its offsets: start/end
are stored against the line and sliced from the original text later (the
console's reveal), so a view that shifted characters would point that
slice at the wrong text.
"""

from __future__ import annotations

import regex

# Dash and space look-alikes that scanners and OCR emit in place of ASCII.
_DASHES = "‐‑‒–—―−﹘﹣－"
_SPACES = "\t               　"
_CLEAN = str.maketrans({**{c: "-" for c in _DASHES}, **{c: " " for c in _SPACES}})

# Letters OCR reads in place of digits. Applied only inside a run that
# already holds a real digit, and only for rules with a checksum
# validator — the checksum is what makes a guessed digit safe to act on.
_LOOKALIKES = {"O": "0", "o": "0", "I": "1", "l": "1", "|": "1", "S": "5", "s": "5", "B": "8", "Z": "2", "z": "2"}
_LOOKALIKE_RUN = regex.compile("[0-9" + regex.escape("".join(_LOOKALIKES)) + "]+")
_DIGIT_FIX = str.maketrans(_LOOKALIKES)


def clean(text: str) -> str:
    """Dash and space variants folded to ASCII. Safe for every rule."""
    return text.translate(_CLEAN)


def fix_digits(text: str) -> str:
    """`clean`, plus look-alike letters read as digits where they sit in a
    run with at least one real digit: "4lll 1111" -> "4111 1111". A run
    with no digit ("ISO", "Bill") is left alone.

    Only for checksum-validated rules. Unvalidated, this would turn the
    "B" of a NI number prefix into an 8 and invent matches out of words.
    """
    text = clean(text)

    def sub(match: regex.Match) -> str:
        run = match.group(0)
        if not any(c.isdigit() for c in run):
            return run
        return run.translate(_DIGIT_FIX)

    return _LOOKALIKE_RUN.sub(sub, text)
