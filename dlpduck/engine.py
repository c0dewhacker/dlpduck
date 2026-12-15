"""The DLP engine: run every rule against every line (or, for document-scope
rules, the joined text), collect every match, and mask before anything is
stored.
"""

from __future__ import annotations

import logging
import time
from bisect import bisect_left
from functools import cached_property

from dlpduck.masking import correlate, mask
from dlpduck.ocrtext import clean, fix_digits
from dlpduck.rules import Rule
from dlpduck.tracing import content_trace_enabled
from dlpduck.types import DLPHit, DocumentText, RuleBudgetExceeded, TextLine

logger = logging.getLogger("dlpduck.engine")


class _Budget:
    """A per-rule, per-document wall-clock guard against catastrophic
    backtracking (ReDoS).

    This used to be SIGALRM, which CPython only permits from the main
    thread — so it silently did nothing for the console, which runs sync
    route handlers, including reprocessing, in a worker thread, leaving
    exactly the path that re-scans stored text with no guard at all. The
    `regex` module takes a `timeout` on each call and enforces it itself,
    on any thread, so the guard now holds everywhere.

    The budget spans the whole rule, not each call: a rule gets one
    deadline per document and every subsequent line's match must finish
    within what's left of it — otherwise a document with 10,000 lines
    would be allowed 10,000 times the configured budget.
    """

    __slots__ = ("deadline", "enabled")

    def __init__(self, seconds: float):
        self.enabled = seconds > 0
        self.deadline = time.monotonic() + seconds if self.enabled else 0.0

    def remaining(self) -> float | None:
        """Seconds left, or None when the budget is disabled. Raises once
        the deadline has already passed."""
        if not self.enabled:
            return None
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("rule budget exhausted")
        return left


class _Views:
    """The texts a document is matched as, each per line and joined.

    `clean` (dash/space variants folded) is what every rule sees. `fixed`
    additionally reads look-alike letters as digits; only checksum rules
    see it, and only when it differs from `clean` at all. Both are
    length-preserving, so a match in either keeps the original line's
    offsets.
    """

    def __init__(self, text: DocumentText):
        self.text = text

    @cached_property
    def clean_lines(self) -> list[str]:
        return [clean(line.text) for line in self.text.lines]

    @cached_property
    def fixed_lines(self) -> list[str] | None:
        fixed = [fix_digits(line.text) for line in self.text.lines]
        return None if fixed == self.clean_lines else fixed

    @cached_property
    def clean_full(self) -> str:
        return "\n".join(self.clean_lines)

    @cached_property
    def fixed_full(self) -> str | None:
        return None if self.fixed_lines is None else "\n".join(self.fixed_lines)

    def passes(self, rule: Rule) -> list[tuple[list[str], str]]:
        out = [(self.clean_lines, self.clean_full)]
        if rule.validator_name and self.fixed_lines is not None:
            out.append((self.fixed_lines, self.fixed_full or ""))
        return out


# A validated match is split at most this many ways when it fails its
# checksum whole — bounded, because every split is another regex run
# inside the rule's time budget.
_MAX_SPLIT_POINTS = 24


def _validated_spans(
    rule: Rule, s: str, start: int, end: int, budget: _Budget
) -> list[tuple[int, int]]:
    """Spans of s[start:end] that the rule accepts.

    The whole match, if its validator passes. Otherwise — for a rule with
    a checksum — the longest sub-spans that both fully match the rule's
    own pattern and pass the checksum, cut only where a separator meets a
    character. That finds a card number with a security code after it
    ("4111 1111 1111 1111 123"), where the greedy match swallowed the code
    and failed Luhn as a whole; cutting only at separators keeps it from
    inventing a value out of the middle of an unbroken digit run.
    """
    if rule.validator(s[start:end]):
        return [(start, end)]
    if rule.validator_name is None:
        return []
    starts = [start] + [
        i for i in range(start + 1, end) if not s[i - 1].isalnum() and s[i].isalnum()
    ][:_MAX_SPLIT_POINTS]
    ends = [end] + [
        i for i in range(start + 1, end) if s[i - 1].isalnum() and not s[i].isalnum()
    ][:_MAX_SPLIT_POINTS]
    candidates = sorted(
        ((a, b) for a in starts for b in ends if b > a and (a, b) != (start, end)),
        key=lambda span: (span[0] - span[1], span[0]),  # longest first, then leftmost
    )
    chosen: list[tuple[int, int]] = []
    for a, b in candidates:
        if any(a < cb and ca < b for ca, cb in chosen):
            continue
        if rule.regex.fullmatch(s, a, b, timeout=budget.remaining()) and rule.validator(s[a:b]):
            chosen.append((a, b))
    return sorted(chosen)


class DLPEngine:
    def __init__(self, rules: list[Rule], hmac_key: bytes, rule_budget_seconds: float = 2.0):
        self.rules = rules
        self.key = hmac_key
        self.rule_budget_seconds = rule_budget_seconds

    def scan(self, text: DocumentText) -> list[DLPHit]:
        hits: list[DLPHit] = []
        views = _Views(text)
        for rule in self.rules:
            budget = _Budget(self.rule_budget_seconds)
            found: list[DLPHit] = []
            try:
                for lines, full in views.passes(rule):
                    if rule.scope == "line":
                        candidates = self._scan_lines(rule, text, lines, views, budget)
                    else:
                        candidates = self._scan_document(rule, text, full, views, budget)
                    # A later pass only adds what an earlier one missed: the
                    # same value read both ways is one finding, not two.
                    for hit in candidates:
                        if not any(_same_place(hit, prior) for prior in found):
                            found.append(hit)
            except TimeoutError:
                raise RuleBudgetExceeded(rule.id) from None
            if found:
                logger.debug("rule %s: %d hit(s)", rule.id, len(found))
            hits.extend(found)
        return hits

    def _scan_lines(
        self, rule: Rule, text: DocumentText, lines: list[str], views: _Views, budget: _Budget
    ) -> list[DLPHit]:
        out: list[DLPHit] = []
        for line, view in zip(text.lines, lines, strict=True):
            if not rule.in_range(line):
                continue
            # finditer + group(0): capture groups no longer corrupt the
            # match the way v1's findall()-based extraction did.
            for m in rule.regex.finditer(view, timeout=budget.remaining()):
                spans = _validated_spans(rule, view, m.start(), m.end(), budget)
                if not spans:
                    continue
                if rule.ctx_regex and not self._context_near(rule, text, line, views, budget):
                    continue
                out.extend(self._hit(rule, line, a, b, view[a:b]) for a, b in spans)
        return out

    def _scan_document(
        self, rule: Rule, text: DocumentText, full: str, views: _Views, budget: _Budget
    ) -> list[DLPHit]:
        # Line-scoped rules cannot see a value the OCR wrapped across a
        # line break. Document-scope rules run against the joined text and
        # map the offset back to a line, so the hit still has a position.
        out: list[DLPHit] = []
        for m in rule.regex.finditer(full, timeout=budget.remaining()):
            for a, b in _validated_spans(rule, full, m.start(), m.end(), budget):
                line = text.line_at(a)
                # The same position window a line-scope rule gets, judged by
                # the line the match starts on. It used to be skipped here
                # entirely, so a document-scope banner rule limited to the
                # first lines of a page silently matched anywhere.
                if not rule.in_range(line):
                    continue
                if rule.ctx_regex and not self._context_near(rule, text, line, views, budget):
                    continue
                # Rebase onto the line the hit is recorded against. These
                # offsets are read back much later (the console's reveal)
                # with only line_number for context, so a document-global
                # offset would slice the wrong text — or nothing at all. An
                # end past the line's own length is fine and meaningful: it
                # says the value continued across the line break, which is
                # exactly what document scope exists to catch.
                base = text.offset_of(line.line_number)
                out.append(self._hit(rule, line, a - base, b - base, full[a:b]))
        return out

    def _context_near(
        self, rule: Rule, text: DocumentText, line: TextLine, views: _Views, budget: _Budget
    ) -> bool:
        assert rule.ctx_regex is not None
        lo = line.line_number - rule.ctx_window
        hi = line.line_number + rule.ctx_window
        # Lines are held in line_number order, so the window is a slice.
        # Walking every line of the document for every candidate made a
        # context rule O(lines x matches) on exactly the long documents
        # where the per-rule time budget is tightest.
        start = bisect_left(text.lines, lo, key=lambda candidate: candidate.line_number)
        for index in range(start, len(text.lines)):
            if text.lines[index].line_number > hi:
                break
            if rule.ctx_regex.search(views.clean_lines[index], timeout=budget.remaining()):
                return True
        return False

    def _hit(self, rule: Rule, line: TextLine, start: int, end: int, raw: str) -> DLPHit:
        # The one place in this module the raw matched value exists as a
        # value rather than a position — gated the same as pipeline.py's
        # full-document dump, and off by default for the same reason:
        # DLPHit itself deliberately never carries `raw`, only the masked
        # form and a keyed digest.
        if content_trace_enabled():
            logger.debug(
                "rule %s matched p%d L%d [%d:%d]: %r",
                rule.id, line.page_number, line.line_number, start, end, raw,
            )
        return DLPHit(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            action=rule.action,
            page_number=line.page_number,
            line_number=line.line_number,
            line_on_page=line.line_on_page,
            start=start,
            end=end,
            masked_text=mask(raw, rule.mask_keep),
            match_hmac=correlate(raw, self.key),
            validator=rule.validator_name,
        )


def _same_place(a: DLPHit, b: DLPHit) -> bool:
    """Are two hits of one rule the same finding?

    Overlapping text on the same line, or the same value at the same page
    position — which is a line and its second reading from a scanner's
    text layer (extract._with_alternates), both reporting one value.
    """
    if a.line_number == b.line_number:
        return a.start < b.end and b.start < a.end
    return (
        a.page_number == b.page_number
        and a.line_on_page == b.line_on_page
        and a.match_hmac == b.match_hmac
    )
