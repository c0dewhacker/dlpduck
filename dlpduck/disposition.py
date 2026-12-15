"""One policy for initial assessment and every reassessment."""
from dlpduck.types import DLPHit, DocumentText


def decide(
    text: DocumentText,
    hits: list[DLPHit],
    quarantine_on_degraded: bool,
    min_page_ocr_confidence: float = 0.0,
) -> tuple[str, str | None]:
    if quarantine_on_degraded:
        if text.failed_page_count:
            return "quarantine", "degraded_extraction"
        if text.page_count > 0 and not text.lines:
            return "quarantine", "no_text_extracted"
        if text.degraded:
            return "quarantine", "degraded_extraction"
        # Text read this unsurely was not really read: no rule matching it
        # is not evidence the page is clean. Checked before the hits so the
        # reason says why the document could not be trusted, not merely
        # that something in it matched.
        lowest = text.lowest_page_ocr_confidence
        if lowest is not None and lowest < min_page_ocr_confidence:
            return "quarantine", "low_ocr_confidence"
    if any(h.action == "quarantine" for h in hits):
        return "quarantine", "dlp_hit"
    return "archive", None
