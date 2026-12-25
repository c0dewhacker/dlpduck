"""Extract native PDF text or use RapidOCR, selected independently per page.
"""

from __future__ import annotations

import ctypes
import logging
from dataclasses import dataclass

import numpy as np
import pypdfium2 as pdfium
import regex
from pypdfium2 import raw as pdfium_c
from rapidocr_onnxruntime import RapidOCR

from dlpduck.pdfium import PDFIUM_LOCK, is_password_error, open_document
from dlpduck.types import DocumentText, EncryptedDocument, PageTooLarge, TextLine, TooManyPages

logger = logging.getLogger("dlpduck.extract")


@dataclass
class _Box:
    x0: float
    cy: float
    height: float
    text: str
    score: float | None  # OCR confidence; None for a native text run
    x1: float = 0.0
    top: float = 0.0
    bottom: float = 0.0
    # A native run drawn in render mode 3 — present in the file but never
    # painted. On a scan this is the scanner's own OCR layer: someone
    # else's guess at the image, not text the author wrote.
    invisible: bool = False


@dataclass(frozen=True)
class _Row:
    text: str
    source: str  # "native" | "ocr"
    confidence: float | None
    cy: float = 0.0
    # For a second reading of a line (see _with_alternates): the index of
    # the row it re-reads, whose page position it shares.
    anchor: int | None = None


@dataclass(frozen=True)
class _PageResult:
    rows: list[_Row]
    kind: str  # "native" | "ocr" | "mixed" | "blank"
    confidence: float | None  # mean OCR confidence over the page, if OCR ran


class LineExtractor:
    NATIVE_MIN_CHARS = 20  # per page; this used to be per document
    # A PDF declares its own page size, so a hostile (or just broken) one
    # can ask for a page metres across. Rasterising that at the configured
    # dpi would allocate a bitmap of hundreds of megapixels — a decompression
    # bomb by another name. Scale the dpi down for the offending page so a
    # genuinely large plan drawing still gets read, just coarsely — and
    # refuse the page outright if it cannot fit even at MIN_DPI, rather
    # than clamping to a floor and allocating the bitmap anyway.
    MAX_RASTER_PIXELS = 40_000_000  # ~40MP, about 120MB of RGB pixels
    MIN_DPI = 36  # below this OCR is worthless anyway — refuse instead

    # A page OCR reads nothing from is degraded — unless it is genuinely
    # blank. "Genuinely" is measured, not assumed: at most this fraction of
    # the rendered page may be dark. The default is deliberately tight —
    # about 200 pixels on an A4 page at 150 dpi, less ink than a nine-digit
    # identifier — so a page carrying a short value OCR failed to read still
    # fails closed; it exists for the blank backs of duplex scans, which
    # used to quarantine every such document as degraded. 0 restores the old
    # behaviour of treating every empty page as degraded.
    BLANK_MAX_INK = 0.0001
    _INK_LEVEL = 128  # a pixel darker than this (0-255) counts as ink

    def __init__(
        self,
        dpi: int = 150,
        *,
        isolate: bool = False,
        timeout: float = 120,
        max_pages: int | None = None,
        memory_mb: int | None = None,
        blank_max_ink: float | None = None,
        verify_native: bool = False,
    ):
        self.dpi = dpi
        self.verify_native = verify_native
        if blank_max_ink is not None:
            self.BLANK_MAX_INK = blank_max_ink
        self.isolate = isolate
        self.timeout = timeout
        # Checked on open, before any page is rendered, and inside the
        # worker when isolated — counting pages means parsing the PDF,
        # which is exactly the work that must not happen in the daemon.
        self.max_pages = max_pages
        self.memory_mb = memory_mb
        # One page per worker process at the pipeline level — stop
        # ONNXRuntime grabbing every core inside every worker and fighting
        # the pool for them.
        self._ocr: RapidOCR | None = None

    def extract(self, pdf_bytes: bytes) -> DocumentText:
        if self.isolate:
            from dlpduck.extract_worker import extract_isolated

            return extract_isolated(
                pdf_bytes, self.dpi, self.NATIVE_MIN_CHARS, self.timeout,
                max_pages=self.max_pages, memory_mb=self.memory_mb,
                blank_max_ink=self.BLANK_MAX_INK, verify_native=self.verify_native,
            )
        return self._extract(pdf_bytes)

    def _extract(self, pdf_bytes: bytes) -> DocumentText:
        with PDFIUM_LOCK:
            try:
                document = open_document(pdf_bytes)
            except pdfium.PdfiumError as exc:
                if is_password_error(exc):
                    raise EncryptedDocument() from None
                raise

            with document:
                # Before any page is loaded: without a form environment
                # PDFium neither reports field values nor draws them, so a
                # filled-in form looked empty even to OCR.
                document.init_forms()
                if self.max_pages is not None and len(document) > self.max_pages:
                    raise TooManyPages(len(document))
                out = DocumentText(page_count=len(document))
                n = 0
                for idx in range(len(document)):
                    page = document[idx]
                    try:
                        result = self._page_rows(page)
                        annotated = _annotation_text(document, page)
                    except Exception:
                        logger.debug("page %d failed to extract", idx + 1, exc_info=True)
                        out.degraded = True  # -> quarantine, never silently drop a page
                        out.failed_page_count += 1
                        continue
                    finally:
                        page.close()
                    # Judged on the page itself: an annotation being readable
                    # says nothing about a page that was not.
                    unread = not result.rows and result.kind != "blank"
                    rows = _with_annotations(result.rows, annotated)
                    # A second reading shares the position of the row it
                    # re-reads, so header/footer windows count only the
                    # page's real lines.
                    positions = []
                    primary = 0
                    for row in rows:
                        if row.anchor is None:
                            positions.append(primary)
                            primary += 1
                        else:
                            positions.append(row.anchor)
                    if result.kind == "blank":
                        out.blank_page_count += 1
                    elif unread:
                        out.degraded = True
                    if result.kind in ("ocr", "mixed", "blank"):
                        out.ocr_page_count += 1
                    logger.debug(
                        "page %d: %s, %d line(s)%s",
                        idx + 1, result.kind, len(rows),
                        f", confidence={result.confidence:.2f}"
                        if result.confidence is not None else "",
                    )
                    for on_page, row in zip(positions, rows, strict=True):
                        out.add_line(
                            TextLine(
                                line_number=n,
                                page_number=idx + 1,
                                line_on_page=on_page,
                                lines_on_page=primary,
                                text=row.text,
                                source=row.source,
                                confidence=row.confidence,
                            )
                        )
                        n += 1
                return out

    def _safe_dpi(self, page) -> int:
        """The configured dpi, reduced so this page fits MAX_RASTER_PIXELS.

        Raises PageTooLarge when it cannot fit even at MIN_DPI. Clamping to
        a floor and rasterising anyway would defeat the cap entirely: a
        200-inch page at the floor is still 52 megapixels, and a
        20,000-inch one is half a trillion — which is precisely the bomb
        the cap exists to stop. A page that cannot be rendered safely is a
        page that cannot be read, and extract() already treats that as
        degraded, which quarantines the document. Failing closed on a
        page nobody can OCR beats allocating a terabyte to prove it.
        """
        width, height = page.get_size()
        width_in = max(width, 1) / 72
        height_in = max(height, 1) / 72
        pixels = width_in * height_in * self.dpi * self.dpi
        if pixels <= self.MAX_RASTER_PIXELS:
            return self.dpi
        scale = (self.MAX_RASTER_PIXELS / pixels) ** 0.5
        reduced = int(self.dpi * scale)
        if reduced < self.MIN_DPI:
            raise PageTooLarge(
                f"page is {width_in:.0f}x{height_in:.0f}in — cannot be rasterised "
                f"under {self.MAX_RASTER_PIXELS} pixels without dropping below "
                f"{self.MIN_DPI} dpi"
            )
        return reduced

    def _page_rows(self, page) -> _PageResult:
        has_images = any(page.get_objects(filter=[pdfium_c.FPDF_PAGEOBJ_IMAGE]))
        rotation = page.get_rotation()
        native_boxes: list[_Box] = []
        text_page = page.get_textpage()
        try:
            native = [
                line.strip() for line in text_page.get_text_bounded().splitlines() if line.strip()
            ]
            enough_native = sum(len(line) for line in native) >= self.NATIVE_MIN_CHARS
            # Positioned native runs, only for a page that also has images:
            # those rows have to be interleaved with what OCR finds in them.
            # Not collected otherwise — it is a text query per run, and most
            # pages are plain native text that never needs it.
            if enough_native and has_images and rotation == 0:
                native_boxes = self._native_boxes(page, text_page)
        finally:
            text_page.close()
        # PDFium reports bounded text bottom-to-top for quarter-turn pages.
        # Restore the content order used by unrotated and other rotated pages.
        if rotation == 90:
            native.reverse()
        # With verify_native a page that has a text layer is read by OCR too,
        # and anything OCR sees that the text layer does not account for is
        # kept as a second reading. The text layer is not always what is
        # shown: a font with no Unicode mapping extracts as its raw character
        # codes, which look like ordinary text, and text hidden under a
        # picture of other text is "visible" to the extractor and not to a
        # reader. Without this, such a page is read once, from the layer.
        verify = self.verify_native and enough_native
        if enough_native and not has_images and not verify:
            return _PageResult([_Row(t, "native", None) for t in native], "native", None)

        scale = self._safe_dpi(page) / 72
        bitmap = page.render(scale=scale)
        if self._ocr is None:
            self._ocr = RapidOCR(intra_op_num_threads=1, inter_op_num_threads=1)
        ocr = self._ocr
        try:
            pixels = bitmap.to_numpy()
            result, _ = ocr(pixels)
            # A page scanned sideways reads as confident fragments — RapidOCR
            # scored one 0.965, as high as a clean page — so confidence
            # cannot catch it. Its shape can: text lines detected on a
            # quarter-turned page come back taller than they are wide.
            # Read it both ways round with the angle classifier OFF — with it
            # on, the upside-down turn reads as well as the upright one,
            # line by line, but in reverse line order, which moves headers
            # to the foot of the page. Off, the wrong way up reads as noise.
            # Then read the winner normally. Only where no visible native
            # text is placed by page position, which a rotated bitmap's
            # coordinates would not match.
            if result and _looks_sideways(result) and not any(
                not b.invisible for b in native_boxes
            ):
                turns = max(
                    (1, 3),
                    key=lambda k: _amount_read(
                        ocr(np.ascontiguousarray(np.rot90(pixels, k)), use_cls=False)[0]
                        or []
                    ),
                )
                turned, _ = ocr(np.ascontiguousarray(np.rot90(pixels, turns)))
                if turned and _amount_read(turned) > _amount_read(result):
                    result = turned
            ink = self._ink_ratio(pixels) if not result else None
        finally:
            bitmap.close()

        ocr_boxes = [
            _Box(
                x0=min(p[0] for p in bbox) / scale,
                x1=max(p[0] for p in bbox) / scale,
                top=min(p[1] for p in bbox) / scale,
                bottom=max(p[1] for p in bbox) / scale,
                cy=sum(p[1] for p in bbox) / 4 / scale,
                height=(max(p[1] for p in bbox) - min(p[1] for p in bbox)) / scale,
                text=txt,
                score=score,
            )
            for bbox, txt, score in (result or [])
        ]
        conf = sum(b.score or 0.0 for b in ocr_boxes) / len(ocr_boxes) if ocr_boxes else None

        # A page with real native text AND images: keep the native text —
        # exact, where OCR of the same glyphs is an approximation — and
        # add only what OCR read from outside it, i.e. text that lives in
        # the images. This used to discard the native layer entirely and
        # rely on OCR for the whole page, so a logo on a letterhead was
        # enough to downgrade every line to an OCR guess.
        #
        # INVISIBLE native text is the exception. On a "searchable PDF"
        # from a scanner it is the scanner's own OCR of the image, and it
        # is not exact: it used to win over our reading, so a card number
        # the scanner misread ("4111 1lll ...") replaced the one we read
        # correctly and the document archived clean. Our OCR is primary
        # for what the invisible layer covers; where the two disagree, the
        # layer's reading is kept as a second line so rules see both.
        if native_boxes:
            visible = [b for b in native_boxes if not b.invisible]
            hidden = [b for b in native_boxes if b.invisible]
            extra = [b for b in ocr_boxes if not _is_reread(b, visible)]
            rows = self._cluster(visible + extra)
            if hidden:
                rows = self._with_alternates(rows, self._cluster(hidden))
            ocr_used = bool(extra)
            if verify:
                # _is_reread decides by position, so OCR text sitting over
                # native text is taken for a re-read even when it says
                # something else. Judge by what the text says.
                rows, differed = self._add_disagreements(rows, ocr_boxes)
                ocr_used = ocr_used or differed
            return _PageResult(
                rows, "mixed" if ocr_used else "native", conf if ocr_used else None
            )

        if verify:
            # A page read from its text layer, checked against OCR.
            rows, differed = self._add_disagreements(
                [_Row(t, "native", None) for t in native], ocr_boxes
            )
            return _PageResult(rows, "mixed" if differed else "native", conf if differed else None)

        if not ocr_boxes:
            if ink is not None and self.BLANK_MAX_INK > 0 and ink <= self.BLANK_MAX_INK:
                return _PageResult([], "blank", None)
            return _PageResult([], "ocr", None)
        return _PageResult(
            [_Row(t, "ocr", conf) for t in self._cluster_rows(ocr_boxes)], "ocr", conf
        )

    @staticmethod
    def _native_boxes(page, text_page) -> list[_Box]:
        """Native text runs with their positions, in top-down points from
        the crop box's top-left corner — the same frame as a rendered
        bitmap, which shows the crop box, not the media box. Measuring
        from the media box put every run of a cropped page off by the
        crop margin, so no OCR re-read ever overlapped its native run
        and every line came back twice."""
        crop_left, _, _, crop_top = page.get_cropbox()
        hidden_chars = _invisible_char_centres(text_page)
        boxes = []
        for index in range(text_page.count_rects()):
            left, bottom, right, top = text_page.get_rect(index)
            text = text_page.get_text_bounded(left, bottom, right, top).strip()
            if not text:
                continue
            boxes.append(
                _Box(
                    x0=left - crop_left, x1=right - crop_left,
                    top=crop_top - top, bottom=crop_top - bottom,
                    cy=crop_top - (top + bottom) / 2, height=top - bottom, text=text,
                    score=None,
                    invisible=_mostly_invisible(hidden_chars, left, bottom, right, top),
                )
            )
        return boxes

    def _add_disagreements(
        self, rows: list[_Row], ocr_boxes: list[_Box]
    ) -> tuple[list[_Row], bool]:
        """`rows`, plus each OCR line that the rows do not account for.

        Compared by what the text says, not where it sits, so a different
        line break, or a misread character or two, is not a disagreement.
        A line that is one is kept as a second reading beside the line at
        the same relative place on the page, so it never shifts a
        header/footer window. Returns (rows, whether any line was added).
        """
        if not ocr_boxes or not rows:
            return rows, False
        # Group each primary row with the alternates already attached to it.
        groups: list[list[_Row]] = []
        for row in rows:
            if row.anchor is None or not groups:
                groups.append([row])
            else:
                groups[-1].append(row)
        haystack = "".join(_key(group[0].text) for group in groups)
        ocr_rows = self._cluster(ocr_boxes)
        added = False
        for index, line in enumerate(ocr_rows):
            key = _key(line.text)
            if len(key) < 3 or _accounted_for(key, haystack):
                continue
            anchor = min(len(groups) - 1, index * len(groups) // len(ocr_rows))
            groups[anchor].append(
                _Row(line.text, "ocr", line.confidence, line.cy, anchor=anchor)
            )
            added = True
        return [row for group in groups for row in group], added

    @staticmethod
    def _with_alternates(primary: list[_Row], layer: list[_Row]) -> list[_Row]:
        """`primary`, with each row of the invisible `layer` that reads
        differently inserted after the primary row nearest it.

        A layer row that says the same as some primary row (ignoring case,
        spacing and punctuation) adds nothing and is dropped; one that
        differs may be the only correct reading of a value, so it is kept.
        With no primary rows at all, the layer is all there is.
        """
        if not primary:
            return layer
        seen = [_key(row.text) for row in primary]
        extra: dict[int, list[_Row]] = {}
        for row in layer:
            key = _key(row.text)
            if not key or any(key in other for other in seen):
                continue
            anchor = min(range(len(primary)), key=lambda i: abs(primary[i].cy - row.cy))
            extra.setdefault(anchor, []).append(
                _Row(row.text, row.source, row.confidence, row.cy, anchor=anchor)
            )
        out: list[_Row] = []
        for index, row in enumerate(primary):
            out.append(row)
            out.extend(extra.get(index, []))
        return out

    def _ink_ratio(self, pixels) -> float:
        gray = pixels.mean(axis=2) if pixels.ndim == 3 else pixels
        return float((gray < self._INK_LEVEL).mean())

    def _cluster(self, boxes: list[_Box]) -> list[_Row]:
        """Rows from a mix of native and OCR boxes. A row is native only if
        every part of it is; otherwise it is an OCR row carrying the mean
        confidence of its OCR parts."""
        rows = []
        for row in self._group(boxes):
            scores = [b.score for b in row if b.score is not None]
            text = " ".join(b.text for b in sorted(row, key=lambda b: b.x0)).strip()
            cy = sum(b.cy for b in row) / len(row)
            if scores:
                rows.append(_Row(text, "ocr", sum(scores) / len(scores), cy))
            else:
                rows.append(_Row(text, "native", None, cy))
        return rows

    @staticmethod
    def _cluster_rows(boxes: list[_Box], tol_ratio: float = 0.5) -> list[str]:
        """Group boxes into visual rows, then order left-to-right within
        each row.

        A pure top-edge sort interleaves side-by-side boxes, so a form's
        label and its value land on different "lines" and no rule spanning
        the pair can ever match.
        """
        return [
            " ".join(b.text for b in sorted(row, key=lambda b: b.x0)).strip()
            for row in LineExtractor._group(boxes, tol_ratio)
        ]

    @staticmethod
    def _group(boxes: list[_Box], tol_ratio: float = 0.5) -> list[list[_Box]]:
        if not boxes:
            # The indexing below assumes a first box, and a caller that
            # doesn't know that shouldn't get an IndexError.
            return []

        heights = sorted(b.height for b in boxes if b.height > 0) or [12.0]
        # Positions are in page points (≈2 px at 150 dpi).
        tol = max(2.0, heights[len(heights) // 2] * tol_ratio)

        ordered = sorted(boxes, key=lambda b: b.cy)
        rows: list[list[_Box]] = []
        current = [ordered[0]]
        for b in ordered[1:]:
            # Anchor on the row's first box, not the last, to avoid drift
            # accumulating across a long row of nearly-aligned boxes.
            if b.cy - current[0].cy <= tol:
                current.append(b)
            else:
                rows.append(current)
                current = [b]
        rows.append(current)
        return rows


# Drawn by no reader as text: a link's target, and the window of a comment
# whose own annotation already carries the words.
_SILENT_ANNOTATIONS = (pdfium_c.FPDF_ANNOT_LINK, pdfium_c.FPDF_ANNOT_POPUP)


def _wide_string(call) -> str:
    """Read a string from one of PDFium's "ask for the size, then fill the
    buffer" functions. `call(buffer, bytes)` returns the size in bytes."""
    size = call(None, 0)
    if size <= 2:  # just the terminator
        return ""
    buffer = (pdfium_c.FPDF_WCHAR * (size // 2 + 1))()
    call(buffer, size)
    return ctypes.string_at(buffer, size - 2).decode("utf-16-le", errors="ignore")


def _annotation_text(document, page) -> list[tuple[float, str]]:
    """What a page's form fields and annotations say, as (how far down the
    page from 0 to 1, line of text).

    None of it is in the page's own text layer, so a card number typed into
    a form field used to be archived as clean.
    """
    out: list[tuple[float, str]] = []
    _, bottom, _, top = page.get_cropbox()
    for index in range(pdfium_c.FPDFPage_GetAnnotCount(page)):
        annot = pdfium_c.FPDFPage_GetAnnot(page, index)
        if not annot:
            continue
        try:
            subtype = pdfium_c.FPDFAnnot_GetSubtype(annot)
            if subtype in _SILENT_ANNOTATIONS:
                continue
            texts = [
                _wide_string(
                    lambda buf, n, a=annot: pdfium_c.FPDFAnnot_GetStringValue(a, b"Contents", buf, n)
                )
            ]
            if subtype == pdfium_c.FPDF_ANNOT_WIDGET and document.formenv:
                texts.append(
                    _wide_string(
                        lambda buf, n, a=annot: pdfium_c.FPDFAnnot_GetFormFieldValue(
                            document.formenv, a, buf, n
                        )
                    )
                )
            rect = pdfium_c.FS_RECTF()
            down = 0.0
            if pdfium_c.FPDFAnnot_GetRect(annot, rect) and top > bottom:
                down = min(1.0, max(0.0, (top - (rect.top + rect.bottom) / 2) / (top - bottom)))
            out.extend(
                (down, line.strip()) for text in texts for line in text.splitlines() if line.strip()
            )
        finally:
            pdfium_c.FPDFPage_CloseAnnot(annot)
    return out


def _with_annotations(rows: list[_Row], annotated: list[tuple[float, str]]) -> list[_Row]:
    """`rows` plus each annotation line that no row already contains.

    Added like a second reading, sharing the position of the line about as
    far down the page, so header and footer windows still count only the
    page's own lines. On a page with no lines, they are the lines.
    """
    said = [row.text for row in rows]
    extra = [(down, text) for down, text in annotated if not any(text in s for s in said)]
    if not extra:
        return rows
    if not rows:
        return [_Row(text, "native", None) for _, text in sorted(extra, key=lambda e: e[0])]
    primary = sum(row.anchor is None for row in rows)
    by_anchor: dict[int, list[_Row]] = {}
    for down, text in extra:
        anchor = min(primary - 1, int(down * primary))
        by_anchor.setdefault(anchor, []).append(_Row(text, "native", None, anchor=anchor))
    out: list[_Row] = []
    position = -1
    for row in rows:
        if row.anchor is None:
            out.extend(by_anchor.get(position, []))
            position += 1
        out.append(row)
    return out + by_anchor.get(position, [])


def _accounted_for(key: str, haystack: str) -> bool:
    """Does `haystack` (the page's text layer, reduced by `_key`) already
    say `key`? Exactly, or within about one error in ten characters — OCR
    misreads a character here and there, and that is not a disagreement."""
    if key in haystack:
        return True
    errors = min(len(key) // 10, 8)
    if errors == 0:
        return False
    try:
        return (
            regex.search(f"(?:{regex.escape(key)}){{e<={errors}}}", haystack, timeout=2.0)
            is not None
        )
    except TimeoutError:
        return False  # unsure counts as a difference: keeping a line costs nothing


def _looks_sideways(result) -> bool:
    """Are most of the detected text lines (of three characters or more)
    much taller than they are wide — text running up or down the page?"""
    shapes = [
        (max(p[1] for p in bbox) - min(p[1] for p in bbox))
        > 1.5 * (max(p[0] for p in bbox) - min(p[0] for p in bbox))
        for bbox, text, _ in result
        if len(text.strip()) >= 3
    ]
    return len(shapes) >= 2 and sum(shapes) * 2 > len(shapes)


def _amount_read(result) -> float:
    """Characters read, weighted by confidence: more text, read surely."""
    return sum(len(text.strip()) * (score or 0.0) for _, text, score in result)


def _key(text: str) -> str:
    """Text reduced to what two readings of it should agree on."""
    return "".join(c for c in text.casefold() if c.isalnum())


def _is_reread(ocr: _Box, native: list[_Box]) -> bool:
    """Is this OCR box just a re-read of native text already on the page?

    Judged by what the text says, never by where it sits or how much of a
    native run it covers.

    How much it covers was the first mistake: OCR often returns a whole
    line as one box, so a native "Card:" label beside a card number that
    lives in an image comes back as one box "Card: 4111 ...", which covers
    the label completely and was dropped with the number in it.

    Position alone was the second, and a worse one. A box sitting over
    native text was taken for a re-read once the native runs spanned most
    of its width, whatever either said — so a picture of a card number with
    ordinary white text laid over it in the same places read as the white
    text, the number was dropped as its "re-read", and the document
    archived clean.

    So: a box is a re-read when the native text under it already says what
    it says, allowing the odd misread character. Anything else carries text
    from outside the native layer and is kept; at worst a line is read
    twice, which no rule minds.
    """
    under = [
        n for n in native
        if min(ocr.bottom, n.bottom) - max(ocr.top, n.top)
        > 0.5 * min(ocr.bottom - ocr.top, n.bottom - n.top)
        and min(ocr.x1, n.x1) > max(ocr.x0, n.x0)
    ]
    if not under:
        return False
    ocr_key = _key(ocr.text)
    if not ocr_key:
        return True  # no letters or digits: nothing here to lose
    return _accounted_for(ocr_key, _key("".join(n.text for n in sorted(under, key=lambda n: n.x0))))


def _invisible_char_centres(text_page) -> list[tuple[float, float, bool]]:
    """Every character's centre on the page, and whether it is drawn
    invisibly (text render mode 3). Empty when the page has no invisible
    text at all, which is almost every page."""
    out = []
    any_hidden = False
    for index in range(text_page.count_chars()):
        obj = pdfium_c.FPDFText_GetTextObject(text_page.raw, index)
        if not obj:
            continue
        hidden = (
            pdfium_c.FPDFTextObj_GetTextRenderMode(obj)
            == pdfium_c.FPDF_TEXTRENDERMODE_INVISIBLE
        )
        any_hidden |= hidden
        left, bottom, right, top = text_page.get_charbox(index)
        out.append(((left + right) / 2, (bottom + top) / 2, hidden))
    return out if any_hidden else []


def _mostly_invisible(
    chars: list[tuple[float, float, bool]], left: float, bottom: float, right: float, top: float
) -> bool:
    """Are most of the characters inside this rect invisible?"""
    inside = [hidden for x, y, hidden in chars if left <= x <= right and bottom <= y <= top]
    return bool(inside) and sum(inside) * 2 > len(inside)
