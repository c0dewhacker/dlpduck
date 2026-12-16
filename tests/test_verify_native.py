"""extraction.verify_native: pages with a text layer are also OCR'd, and
whatever OCR sees that the layer does not account for is kept.

The mock-page tests pin the comparison down without a model; the PDF tests
run the real extractor over a page whose text layer lies.
"""

from io import BytesIO
from pathlib import Path
from unittest.mock import Mock

import pypdfium2 as pdfium
import pytest
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from dlpduck.config import ExtractionConfig
from dlpduck.engine import DLPEngine
from dlpduck.extract import LineExtractor, _accounted_for, _key
from dlpduck.rules import load_ruleset
from tests.pdf_factory import PAGE_SIZE, make_pdf

NATIVE = "Customer account statement\nPlease retain this letter for your records"


def _quad(y: float, width: float = 400) -> list[list[float]]:
    return [[0, y], [width, y], [width, y + 20], [0, y + 20]]


def _page(native: str, ocr_lines: list[str], *, ocr_called=None):
    """A page with a text layer and no images, whose OCR reads `ocr_lines`."""
    page = Mock()
    page.get_textpage.return_value.get_text_bounded.return_value = native
    page.get_size.return_value = (595, 842)
    page.get_rotation.return_value = 0
    page.get_objects.return_value = []
    page.render.return_value.to_numpy.return_value = Mock()
    return page, [(_quad(40 * i), text, 0.93) for i, text in enumerate(ocr_lines)]


def _extractor(monkeypatch, ocr_result, *, verify):
    extractor = LineExtractor(verify_native=verify)
    monkeypatch.setattr(extractor, "_safe_dpi", lambda _: 150)
    extractor._ocr = Mock(return_value=(ocr_result, None))
    return extractor


class TestTheComparison:
    def test_off_by_default_the_page_is_never_rendered_or_read(self, monkeypatch):
        page, ocr = _page(NATIVE, ["Something else entirely"])
        extractor = _extractor(monkeypatch, ocr, verify=False)

        result = extractor._page_rows(page)

        assert [r.text for r in result.rows] == NATIVE.split("\n")
        extractor._ocr.assert_not_called()
        page.render.assert_not_called()

    def test_agreement_adds_nothing(self, monkeypatch):
        page, ocr = _page(NATIVE, NATIVE.split("\n"))
        result = _extractor(monkeypatch, ocr, verify=True)._page_rows(page)

        assert result.kind == "native"
        assert [r.source for r in result.rows] == ["native", "native"]
        assert result.confidence is None

    def test_an_ocr_slip_is_not_a_disagreement(self, monkeypatch):
        page, ocr = _page(NATIVE, ["Customer acc0unt statement", "Please retain this letter for your recerds"])
        result = _extractor(monkeypatch, ocr, verify=True)._page_rows(page)

        assert [r.source for r in result.rows] == ["native", "native"]

    def test_a_different_line_break_is_not_a_disagreement(self, monkeypatch):
        page, ocr = _page(NATIVE, ["Customer account statement Please retain this letter for your records"])
        result = _extractor(monkeypatch, ocr, verify=True)._page_rows(page)

        assert result.kind == "native" and len(result.rows) == 2

    def test_a_line_the_layer_does_not_say_is_kept_beside_it(self, monkeypatch):
        page, ocr = _page(NATIVE, ["Customer account statement", "Card 4111 1111 1111 1111"])
        result = _extractor(monkeypatch, ocr, verify=True)._page_rows(page)

        assert result.kind == "mixed"
        assert result.confidence == pytest.approx(0.93)
        native = [r for r in result.rows if r.source == "native"]
        added = [r for r in result.rows if r.source == "ocr"]
        assert [r.text for r in native] == NATIVE.split("\n")  # the layer is untouched
        assert [r.text for r in added] == ["Card 4111 1111 1111 1111"]

    def test_an_added_line_takes_a_place_instead_of_making_one(self, monkeypatch):
        page, ocr = _page(NATIVE, ["Customer account statement", "Card 4111 1111 1111 1111"])
        rows = _extractor(monkeypatch, ocr, verify=True)._page_rows(page).rows

        added = next(r for r in rows if r.source == "ocr")
        assert added.anchor is not None  # shares the position of a layer line
        assert sum(1 for r in rows if r.anchor is None) == 2  # the page still has two lines

    def test_a_short_scrap_of_ocr_noise_is_ignored(self, monkeypatch):
        page, ocr = _page(NATIVE, ["Customer account statement", "i."])
        result = _extractor(monkeypatch, ocr, verify=True)._page_rows(page)

        assert result.kind == "native"

    def test_a_page_without_enough_text_is_unchanged(self, monkeypatch):
        page, ocr = _page("hi", ["Card 4111 1111 1111 1111"])
        result = _extractor(monkeypatch, ocr, verify=True)._page_rows(page)

        assert result.kind == "ocr"  # the ordinary sparse-page path, not this one


class TestAccountedFor:
    def test_exact_containment(self):
        assert _accounted_for(_key("account statement"), _key("Customer account statement May"))

    def test_tolerates_about_one_error_in_ten(self):
        assert _accounted_for(_key("Customer acc0unt statement"), _key("Customer account statement"))

    def test_does_not_tolerate_a_different_value(self):
        assert not _accounted_for(_key("Card 4111 1111 1111 1111"), _key("Quarterly meeting notes agenda"))

    def test_a_short_key_must_match_exactly(self):
        assert not _accounted_for(_key("4111"), _key("4112"))


@pytest.fixture(scope="module")
def engine():
    return DLPEngine(load_ruleset([{"include": "builtin:default.yaml"}], Path(".")), b"k")


def _text_laid_over_a_picture() -> bytes:
    """A picture of a card number, with ordinary white text laid over it in
    the same places: what a text extractor reads is not what a person sees."""
    shown = ["Customer account statement", "Card 4111 1111 1111 1111", "Thank you for banking with us"]
    cover = ["Quarterly meeting notes agenda", "Meeting notes for the quarter ahead", "Please retain this letter for you"]
    with pdfium.PdfDocument(make_pdf([shown], 22, page_size=PAGE_SIZE)) as document:
        page = document[0]
        bitmap = page.render(scale=200 / 72, grayscale=True)
        image = bitmap.to_pil().copy()
        bitmap.close()
        text_page = page.get_textpage()
        rects = [text_page.get_rect(i) for i in range(text_page.count_rects())]
        text_page.close()
        page.close()
    out = BytesIO()
    pdf = canvas.Canvas(out, pagesize=PAGE_SIZE)
    pdf.drawImage(ImageReader(image.convert("RGB")), 0, 0, width=PAGE_SIZE[0], height=PAGE_SIZE[1])
    pdf.setFillColorRGB(1, 1, 1)
    pdf.setFont("Helvetica", 22)
    for (left, bottom, _, _), text in zip(rects, cover, strict=False):
        pdf.drawString(left, bottom, text)
    pdf.showPage()
    pdf.save()
    return out.getvalue()


class TestAPageWhoseTextLayerLies:
    def test_the_hidden_value_is_caught(self, engine):
        text = LineExtractor(dpi=150, verify_native=True).extract(_text_laid_over_a_picture())

        assert "pan.generic" in {hit.rule_id for hit in engine.scan(text)}

    def test_the_layer_is_kept_and_the_reading_is_added_in_place(self):
        text = LineExtractor(dpi=150, verify_native=True).extract(_text_laid_over_a_picture())

        assert any("Quarterly meeting notes" in line.text for line in text.lines)
        assert any("4111" in line.text and line.source == "ocr" for line in text.lines)
        assert {line.lines_on_page for line in text.lines} == {3}  # the page still has 3 lines
        assert max(line.line_on_page for line in text.lines) == 2

    def test_the_setting_reaches_the_isolated_worker(self, engine):
        extractor = LineExtractor(dpi=150, isolate=True, timeout=180, verify_native=True)

        text = extractor.extract(_text_laid_over_a_picture())

        assert "pan.generic" in {hit.rule_id for hit in engine.scan(text)}


class TestTheSetting:
    def test_it_is_off_unless_asked_for(self):
        assert ExtractionConfig().verify_native is False

    def test_it_can_be_turned_on(self):
        assert ExtractionConfig(verify_native=True).verify_native is True
