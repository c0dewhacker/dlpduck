"""Detection accuracy on the text OCR actually produces.

Each case here was a real miss against the baseline ruleset: a value the
OCR read correctly that no rule then matched, or a page the extractor
misread. The rule tests run on plain strings (fast); the extraction tests
build small PDFs and run the real extractor.
"""

from io import BytesIO
from pathlib import Path

import pypdfium2 as pdfium
import pytest
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from dlpduck.disposition import decide
from dlpduck.engine import DLPEngine
from dlpduck.extract import LineExtractor, _Box, _is_reread
from dlpduck.ocrtext import clean, fix_digits
from dlpduck.rules import load_ruleset
from dlpduck.types import DocumentText, TextLine
from tests.pdf_factory import PAGE_SIZE, make_pdf, text_over_picture_pdf


@pytest.fixture(scope="module")
def engine():
    rules = load_ruleset([{"include": "builtin:default.yaml"}], Path("."))
    return DLPEngine(rules, b"test-key")


def _doc(*lines: str, confidence: float | None = 0.95) -> DocumentText:
    doc = DocumentText(page_count=1)
    for i, text in enumerate(lines):
        doc.add_line(TextLine(
            line_number=i, page_number=1, line_on_page=i, lines_on_page=len(lines),
            text=text, source="ocr", confidence=confidence,
        ))
    return doc


def _ids(engine, *lines: str) -> set[str]:
    return {hit.rule_id for hit in engine.scan(_doc(*lines))}


class TestNormalisationIsLengthPreserving:
    """Offsets found in a view are sliced from the stored text later."""

    @pytest.mark.parametrize("text", ["4111–1111", "a b c", "4lll 1111", "ISO 9001"])
    def test_views_keep_the_line_length(self, text):
        assert len(clean(text)) == len(text)
        assert len(fix_digits(text)) == len(text)

    def test_lookalikes_only_inside_a_run_with_a_digit(self):
        assert fix_digits("4lll 1111") == "4111 1111"
        assert fix_digits("ISO Bill SOS") == "ISO Bill SOS"  # no digit anywhere near


class TestCardNumbers:
    @pytest.mark.parametrize("line", [
        "Card 4111 1111 1111 1111",
        "Ref5500005555555559",  # OCR dropped the space after the label
        "Card 4111 1111 1111 1111 123",  # security code after it
        "Ref 12 4111 1111 1111 1111",  # digits before it
        "4111 1111 1111 1111 12/27",
        "Card 4111  1111  1111  1111",  # doubled spaces
        "Card 4111–1111–1111–1111",  # en dashes
        "Card 4111.1111.1111.1111",
        "Card 4lll 1111 1111 1111",  # l read for 1
        "Card 4111 1111 1111 111l",
    ])
    def test_found(self, engine, line):
        assert "pan.generic" in _ids(engine, line)

    @pytest.mark.parametrize("line", [
        "Order 4111 1111 1111 1112",  # fails Luhn
        "Tracking 1Z999AA10123456784",
        "Invoice 2024-03-12 total 1.234.567,89",
    ])
    def test_not_found(self, engine, line):
        assert "pan.generic" not in _ids(engine, line)

    def test_split_across_a_line_break(self, engine):
        assert "pan.wrapped" in _ids(engine, "Card number 4111 1111", "1111 1111 thanks")

    def test_a_number_on_one_line_is_not_also_reported_wrapped(self, engine):
        ids = _ids(engine, "Card 4111 1111 1111 1111", "next line")
        assert "pan.generic" in ids and "pan.wrapped" not in ids

    def test_the_hit_slices_back_to_the_value(self, engine):
        line = "Ref5500005555555559 ok"
        (hit,) = [h for h in engine.scan(_doc(line)) if h.rule_id == "pan.generic"]
        assert line[hit.start:hit.end] == "5500005555555559"

    def test_one_value_read_two_ways_is_one_finding(self, engine):
        hits = [h for h in engine.scan(_doc("Card 4111 1111 1111 1111")) if h.rule_id == "pan.generic"]
        assert len(hits) == 1


class TestIbans:
    @pytest.mark.parametrize("iban", [
        "GB82 WEST 1234 5698 7654 32",  # 22 chars: not a multiple of four
        "GB82WEST12345698765432",
        "DE89 3704 0044 0532 0130 00",
        "NL91 ABNA 0417 1643 00",
        "FR14 2004 1010 0505 0001 3M02 606",
        "CH93 0076 2011 6238 5295 7",
        "NO93 8601 1117 947",
    ])
    def test_found_at_any_length(self, engine, iban):
        assert "fin.iban" in _ids(engine, f"IBAN {iban}")

    def test_a_failed_checksum_is_not_an_iban(self, engine):
        assert "fin.iban" not in _ids(engine, "IBAN GB82 WEST 1234 5698 7654 33")

    def test_split_across_a_line_break(self, engine):
        assert "fin.iban_wrapped" in _ids(engine, "IBAN GB82 WEST 1234", "5698 7654 32")


class TestOtherIdentifiers:
    def test_ssn_with_spaces(self, engine):
        assert "us.ssn" in _ids(engine, "SSN 123 45 6789")

    def test_ssn_does_not_mix_separators(self, engine):
        assert "us.ssn" not in _ids(engine, "SSN 123-45 6789")

    def test_nhs_without_a_space_after_the_label(self, engine):
        assert "uk.nhs" in _ids(engine, "NHS9434765919")

    def test_nhs_split_across_a_line_break(self, engine):
        assert "uk.nhs_wrapped" in _ids(engine, "NHS 943 476", "5919")

    def test_nino_after_a_label_with_no_space(self, engine):
        assert "uk.nino" in _ids(engine, "NI no:AB123456C")

    def test_nino_glued_to_letters_is_not_guessed_at(self, engine):
        # Indistinguishable from a longer word, so deliberately not matched.
        assert "uk.nino" not in _ids(engine, "NINOAB123456C")

    @pytest.mark.parametrize("line", [
        "-----BEGIN ENCRYPTED PRIVATE KEY-----", "--BEGIN RSA PRIVATE KEY", "—----BEGIN PRIVATE KEY",
    ])
    def test_private_key_header_variants(self, engine, line):
        assert "key.private_block" in _ids(engine, line)

    def test_password_with_a_dash(self, engine):
        assert "cred.password_assignment" in _ids(engine, "Password - hunter22x")

    def test_password_protected_is_not_an_assignment(self, engine):
        assert "cred.password_assignment" not in _ids(engine, "This file is password-protected")


class TestBanners:
    def test_letter_spaced_banner(self, engine):
        assert "mark.banner_header" in _ids(engine, "T O P  S E C R E T", "body", "body", "body", "body")

    @pytest.mark.parametrize("word", ["SECRETARY of State", "CONFIDENTIALITY AGREEMENT", "Confidential note"])
    def test_longer_words_are_not_markings(self, engine, word):
        assert not _ids(engine, word) & {"mark.banner_header", "mark.banner_footer", "mark.body_mention"}


class TestLowOcrConfidenceIsNotClean:
    def test_a_barely_read_page_quarantines(self):
        doc = _doc("garbled text from a bad scan", confidence=0.4)
        assert decide(doc, [], True, 0.8) == ("quarantine", "low_ocr_confidence")

    def test_a_well_read_page_archives(self):
        assert decide(_doc("clean text", confidence=0.97), [], True, 0.8) == ("archive", None)

    def test_a_speck_does_not_condemn_a_page_of_text(self):
        doc = _doc("a page of ordinary well read text", ".", confidence=0.98)
        lines = list(doc.lines)
        doc.lines[1] = TextLine(**{**lines[1].__dict__, "confidence": 0.2})
        assert decide(doc, [], True, 0.8) == ("archive", None)

    def test_zero_disables_it(self):
        assert decide(_doc("x", confidence=0.1), [], True, 0.0) == ("archive", None)

    def test_native_text_has_no_confidence_to_judge(self):
        doc = DocumentText(page_count=1)
        doc.add_line(TextLine(0, 1, 0, 1, "native text", "native", None))
        assert decide(doc, [], True, 0.8) == ("archive", None)

    def test_a_dlp_hit_still_reports_as_one_when_ocr_is_fine(self, engine):
        doc = _doc("Card 4111 1111 1111 1111")
        assert decide(doc, engine.scan(doc), True, 0.8) == ("quarantine", "dlp_hit")


# ── extraction ──────────────────────────────────────────────────────────

def _scan_image(lines: list[str], size: int = 14):
    source = make_pdf([lines], size, page_size=PAGE_SIZE)
    with pdfium.PdfDocument(source) as document:
        page = document[0]
        bitmap = page.render(scale=200 / 72, grayscale=True)
        try:
            image = bitmap.to_pil().copy()
        finally:
            bitmap.close()
            page.close()
    return image


def _image_pdf(image) -> bytes:
    out = BytesIO()
    pdf = canvas.Canvas(out, pagesize=PAGE_SIZE)
    pdf.drawImage(ImageReader(image.convert("RGB")), 0, 0, width=PAGE_SIZE[0], height=PAGE_SIZE[1])
    pdf.showPage()
    pdf.save()
    return out.getvalue()


@pytest.fixture(scope="module")
def extractor():
    return LineExtractor(dpi=150)


class TestAScannersInvisibleTextLayer:
    """A "searchable PDF" is the scan plus the scanner's own OCR, drawn
    invisibly. That OCR is a guess; ours is the one that has to win."""

    TRUTH = ["Customer account statement", "Card 4111 1111 1111 1111"]

    def _pdf(self, layer: list[str]) -> bytes:
        image = _scan_image(self.TRUTH, 22)
        with pdfium.PdfDocument(make_pdf([self.TRUTH], 22, page_size=PAGE_SIZE)) as document:
            page = document[0]
            text_page = page.get_textpage()
            rects = [text_page.get_rect(i) for i in range(text_page.count_rects())]
            text_page.close()
            page.close()
        out = BytesIO()
        pdf = canvas.Canvas(out, pagesize=PAGE_SIZE)
        pdf.drawImage(ImageReader(image.convert("RGB")), 0, 0, width=PAGE_SIZE[0], height=PAGE_SIZE[1])
        for (left, bottom, _, _), text in zip(rects, layer, strict=False):
            obj = pdf.beginText()
            obj.setTextRenderMode(3)
            obj.setFont("Helvetica", 22)
            obj.setTextOrigin(left, bottom)
            obj.textOut(text)
            pdf.drawText(obj)
        pdf.showPage()
        pdf.save()
        return out.getvalue()

    def test_a_misread_layer_does_not_hide_the_value(self, extractor, engine):
        text = extractor.extract(self._pdf(["Customer account statement", "Card 4111 1lll 1111 1111"]))
        assert "pan.generic" in {h.rule_id for h in engine.scan(text)}

    def test_the_layers_own_reading_is_kept_as_a_second_line(self, extractor):
        text = extractor.extract(self._pdf(["Customer account statement", "Card 4111 1lll 1111 1111"]))
        assert any("1lll" in line.text for line in text.lines)

    def test_a_correct_layer_adds_no_duplicate_line(self, extractor):
        text = extractor.extract(self._pdf(self.TRUTH))
        assert len(text.lines) == 2

    def test_the_extra_reading_does_not_move_the_footer(self, extractor):
        text = extractor.extract(self._pdf(["Customer account statement", "Card 4111 1lll 1111 1111"]))
        assert {line.lines_on_page for line in text.lines} == {2}
        assert sorted({line.line_on_page for line in text.lines}) == [0, 1]


class TestSidewaysPages:
    BODY = [
        "Customer account statement", "Name: Jane Example", "Card 4111 1111 1111 1111",
        "Balance brought forward 1,234.56", "Thank you for banking with us",
    ]

    @pytest.mark.parametrize("angle", [90, 270])
    def test_a_quarter_turned_scan_is_read_the_right_way_round(self, extractor, engine, angle):
        image = _scan_image(self.BODY).rotate(angle, expand=True, fillcolor=255)
        image = image.resize(_scan_image(self.BODY).size)
        text = extractor.extract(_image_pdf(image))
        assert "pan.generic" in {h.rule_id for h in engine.scan(text)}
        assert text.lines[0].text.replace(" ", "").startswith("Customeraccount")

    def test_an_upright_page_is_left_alone(self, extractor):
        text = extractor.extract(_image_pdf(_scan_image(self.BODY)))
        assert text.lines[0].text.replace(" ", "").startswith("Customeraccount")


class TestMixedPages:
    def test_a_label_in_native_text_does_not_swallow_the_value_in_an_image(self, extractor, engine):
        """OCR returns "Card: 4111 ..." as one box covering the native
        "Card:" label. Dropping that box as a re-read lost the number."""
        image = _scan_image(["Card: 4111 1111 1111 1111"], 22)
        out = BytesIO()
        pdf = canvas.Canvas(out, pagesize=PAGE_SIZE)
        pdf.setFont("Helvetica", 22)
        pdf.drawString(72, PAGE_SIZE[1] - 72, "Card:")
        pdf.drawImage(ImageReader(image.convert("RGB")), 0, 0, width=PAGE_SIZE[0], height=PAGE_SIZE[1], mask=None)
        pdf.showPage()
        pdf.save()
        text = extractor.extract(out.getvalue())
        assert "pan.generic" in {h.rule_id for h in engine.scan(text)}

    def test_a_cropped_page_does_not_read_every_line_twice(self, extractor):
        out = BytesIO()
        pdf = canvas.Canvas(out, pagesize=PAGE_SIZE)
        pdf.setCropBox((36, 36, PAGE_SIZE[0] - 36, PAGE_SIZE[1] - 36))
        pdf.setFont("Helvetica", 18)
        pdf.drawString(72, PAGE_SIZE[1] - 100, "A line of ordinary native text here")
        pdf.drawImage(
            ImageReader(_scan_image([]).convert("RGB")), 400, 100, width=60, height=60,
        )
        pdf.showPage()
        pdf.save()
        text = extractor.extract(out.getvalue())
        lines = [line.text for line in text.lines if "ordinary native text" in line.text]
        assert len(lines) == 1


def _box(text: str, x0: float = 72, x1: float = 400) -> _Box:
    return _Box(x0=x0, x1=x1, top=100, bottom=122, cy=111, height=22, text=text, score=None)


class TestARereadIsJudgedByWhatItSays:
    """OCR text over native text used to count as a re-read of it by
    position alone, so a different line there was dropped."""

    def test_the_same_text_is_a_reread(self):
        assert _is_reread(_box("Customer account statement"), [_box("Customer account statement")])

    def test_a_misread_character_is_still_a_reread(self):
        assert _is_reread(_box("Customer acc0unt statement"), [_box("Customer account statement")])

    def test_different_text_in_the_same_place_is_not(self):
        assert not _is_reread(
            _box("Card 4111 1111 1111 1111"), [_box("Quarterly meeting notes agenda")]
        )

    def test_a_label_plus_a_value_over_just_the_label_is_not(self):
        assert not _is_reread(_box("Card: 4111 1111 1111 1111"), [_box("Card:", x1=140)])

    def test_nothing_underneath_is_not_a_reread(self):
        assert not _is_reread(_box("anything at all"), [])

    def test_a_box_with_nothing_readable_in_it_is_dropped(self):
        assert _is_reread(_box("..."), [_box("Customer account statement")])

    def test_a_short_value_over_other_text_is_kept(self):
        assert not _is_reread(_box("492"), [_box("Customer account statement")])


class TestTextLaidOverAPicture:
    def test_the_value_in_the_picture_is_not_hidden_by_it(self, engine):
        """Same-width white text over a picture of a card number. The OCR
        reading of the picture was dropped as a "re-read" of the text, and
        the document archived clean — with verify_native off, the default."""
        text = LineExtractor(dpi=150).extract(text_over_picture_pdf())

        assert "pan.generic" in {hit.rule_id for hit in engine.scan(text)}

    def test_both_readings_are_kept(self):
        text = LineExtractor(dpi=150).extract(text_over_picture_pdf())

        assert any("Quarterly meeting notes" in line.text for line in text.lines)
        assert any("4111" in line.text for line in text.lines)
