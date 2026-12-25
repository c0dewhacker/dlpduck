"""Drop-folder entries that are not documents, names that are not UTF-8,
documents that come back after deletion, and text held in form fields."""

import io
import os
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from reportlab.pdfgen import canvas

from dlpduck.config import Config
from dlpduck.content import has_content
from dlpduck.extract import LineExtractor
from dlpduck.failures import FailureQueue
from dlpduck.intake import _read_bounded_with_stat
from dlpduck.reprocess import latest_index_rows
from dlpduck.types import UnsafeSourceFile
from dlpduck.watcher import Watcher
from tests.pdf_factory import write_pdf
from tests.test_console_app import PASSWORD, env  # noqa: F401 — fixture

CARD = "4111 1111 1111 1111"


def _staging(pipeline):
    return pipeline.config.destination.work_dir / "_processing"


def _events(pipeline, name):
    return [e for e in pipeline.audit.events(limit=1000) if e["event"] == name]


class TestEntriesThatAreNotDocuments:
    @pytest.fixture
    def watcher(self, env):  # noqa: F811
        raw = env["config"].model_dump()
        raw["source"].update(stability_polls=1, poll_seconds=0.01)
        env["pipeline"].config = config = Config.model_validate(raw)
        return Watcher(config, env["pipeline"])

    def _run_until_drained(self, watcher, clean: Path):
        stop = threading.Event()
        thread = threading.Thread(target=watcher.run_forever, args=(stop,), daemon=True)
        thread.start()
        for _ in range(500):
            if not clean.exists() or not thread.is_alive():
                break
            stop.wait(0.02)
        alive = thread.is_alive()
        stop.set()
        thread.join(timeout=20)
        assert alive, "the watcher died"
        assert not thread.is_alive(), "the watcher is stuck"
        assert not clean.exists(), "the document behind the bad entry was not processed"

    @pytest.mark.parametrize("make", [os.mkfifo, os.mkdir], ids=["pipe", "folder"])
    def test_is_left_alone_and_reported_once(self, watcher, make):
        drops = watcher.config.source.path
        make(drops / "a.pdf")
        self._run_until_drained(watcher, write_pdf(drops / "z.pdf", ["a clean document"]))
        for _ in range(3):
            assert watcher.discover_ready() == []
        assert (drops / "a.pdf").exists()
        assert [e["source_name"] for e in _events(watcher.pipeline, "source.ignored")] == ["a.pdf"]

    @pytest.mark.parametrize("target", ["a.pdf", "missing.pdf"], ids=["loop", "dangling"])
    def test_a_bad_symlink_is_refused_not_fatal(self, watcher, target):
        drops = watcher.config.source.path
        (drops / "a.pdf").symlink_to(target)
        self._run_until_drained(watcher, write_pdf(drops / "z.pdf", ["a clean document"]))
        assert not (drops / "a.pdf").is_symlink()
        assert [e["reason"] for e in _events(watcher.pipeline, "job.failed")] == ["UnsafeSourceFile"]

    @pytest.mark.parametrize("make", [os.mkfifo, os.mkdir], ids=["pipe", "folder"])
    def test_one_swapped_in_after_the_check_neither_blocks_nor_leaks(self, tmp_path, make):
        make(tmp_path / "a.pdf")
        before = len(os.listdir("/proc/self/fd")) if Path("/proc/self/fd").exists() else None
        for _ in range(5):
            with pytest.raises(UnsafeSourceFile):
                _read_bounded_with_stat(tmp_path / "a.pdf", 100)
        if before is not None:
            assert len(os.listdir("/proc/self/fd")) == before


class TestNamesThatAreNotUtf8:
    PAGES = ("/", "/jobs", "/jobs?format=csv", "/search?q=lunch", "/audit", "/failed")

    def _bad(self, folder: Path, source: Path) -> Path:
        bad = Path(os.fsdecode(os.fsencode(folder) + b"/caf\xe9.pdf"))
        try:
            source.rename(bad)
        except OSError:
            pytest.skip("this filesystem only stores UTF-8 names")
        return bad

    def _client(self, env):  # noqa: F811
        client = TestClient(env["client"].app)
        client.post("/login", data={"username": "admin1", "password": PASSWORD})
        return client

    def test_every_page_still_renders(self, env, tmp_path):  # noqa: F811
        pdf = self._bad(tmp_path, write_pdf(tmp_path / "x.pdf", ["a memo about lunch"]))
        job = env["pipeline"].run_job(pdf, None, _staging(env["pipeline"])).job_id
        client = self._client(env)
        for page in (*self.PAGES, f"/jobs/{job}"):
            assert client.get(page).status_code == 200, page
        assert "caf\ufffd.pdf" in client.get("/jobs").text

    def test_records_from_an_older_release_still_render(self, env):  # noqa: F811
        pipeline, job = env["pipeline"], env["clean_job"]
        pipeline.operations.receipt("0" * 32, job, "2000-01-01T00:00:00+00:00", "caf\udce9<b>.pdf", "s")
        pipeline.audit.append("job.received_again", job_id=job, source_name="caf\udce9<b>.pdf")
        client = self._client(env)
        for page in (*self.PAGES, f"/jobs/{job}"):
            response = client.get(page)
            assert response.status_code == 200, page
            assert "<b>.pdf" not in response.text or "csv" in page, "escaping was lost"

    def test_a_refused_file_lands_in_one_place_across_retries(self, env, tmp_path):  # noqa: F811
        pipeline = env["pipeline"]
        pipeline.config.limits.max_bytes = 10
        pdf = self._bad(tmp_path, write_pdf(tmp_path / "x.pdf", ["too large to accept"]))
        pipeline.stage(pdf, None, _staging(pipeline))
        failed = pipeline.config.destination.work_dir / "failed"
        [folder] = failed.iterdir()
        with pytest.raises(ValueError, match="failed again"):
            FailureQueue(pipeline).retry("failed", folder.name, "again", "admin1")
        assert [p.name for p in failed.iterdir()] == [folder.name]


class TestADocumentThatComesBack:
    def _send_again(self, env, tmp_path, raw):  # noqa: F811
        again = tmp_path / "again.pdf"
        again.write_bytes(raw)
        return again

    def _stored(self, env, job):  # noqa: F811
        destination = env["config"].destination
        return [p for root in (destination.archive, destination.quarantine)
                for p in root.glob(f"dt=*/{job}.pdf")]

    @pytest.mark.parametrize("claim_only", [False, True])
    def test_after_a_hard_purge_it_is_ingested_again(self, env, tmp_path, claim_only):  # noqa: F811
        pipeline, job = env["pipeline"], env["sensitive_job"]
        raw = self._stored(env, job)[0].read_bytes()
        pipeline.purge_content(job, reason="r", actor="a", hard=True)
        again = self._send_again(env, tmp_path, raw)
        if claim_only:
            pipeline.stage(again, None, _staging(pipeline))
            pipeline.resume_staged(_staging(pipeline))
        else:
            pipeline.run_job(again, None, _staging(pipeline))

        [stored] = self._stored(env, job)
        assert stored.read_bytes() == raw
        assert has_content(pipeline.content_root, job)
        [row] = latest_index_rows(pipeline.index_root, job_ids=[job])
        assert (row["assessment_seq"], row["supersedes_seq"]) == (2, 1)
        assert row["disposition"] == "quarantine" and row["archive_path"] == str(stored)
        assert len(_events(pipeline, "job.received_after_deletion")) == 1
        assert pipeline.audit.verify().ok

    def test_leftover_text_is_replaced_not_duplicated(self, env, tmp_path):  # noqa: F811
        pipeline, job = env["pipeline"], env["clean_job"]
        [stored] = self._stored(env, job)
        raw = stored.read_bytes()
        stored.unlink()
        [content] = pipeline.content_root.glob(f"dt=*/{job}.parquet")
        old = pipeline.content_root / "dt=2001-01-01"
        old.mkdir()
        content.rename(old / content.name)
        pipeline.run_job(self._send_again(env, tmp_path, raw), None, _staging(pipeline))
        assert len(list(pipeline.content_root.glob(f"dt=*/{job}.parquet"))) == 1

    def test_while_the_pdf_is_stored_it_is_still_a_duplicate(self, env, tmp_path):  # noqa: F811
        pipeline, job = env["pipeline"], env["clean_job"]
        [stored] = self._stored(env, job)
        raw = stored.read_bytes()
        # Moved but not yet re-indexed, as a crash during a release leaves it.
        elsewhere = env["config"].destination.quarantine / stored.parent.name / stored.name
        elsewhere.parent.mkdir(parents=True, exist_ok=True)
        stored.rename(elsewhere)
        ctx = pipeline.run_job(self._send_again(env, tmp_path, raw), None, _staging(pipeline))
        assert ctx.reason == "duplicate_receipt"
        assert latest_index_rows(pipeline.index_root, job_ids=[job])[0]["assessment_seq"] == 1


class TestFormFieldsAndAnnotations:
    TEXT = "Customer payment form, please complete every field"

    def _pdf(self, *, text=TEXT, field=None, note=None, y=700) -> bytes:
        out = io.BytesIO()
        c = canvas.Canvas(out)
        for i in range(10 if text else 0):
            c.drawString(72, 780 - 75 * i, f"{text} {i}")
        if field is not None:
            c.acroForm.textfield(name="card", value=field, x=72, y=y, width=250, height=24)
        if note is not None:
            c.freeTextAnnotation(note, DA="/Helv 14 Tf 0 g", Rect=[72, y, 300, y + 40])
        c.showPage()
        c.save()
        return out.getvalue()

    @pytest.mark.parametrize("kind", ["field", "note"])
    def test_a_card_number_there_is_quarantined(self, env, tmp_path, kind):  # noqa: F811
        pdf = tmp_path / "form.pdf"
        pdf.write_bytes(self._pdf(**{kind: CARD}))
        ctx = env["pipeline"].run_job(pdf, None, _staging(env["pipeline"]))
        assert ctx.disposition == "quarantine"
        assert "pan.generic" in {h.rule_id for h in ctx.hits}

    def test_it_is_read_in_the_isolated_worker_too(self):
        doc = LineExtractor(isolate=True, timeout=60).extract(self._pdf(field=CARD))
        assert CARD in [line.text for line in doc.lines]

    def test_page_positions_do_not_move(self):
        plain = LineExtractor().extract(self._pdf())
        filled = LineExtractor().extract(self._pdf(field=CARD, y=400))
        own = [line for line in filled.lines if line.text != CARD]
        assert [(x.text, x.line_on_page, x.lines_on_page) for x in own] == [
            (x.text, x.line_on_page, x.lines_on_page) for x in plain.lines
        ]
        [value] = [line for line in filled.lines if line.text == CARD]
        assert 3 <= value.line_on_page <= 6  # mid-page: neither header nor footer

    def test_an_empty_form_adds_nothing(self):
        assert len(LineExtractor().extract(self._pdf(field="")).lines) == 10

    def test_an_annotation_does_not_vouch_for_a_page_nobody_could_read(self, monkeypatch):
        extractor = LineExtractor()
        monkeypatch.setattr(extractor, "_ocr", lambda *a, **k: ([], None))
        monkeypatch.setattr(extractor, "_ink_ratio", lambda pixels: 0.5)
        doc = extractor.extract(self._pdf(text="", note="fine"))
        assert [line.text for line in doc.lines] == ["fine"]
        assert doc.degraded
