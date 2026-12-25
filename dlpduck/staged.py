"""Running a job end to end, staging it, and resuming a staged job after a crash.
"""


from __future__ import annotations

import hashlib
import json
import logging
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path

from dlpduck.commit import PipelineCommit
from dlpduck.intake import CLAIM_REFUSALS, _read_bounded_with_stat, content_job_id
from dlpduck.metadata import allowlist
from dlpduck.operations import LockContended
from dlpduck.staging import (
    _RESERVED_STAGING_NAMES,
    STAGED_COMPANION,
    _older_than,
    is_resolved,
)
from dlpduck.types import (
    DLPHit,
    DocumentText,
    JobContext,
    Severity,
    TextLine,
)

logger = logging.getLogger("dlpduck.pipeline")  # one logger for the whole pipeline, however it is split


class PipelineStaged(PipelineCommit):
    def run_job(self, pdf_path: Path, metadata_path: Path | None, staging_root: Path) -> JobContext:
        # Deliberately NOT @serialized: extraction (the slow part) used to
        # run under the global work_dir lock, blocking every unrelated
        # purge/retry/resolve/reprocess for as long as it took. commit()/
        # commit_failed() are still @serialized and idempotent (a repeat
        # commit sees "stores" already checkpointed and no-ops), so that
        # boundary is enough. Detect a duplicate arrival before claiming so
        # an earlier job staged during an uncertain emit isn't overwritten.
        #
        # The file is read (and, for a scanner image, converted) exactly
        # once here and handed to claim(), rather than read for this check
        # and then again to claim it.
        try:
            source = None if pdf_path.is_symlink() else self._read_source(pdf_path)
            if source is not None:
                duplicate_id = content_job_id(source.data)
                from dlpduck.reprocess import latest_index_rows

                existing = latest_index_rows(self.index_root, job_ids=[duplicate_id])
                if existing and self._document_retained(existing[0]):
                    received_at, receipt_metadata = self._record_duplicate_arrival(
                        duplicate_id, pdf_path, source.opened, metadata_path, source.data,
                        event="job.received_again",
                    )
                    return JobContext(
                        job_id=duplicate_id,
                        received_at=received_at,
                        source_name=self.config.source.name,
                        staging_dir=staging_root / duplicate_id,
                        pdf_path=pdf_path,
                        pdf_sha256=hashlib.sha256(source.data).hexdigest(),
                        metadata=receipt_metadata,
                        disposition=existing[0]["disposition"],
                        reason="duplicate_receipt",
                    )
            ctx = self.claim(pdf_path, metadata_path, staging_root, source=source)
        except CLAIM_REFUSALS as exc:
            # A refusal, not a crash — route it fail-closed rather than
            # letting it escape to a caller whose only option is to log it
            # and try the same file again next poll.
            self.reject_at_claim(pdf_path, type(exc).__name__, str(exc))
            raise
        if ctx.reason == "duplicate_in_progress":
            # claim() already recorded this as a duplicate arrival and
            # cleaned up the source file — nothing was staged, so there
            # is nothing left for this call to do.
            return ctx

        # claim() already released this same lock the moment it returned,
        # so re-acquiring it here closes the one gap that leaves open: two
        # independent claims of the same content landing at nearly the
        # same instant (neither racing an in-progress job — claim()'s own
        # check already rules that out — just each other). Blocking here
        # is deliberate and bounded, not a regression of the "never stall
        # the watcher" goal: this can only contend against another equally
        # fresh claim of the identical content, never a slow extraction —
        # nothing could be mid-extraction on this job_id yet, since ours
        # only just succeeded. Whichever call loses this race blocks until
        # the winner's commit() finishes, then finds the job already
        # indexed and resolves as a duplicate — exactly the outcome
        # intended, not a stall.
        with self.job_lock(ctx.job_id):
            return self._finish_staged(ctx)

    def stage(self, pdf_path: Path, metadata_path: Path | None, staging_root: Path) -> JobContext | None:
        """claim() a file and stop — no extraction, no commit. Used by the
        watcher when a sweep (resume_staged(), run continuously — see
        cli.py) is doing the actual processing, so the poll loop stays
        fast and single-writer while extraction can happen on any
        replica. Returns None for a claim-time refusal (already routed to
        failed/ and audited, same as run_job()) rather than raising, since
        the watcher's poll loop treats that as "handled", not an error.
        claim() itself already resolves an in-progress duplicate without
        staging anything, so that case just flows through like any other
        successful claim — there's nothing further for a sweep to do
        with it either way.
        """
        try:
            return self.claim(pdf_path, metadata_path, staging_root)
        except CLAIM_REFUSALS as exc:
            self.reject_at_claim(pdf_path, type(exc).__name__, str(exc))
            return None

    def _document_retained(self, row: dict) -> bool:
        """Is this indexed job's PDF still stored? The recorded path is
        checked first; the roots only when it is missing, since a crash
        midway through a release or an escalation leaves the file moved
        and the index still naming the old place."""
        if Path(row["archive_path"]).is_file():
            return True
        destination = self.config.destination
        return any(
            path.is_file()
            for root in (destination.archive, destination.quarantine)
            for path in root.glob(f"dt=*/{row['job_id']}.pdf")
        )

    def _finish_staged(self, ctx: JobContext) -> JobContext:
        """A claimed job with no extraction done yet: short-circuit it as
        a duplicate of an already-indexed job, or extract, scan, and
        commit it. Shared by run_job() (synchronous — retry(), the CLI)
        and resume_staged() (asynchronous — crash recovery and, run
        continuously, the parallel-extraction sweep), so a job staged by
        one and picked up by the other still gets this check exactly
        once."""
        from dlpduck.reprocess import latest_index_rows

        existing = latest_index_rows(self.index_root, job_ids=[ctx.job_id])
        if existing and not self._document_retained(existing[0]):
            # Seen before, but the PDF has since been hard-purged or aged
            # out. Calling this arrival a duplicate would delete the only
            # copy there is, so it is ingested as a further assessment.
            ctx.supersedes_seq = existing[0]["assessment_seq"]
            self.audit.append(
                "job.received_after_deletion", job_id=ctx.job_id,
                receipt_id=self._manifest(ctx).get("receipt_id"),
                supersedes_seq=ctx.supersedes_seq,
            )
        elif existing:
            prior = existing[0]
            ctx.disposition, ctx.reason = prior["disposition"], "duplicate_receipt"
            manifest = self._manifest(ctx)
            if manifest.get("receipt_id"):
                self.operations.finish_receipt(ctx.job_id, manifest["receipt_id"], "duplicate")
                self.audit.append(
                    "job.received_again", job_id=ctx.job_id, receipt_id=manifest["receipt_id"]
                )
            shutil.rmtree(ctx.staging_dir, ignore_errors=True)
            logger.debug("job %s is a duplicate receipt of an existing assessment", ctx.job_id)
            return ctx
        self.process(ctx)
        if ctx.disposition == "failed":
            self.commit_failed(ctx)
        else:
            self.commit(ctx)
        return ctx

    def resume_staged(
        self, staging_root: Path, job_id: str | None = None, *, min_age_seconds: float = 0
    ) -> list[JobContext]:
        """Process anything sitting claimed-but-unfinished in
        `_processing/` — a job a crashed process never got back to, or
        (when run continuously; see cli.py) one the watcher only just
        staged. job_id is content-derived, so re-running is idempotent.

        Deliberately NOT @serialized: a large staged queue would otherwise
        hold the global lock (and block console readiness) for as long as
        the whole sweep took. Each job is guarded instead by its own
        non-blocking job_lock(), so two resumes of the *same* job can't
        race — which is also what makes it safe to run this on every
        replica at once: whichever gets a job's lock first extracts it,
        everyone else skips it and moves on to a different one.
        """
        resumed: list[JobContext] = []
        if not staging_root.is_dir():
            return resumed

        cutoff = time.time() - min_age_seconds
        for job_dir in sorted(staging_root.iterdir()):
            if job_id is not None and job_dir.name != job_id:
                continue
            if min_age_seconds and not _older_than(job_dir, cutoff):
                continue
            if is_resolved(job_dir):
                continue
            staged_pdf = job_dir / "document.pdf"
            if not job_dir.is_dir() or not staged_pdf.is_file():
                continue

            try:
                with self.job_lock(job_dir.name, blocking=False):
                    ctx = self._resume_one(job_dir, staged_pdf)
            except LockContended:
                logger.debug(
                    "resume_staged: job %s is already being handled elsewhere; skipping this pass",
                    job_dir.name,
                )
                continue
            if ctx is not None:
                resumed.append(ctx)
        return resumed

    def _staged_companion(self, job_dir: Path) -> Path | None:
        """The companion staged beside this job's PDF, if any.

        Current claims always write it as STAGED_COMPANION. A directory
        staged by an older release holds it under the sender's own
        filename instead, so that is still looked for — but never one of
        the names this pipeline writes itself, and in a fixed order rather
        than whatever order the filesystem lists entries in.
        """
        fixed = job_dir / STAGED_COMPANION
        if fixed.is_file() and not fixed.is_symlink():
            return fixed
        suffix = self.config.source.metadata_suffix.lower()
        legacy = sorted(
            p
            for p in job_dir.iterdir()
            if p.name.lower().endswith(suffix)
            and p.name not in _RESERVED_STAGING_NAMES
            and p.is_file()
            and not p.is_symlink()
        )
        return legacy[0] if legacy else None

    def _staged_metadata(self, job_dir: Path, manifest: dict, pdf_bytes: bytes) -> dict:
        """The allowlisted metadata claim settled on for this job. A
        directory staged by an older release has none recorded, so it is
        derived again from the PDF and the staged companion."""
        if isinstance(manifest.get("metadata"), dict):
            return manifest["metadata"]
        raw_metadata: dict = self._pdf_metadata(pdf_bytes)
        companion = self._staged_companion(job_dir)
        if companion is not None:
            content, _ = _read_bounded_with_stat(companion, self.config.limits.max_metadata_bytes)
            if content is None:
                logger.warning(
                    "companion %s exceeds limits.max_metadata_bytes — ignoring it",
                    companion.name,
                )
            else:
                try:
                    raw_metadata = {**raw_metadata, **self.metadata_parser.parse(content)}
                except Exception as exc:
                    logger.warning("metadata parse failed resuming %s: %s", job_dir.name, exc)
        return allowlist(raw_metadata, self.config.source.metadata_fields)

    def _resume_one(self, job_dir: Path, staged_pdf: Path) -> JobContext | None:
        logger.debug("resume_staged: found staged job %s", job_dir.name)
        pdf_bytes = staged_pdf.read_bytes()
        recovered_id = content_job_id(pdf_bytes)
        if recovered_id != job_dir.name:
            logger.warning(
                "staged job %s content hash is %s — leaving in place for inspection",
                job_dir.name,
                recovered_id,
            )
            return None

        manifest_path = job_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
        if "emit_started" in manifest.get("steps", []) and "emitted" not in manifest.get("steps", []):
            # Once per process, not on every periodic sweep.
            log = logger.debug if recovered_id in self._warned_uncertain else logger.warning
            self._warned_uncertain.add(recovered_id)
            log("job %s needs explicit delivery retry; leaving staged", recovered_id)
            return None
        if manifest.get("receipt_id"):
            self.operations.receipt(
                manifest["receipt_id"],
                recovered_id,
                manifest.get("received_at", datetime.now(UTC).isoformat()),
                manifest.get("filename", "document.pdf"),
                manifest.get("source_name", self.config.source.name),
            )
        ctx = JobContext(
            job_id=recovered_id,
            received_at=datetime.fromisoformat(manifest["received_at"]) if manifest.get("received_at") else datetime.fromtimestamp(staged_pdf.stat().st_mtime, UTC),
            source_name=manifest.get("source_name", self.config.source.name),
            staging_dir=job_dir,
            pdf_path=staged_pdf,
            pdf_sha256=hashlib.sha256(pdf_bytes).hexdigest(),
            metadata=self._staged_metadata(job_dir, manifest, pdf_bytes),
        )
        if not manifest.get("assessment"):
            # No extraction done yet — this is either a genuinely fresh
            # claim (the watcher only claims now; a sweep does the rest)
            # or a crash before extraction finished. Either way it's the
            # same "claimed, unprocessed" state, so it gets the same
            # duplicate check and process/commit dispatch as run_job().
            return self._finish_staged(ctx)

        assessment = manifest["assessment"]
        raw_text = assessment["text"]
        if raw_text is not None:
            ctx.text = DocumentText(
                **{
                    **raw_text,
                    "lines": [TextLine(**line) for line in raw_text["lines"]],
                }
            )
        ctx.hits = [DLPHit(**{**hit, "severity": Severity(hit["severity"])}) for hit in assessment["hits"]]
        ctx.disposition, ctx.reason = assessment["disposition"], assessment["reason"]
        ctx.metadata, ctx.audit_fields = assessment["metadata"], assessment["audit_fields"]
        if ctx.disposition == "failed":
            self.commit_failed(ctx)
        else:
            self.commit(ctx)
        return ctx
