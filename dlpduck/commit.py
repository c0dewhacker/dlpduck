"""Making a job's outcome durable: the manifest checkpoints, commit and failure paths, refusal at claim, and content purge.
"""


from __future__ import annotations

import hashlib
import json
import logging
import shutil
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from dlpduck.content import PurgeResult, write_content_row
from dlpduck.content import purge_content as delete_content_file
from dlpduck.content import purge_document as delete_document_file
from dlpduck.durability import (
    copy_durably,
    write_atomically,
)
from dlpduck.index import write_index_row
from dlpduck.intake import PipelineIntake
from dlpduck.operations import serialized
from dlpduck.staging import MANIFEST_VERSION
from dlpduck.types import (
    AUDIT_HIT_FIELDS,
    JobContext,
    hit_record,
    printable_name,
)

logger = logging.getLogger("dlpduck.pipeline")  # one logger for the whole pipeline, however it is split


class PipelineCommit(PipelineIntake):
    def _manifest(self, ctx: JobContext) -> dict:
        path = ctx.staging_dir / "manifest.json"
        return json.loads(path.read_text()) if path.is_file() else {"steps": []}

    def _checkpoint(self, ctx: JobContext, manifest: dict, step: str) -> None:
        if step not in manifest["steps"]:
            manifest["steps"].append(step)
        write_atomically(ctx.staging_dir / "manifest.json", json.dumps(manifest))

    def _snapshot_assessment(self, ctx: JobContext, manifest: dict) -> None:
        if "assessment" in manifest:
            return
        manifest["assessment"] = {
            "text": asdict(ctx.text) if ctx.text is not None else None,
            "hits": [asdict(hit) for hit in ctx.hits],
            "disposition": ctx.disposition,
            "reason": ctx.reason,
            "metadata": ctx.metadata,
            "audit_fields": ctx.audit_fields,
            "ruleset_version": self.ruleset_version,
            "supersedes_seq": ctx.supersedes_seq,
        }
        self._checkpoint(ctx, manifest, "assessed")

    def _completion_already_audited(self, ctx: JobContext, manifest: dict) -> bool:
        """Did a previous attempt append this receipt's job.completed and
        crash before checkpointing it?

        Only answerable by reading the trail, which used to happen on every
        commit — a scan of the whole audit history per document, growing
        without bound. Now the manifest records `audit_started` just before
        the append, so the trail is read only when that marker says an
        append may have happened, and then only from the receipt's own day.
        """
        if not manifest.get("receipt_id"):
            return False
        # A manifest from before `audit_started` existed cannot say either
        # way, so it gets the old full check.
        legacy = manifest.get("version", 1) < MANIFEST_VERSION
        if not legacy and "audit_started" not in manifest["steps"]:
            return False
        since = None
        if manifest.get("received_at"):
            since = datetime.fromisoformat(manifest["received_at"]).date()
        return any(
            e.get("receipt_id") == manifest["receipt_id"] and e.get("event") == "job.completed"
            for e in self.audit.events_for_job(ctx.job_id, since=since)
        )

    @serialized
    def commit(self, ctx: JobContext) -> Path:
        """1) copy the PDF, 2) append+fsync the audit event, 3) write the
        index row, 4) release staging. Each step is idempotent: job_id is
        content-derived, so re-running this on the same
        input is a no-op once the index row exists.
        """
        # A job only reaches commit after process() extracted successfully;
        # a failure routes to commit_failed instead. That invariant was
        # implicit — every consumer below reads ctx.text.lines and would
        # have raised AttributeError on None, several frames from the
        # actual mistake. Stating it here makes a wrong call site say so.
        if ctx.text is None:
            raise ValueError(
                f"commit called for job {ctx.job_id} with no extracted text — "
                "an unprocessable job belongs in commit_failed"
            )
        manifest = self._manifest(ctx)
        self._snapshot_assessment(ctx, manifest)
        dest_root = (
            self.config.destination.quarantine
            if ctx.disposition == "quarantine"
            else self.config.destination.archive
        )
        partition = dest_root / f"dt={ctx.received_at.date().isoformat()}"
        partition.mkdir(parents=True, exist_ok=True)
        dest_path = partition / f"{ctx.job_id}.pdf"
        if "pdf" not in manifest["steps"]:
            copy_durably(ctx.pdf_path, dest_path)
            self._checkpoint(ctx, manifest, "pdf")

        if "audit" not in manifest["steps"] and not self._completion_already_audited(ctx, manifest):
            self._checkpoint(ctx, manifest, "audit_started")
            self.audit.append(
                "job.completed",
                receipt_id=manifest.get("receipt_id"),
                job_id=ctx.job_id,
                disposition=ctx.disposition,
                reason=ctx.reason,
                page_count=ctx.text.page_count,
                ocr_page_count=ctx.text.ocr_page_count,
                failed_page_count=ctx.text.failed_page_count,
                degraded=ctx.text.degraded,
                highest_severity=ctx.highest_severity.value if ctx.highest_severity else None,
                hit_count=len(ctx.hits),
                hits=[hit_record(h, AUDIT_HIT_FIELDS) for h in ctx.hits],
                audit_fields=ctx.audit_fields,
            )
        self._checkpoint(ctx, manifest, "audit")

        if "stores" not in manifest["steps"]:
            # Set when this document was assessed before and its PDF has
            # since been deleted (see PipelineStaged._finish_staged): the
            # new assessment follows the old one rather than tying with it.
            supersedes = manifest["assessment"].get("supersedes_seq")
            write_index_row(
                self.index_root,
                ctx,
                archive_path=str(dest_path),
                assessment_seq=(supersedes or 0) + 1,
                ruleset_version=manifest["assessment"]["ruleset_version"],
                supersedes_seq=supersedes,
            )
            if supersedes is not None:
                # Text can outlive a missing PDF, in the old arrival's
                # partition; two rows for one job would both be searched.
                delete_content_file(self.content_root, ctx.job_id)
            write_content_row(self.content_root, ctx)
            self._checkpoint(ctx, manifest, "stores")

        # Emit-phase sinks run last and are best-effort — a non-critical
        # failure is already logged and spooled by PluginRunner/the sink
        # itself. A critical one re-raises here: the PDF, audit event, and
        # index row are already durable by this point, so unlike an
        # extraction failure this can't be "routed to failed/" — instead
        # staging is deliberately NOT released (the rmtree below never
        # runs), leaving it for an operator to find.
        if "emit_started" in manifest["steps"] and "emitted" not in manifest["steps"]:
            # An external side effect may have happened before the crash. Do not
            # guess and replay it; preserve staging for an explicit operator retry.
            raise RuntimeError("emit outcome uncertain; inspect staged job before retrying delivery")
        if "emitted" not in manifest["steps"]:
            self._checkpoint(ctx, manifest, "emit_started")
            self.plugins.run(ctx, phase="emit")
            self._checkpoint(ctx, manifest, "emitted")
        if manifest.get("receipt_id"):
            self.operations.finish_receipt(ctx.job_id, manifest["receipt_id"], ctx.disposition)

        # If retry() died before its own cleanup ran, the original
        # failed/<job_id> folder is left behind even though this commit
        # just superseded it — remove it so Needs Attention doesn't show
        # a stale failure for an already-archived job.
        stale_failed = self.config.destination.work_dir / "failed" / ctx.job_id
        if stale_failed.is_dir() and not stale_failed.is_symlink():
            shutil.rmtree(stale_failed, ignore_errors=True)

        shutil.rmtree(ctx.staging_dir, ignore_errors=True)
        self._discard_job_lock_dir(ctx.job_id)
        logger.debug("job %s committed to %s", ctx.job_id, dest_path)
        return dest_path

    @serialized
    def commit_failed(self, ctx: JobContext) -> Path:
        """Route an unprocessable job to failed/ for operator attention
        rather than losing it or pretending it succeeded."""
        logger.debug("job %s committing to failed/: %s", ctx.job_id, ctx.reason)
        manifest = self._manifest(ctx)
        self._snapshot_assessment(ctx, manifest)
        failed_root = self.config.destination.work_dir / "failed" / ctx.job_id
        failed_root.mkdir(parents=True, exist_ok=True)
        dest = failed_root / "document.pdf"
        copy_durably(ctx.pdf_path, dest)
        # Atomic and fsync'd: this file is the only thing that says *why*
        # the PDF sitting next to it failed, and a crash here is exactly
        # the kind of event that produces failed jobs in the first place.
        # A truncated metadata.json would leave an operator with a
        # document and no explanation.
        write_atomically(
            failed_root / "metadata.json",
            json.dumps(
                {
                    "job_id": ctx.job_id,
                    "reason": ctx.reason,
                    "filename": manifest.get("filename", "document.pdf"),
                    "received_at": ctx.received_at.isoformat(),
                },
                indent=2,
            ),
        )
        if manifest.get("receipt_id"):
            self.operations.finish_receipt(ctx.job_id, manifest["receipt_id"], "failed")
        shutil.rmtree(ctx.staging_dir, ignore_errors=True)
        self._discard_job_lock_dir(ctx.job_id)
        return dest

    def reject_at_claim(self, pdf_path: Path, reason: str, detail: str) -> Path:
        """Route a file that could not be claimed to the failed directory.

        `claim()` refuses some files before a JobContext exists: one over
        `limits.max_bytes`, or a symlink that would lead out of the drop
        folder. Those are policy decisions, not crashes, and they need the
        same fail-closed handling as everything else — otherwise the file
        stays in the drop folder, gets re-attempted on every poll forever,
        and the only trace is a log line nobody is reading. A document the
        system declined to assess must be visible as such.

        The id can't be content-derived here: refusing to read the content
        is the whole point of the size limit. It comes from the file's
        identity instead — name, size, mtime — which is stable across
        retries, so a file rejected twice lands in one place rather than
        accumulating directories.
        """
        # lstat, not stat: one of the two things that gets rejected here is
        # a symlink, and following it to size the target is exactly what
        # claim() just refused to do. (`shutil.move` below relocates the
        # link itself rather than its target, for the same reason.)
        stat = pdf_path.lstat()
        name = printable_name(pdf_path.name)
        detail = printable_name(detail)  # usually quotes the path
        fingerprint = f"{name}:{stat.st_size}:{stat.st_mtime_ns}".encode()
        job_id = hashlib.blake2b(fingerprint, digest_size=16).hexdigest()
        received_at = datetime.now(UTC)

        failed_root = self.config.destination.work_dir / "failed" / job_id
        failed_root.mkdir(parents=True, exist_ok=True)
        # Moved, not copied. Leaving it in place is what produced the
        # forever-retry loop; the operator finds it under failed/ instead.
        shutil.move(str(pdf_path), str(failed_root / "document.pdf"))
        write_atomically(
            failed_root / "metadata.json",
            json.dumps(
                {
                    "job_id": job_id,
                    "reason": reason,
                    "detail": detail,
                    "source_name": name,
                    "received_at": received_at.isoformat(),
                },
                indent=2,
            ),
        )
        self.audit.append(
            "job.failed",
            job_id=job_id,
            reason=reason,
            detail=detail,
            source_name=name,
            size_bytes=stat.st_size,
        )
        logger.warning("refused %s at claim (%s) — moved to %s", name, reason, failed_root)
        return failed_root / "document.pdf"

    @serialized
    def purge_content(
        self, job_id: str, reason: str, actor: str, hard: bool = False
    ) -> PurgeResult:
        """Delete a job's raw text from the content store — and, if
        `hard`, the archived PDF as well, a real erasure rather than just
        de-indexing.

        Either way, the index row (proof the job happened, with
        already-masked hits) and every prior audit event are untouched —
        neither ever held `full_text` or the document, so there is nothing
        there that needed deleting. One new, append-only audit event
        records what happened; the chain never breaks and nothing is
        rewritten. A False/None component means there was nothing left to
        remove (already purged, or never existed) — the caller should
        still treat that as worth recording, not as an error.
        """
        # Intent is recorded BEFORE anything is deleted. The append is
        # fsync'd, so a crash between the two leaves a purge.started with
        # no matching content.purged — visible, reconcilable evidence that
        # a deletion was in flight. Auditing only afterwards meant a crash
        # mid-purge destroyed data and left no record that anyone had
        # asked for it, which is the one outcome this tool must not have.
        self.audit.append(
            "purge.started",
            job_id=job_id,
            reason=reason,
            actor=actor,
            mode="hard" if hard else "soft",
        )
        content_removed = delete_content_file(self.content_root, job_id)
        text_dropped = self._drop_pending_transition_text(job_id)
        document_removed = None
        if hard:
            document_removed = delete_document_file(
                [self.config.destination.archive, self.config.destination.quarantine], job_id
            )
        self.audit.append(
            "content.purged",
            job_id=job_id,
            reason=reason,
            actor=actor,
            mode="hard" if hard else "soft",
            content_removed=content_removed,
            document_removed=document_removed,
            **({"pending_transition_text_dropped": True} if text_dropped else {}),
        )
        return PurgeResult(content_removed=content_removed, document_removed=document_removed)

    def _drop_pending_transition_text(self, job_id: str) -> bool:
        """An extract-mode reassessment that crashed part-way leaves its
        transition (dlpduck.reprocess) on disk, carrying the freshly
        extracted text, to be finished on the next start. Finishing it
        after a purge would write that text straight back into the content
        store — undoing the erasure with nothing recording it. The
        assessment itself is still worth completing; only its text goes.
        Runs under the same lock recovery does (purge is @serialized)."""
        path = self.config.destination.work_dir / "transitions" / f"{job_id}.json"
        if not path.is_file():
            return False
        payload = json.loads(path.read_text())
        if payload.get("text") is None:
            return False
        payload["text"] = None
        write_atomically(path, json.dumps(payload))
        return True
