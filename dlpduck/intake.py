"""Reading a drop-folder file and claiming it: the first half of a job's life.
"""


from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import shutil
import stat as stat_module
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dlpduck.durability import (
    write_atomically,
    write_bytes_durably,
)
from dlpduck.extract_worker import convert_isolated, inspect_isolated
from dlpduck.images import IMAGE_FORMATS, UnreadableImage, image_to_pdf, sniff
from dlpduck.metadata import allowlist
from dlpduck.operations import LockContended
from dlpduck.pdf_metadata import extract_pdf_metadata
from dlpduck.pipeline_base import PipelineBase
from dlpduck.staging import MANIFEST_VERSION, STAGED_COMPANION, STAGED_REJECTED_COMPANION
from dlpduck.tracing import content_trace_enabled
from dlpduck.types import (
    DocumentTooLarge,
    JobContext,
    UnsafeSourceFile,
    printable_name,
)

logger = logging.getLogger("dlpduck.pipeline")  # one logger for the whole pipeline, however it is split


# What claim refuses outright, before a job exists: routed to failed/ by
# reject_at_claim() rather than retried from the drop folder forever.
CLAIM_REFUSALS = (DocumentTooLarge, UnsafeSourceFile, UnreadableImage)


@dataclass(frozen=True)
class _Source:
    """A drop-folder file, read once and in the form the pipeline stores:
    `data` is always PDF bytes. `origin` describes the scanner image it was
    converted from, or is None for a file that arrived as a PDF."""

    data: bytes
    opened: os.stat_result
    origin: dict | None = None


def content_job_id(pdf_bytes: bytes) -> str:
    return hashlib.blake2b(pdf_bytes, digest_size=16).hexdigest()


def _read_bounded_with_stat(
    path: Path, limit: int
) -> tuple[bytes | None, os.stat_result]:
    """Read at most `limit` bytes without following a symlink. Returns
    (None, stat) if the file is bigger than `limit`: companion metadata
    arrives from the same drop folder as the PDF and so gets the same
    "bounded by what is actually read" treatment.

    A file whose size already says it is over the limit is refused from
    the stat alone, without reading any of it. Reading `limit + 1` bytes
    first and judging afterwards meant a 500 GB file dropped in a
    semi-trusted folder still cost the daemon `limit` bytes of memory
    before it was turned away. The bounded read stays for the file that
    passes the stat and then grows."""
    # O_NONBLOCK so that opening a named pipe returns instead of waiting for
    # a writer that never comes; it changes nothing for a regular file.
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafeSourceFile(f"{path} is a symlink — refusing to follow it") from None
        raise
    try:
        stat = os.fstat(fd)
    except BaseException:
        os.close(fd)
        raise
    if not stat_module.S_ISREG(stat.st_mode):
        os.close(fd)
        raise UnsafeSourceFile(f"{path} is not a regular file")
    if stat.st_size > limit:
        os.close(fd)
        return None, stat
    with os.fdopen(fd, "rb") as file:
        data = file.read(limit + 1)
    return (None if len(data) > limit else data), stat


def _unlink_if_same(path: Path, opened: os.stat_result) -> None:
    """Remove only the directory entry that was actually read."""
    try:
        current = path.lstat()
    except FileNotFoundError:
        return
    if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
        path.unlink()


class PipelineIntake(PipelineBase):
    def _pdf_metadata(self, pdf_bytes: bytes) -> dict:
        """The PDF's own Info dictionary. Reading it means parsing the PDF,
        so it happens in the isolated worker whenever extraction does."""
        if self.config.extraction.isolate_worker:
            # Bounded well below the extraction budget: this runs inside
            # claim, on the watcher's single poll thread, and reading an
            # Info dictionary is milliseconds of work for any honest PDF.
            return inspect_isolated(
                pdf_bytes,
                timeout=min(30.0, self.config.extraction.timeout_seconds),
                memory_mb=self.config.extraction.worker_memory_mb,
            )
        return extract_pdf_metadata(pdf_bytes)

    def _read_source(self, path: Path) -> _Source:
        """Read a drop-folder file without following a symlink, bounded by
        limits.max_bytes, and convert a scanner image to PDF.

        The format is decided from the content, not the filename: a retry
        restores a failed job under its original name (scan.tif) while the
        stored document is already the converted PDF, and a scanner that
        mislabels its output should not decide how it is parsed.
        """
        limit = self.config.limits.max_bytes
        raw, opened = _read_bounded_with_stat(path, limit)
        if opened.st_size > limit:
            raise DocumentTooLarge(f"{path} is {opened.st_size} bytes, over the configured limit")
        # Read with the limit as a hard ceiling rather than trusting the
        # stat above: the file can still grow between the two (a writer
        # that wasn't finished after all), and the limit exists to bound
        # what actually reaches memory.
        if raw is None:
            raise DocumentTooLarge(f"{path} exceeds the configured {limit}-byte limit")

        kind = sniff(raw)
        if kind in IMAGE_FORMATS:
            pdf = self._convert_image(raw)
            origin = {
                "source_format": kind,
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "source_bytes": len(raw),
            }
            return _Source(pdf, opened, origin)
        if kind is None and path.suffix.lower() in {
            s.lower() for s in self.config.source.image_suffixes
        }:
            raise UnreadableImage(f"{path.name} is not a TIFF, JPEG or PNG image")
        return _Source(raw, opened)

    def _convert_image(self, raw: bytes) -> bytes:
        limits, extraction = self.config.limits, self.config.extraction
        if extraction.isolate_worker:
            return convert_isolated(
                raw,
                max_pages=limits.max_pages,
                max_pixels=limits.max_image_pixels,
                timeout=extraction.timeout_seconds,
                memory_mb=extraction.worker_memory_mb,
            )
        return image_to_pdf(raw, max_pages=limits.max_pages, max_pixels=limits.max_image_pixels)

    def _discard_job_lock_dir(self, job_id: str) -> None:
        """claim() now takes job_lock() for every arrival, not just
        retries and crash recovery, so leaving _locks/<job_id> behind
        forever would accumulate one directory and lock file per job
        ever processed. Safe to remove while the calling with-block still
        holds the lock: unlinking doesn't affect an already-open file
        descriptor, and job_lock() recreates the directory on demand for
        whatever comes next."""
        shutil.rmtree(
            self.config.destination.work_dir / "_locks" / job_id, ignore_errors=True
        )

    def _record_duplicate_arrival(
        self,
        job_id: str,
        pdf_path: Path,
        opened_pdf,
        metadata_path: Path | None,
        content_bytes: bytes,
        event: str,
    ) -> tuple[datetime, dict]:
        """A source pair that isn't going to be staged (or isn't staging
        anything new) still gets a receipt and an audit event — silently
        dropping it would look, from the console, exactly like it never
        arrived. Shared by the pre-claim "already indexed" short-circuit
        and claim()'s own "someone already holds job_lock for this exact
        content right now" case. Cleans up the incoming file either way
        and returns (received_at, allowlisted metadata) for the caller's
        JobContext.
        """
        receipt_id = uuid.uuid4().hex
        received_at = datetime.now(UTC)
        receipt_metadata = self._pdf_metadata(content_bytes)
        opened_metadata = None
        if metadata_path is not None and metadata_path.is_symlink():
            self.audit.append(
                "metadata.rejected", job_id=job_id, receipt_id=receipt_id,
                companion=metadata_path.name, error="symlink refused",
            )
        elif metadata_path is not None and metadata_path.is_file():
            try:
                companion, opened_metadata = _read_bounded_with_stat(
                    metadata_path, self.config.limits.max_metadata_bytes
                )
            except UnsafeSourceFile:
                companion = None
                self.audit.append(
                    "metadata.rejected", job_id=job_id, receipt_id=receipt_id,
                    companion=metadata_path.name, error="symlink refused",
                )
            if companion is not None:
                try:
                    receipt_metadata = {**receipt_metadata, **self.metadata_parser.parse(companion)}
                except Exception as exc:
                    self.audit.append(
                        "metadata.rejected", job_id=job_id, receipt_id=receipt_id,
                        companion=metadata_path.name, error=str(exc),
                    )
        receipt_metadata = allowlist(receipt_metadata, self.config.source.metadata_fields)
        self.operations.receipt(
            receipt_id, job_id, received_at.isoformat(), printable_name(pdf_path.name), self.config.source.name
        )
        self.operations.receipt_metadata(job_id, receipt_id, receipt_metadata)
        self.operations.finish_receipt(job_id, receipt_id, "duplicate")
        self.audit.append(event, job_id=job_id, receipt_id=receipt_id,
                          source_name=printable_name(pdf_path.name))
        _unlink_if_same(pdf_path, opened_pdf)
        if metadata_path is not None:
            if opened_metadata is not None:
                _unlink_if_same(metadata_path, opened_metadata)
            elif metadata_path.is_symlink():
                metadata_path.unlink(missing_ok=True)
        return received_at, receipt_metadata

    def claim(
        self,
        pdf_path: Path,
        metadata_path: Path | None,
        staging_root: Path,
        *,
        source: _Source | None = None,
    ) -> JobContext:
        """Safely read and claim a source pair into a job-scoped staging
        directory, then build its initial JobContext. Raises
        DocumentTooLarge / IOError before a complete file is accepted if
        limits are exceeded.

        If another actor already holds job_lock(job_id) for this exact
        content right now, nothing is staged at all — this returns a
        JobContext with reason="duplicate_in_progress" instead (the same
        shape the already-indexed pre-check in run_job() returns for a
        settled duplicate), rather than raising, since the source file
        has already been recorded as a receipt and cleaned up: there is
        nothing left to treat as an error.
        """
        # A drop folder is usually writable by something less trusted than
        # this daemon (an MFP's account, a share). A symlink there would
        # otherwise be followed straight through to whatever it points at,
        # and that file's contents would end up extracted into the content
        # store — searchable, and downloadable through the console.
        logger.debug("claiming %s (source=%s)", printable_name(pdf_path.name), self.config.source.name)
        if source is None:
            source = self._read_source(pdf_path)
        pdf_bytes, opened_pdf = source.data, source.opened
        job_id = content_job_id(pdf_bytes)
        pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

        # Claiming writes into _processing/<job_id>/, the exact directory
        # a sweep or a retry already holding job_lock(job_id) is reading
        # from or committing right now — without this, a fresh arrival of
        # byte-identical content could overwrite that manifest mid-flight
        # (a real, reproduced bug: the in-flight commit ends up finishing
        # under the new arrival's receipt_id, leaving the original receipt
        # stuck at "received" forever). Non-blocking, not blocking: this
        # runs on the watcher's single poll thread, and the whole point of
        # job_lock is that a slow job elsewhere must never stall it.
        try:
            with self.job_lock(job_id, blocking=False):
                return self._claim_locked(
                    pdf_path, opened_pdf, metadata_path, staging_root, job_id, pdf_bytes,
                    pdf_sha256, source.origin,
                )
        except LockContended:
            received_at, metadata = self._record_duplicate_arrival(
                job_id, pdf_path, opened_pdf, metadata_path, pdf_bytes,
                event="job.received_while_processing",
            )
            return JobContext(
                job_id=job_id,
                received_at=received_at,
                source_name=self.config.source.name,
                staging_dir=staging_root / job_id,
                pdf_path=pdf_path,
                pdf_sha256=pdf_sha256,
                metadata=metadata,
                reason="duplicate_in_progress",
            )

    def _claim_locked(
        self,
        pdf_path: Path,
        opened_pdf,
        metadata_path: Path | None,
        staging_root: Path,
        job_id: str,
        pdf_bytes: bytes,
        pdf_sha256: str,
        origin: dict | None = None,
    ) -> JobContext:
        staging_dir = staging_root / job_id
        staging_dir.mkdir(parents=True, exist_ok=True)
        staged_pdf = staging_dir / "document.pdf"
        # Publish the exact bytes read through the no-follow descriptor.
        # Moving the path after reading would reopen a TOCTOU window where
        # an attacker swaps that directory entry for a symlink.
        receipt_id = uuid.uuid4().hex
        received_at = datetime.now(UTC)
        manifest: dict[str, Any] = {"receipt_id": receipt_id, "received_at": received_at.isoformat(),
                    "filename": printable_name(pdf_path.name), "source_name": self.config.source.name,
                    "steps": [], "version": MANIFEST_VERSION}
        if origin is not None:
            manifest["origin"] = origin
        write_atomically(staging_dir / "manifest.json", json.dumps(manifest))
        write_bytes_durably(staged_pdf, pdf_bytes)
        _unlink_if_same(pdf_path, opened_pdf)
        self.operations.receipt(
            receipt_id,
            job_id,
            received_at.isoformat(),
            manifest["filename"],
            self.config.source.name,
        )
        if origin is not None:
            # The archived PDF is not byte-identical to what the scanner
            # wrote, so what it was converted from is part of the record.
            self.audit.append(
                "document.converted", job_id=job_id, receipt_id=receipt_id,
                filename=manifest["filename"], **origin,
            )

        # Read the PDF's own Info dictionary first; a companion
        # file, when one exists, wins on any key they both set.
        raw_metadata: dict = self._pdf_metadata(pdf_bytes)
        if metadata_path is not None and metadata_path.is_symlink():
            shutil.move(str(metadata_path), str(staging_dir / STAGED_REJECTED_COMPANION))
            self.audit.append(
                "metadata.rejected",
                job_id=job_id,
                companion=metadata_path.name,
                error="symlink refused",
            )
        elif metadata_path is not None and metadata_path.is_file():
            content, opened_metadata = _read_bounded_with_stat(
                metadata_path, self.config.limits.max_metadata_bytes
            )
            if content is not None:
                # Under a fixed name, never the sender's. The staging
                # directory also holds this job's own manifest.json and,
                # once an operator acts, resolution.json — a companion
                # called either of those would overwrite the manifest (and
                # wedge the job) or mark a never-scanned document resolved.
                write_bytes_durably(staging_dir / STAGED_COMPANION, content)
                manifest["companion"] = metadata_path.name
                write_atomically(staging_dir / "manifest.json", json.dumps(manifest))
            _unlink_if_same(metadata_path, opened_metadata)
            if content is None:
                logger.warning(
                    "companion %s exceeds limits.max_metadata_bytes — ignoring it",
                    metadata_path.name,
                )
                self.audit.append(
                    "metadata.rejected",
                    job_id=job_id,
                    companion=metadata_path.name,
                    error="exceeds limits.max_metadata_bytes",
                )
            else:
                try:
                    raw_metadata = {**raw_metadata, **self.metadata_parser.parse(content)}
                except Exception as exc:
                    # Processing continues without the companion — the
                    # document itself is what matters and still gets
                    # scanned. But this is also how a malformed or hostile
                    # companion file (an XML entity bomb, say) shows up, so
                    # it belongs in the audit trail and not only in a log
                    # nobody reads.
                    logger.warning("metadata parse failed for %s: %s", job_id, exc)
                    self.audit.append(
                        "metadata.rejected",
                        job_id=job_id,
                        companion=metadata_path.name,
                        error=str(exc),
                    )

        metadata = allowlist(raw_metadata, self.config.source.metadata_fields)
        self.operations.receipt_metadata(job_id, receipt_id, metadata)
        # Kept with the job, so whichever replica's sweep picks it up uses
        # what was decided here instead of parsing the PDF (in another
        # worker process) and the companion all over again.
        manifest["metadata"] = metadata
        write_atomically(staging_dir / "manifest.json", json.dumps(manifest))
        if content_trace_enabled():
            logger.debug("job %s claimed metadata: %r", job_id, metadata)
        else:
            logger.debug("job %s claimed with %d metadata field(s) kept", job_id, len(metadata))

        return JobContext(
            job_id=job_id,
            received_at=received_at,
            source_name=self.config.source.name,
            staging_dir=staging_dir,
            pdf_path=staged_pdf,
            pdf_sha256=pdf_sha256,
            metadata=metadata,
            text=None,  # set in process()
        )
