"""Discover PDFs (and, when one shows up, their companion metadata file)
and wait for the PDF to be size-stable before claiming — MFPs write
non-atomically and a naive create-event watch reads half-written PDFs.

A companion file is a convenience, never a requirement: even with
`metadata_format` configured, a bare PDF dropped with nothing alongside
it — a person, or a process, just dropping a file — is still processed,
after a bounded grace period in case a companion is genuinely en route.
There simply won't be the richer metadata a companion would have carried;
Pipeline.claim() still derives what it can from the PDF itself.
"""

from __future__ import annotations

import logging
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from dlpduck import heartbeat
from dlpduck.config import Config
from dlpduck.pipeline import CLAIM_REFUSALS, Pipeline
from dlpduck.types import printable_name

logger = logging.getLogger("dlpduck.watcher")


@dataclass
class _Tracked:
    size: int
    stable_polls: int = 0
    grace_polls: int = 0  # extra polls waited, once size-stable, for a metadata companion


class Watcher:
    def __init__(self, config: Config, pipeline: Pipeline, is_leader=lambda: True, claim_only: bool = False):
        self.config = config
        self.pipeline = pipeline
        self.staging_root = config.destination.work_dir / "_processing"
        self.staging_root.mkdir(parents=True, exist_ok=True)
        self._tracked: dict[Path, _Tracked] = {}
        self._ignored: set[Path] = set()  # already reported; see _ignore
        self._state = "Starting"
        self._current: str | None = None
        # Claiming a file is not safe from more than one replica at once
        # (see dlpduck.leader) — actually processing a claimed file is,
        # so is_leader only ever gates discover_ready()/claim(), never
        # the extraction sweep that runs alongside this.
        self._is_leader = is_leader
        # False (the default): claim AND extract inline, exactly as
        # always — see cluster.parallel_extraction. True: claim only,
        # and leave extraction to a sweep (cli.py's run command).
        self._claim_only = claim_only
        self._identity = heartbeat.instance_identity(config.cluster.identity)

    def _heartbeat(self):
        heartbeat.write(self.config.destination.work_dir, self._identity, {
            "state": self._state,
            "current_job": self._current,
            "backlog": len(self._candidates()),
        })

    def _candidates(self, listing: dict[str, Path] | None = None) -> list[Path]:
        """Every file in the drop folder this source picks up — PDFs and
        scanner images, with the suffix matched regardless of case."""
        entries = listing.values() if listing is not None else self.config.source.path.iterdir()
        return sorted(p for p in entries if self.config.source.accepts(p.name))

    def _companion(self, document: Path, listing: dict[str, Path]) -> Path | None:
        """The metadata file beside `document`: same stem, metadata_suffix,
        matched without regard to case (SCAN.PDF with SCAN.XML)."""
        wanted = (document.stem + self.config.source.metadata_suffix).lower()
        candidate = listing.get(wanted)
        try:
            return candidate if candidate is not None and candidate.is_file() else None
        except OSError:
            # A symlink into somewhere unreadable. The document itself is
            # still processed, the same as with a dangling companion.
            return None

    def _ignore(self, path: Path) -> None:
        """Report, once, an entry that is named like a document and isn't one.

        Opening a named pipe blocks forever and opening a folder never
        works, so neither may reach claim(). They are left where they are
        rather than moved to failed/: a folder can hold anything at all,
        and a pipe cannot be moved to another filesystem.
        """
        if path in self._ignored:
            return
        self._ignored.add(path)
        logger.warning("ignoring %s: not a regular file", printable_name(str(path)))
        self.pipeline.audit.append(
            "source.ignored", source_name=printable_name(path.name), reason="not_a_regular_file"
        )

    def discover_ready(self) -> list[tuple[Path, Path | None]]:
        """One poll: update size-stability tracking for every candidate PDF
        in source.path, and return the (pdf, metadata) pairs ready to
        claim — stable for `stability_polls` consecutive polls, and either
        their companion has shown up or `metadata_grace_polls` extra polls
        have passed waiting for one that never did.
        """
        src = self.config.source.path
        cfg = self.config.source
        ready: list[tuple[Path, Path | None]] = []
        seen_this_poll: set[Path] = set()
        listing = {p.name.lower(): p for p in src.iterdir()}

        for pdf_path in self._candidates(listing):
            seen_this_poll.add(pdf_path)
            # lstat: following a link here let a self-referential or
            # unreadable one raise out of the poll and stop the daemon. A
            # link still becomes ready, so that claim() refuses it visibly.
            try:
                info = pdf_path.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                logger.warning("cannot inspect %s: %s", printable_name(str(pdf_path)), exc.strerror)
                continue
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                self._ignore(pdf_path)
                continue
            size = info.st_size

            prev = self._tracked.get(pdf_path)
            if prev is None or prev.size != size:
                tracked = _Tracked(size=size, stable_polls=1)
                self._tracked[pdf_path] = tracked
            else:
                prev.stable_polls += 1
                tracked = prev

            # Checked on the same poll as a first sighting too — with
            # stability_polls=1, "stable for one poll" means exactly that,
            # not "stable for one poll after the first one that doesn't count".
            if tracked.stable_polls < cfg.stability_polls:
                continue

            meta_path: Path | None = None
            if cfg.metadata_format != "none":
                candidate = self._companion(pdf_path, listing)
                if candidate is not None:
                    meta_path = candidate
                else:
                    tracked.grace_polls += 1
                    if tracked.grace_polls <= cfg.metadata_grace_polls:
                        continue  # still within the grace window
                    logger.info(
                        "no metadata companion for %s after %d poll(s) — processing without one",
                        printable_name(str(pdf_path)),
                        tracked.grace_polls,
                    )

            ready.append((pdf_path, meta_path))
            del self._tracked[pdf_path]

        # Stop tracking files that disappeared (claimed by a prior run, or
        # removed externally).
        for stale in set(self._tracked) - seen_this_poll:
            del self._tracked[stale]
        self._ignored &= seen_this_poll

        if seen_this_poll or self._tracked:
            logger.debug(
                "poll: %d candidate(s) seen, %d ready, %d still stabilising",
                len(seen_this_poll), len(ready), len(self._tracked),
            )
        return ready

    def run_forever(self, stop_event=None) -> None:
        finished = threading.Event()
        def heartbeat():
            while not finished.is_set():
                try:
                    self._heartbeat()
                except OSError:
                    logger.exception("could not update worker heartbeat")
                finished.wait(5)
        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            self._run(stop_event)
        finally:
            self._state, self._current = "Stopped", None
            finished.set()
            thread.join(timeout=6)
            self._heartbeat()

    def _run(self, stop_event=None) -> None:
        logger.info("watching %s (poll every %ss)", self.config.source.path, self.config.source.poll_seconds)
        while stop_event is None or not stop_event.is_set():
            if not self._is_leader():
                self._state, self._current = "Standby", None
            else:
                self._state, self._current = "Watching", None
                for pdf_path, meta_path in self.discover_ready():
                    try:
                        if self._claim_only:
                            self._state, self._current = "Claiming", printable_name(pdf_path.name)
                            ctx = self.pipeline.stage(pdf_path, meta_path, self.staging_root)
                            if ctx is not None:
                                logger.info("staged %s (job %s)", printable_name(pdf_path.name), ctx.job_id)
                            # else: a claim-time refusal — stage() already
                            # routed it to failed/ and audited it.
                        else:
                            self._state, self._current = "Processing", printable_name(pdf_path.name)
                            ctx = self.pipeline.run_job(pdf_path, meta_path, self.staging_root)
                            logger.info("job %s -> %s", ctx.job_id, ctx.disposition)
                    except CLAIM_REFUSALS as exc:
                        # run_job has already moved it to failed/ and
                        # audited the refusal (stage() never raises these
                        # at all — see its own docstring). Logged at
                        # warning, not exception: this is the system
                        # working, not a bug in the daemon.
                        logger.warning(
                            "refused %s: %s", printable_name(pdf_path.name), printable_name(str(exc))
                        )
                    except Exception:
                        # Anything else really is unhandled. The file is
                        # either still in the drop folder (retried next
                        # poll, right for a transient fault) or already
                        # staged, where the periodic sweep (cli.run) will
                        # pick it up once it is clearly not in flight.
                        logger.exception("unhandled error processing %s", printable_name(str(pdf_path)))
            # Waiting on the event rather than sleeping blindly: a SIGTERM
            # arriving one second into a 30-second poll should not hold
            # shutdown open for the other 29, which is long enough for an
            # init system to escalate to SIGKILL mid-job.
            if stop_event is None:
                time.sleep(self.config.source.poll_seconds)
            elif stop_event.wait(self.config.source.poll_seconds):
                break
