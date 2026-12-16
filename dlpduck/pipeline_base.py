"""The pipeline's shared state, the per-job lock, and extraction + assessment of one claimed document.

The pipeline is built as a chain, each layer adding to the one before it:
PipelineBase (this) -> intake.PipelineIntake -> commit.PipelineCommit ->
staged.PipelineStaged -> pipeline.Pipeline. Each layer only calls down the
chain, so none needs the ones after it.
"""


from __future__ import annotations

import logging

from dlpduck.audit import AuditLog
from dlpduck.config import Config
from dlpduck.disposition import decide
from dlpduck.engine import DLPEngine
from dlpduck.extract import LineExtractor
from dlpduck.metadata import MetadataParserFactory
from dlpduck.operations import OperationalStore, operation_lock
from dlpduck.plugins.base import PluginError, PluginRunner
from dlpduck.rules import ruleset_version
from dlpduck.tracing import content_trace_enabled
from dlpduck.types import (
    EncryptedDocument,
    JobContext,
    RuleBudgetExceeded,
    TooManyPages,
)

logger = logging.getLogger("dlpduck.pipeline")  # one logger for the whole pipeline, however it is split


class PipelineBase:
    def __init__(self, config: Config):
        self.config = config
        self.operations = OperationalStore(config.destination.work_dir)
        self.extractor = LineExtractor(
            dpi=config.extraction.dpi,
            isolate=config.extraction.isolate_worker,
            timeout=config.extraction.timeout_seconds,
            max_pages=config.limits.max_pages,
            memory_mb=config.extraction.worker_memory_mb,
            blank_max_ink=config.extraction.blank_page_max_ink,
        verify_native=config.extraction.verify_native,
        )
        self.extractor.NATIVE_MIN_CHARS = config.extraction.native_min_chars
        self.engine = DLPEngine(
            rules=config.load_rules(),
            hmac_key=config.hmac_key(),
            rule_budget_seconds=config.rule_budget_seconds,
        )
        self.ruleset_version = ruleset_version(self.engine.rules)
        self.metadata_parser = MetadataParserFactory.get_parser(
            config.source.metadata_format
        )
        self.audit = AuditLog(config.audit_dir, integrity=config.audit.integrity)
        self.index_root = config.destination.work_dir / "index"
        self.content_root = config.destination.work_dir / "content"
        self.plugins = PluginRunner(config.load_plugins(), self.audit)
        self._warned_uncertain: set[str] = set()

    def job_lock(self, job_id: str, *, blocking: bool = True):
        """Per-job_id lock: stops two attempts to claim, recover, or
        retry the *same* job from racing, without making unrelated
        job_ids contend."""
        return operation_lock(self.config.destination.work_dir / "_locks" / job_id, blocking=blocking)

    def process(self, ctx: JobContext) -> None:
        pdf_bytes = ctx.pdf_path.read_bytes()

        logger.debug("job %s extracting (%d bytes)", ctx.job_id, len(pdf_bytes))
        try:
            ctx.text = self.extractor.extract(pdf_bytes)
        except TooManyPages as exc:
            ctx.disposition = "failed"
            ctx.reason = "page_count_exceeds_limit"
            self.audit.append(
                "job.failed", job_id=ctx.job_id, reason=ctx.reason, page_count=exc.page_count
            )
            return
        except EncryptedDocument:
            ctx.disposition = "failed"
            ctx.reason = "encrypted"
            self.audit.append("job.failed", job_id=ctx.job_id, reason=ctx.reason)
            return
        except Exception as exc:
            ctx.disposition = "failed"
            ctx.reason = f"extraction_error: {exc}"
            self.audit.append("job.failed", job_id=ctx.job_id, reason=ctx.reason)
            return
        logger.debug(
            "job %s extracted %d page(s), %d via OCR, degraded=%s",
            ctx.job_id, ctx.text.page_count, ctx.text.ocr_page_count, ctx.text.degraded,
        )
        if content_trace_enabled():
            for line in ctx.text.lines:
                logger.debug(
                    "job %s p%d L%d (%s, conf=%s): %r",
                    ctx.job_id, line.page_number, line.line_number,
                    line.source, line.confidence, line.text,
                )

        try:
            ctx.hits = self.engine.scan(ctx.text)
        except RuleBudgetExceeded as exc:
            ctx.disposition = "failed"
            ctx.reason = f"rule_budget_exceeded: {exc.rule_id}"
            self.audit.append(
                "job.failed", job_id=ctx.job_id, reason=ctx.reason, rule_id=exc.rule_id
            )
            return
        except Exception as exc:
            # A rule or validator that raises (a custom validator meeting
            # input it didn't expect, say) means this document could not
            # be assessed. That is a failure to route, not a crash to let
            # escape: escaping left the job staged and retried on every
            # sweep, failing identically each time.
            logger.exception("job %s: scanning raised", ctx.job_id)
            ctx.disposition = "failed"
            ctx.reason = f"scan_error: {type(exc).__name__}"
            self.audit.append("job.failed", job_id=ctx.job_id, reason=ctx.reason)
            return
        logger.debug("job %s scanned: %d hit(s)", ctx.job_id, len(ctx.hits))

        # Enrich runs before disposition so it can inform routing (e.g. a
        # department attached here could feed a future per-department
        # rule). PluginRunner already logged the failure; a critical one
        # routes the job to failed/ same as any other unprocessable input.
        try:
            self.plugins.run(ctx, phase="enrich")
        except PluginError as exc:
            ctx.disposition = "failed"
            ctx.reason = f"enrich_plugin_failed: {exc.plugin_name}"
            self.audit.append("job.failed", job_id=ctx.job_id, reason=ctx.reason)
            return

        self._disposition(ctx)

    def _disposition(self, ctx: JobContext) -> None:
        if ctx.text is None:
            raise ValueError("Cannot assess a document without extraction")
        ctx.disposition, ctx.reason = decide(
            ctx.text, ctx.hits, self.config.dlp.quarantine_on_degraded,
            self.config.dlp.min_page_ocr_confidence,
        )
        logger.debug("job %s disposition: %s (%s)", ctx.job_id, ctx.disposition, ctx.reason)
