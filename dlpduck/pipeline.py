"""Claim -> process -> commit -> release. Each boundary is durable so
this ordering is load-bearing: each step is safe to repeat, and a crash
between any two steps leaves a state the startup sweep can resolve.

The implementation is split by stage across a chain of classes, each a
module of its own: pipeline_base (state, process) -> intake (claim) ->
commit (durable outcomes, purge) -> staged (run, stage, resume). `Pipeline`
is the whole of it. The names other modules import from here are
re-exported below.
"""

from __future__ import annotations

from dlpduck.intake import CLAIM_REFUSALS, content_job_id
from dlpduck.staged import PipelineStaged
from dlpduck.staging import is_resolved

__all__ = ["CLAIM_REFUSALS", "Pipeline", "content_job_id", "is_resolved"]


class Pipeline(PipelineStaged):
    """The claim -> process -> commit pipeline for one source."""
