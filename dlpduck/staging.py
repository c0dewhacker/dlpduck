"""What a staged job directory is made of: the names written into it, the manifest version, and the questions asked of one on disk.
"""


from __future__ import annotations

import json
import logging
from pathlib import Path

logger = logging.getLogger("dlpduck.pipeline")  # one logger for the whole pipeline, however it is split


# Bumped when the staging manifest gains something older readers lacked.
# 2: `audit_started` precedes the completion append; `metadata` is recorded.
MANIFEST_VERSION = 2


# Names this pipeline writes into a job's staging directory itself. A
# sender's companion file is never staged under its own name, so none of
# these can be overwritten from the drop folder.
STAGED_COMPANION = "companion.meta"


STAGED_REJECTED_COMPANION = "companion.rejected-symlink"


_RESERVED_STAGING_NAMES = frozenset(
    {"document.pdf", "manifest.json", "resolution.json", STAGED_COMPANION,
     STAGED_REJECTED_COMPANION}
)


def is_resolved(job_dir: Path) -> bool:
    """Has an operator marked this staged or failed job resolved?

    Only a record FailureQueue.resolve() actually wrote counts. Before
    companions were staged under a fixed name, a sender could drop
    `resolution.pdf` with a `resolution.json` beside it and have the
    never-scanned document skipped by every sweep and filed straight into
    the resolved queue; a directory staged by that release must not keep
    that effect after an upgrade.
    """
    path = job_dir / "resolution.json"
    if not path.is_file() or path.is_symlink():
        return False
    try:
        record = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    return isinstance(record, dict) and {"reason", "actor"} <= record.keys()


def _older_than(job_dir: Path, cutoff: float) -> bool:
    """Was this staged job last touched before `cutoff`? Judged by its
    manifest, which every step of a job's progress rewrites."""
    marker = job_dir / "manifest.json"
    try:
        return (marker if marker.exists() else job_dir).stat().st_mtime < cutoff
    except FileNotFoundError:
        return False
