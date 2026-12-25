"""Quarantined text that search gave away, purged text that reprocessing put
back, audit events lost behind a torn line, and what a locked-out caller of
/login could still make the console store."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dlpduck.audit import AuditLog
from dlpduck.console.auth import LoginThrottle
from dlpduck.content import has_content
from dlpduck.reprocess import Reprocessor, latest_index_rows
from dlpduck.search import search
from tests.test_console_app import _csrf_token, _login, env  # noqa: F401 — fixture


def _events(pipeline, name):
    return [e for e in pipeline.audit.events(limit=10_000) if e["event"] == name]


class TestSearchLeavesQuarantineOut:
    def _ids(self, env, q, **kwargs):  # noqa: F811
        p = env["pipeline"]
        return [r.job_id for r in search(p.content_root, p.index_root, q, **kwargs).results]

    def test_only_when_asked(self, env):  # noqa: F811
        root = env["config"].destination.quarantine
        assert self._ids(env, "Card") == [env["sensitive_job"]]
        assert self._ids(env, "Card", exclude_contained=root) == []
        assert self._ids(env, "office", exclude_contained=root) == [env["clean_job"]]

    @pytest.mark.parametrize(
        "change",
        [
            {"release_pending": True},
            {"disposition": None},
            {"archive_path": None},
            {"archive_path": "{quarantine}/dt=2026-01-01/x.pdf"},
        ],
        ids=["release pending", "no disposition", "no path", "file still in quarantine"],
    )
    def test_every_way_of_being_contained_counts(self, env, change):  # noqa: F811
        from dlpduck.index import write_row

        p, root = env["pipeline"], env["config"].destination.quarantine
        [row] = latest_index_rows(p.index_root, job_ids=[env["clean_job"]])
        change = {
            k: v.format(quarantine=root) if isinstance(v, str) else v for k, v in change.items()
        }
        write_row(
            p.index_root, {**row, "assessment_seq": 2, **change},
            dt=row["received_at"].date(), job_id=row["job_id"], assessment_seq=2, exclusive=True,
        )

        assert self._ids(env, "office") == [env["clean_job"]]
        assert self._ids(env, "office", exclude_contained=root) == []

    def test_hidden_matches_do_not_show_in_the_paging(self, env):  # noqa: F811
        p, root = env["pipeline"], env["config"].destination.quarantine
        response = search(
            p.content_root, p.index_root, "a", limit=1, exclude_contained=root
        )
        assert response.truncated is False


class TestPurgedTextStaysPurged:
    def _purge(self, env, hard=False):  # noqa: F811
        env["pipeline"].purge_content(
            env["clean_job"], reason="erasure request", actor="admin1", hard=hard
        )

    def _has_text(self, env):  # noqa: F811
        return has_content(env["pipeline"].content_root, env["clean_job"])

    def test_a_bulk_extract_does_not_restore_it(self, env):  # noqa: F811
        self._purge(env)
        summary = Reprocessor(env["pipeline"]).commit(mode="extract")

        assert not self._has_text(env)
        assert summary.content_withheld == 1
        assert summary.content_refreshed == 1  # the document nobody purged
        assert not _events(env["pipeline"], "content.restored")

    def test_a_bulk_extract_still_records_a_new_verdict_without_the_text(self, env):  # noqa: F811
        self._purge(env)
        reprocessor = Reprocessor(env["pipeline"])
        reprocessor.ruleset_version = "a-later-ruleset"
        summary = reprocessor.commit(mode="extract")

        [row] = latest_index_rows(env["pipeline"].index_root, job_ids=[env["clean_job"]])
        assert row["assessment_seq"] == 2
        assert not self._has_text(env)
        assert (summary.written, summary.content_withheld) == (2, 1)

    def test_an_interrupted_purge_counts(self, env):  # noqa: F811
        from dlpduck.content import purge_content

        env["pipeline"].audit.append("purge.started", job_id=env["clean_job"])
        purge_content(env["pipeline"].content_root, env["clean_job"])
        Reprocessor(env["pipeline"]).commit(mode="extract")
        assert not self._has_text(env)

    def test_naming_the_job_restores_it_and_says_so(self, env):  # noqa: F811
        self._purge(env)
        reprocessor = Reprocessor(env["pipeline"])
        reprocessor.commit(job_ids=[env["clean_job"]], mode="extract", actor="ops")

        assert self._has_text(env)
        [event] = _events(env["pipeline"], "content.restored")
        assert (event["job_id"], event["after_purge"], event["actor"]) == (
            env["clean_job"], True, "ops",
        )
        # Restored on purpose, so later sweeps treat it like any other job.
        assert reprocessor.commit(mode="extract").content_withheld == 0
        assert self._has_text(env)

    @pytest.mark.parametrize("hard", [False, True])
    @pytest.mark.parametrize("new_verdict", [False, True])
    def test_a_purge_during_extraction_wins_even_for_a_named_job(
        self, env, monkeypatch, hard, new_verdict  # noqa: F811
    ):
        extractor = env["pipeline"].extractor
        original = extractor.extract

        def purged_meanwhile(pdf):
            text = original(pdf)
            self._purge(env, hard=hard)
            return text

        monkeypatch.setattr(extractor, "extract", purged_meanwhile)
        reprocessor = Reprocessor(env["pipeline"])
        if new_verdict:
            reprocessor.ruleset_version = "a-later-ruleset"
        summary = reprocessor.commit(job_ids=[env["clean_job"]], mode="extract")

        assert not self._has_text(env)
        assert summary.content_withheld == 1
        assert not _events(env["pipeline"], "content.restored")

    def test_a_purge_made_while_a_console_request_is_queued_wins(
        self, env, monkeypatch  # noqa: F811
    ):
        import dlpduck.console.app as app_module

        queued = []
        monkeypatch.setattr(
            app_module, "_run_in_background", lambda _app, _name, work: queued.append(work)
        )
        client, job_id = env["client"], env["clean_job"]
        _login(client, "admin1")
        token = _csrf_token(client.get(f"/jobs/{job_id}").text)
        client.post(
            f"/jobs/{job_id}/reprocess",
            data={"mode": "extract", "reprocess_action": "commit", "csrf_token": token},
        )
        [event] = _events(env["pipeline"], "reprocess.requested")
        assert event["actor"] == "admin1"

        self._purge(env)
        [work] = queued
        work()
        assert not self._has_text(env)


class TestAnAppendAfterATornLine:
    def _tear(self, root: Path) -> Path:
        [path] = root.glob("dt=*/events.jsonl")
        with open(path, "a") as f:
            f.write('{"seq":2,"event":"job.comple')
        return path

    def test_the_next_event_survives(self, tmp_path):
        AuditLog(tmp_path).append("job.completed", job_id="a" * 32)
        path = self._tear(tmp_path)

        log = AuditLog(tmp_path)
        log.append("content.purged", job_id="b" * 32)
        log.append("job.completed", job_id="c" * 32)

        assert [e["event"] for e in log.events()] == [
            "job.completed", "content.purged", "job.completed",
        ]
        assert log.job_ids_with_event("content.purged") == {"b" * 32}
        # The torn write is still a finding, and the only one.
        ok, breaks = log.verify()
        assert not ok
        assert [(b.line_no, b.detail) for b in breaks] == [(2, "record is not readable JSON")]
        assert len(path.read_text().splitlines()) == 4

    def test_a_record_missing_only_its_newline_is_kept(self, tmp_path):
        log = AuditLog(tmp_path)
        log.append("job.completed", job_id="a" * 32)
        [path] = tmp_path.glob("dt=*/events.jsonl")
        path.write_text(path.read_text().removesuffix("\n"))

        log.append("job.completed", job_id="b" * 32)
        assert log.verify().ok
        assert [json.loads(line)["seq"] for line in path.read_text().splitlines()] == [1, 2]


class TestALockedOutCallerCostsNothing:
    def test_asking_does_not_add_to_the_table(self):
        throttle = LoginThrottle(max_failures=1, lockout_seconds=300)
        throttle.record_failure("host")
        for i in range(100):
            assert throttle.is_locked(f"user{i}", "host")
            assert not throttle.begin_attempt(f"user{i}", "host")
        assert len(throttle._failures) == 1

    def test_the_table_is_capped_while_nothing_has_expired(self, monkeypatch):
        monkeypatch.setattr(LoginThrottle, "_MAX_TRACKED", 20)
        throttle = LoginThrottle(max_failures=2, lockout_seconds=300)
        throttle.record_failure("locked")
        throttle.record_failure("locked")
        for i in range(200):
            throttle.record_failure(f"user{i}")

        assert len(throttle._failures) == 20
        assert throttle.is_locked("locked"), "flooding the table lifted a lockout"
        assert "user199" in throttle._failures  # the newest are the ones kept

    def test_the_cap_holds_even_when_every_key_is_locked(self, monkeypatch):
        monkeypatch.setattr(LoginThrottle, "_MAX_TRACKED", 20)
        throttle = LoginThrottle(max_failures=1, lockout_seconds=300)
        for i in range(200):
            throttle.record_failure(f"user{i}")
        assert len(throttle._failures) == 20

    def test_a_burst_cannot_outrun_the_limit(self):
        throttle = LoginThrottle(max_failures=5, lockout_seconds=300)
        barrier = threading.Barrier(16)

        def attempt(_):
            barrier.wait()
            return throttle.begin_attempt("alice", "host")

        with ThreadPoolExecutor(16) as pool:
            assert sum(pool.map(attempt, range(16))) == 5

    def test_each_lockout_is_reported_once(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr("dlpduck.console.auth.time.monotonic", lambda: clock[0])
        throttle = LoginThrottle(max_failures=1, lockout_seconds=60)
        throttle.record_failure("host")
        assert [throttle.claim_report("host") for _ in range(3)] == [True, False, False]

        clock[0] += 61
        assert not throttle.claim_report("host")
        throttle.record_failure("host")
        assert [throttle.claim_report("host") for _ in range(3)] == [True, False, False]

    def test_through_the_login_form(self, env):  # noqa: F811
        client, limit = env["client"], env["config"].console.auth.max_failed_logins
        for i in range(limit + 50):
            resp = client.post("/login", data={"username": f"nobody{i}", "password": "x"})
        assert resp.status_code == 429
        assert len(_events(env["pipeline"], "auth.failed")) == limit
        assert len(_events(env["pipeline"], "auth.throttled")) == 1
        assert len(client.app.state.login_throttle._failures) == limit + 1

    def test_an_address_typed_as_a_username_does_not_lock_that_address(self, env):  # noqa: F811
        client, limit = env["client"], env["config"].console.auth.max_failed_logins
        throttle = client.app.state.login_throttle
        for _ in range(limit):
            client.post("/login", data={"username": "10.9.8.7", "password": "x"})
        assert not throttle.is_locked("10.9.8.7", "client:10.9.8.7")
