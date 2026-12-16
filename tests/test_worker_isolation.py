"""The extraction worker parses untrusted files, so it must not be able to
read the daemon's secrets out of its environment."""

from dlpduck import extract_worker


def test_secrets_never_reach_the_worker(monkeypatch):
    for name, value in {
        "DLPDUCK_HMAC_KEY": "hunter2", "DLPDUCK_SESSION_SECRET": "s", "OIDC_CLIENT_SECRET": "c",
        "SINK_WEBHOOK_SECRET": "w", "AWS_SECRET_ACCESS_KEY": "a",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("DLPDUCK_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("LC_ALL", "C.UTF-8")

    env = extract_worker._worker_env()

    assert not {k for k in env if "SECRET" in k or "HMAC" in k}
    assert env["DLPDUCK_LOG_LEVEL"] == "DEBUG" and env["LC_ALL"] == "C.UTF-8"
    assert "PATH" in env


def test_run_isolated_hands_the_scrubbed_environment_to_the_child(monkeypatch):
    import subprocess

    monkeypatch.setenv("DLPDUCK_HMAC_KEY", "hunter2")
    real_run = subprocess.run
    seen = {}

    def spy(*args, **kwargs):
        seen["env"] = kwargs.get("env")
        return real_run(*args, **kwargs)

    monkeypatch.setattr(extract_worker.subprocess, "run", spy)

    result = extract_worker.run_isolated("inspect", b"%PDF-1.4\n", {}, timeout=60)

    assert isinstance(result, dict)  # the worker still starts and answers
    assert seen["env"] is not None and "DLPDUCK_HMAC_KEY" not in seen["env"]
