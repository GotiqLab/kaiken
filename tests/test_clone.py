"""Feature 8: validated, hardened git clone of an untrusted repository URL."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from kaiken import clone
from kaiken.errors import HarnessError


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/acme/widget.git",
        "http://example.com/repo.git",
        "git://example.com/repo.git",
        "ssh://git@example.com/acme/repo.git",
        "git@github.com:acme/widget.git",
        "  https://github.com/acme/widget.git  ",
    ],
)
def test_validate_accepts_safe_urls(url: str) -> None:
    assert clone.validate_clone_url(url) == url.strip()


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "-oProxyCommand=id",
        "--upload-pack=touch /tmp/x",
        "file:///etc/passwd",
        "ext::sh -c id",
        "fd::17",
        "javascript://alert(1)",
        "scp://example.com/repo",
        "/etc/passwd",
        "../secret",
        "transport::address",
        "https://example.com/repo\n--exec",
    ],
)
def test_validate_refuses_dangerous_urls(url: str) -> None:
    with pytest.raises(HarnessError):
        clone.validate_clone_url(url)


def test_build_argv_is_hardened() -> None:
    argv = clone.build_clone_argv("https://example.com/r.git", "/tmp/dest/repo")
    assert argv[0] == "git"
    # Hardened configs are present.
    assert "-c" in argv and "protocol.ext.allow=never" in argv
    assert "protocol.file.allow=never" in argv
    assert "core.hooksPath=/dev/null" in argv
    # Shallow, no tags, no submodule recursion.
    assert argv[argv.index("clone") + 1 : argv.index("clone") + 3] == ["--depth", "1"]
    assert "--no-tags" in argv
    assert "--no-recurse-submodules" in argv
    # The URL and destination come after "--" so git cannot read them as options.
    sep = argv.index("--")
    assert argv[sep + 1] == "https://example.com/r.git"
    assert argv[sep + 2] == "/tmp/dest/repo"
    # Every git config flag is set before the "clone" subcommand.
    assert argv.index("clone") < sep


def test_clone_env_is_non_interactive() -> None:
    env = clone._clone_env()
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_PROTOCOL_FROM_USER"] == "0"
    assert env["GIT_ASKPASS"] == "true"


def _fake_ok_runner(captured: list[list[str]]):
    def runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        captured.append(argv)
        Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return subprocess.CompletedProcess(argv, 0, "", "")

    return runner


def test_clone_repo_success_uses_hardened_argv(tmp_path: Path) -> None:
    captured: list[list[str]] = []
    result = clone.clone_repo(
        "https://example.com/r.git",
        parent_dir=tmp_path,
        runner=_fake_ok_runner(captured),
    )
    try:
        assert result.path.is_dir()
        assert result.path.parent == result.temp_root
        assert result.temp_root.parent == tmp_path.resolve()
        argv = captured[0]
        assert "protocol.ext.allow=never" in argv
        assert "core.hooksPath=/dev/null" in argv
        assert argv[argv.index("--") + 1] == "https://example.com/r.git"
        assert argv[-1] == str(result.path)
    finally:
        result.cleanup()
    assert not result.temp_root.exists()


def test_clone_repo_bad_url_never_runs_git(tmp_path: Path) -> None:
    captured: list[list[str]] = []
    with pytest.raises(HarnessError):
        clone.clone_repo(
            "ext::sh -c id", parent_dir=tmp_path, runner=_fake_ok_runner(captured)
        )
    assert captured == []
    # No temporary directory is left behind for a refused URL.
    assert list(tmp_path.iterdir()) == []


def test_clone_repo_failure_cleans_up(tmp_path: Path) -> None:
    def failing_runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 128, "", "fatal: repository not found")

    with pytest.raises(HarnessError, match="git clone failed"):
        clone.clone_repo(
            "https://example.com/missing.git", parent_dir=tmp_path, runner=failing_runner
        )
    # The throwaway directory is removed on failure.
    assert list(tmp_path.iterdir()) == []


def test_clone_repo_timeout_is_reported(tmp_path: Path) -> None:
    def slow_runner(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(subprocess.TimeoutExpired):
        clone.clone_repo(
            "https://example.com/r.git", parent_dir=tmp_path, runner=slow_runner
        )
    assert list(tmp_path.iterdir()) == []
