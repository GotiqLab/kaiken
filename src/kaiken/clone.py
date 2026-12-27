"""Validated, hardened git clone of an untrusted repository URL.

`kaiken scan --clone URL` fetches a repository so its source can be reviewed.
The URL is supplied by the operator, but the code it points at is untrusted, so
the clone is locked down. Only known-safe transports are allowed, the ext and
file transports are refused, hooks are disabled, the fetch is shallow with no
submodule recursion, and the URL is placed after `--` so git cannot read it as
an option. The checkout is only ever read as source. Its code is never executed
here, and the fetch runs as a plain host subprocess before the scan starts, not
through the scope egress relay.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from kaiken.errors import HarnessError

DEFAULT_CLONE_TIMEOUT = 120.0
MAX_URL_CHARS = 2048
_ALLOWED_SCHEMES = ("https://", "http://", "git://", "ssh://")
# user@host:path, the scp-like ssh shorthand. No leading dash, a conservative
# user and host, and a path with no whitespace.
_SCP_LIKE = re.compile(r"^[A-Za-z0-9._~+-]+@[A-Za-z0-9._-]+:[^\s]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_REFUSED_PREFIXES = ("file://", "ext::", "fd::")


def validate_clone_url(url: str) -> str:
    """Check a clone URL and return it cleaned, or raise with the reason.

    Allowed: https, http, git and ssh URLs, and the scp-like user@host:path
    form. Refused: anything starting with a dash (option injection), the file,
    ext and fd transports, any other scheme, control characters, and over-long
    input.
    """
    if not isinstance(url, str) or not url.strip():
        raise HarnessError("a repository URL is required for --clone")
    cleaned = url.strip()
    if len(cleaned) > MAX_URL_CHARS:
        raise HarnessError("refused: the clone URL is too long")
    if _CONTROL.search(cleaned):
        raise HarnessError("refused: the clone URL has control characters")
    if cleaned.startswith("-"):
        raise HarnessError("refused: a clone URL cannot start with '-'")
    lowered = cleaned.lower()
    for bad in _REFUSED_PREFIXES:
        if lowered.startswith(bad):
            raise HarnessError(
                f"refused: the {bad} transport is not allowed for --clone. "
                "Use an https, http, git or ssh URL."
            )
    if "://" in cleaned:
        if not lowered.startswith(_ALLOWED_SCHEMES):
            scheme = cleaned.split("://", 1)[0]
            raise HarnessError(
                f"refused: the {scheme}:// transport is not allowed for --clone. "
                "Use https, http, git or ssh."
            )
        return cleaned
    # No scheme: only the scp-like ssh shorthand is accepted.
    if "::" in cleaned:
        raise HarnessError(
            "refused: a transport::address clone URL is not allowed. Use https, git or ssh."
        )
    if _SCP_LIKE.match(cleaned):
        return cleaned
    raise HarnessError(
        "refused: the clone URL is not an https, http, git or ssh URL, or a user@host:path address."
    )


def build_clone_argv(url: str, dest: str) -> list[str]:
    """Build the hardened `git clone` argv, with the URL after `--`.

    The config flags refuse the ext and file transports and disable every hook.
    The clone is shallow, fetches no tags and does not recurse submodules. The
    `--` stops git from reading the URL or the destination as an option.
    """
    return [
        "git",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "core.hooksPath=/dev/null",
        "clone",
        "--depth",
        "1",
        "--no-tags",
        "--no-recurse-submodules",
        "--quiet",
        "--",
        url,
        dest,
    ]


def _clone_env() -> dict[str, str]:
    """Environment for the clone: never prompt, never run a credential helper."""
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_PROTOCOL_FROM_USER"] = "0"
    env["GIT_ASKPASS"] = "true"
    env["GCM_INTERACTIVE"] = "never"
    env.setdefault("GIT_CONFIG_NOSYSTEM", "1")
    return env


def _run_git(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=_clone_env(),
        )
    except FileNotFoundError:
        raise HarnessError(
            "git is not installed or not on PATH. Install git to use --clone."
        ) from None
    except subprocess.TimeoutExpired:
        raise HarnessError(f"git clone timed out after {int(timeout)}s") from None


@dataclass
class CloneResult:
    """A finished clone. Call cleanup() to delete the temporary checkout."""

    url: str
    path: Path
    temp_root: Path

    def cleanup(self) -> None:
        shutil.rmtree(self.temp_root, ignore_errors=True)


def clone_repo(
    url: str,
    *,
    parent_dir: str | Path | None = None,
    timeout: float = DEFAULT_CLONE_TIMEOUT,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> CloneResult:
    """Validate the URL, clone it shallowly into a fresh directory and return it.

    The checkout is only read as source later. Nothing in it is run here. Call
    cleanup() on the result to delete the temporary directory. `runner` is a seam
    for tests, so the hardened argv can be checked without a real clone.
    """
    cleaned = validate_clone_url(url)
    run = runner if runner is not None else _run_git
    if runner is None and shutil.which("git") is None:
        raise HarnessError("git is not installed or not on PATH. Install git to use --clone.")
    base = Path(parent_dir).resolve() if parent_dir is not None else None
    if base is not None:
        base.mkdir(parents=True, exist_ok=True)
    temp_root = Path(tempfile.mkdtemp(prefix="kaiken-clone-", dir=str(base) if base else None))
    dest = temp_root / "repo"
    argv = build_clone_argv(cleaned, str(dest))
    try:
        completed = run(argv, timeout=timeout)
    except BaseException:
        shutil.rmtree(temp_root, ignore_errors=True)
        raise
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        shutil.rmtree(temp_root, ignore_errors=True)
        raise HarnessError(
            f"git clone failed (exit {completed.returncode}). {detail[:400]}".strip()
        )
    if not dest.is_dir():
        shutil.rmtree(temp_root, ignore_errors=True)
        raise HarnessError("git clone did not produce a checkout directory")
    return CloneResult(url=cleaned, path=dest, temp_root=temp_root)
