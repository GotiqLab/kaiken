"""Parse a unified diff into changed files and their new-file line ranges.

A diff is untrusted input. It is parsed defensively: the total size is bounded,
over-long input and malformed hunks are handled without failing, and nothing in
the diff is ever executed. The output is a map of changed file paths to the line
ranges that changed in the new version of each file, so a source review can
focus on just those lines.

Paths here are raw, straight from the diff headers. The caller must validate
each one with the shared file-safety rules before reading a file, so traversal,
absolute paths and secret files stay refused in one place.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from kaiken.errors import HarnessError

MAX_DIFF_BYTES = 8 * 1024 * 1024  # refuse a diff larger than 8 MiB
MAX_DIFF_FILES = 2000
MAX_DIFF_RANGES = 20000
MAX_DIFF_LINES = 2_000_000

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_CONTROL_PATH = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class DiffReview:
    """Changed files from a diff, each mapped to its new-file line ranges."""

    files: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    deleted: list[str] = field(default_factory=list)
    file_count: int = 0
    hunk_count: int = 0
    added_lines: int = 0
    truncated: list[str] = field(default_factory=list)


def read_diff_file(path: str) -> str:
    """Read a diff file from disk, refusing one larger than the byte cap.

    The path is where the operator saved the diff, so it is read directly like a
    HAR or spec file. Only the first MAX_DIFF_BYTES bytes are read, and anything
    over that is refused so a huge file cannot exhaust memory.
    """
    if not isinstance(path, str) or not path.strip():
        raise HarnessError("a diff file path is required")
    file_path = Path(path).expanduser()
    try:
        with file_path.open("rb") as handle:
            data = handle.read(MAX_DIFF_BYTES + 1)
    except OSError as exc:
        raise HarnessError(f"could not read diff file {path}: {exc}") from None
    if len(data) > MAX_DIFF_BYTES:
        raise HarnessError(
            f"diff file {path} is larger than {MAX_DIFF_BYTES // (1024 * 1024)} MiB. "
            "Split it or review a smaller change."
        )
    return data.decode("utf-8", errors="replace")


def _unquote_path(raw: str) -> str:
    """Strip git's quoting from a path, handling only the safe common escapes."""
    inner = raw[1:-1]
    return (
        inner.replace('\\"', '"')
        .replace("\\t", "\t")
        .replace("\\\\", "\\")
    )


def _parse_path(raw: str, *, strip_prefix: str) -> str | None:
    """Turn a diff `+++`/`---` header value into a repo-relative path, or None."""
    text = raw.strip()
    if "\t" in text:
        text = text.split("\t", 1)[0]
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = _unquote_path(text)
    if not text or text == "/dev/null":
        return None
    if _CONTROL_PATH.search(text):
        return None
    if text.startswith(strip_prefix):
        text = text[len(strip_prefix) :]
    return text or None


def _compress(nums: list[int]) -> list[tuple[int, int]]:
    """Fold sorted unique line numbers into inclusive (start, end) ranges."""
    ranges: list[tuple[int, int]] = []
    for value in sorted(set(nums)):
        if ranges and value == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], value)
        else:
            ranges.append((value, value))
    return ranges


def parse_unified_diff(text: str) -> DiffReview:
    """Parse a unified diff into changed files and their new-file line ranges.

    Only added lines (the `+` side) are recorded, since those are the lines that
    exist in the current file a source review reads. Hunk line counts bound each
    hunk body, so file headers that follow are never mistaken for diff content.
    Malformed hunks and stray lines are skipped instead of raising.
    """
    result = DiffReview()
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if len(lines) > MAX_DIFF_LINES:
        result.truncated.append("line_limit")
        lines = lines[:MAX_DIFF_LINES]
    changed: dict[str, list[int]] = {}
    current: str | None = None
    old_path: str | None = None
    new_line: int | None = None
    remaining_old = 0
    remaining_new = 0
    for raw_line in lines:
        if new_line is not None:
            head = raw_line[:1]
            consumed = True
            if head == "+":
                if current is not None:
                    changed.setdefault(current, []).append(new_line)
                    result.added_lines += 1
                new_line += 1
                remaining_new -= 1
            elif head == "-":
                remaining_old -= 1
            elif head == " ":
                new_line += 1
                remaining_old -= 1
                remaining_new -= 1
            elif head == "\\":
                # "\ No newline at end of file": a note, not a content line.
                pass
            else:
                consumed = False
            if consumed:
                if remaining_old <= 0 and remaining_new <= 0:
                    new_line = None
                continue
            # An unexpected line ends the hunk and is reprocessed as a header.
            new_line = None
        hunk = _HUNK_RE.match(raw_line)
        if hunk and current is not None:
            new_line = int(hunk.group(3))
            remaining_old = int(hunk.group(2)) if hunk.group(2) is not None else 1
            remaining_new = int(hunk.group(4)) if hunk.group(4) is not None else 1
            result.hunk_count += 1
            continue
        if raw_line.startswith("diff -"):
            current = None
            old_path = None
            continue
        if raw_line.startswith("--- "):
            old_path = _parse_path(raw_line[4:], strip_prefix="a/")
            continue
        if raw_line.startswith("+++ "):
            path = _parse_path(raw_line[4:], strip_prefix="b/")
            if path is None:
                if old_path is not None and old_path not in result.deleted:
                    result.deleted.append(old_path)
                current = None
                continue
            if path in changed:
                current = path
            elif len(changed) < MAX_DIFF_FILES:
                changed[path] = []
                current = path
            else:
                if "file_limit" not in result.truncated:
                    result.truncated.append("file_limit")
                current = None
            continue
        # index lines, mode lines, binary notices and anything else are ignored.
    total_ranges = 0
    for path in sorted(changed):
        ranges = _compress(changed[path])
        if total_ranges + len(ranges) > MAX_DIFF_RANGES:
            if "range_limit" not in result.truncated:
                result.truncated.append("range_limit")
            ranges = ranges[: max(0, MAX_DIFF_RANGES - total_ranges)]
        total_ranges += len(ranges)
        result.files[path] = ranges
    result.file_count = len(result.files)
    result.truncated = list(dict.fromkeys(result.truncated))
    return result
