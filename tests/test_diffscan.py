"""Feature 7: review only the changed lines of a unified diff."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kaiken import diffscan, sourcecode
from kaiken.cli import EXIT_OK, main
from kaiken.errors import HarnessError

_APP_PY = (
    "from fastapi import FastAPI\n"  # 1
    "app = FastAPI()\n"  # 2
    "\n"  # 3
    "@app.get('/health')\n"  # 4
    "def health():\n"  # 5
    "    return {'ok': True}\n"  # 6
    "\n"  # 7
    "@app.post('/items')\n"  # 8
    "def create_item():\n"  # 9
    "    return eval('2')\n"  # 10
)

# A git diff that only touches lines 8 to 10 (the create_item route), not /health.
_APP_DIFF = (
    "diff --git a/src/app.py b/src/app.py\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/app.py\n"
    "+++ b/src/app.py\n"
    "@@ -8,3 +8,3 @@\n"
    "-@app.post('/items')\n"
    "-def create_item():\n"
    "-    return eval('1')\n"
    "+@app.post('/items')\n"
    "+def create_item():\n"
    "+    return eval('2')\n"
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_parse_maps_added_lines_to_ranges() -> None:
    review = diffscan.parse_unified_diff(_APP_DIFF)
    assert review.files == {"src/app.py": [(8, 10)]}
    assert review.file_count == 1
    assert review.hunk_count == 1
    assert review.added_lines == 3


def test_parse_handles_multiple_files_and_context() -> None:
    diff = (
        "diff --git a/a.py b/a.py\n"
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1,2 +1,3 @@\n"
        " first\n"
        "+added-second\n"
        " third\n"
        "diff --git a/b.py b/b.py\n"
        "--- a/b.py\n"
        "+++ b/b.py\n"
        "@@ -10,0 +11,2 @@\n"
        "+ten\n"
        "+eleven\n"
    )
    review = diffscan.parse_unified_diff(diff)
    assert review.files["a.py"] == [(2, 2)]
    assert review.files["b.py"] == [(11, 12)]


def test_parse_records_deleted_file_not_in_files() -> None:
    diff = (
        "diff --git a/gone.py b/gone.py\n"
        "deleted file mode 100644\n"
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-one\n"
        "-two\n"
    )
    review = diffscan.parse_unified_diff(diff)
    assert "gone.py" not in review.files
    assert "gone.py" in review.deleted


def test_parse_added_line_starting_with_plusplus_is_content_not_header() -> None:
    # An added line whose content begins with "++ " must not be read as a header.
    diff = (
        "diff --git a/c.py b/c.py\n"
        "--- a/c.py\n"
        "+++ b/c.py\n"
        "@@ -1,0 +1,1 @@\n"
        "+++ not a real header, just content\n"
    )
    review = diffscan.parse_unified_diff(diff)
    assert review.files == {"c.py": [(1, 1)]}


def test_parse_malformed_hunk_header_is_skipped() -> None:
    diff = (
        "diff --git a/d.py b/d.py\n"
        "--- a/d.py\n"
        "+++ b/d.py\n"
        "@@ this is not a valid hunk header @@\n"
        "+orphan line\n"
        "@@ -5,1 +5,2 @@\n"
        " ctx\n"
        "+good-added\n"
    )
    review = diffscan.parse_unified_diff(diff)
    # The orphan line under the bad header is ignored; the valid hunk still parses.
    assert review.files == {"d.py": [(6, 6)]}


def test_read_diff_file_refuses_oversize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diffscan, "MAX_DIFF_BYTES", 64)
    big = tmp_path / "big.diff"
    big.write_bytes(b"x" * 200)
    with pytest.raises(HarnessError, match="larger than"):
        diffscan.read_diff_file(str(big))


def test_read_diff_file_missing(tmp_path: Path) -> None:
    with pytest.raises(HarnessError, match="could not read diff file"):
        diffscan.read_diff_file(str(tmp_path / "nope.diff"))


def test_review_focuses_on_changed_lines(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "app.py", _APP_PY)
    review = diffscan.parse_unified_diff(_APP_DIFF)
    result = sourcecode.review_diff_source(tmp_path, review.files)

    paths = [route["path"] for route in result["routes"]]
    assert "/items" in paths
    assert "/health" not in paths  # outside the changed range, filtered out

    assert [lead["pattern"] for lead in result["leads"]] == ["python-eval"]

    entry = result["files"][0]
    assert entry["file"] == "src/app.py"
    assert entry["routes_in_file"] == 2
    assert entry["routes_in_changed"] == 1
    assert result["files_reviewed"] == 1
    assert result["skipped"] == []


def test_review_skips_traversal_secret_and_missing(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    changed = {
        "../escape.py": [(1, 1)],
        ".env": [(1, 1)],
        "missing.py": [(1, 1)],
    }
    result = sourcecode.review_diff_source(tmp_path, changed)
    reasons = {item["file"]: item["reason"] for item in result["skipped"]}
    assert set(reasons) == {"../escape.py", ".env", "missing.py"}
    assert "'..'" in reasons["../escape.py"]
    assert "secret" in reasons[".env"].lower()
    assert "missing" in reasons["missing.py"].lower()
    assert result["routes"] == []
    assert result["files_reviewed"] == 0


def test_review_absolute_path_is_refused(tmp_path: Path) -> None:
    # An absolute path from a no-prefix diff must be refused by file-safety.
    changed = {str((tmp_path / "src" / "app.py").resolve()): [(1, 1)]}
    result = sourcecode.review_diff_source(tmp_path, changed)
    assert result["files_reviewed"] == 0
    assert len(result["skipped"]) == 1


def test_cli_review_diff_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path / "src" / "app.py", _APP_PY)
    diff_file = tmp_path / "change.diff"
    diff_file.write_text(_APP_DIFF, encoding="utf-8")
    code = main(["review-diff", str(diff_file), "--path", str(tmp_path), "--json"])
    assert code == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["files_reviewed"] == 1
    assert data["diff_files"] == 1
    assert [route["path"] for route in data["routes"]] == ["/items"]


def test_cli_review_diff_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path / "src" / "app.py", _APP_PY)
    diff_file = tmp_path / "change.diff"
    diff_file.write_text(_APP_DIFF, encoding="utf-8")
    code = main(["review-diff", str(diff_file), "--path", str(tmp_path)])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "Diff review:" in out
    assert "POST /items" in out
