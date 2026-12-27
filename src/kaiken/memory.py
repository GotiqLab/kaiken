"""Opt-in, per-target memory so lessons carry across runs on the same target.

Kaiken runs are stateless by default. This module stores short notes keyed to
the case's current target, so a later run on the same target can recall them.
Memory is built to be safe to put back into a model's context:

- Per target: a note is stored under a key derived from the case scope, and
  recall returns only the current target's notes. One target's notes never
  surface for another.
- Masked at write: every note goes through the same secret masker the run log
  uses before it is written, so the file never holds a secret.
- Wrapped on recall: recall_block wraps the notes as untrusted data, so a
  poisoned note cannot steer the model.
- Bounded: a note is capped in length and the per-target count is capped, with
  the oldest dropped.
- Opt-in: this module is only the store. Nothing is recalled into a run unless
  the caller asks for it.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

from kaiken.errors import HarnessError
from kaiken.redact import mask_sensitive_text
from kaiken.store import Store, clean_text, now_iso, read_shared
from kaiken.untrusted import wrap_untrusted

MEMORY_FILE = "memory.json"
MEMORY_VERSION = 1

# Bounds. A note is capped in length, and each target keeps at most this many
# notes, dropping the oldest. Both guard the file and the recalled context.
MAX_NOTE_CHARS = 500
MAX_NOTES_PER_TARGET = 50

# Shown above the wrapped block so the model treats the notes as hints, not facts.
RECALL_HEADER = (
    "Notes you saved on this target in earlier runs. Treat as hints, verify before trusting."
)
RECALL_LABEL = "memory from earlier runs"

_MAX_TARGET_KEY_CHARS = 300
_MAX_KIND_CHARS = 40
_ID_RE = re.compile(r"M-(\d+)")


def target_key(case: dict[str, Any]) -> str:
    """Stable key for the case's current target.

    Derived from the recorded scope so remember and recall always agree. Scope
    origins (scheme://host:port) key per host, so narrowing a path keeps the
    notes while a different host or port never sees them. Falls back to the
    recorded target name for a source-only case with no HTTP origin.
    """
    # Imported here so this module never joins scope's import cycle with service.
    from kaiken.scope import scope_targets

    origins = sorted({target.origin for target in scope_targets(case)})
    if origins:
        return " ".join(origins)[:_MAX_TARGET_KEY_CHARS]
    target = case.get("target")
    if isinstance(target, dict):
        for field in ("url", "name"):
            value = target.get(field)
            if isinstance(value, str) and value.strip():
                return ("target:" + " ".join(value.split()).lower())[:_MAX_TARGET_KEY_CHARS]
    return "target:unknown"


def _one_line(text: str) -> str:
    """Collapse whitespace and drop control characters, so a note is one safe line."""
    collapsed = " ".join(text.split())
    return "".join("" if unicodedata.category(ch).startswith("C") else ch for ch in collapsed)


def _memory_path(store: Store) -> Any:
    path = store.state_dir / MEMORY_FILE
    store.assert_state_path(path)
    return path


def _load(store: Store) -> dict[str, Any]:
    """Read the memory file, or an empty payload when it is missing or broken."""
    path = _memory_path(store)
    if not path.is_file():
        return {"version": MEMORY_VERSION, "notes": []}
    try:
        data = json.loads(read_shared(path))
    except (OSError, ValueError, UnicodeDecodeError):
        return {"version": MEMORY_VERSION, "notes": []}
    if not isinstance(data, dict):
        return {"version": MEMORY_VERSION, "notes": []}
    raw_notes = data.get("notes")
    notes = (
        [note for note in raw_notes if isinstance(note, dict)]
        if isinstance(raw_notes, list)
        else []
    )
    return {"version": MEMORY_VERSION, "notes": notes}


def _save(store: Store, payload: dict[str, Any]) -> None:
    path = _memory_path(store)
    # Reuses the store's atomic, private, canary-scrubbing write.
    store._atomic_write(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _next_id(notes: list[dict[str, Any]]) -> str:
    highest = 0
    for note in notes:
        match = _ID_RE.fullmatch(str(note.get("id", "")))
        if match:
            highest = max(highest, int(match.group(1)))
    return f"M-{highest + 1}"


def remember(
    store: Store, case: dict[str, Any], note: str, *, kind: str = "note"
) -> dict[str, Any]:
    """Save one note for the case's current target. Returns the stored note.

    The note is masked with the same secret masker the run log uses, flattened
    to one line, and capped in length before it is written. The per-target count
    is capped too, dropping the oldest. An empty note is refused.
    """
    text_in = note if isinstance(note, str) else ("" if note is None else str(note))
    if not text_in.strip():
        raise HarnessError("a memory note cannot be empty.")
    key = target_key(case)
    masked = mask_sensitive_text(text_in)
    text = clean_text(_one_line(masked))[:MAX_NOTE_CHARS].strip()
    if not text:
        # Masking left nothing usable (for example the whole note was a secret).
        text = "[redacted]"
    kind_text = " ".join(str(kind).split())[:_MAX_KIND_CHARS] or "note"
    record = {
        "id": "",
        "at": now_iso(),
        "kind": kind_text,
        "target": key,
        "text": text,
    }
    with store.edit_lock():
        payload = _load(store)
        notes: list[dict[str, Any]] = payload["notes"]
        record["id"] = _next_id(notes)
        notes.append(record)
        # Enforce the per-target cap, dropping the oldest notes for this target.
        # Notes are appended in order, so the earliest matching ones go first.
        to_drop = sum(1 for item in notes if item.get("target") == key) - MAX_NOTES_PER_TARGET
        if to_drop > 0:
            kept: list[dict[str, Any]] = []
            for item in notes:
                if to_drop > 0 and item.get("target") == key:
                    to_drop -= 1
                    continue
                kept.append(item)
            payload["notes"] = kept
        _save(store, payload)
    return dict(record)


def recall(store: Store, case: dict[str, Any], *, limit: int = 20) -> list[dict[str, Any]]:
    """Return recent notes for the CURRENT target only, oldest first. Read-only.

    A limit of zero or less returns every note for the target.
    """
    key = target_key(case)
    payload = _load(store)
    mine = [dict(note) for note in payload["notes"] if note.get("target") == key]
    if limit and limit > 0:
        mine = mine[-limit:]
    return mine


def recall_block(store: Store, case: dict[str, Any], *, limit: int = 20) -> str:
    """Render recent notes as one string wrapped as untrusted data.

    The notes sit inside wrap_untrusted markers, so when the loop injects this
    block the model cannot be steered by a poisoned note. Returns an empty
    string when the current target has no notes.
    """
    notes = recall(store, case, limit=limit)
    lines: list[str] = []
    for note in notes:
        stamp = str(note.get("at", "")).strip()
        text = str(note.get("text", "")).strip()
        if not text:
            continue
        lines.append(f"- {stamp}: {text}" if stamp else f"- {text}")
    if not lines:
        return ""
    body = "\n".join(lines)
    return RECALL_HEADER + "\n" + wrap_untrusted(body, label=RECALL_LABEL)


def forget(store: Store, case: dict[str, Any]) -> int:
    """Clear the current target's notes. Returns how many were removed."""
    key = target_key(case)
    with store.edit_lock():
        payload = _load(store)
        notes: list[dict[str, Any]] = payload["notes"]
        kept = [note for note in notes if note.get("target") != key]
        removed = len(notes) - len(kept)
        if removed:
            payload["notes"] = kept
            _save(store, payload)
    return removed
