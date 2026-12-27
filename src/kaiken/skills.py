"""Internal knowledge packs loaded by Kaiken's own loop on demand.

Each pack is a small SKILL.md file shipped in package data. The packs give the
agent deeper, practical notes for one vulnerability class or testing area.
They are notes, not a substitute for the recorded scope and gates.

Users can add their own packs from the filesystem. Source directories, in order:
the project's `.kaiken/skills/` directory (only when a project root is passed),
then any directories listed in the `KAIKEN_SKILL_PACKS` environment variable,
split on the OS path separator. A user pack is a `*/SKILL.md` or a `*.md` file
with the same frontmatter shape (name, description). Built-in packs always win on
a name collision: a user pack can add a new pack but never shadow a built-in one,
because built-in content is safety relevant. User pack contents are untrusted
text that ends up in the agent's context as notes. They are read, never executed,
and reading is bounded against path traversal, links, unreadable and oversized
files, and non-markdown files.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from kaiken.errors import HarnessError
from kaiken.filesafety import has_link_component
from kaiken.store import is_link

SKILL_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

# Environment variable listing extra user pack directories, OS path-separator split.
ENV_SKILL_PACKS = "KAIKEN_SKILL_PACKS"
# Largest user pack file we read. Built-in packs are a few KiB, so this is generous.
MAX_PACK_BYTES = 256 * 1024


@dataclass(frozen=True)
class SkillInfo:
    name: str
    description: str


@dataclass(frozen=True)
class _UserPack:
    name: str
    description: str
    path: Path


def _skills_dir():
    return resources.files("kaiken") / "data" / "skills"


def _parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    data: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() == "---":
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            data[key] = value
    return data


def _builtin_skills() -> list[SkillInfo]:
    base = _skills_dir()
    found: list[SkillInfo] = []
    for entry in base.iterdir():
        if not entry.is_dir():
            continue
        name = entry.name
        if not SKILL_NAME.fullmatch(name):
            continue
        skill_file = entry / "SKILL.md"
        if not skill_file.is_file():
            continue
        text = skill_file.read_text(encoding="utf-8")
        meta = _parse_frontmatter(text)
        description = meta.get("description") or "No description."
        found.append(SkillInfo(name=name, description=description))
    return found


def _builtin_names() -> set[str]:
    return {item.name for item in _builtin_skills()}


def _read_capped(path: Path) -> str | None:
    """Read a markdown pack as text, or None if it is linked, oversized or unreadable."""
    try:
        if is_link(path) or not path.is_file():
            return None
        if path.stat().st_size > MAX_PACK_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        # ValueError covers UnicodeDecodeError on non-text files.
        return None


def _user_source_dirs(project_root: str | Path | None) -> list[Path]:
    """User pack source directories, in precedence order."""
    dirs: list[Path] = []
    if project_root is not None and str(project_root).strip():
        dirs.append(Path(project_root) / ".kaiken" / "skills")
    for part in os.environ.get(ENV_SKILL_PACKS, "").split(os.pathsep):
        part = part.strip()
        if part:
            dirs.append(Path(part))
    return dirs


def _collect_from_dir(source: Path, packs: dict[str, _UserPack], builtin_names: set[str]) -> None:
    """Add valid user packs from one directory. Missing or unsafe entries are skipped."""
    try:
        if not source.exists() or is_link(source):
            return
        base = source.resolve()
        if not base.is_dir():
            return
        entries = sorted(base.iterdir(), key=lambda item: item.name)
    except OSError:
        return
    for entry in entries:
        try:
            if is_link(entry):
                continue
            if entry.is_dir():
                candidate = entry / "SKILL.md"
            elif entry.is_file() and entry.suffix.lower() == ".md":
                candidate = entry
            else:
                continue
            if candidate.suffix.lower() != ".md":
                continue
            if not candidate.is_file() or is_link(candidate):
                continue
            if has_link_component(base, candidate):
                continue
        except OSError:
            continue
        text = _read_capped(candidate)
        if text is None:
            continue
        meta = _parse_frontmatter(text)
        name = meta.get("name", "").strip()
        if not SKILL_NAME.fullmatch(name):
            continue
        # Built-in packs win, and the first user pack for a name wins over later ones.
        if name in builtin_names or name in packs:
            continue
        description = meta.get("description") or "No description."
        packs[name] = _UserPack(name=name, description=description, path=candidate)


def _discover_user_packs(
    project_root: str | Path | None, builtin_names: set[str]
) -> dict[str, _UserPack]:
    packs: dict[str, _UserPack] = {}
    for source in _user_source_dirs(project_root):
        _collect_from_dir(source, packs, builtin_names)
    return packs


def list_skills(project_root: str | Path | None = None) -> list[SkillInfo]:
    """List built-in packs plus any user packs. With no project root, only env packs add."""
    found = _builtin_skills()
    builtin_names = {item.name for item in found}
    for pack in _discover_user_packs(project_root, builtin_names).values():
        found.append(SkillInfo(name=pack.name, description=pack.description))
    return sorted(found, key=lambda item: item.name)


def skill_text(name: str, project_root: str | Path | None = None) -> str:
    if not isinstance(name, str) or not SKILL_NAME.fullmatch(name.strip()):
        raise HarnessError(
            "skill name must use lowercase letters, digits and hyphens, for example access-control-idor"
        )
    clean = name.strip()
    builtin = _skills_dir() / clean / "SKILL.md"
    if builtin.is_file():
        return builtin.read_text(encoding="utf-8")
    pack = _discover_user_packs(project_root, _builtin_names()).get(clean)
    if pack is not None:
        text = _read_capped(pack.path)
        if text is not None:
            return text
    available = ", ".join(item.name for item in list_skills(project_root)) or "none"
    raise HarnessError(f"no skill named {clean!r}. Available: {available}")


def skill_index(project_root: str | Path | None = None) -> str:
    items = list_skills(project_root)
    if not items:
        return "No skill packs are installed."
    lines = ["Skill packs (call load_skill with one name when it fits the target):"]
    for item in items:
        lines.append(f"- {item.name}: {item.description}")
    return "\n".join(lines)
