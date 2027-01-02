#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
win-sweep core — Windows memory & storage monitor and AI coding-agent sprawl cleaner
cross-platform standard-library prototype (Python 3.10+, zero external dependencies).

This module mirrors the classification rules and safety guards of `win-sweep.ps1` in Python.
It is the executable reference implementation: unit tests and benchmarks run on a
Linux sandbox; only the Windows-specific APIs (Get-CimInstance, Recycle Bin COM/.NET) stay in the PowerShell script.

Design rules
- Standard library only (os/scandir, json, hashlib, subprocess).
- One post-order pass over the whole tree rolls up every folder size at once, and
  candidate classification and snapshot deltas are computed from that result.
- Safety first:
  dry-run by default, reversible moves only (quarantine / Recycle Bin), hard NEVER_TOUCH guards.

CLI examples
  python3 cleaner_core.py scan  --root <folder> --snapshot-dir <snapshot-dir>
  python3 cleaner_core.py clean --root <folder> [--apply --quarantine-dir <quarantine-dir>]
  python3 cleaner_core.py gen-cmds --root <folder> [--out commands.ps1]
  python3 cleaner_core.py delta --before a.json --after b.json
  python3 cleaner_core.py memory --file memory.json
  python3 cleaner_core.py duplicates --root <folder> --min-mb 100
  python3 cleaner_core.py storage-monitor --history storage-history.jsonl      # v0.2 StorageMonitor v2.1
  python3 cleaner_core.py memory-trend --samples memory-samples.jsonl          # v0.2 MemoryMonitor v1.2
  python3 cleaner_core.py orphans --file processes.json                        # v0.2 report only
  python3 cleaner_core.py archive-verify --bundle <dir> [--drive <dir>]        # v0.2 ZIP/SHA-256 round-trip
  python3 cleaner_core.py temp-dryrun --temp-root <dir>                        # v0.2 dry-run only
  python3 cleaner_core.py agent-sessions [--apply --archive-to clean.zip]      # v0.3 dry-run default
  python3 cleaner_core.py highlights --temp-root <dir> --json                  # v0.3 Brave SW + VS Temp
  python3 cleaner_core.py temp-clean --temp-root <dir> [--json]                # v0.4 TempClean plan (dry-run)
  python3 cleaner_core.py hygiene [--apply] [--emit-scheduled-task-script]     # v0.4 Spotify/Brave/VS Temp
  python3 cleaner_core.py repo-audit --documents-root <dir> --json             # v0.4 report-only duplicates
  python3 cleaner_core.py work-sweep --work-root <dir> --json                    # v0.5 WorkSweep plan (dry-run)
  python3 cleaner_core.py venv-audit --root <dir> [--json]                      # v0.6 read-only .venv inventory
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Iterable, Optional

# ---------------------------------------------------------------------------
# 1. Classification & safety constants (keep in sync with win-sweep.ps1)
# ---------------------------------------------------------------------------

CATEGORY_SAFE_CACHE = "SAFE_CACHE"
CATEGORY_REBUILDABLE_DEP = "REBUILDABLE_DEP"
CATEGORY_STALE_TMP = "STALE_WORKTREE_OR_TMP"
CATEGORY_ORPHAN = "ORPHAN_CLONE_CHECK"
CATEGORY_NEVER_TOUCH = "NEVER_TOUCH"

ACTION_RECYCLE = "recycle"   # Clean may move this to the Recycle Bin or quarantine
ACTION_REVIEW = "review"     # manual review only (e.g. ORPHAN) - never auto-deleted
ACTION_KEEP = "keep"         # NEVER_TOUCH - kept permanently

CATEGORY_ORDER = {
    CATEGORY_SAFE_CACHE: 0,
    CATEGORY_REBUILDABLE_DEP: 1,
    CATEGORY_STALE_TMP: 2,
    CATEGORY_ORPHAN: 3,
    CATEGORY_NEVER_TOUCH: 4,
}

# Pure cache names: safe to regenerate in any project context
SAFE_CACHE_DIR_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    ".pytype",
    ".parcel-cache",
    ".turbo",
    ".sass-cache",
}

# Rebuildable dependency/build output: the parent folder must hold the project manifest
DEP_RULES: dict[str, tuple[str, ...]] = {
    "node_modules": ("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"),
    "target": ("cargo.toml", "pom.xml"),
    ".venv": ("pyproject.toml", "requirements.txt", "setup.py", "pipfile", "setup.cfg"),
    "venv": ("pyproject.toml", "requirements.txt", "setup.py", "pipfile", "setup.cfg"),
    ".next": ("package.json",),
    ".nuxt": ("package.json",),
    ".svelte-kit": ("package.json",),
    ".gradle": ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"),
}

# Global tool caches (path suffixes, lowercase, forward slashes)
GLOBAL_CACHE_SUFFIXES = (
    "/appdata/local/pip/cache",
    "/appdata/local/npm-cache",
    "/appdata/local/pnpm/store",
    "/appdata/local/uv/cache",
    "/appdata/local/yarn/cache",
)

# Agent/experiment junk folder name pattern (includes Korean "new folder" names)
TEMP_DIR_RE = re.compile(
    r"^(?:"
    r"(?:tmp|temp|scratch|scratchpad|dump|dumps|stray|junk|new[ _-]?folder|"
    r"새 ?폴더|임시|임시 ?폴더|테스트 ?폴더)(?:[ _-].*)?"
    r"|(?:agent|codex|claude|cursor|gpt)[_-]?(?:tmp|temp|scratch|sandbox|work|dump)(?:[ _-].*)?"
    r"|.+[_-](?:tmp|temp|dump|scratch)_?\d*"
    r")$",
    re.IGNORECASE,
)

# A single one of these inside a candidate blocks cleanup
SENSITIVE_EXACT = {".env", ".npmrc", ".pypirc", ".netrc"}
SENSITIVE_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".kdbx",
    ".db", ".sqlite", ".sqlite3", ".duckdb",
)
SENSITIVE_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa")

# Manual hold sentinel: the folder holding this file (or any ancestor) is never touched
HOLD_NAMES = {".win_sweep_hold"}

# DiagOutputDir bypass sentinels (v0.2): an extension-less 0-byte file (for example
# `DiagOutputDir` or `RdClientAutoTrace`) is how Windows diagnostic trace folders
# are turned into harmless empty files. They are tiny, deliberate user files and
# are protected with NEVER_TOUCH, as is any folder that contains one.
DIAG_BYPASS_NAMES = {"diagoutputdir", "rdclientautotrace"}

# Project manifests (used to tell whether a candidate folder is a project)
MANIFEST_NAMES = {
    "package.json", "pyproject.toml", "cargo.toml", "pom.xml", "build.gradle",
    "build.gradle.kts", "go.mod", "gemfile", "composer.json", "setup.py",
    "pipfile", "setup.cfg", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
}

# Lock files: a newest mtime within lock_fresh_minutes means "in use"
LOCK_SUFFIXES = (".lock", ".lck", ".pid")
LOCK_EXACT = {".lock", ".cargo-lock"}

# Windows standard temp roots: the root itself is never a candidate, even though it is named Temp.
SYSTEM_TEMP_SUFFIXES = ("/appdata/local/temp", "/windows/temp")

# System folders skipped during the scan
SKIP_DIR_NAMES = {"$recycle.bin", "system volume information"}

# Path segments that are never deleted (lowercase)
PROTECTED_SEGMENTS = {
    "windows", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "system volume information",
    ".ssh", ".gnupg", ".aws", ".azure", ".kube",
    "documents", "문서", "pictures", "사진", "music", "음악", "videos", "동영상",
}

FINDING_ID_PREFIX = "f_"


# ---------------------------------------------------------------------------
# 2. Data model
# ---------------------------------------------------------------------------

@dataclass
class DirNode:
    """Aggregated values for one directory seen during the scan (post-order rollup)."""
    direct_bytes: int = 0
    direct_files: int = 0
    total_bytes: int = 0
    files: int = 0
    newest_mtime: float = 0.0
    sensitive: str = ""            # first sensitive file name found inside the candidate
    active_lock: str = ""          # newest fresh lock file name
    active_lock_mtime: float = 0.0
    hold: bool = False             # .win_sweep_hold present (including children)
    has_git_entry: bool = False    # .git exists directly under this folder
    has_git_below: bool = False    # .git exists in this folder or anywhere below it
    manifests: set[str] = field(default_factory=set)  # manifests among the direct files
    manifest_any: bool = False     # a manifest exists somewhere in the subtree
    diag_bypass: str = ""          # DiagOutputDir bypass sentinel file name found inside
    children: list[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    path: str
    category: str
    action: str
    size_bytes: int
    file_count: int
    newest_mtime: float
    age_hours: float
    reason: str
    kind: str = ""
    is_git: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    scanned_at: float
    roots: list[str]
    total_bytes: int
    total_files: int
    nodes: dict[str, DirNode]
    findings: list[Finding]
    errors: list[str]
    scan_seconds: float = 0.0


# ---------------------------------------------------------------------------
# 3. Shared helpers
# ---------------------------------------------------------------------------

def human_bytes(num: float) -> str:
    """Format a byte count for humans."""
    sign = "-" if num < 0 else ""
    value = float(abs(num))
    if value < 1024:
        return f"{sign}{int(value)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024 or unit == "TB":
            return f"{sign}{value:.1f} {unit}"
    return f"{sign}{value:.1f} TB"  # pragma: no cover


def finding_id(path: str) -> str:
    """Deterministic path-based ID (same as win-sweep.ps1: first 8 hex chars of the SHA1 of the lowercase path)."""
    norm = os.path.abspath(path).lower()
    return FINDING_ID_PREFIX + hashlib.sha1(norm.encode("utf-8")).hexdigest()[:8]


def is_sensitive_file(name_lower: str) -> bool:
    if name_lower in SENSITIVE_EXACT:
        return True
    if name_lower.startswith(".env."):
        return True
    if any(name_lower.endswith(s) for s in SENSITIVE_SUFFIXES):
        return True
    if any(name_lower.startswith(p) for p in SENSITIVE_PREFIXES):
        return True
    return False


def is_lock_like(name_lower: str) -> bool:
    return name_lower in LOCK_EXACT or any(name_lower.endswith(s) for s in LOCK_SUFFIXES)


def is_temp_name(name: str) -> bool:
    return bool(TEMP_DIR_RE.match(name))


def is_diag_bypass_file(name: str, size: int) -> bool:
    """DiagOutputDir bypass sentinel: a known name or any extension-less 0-byte file."""
    if not name or not name.strip():
        return False
    if name.lower() in DIAG_BYPASS_NAMES:
        return True
    if size == 0 and "." not in name:
        return True
    return False


def is_protected_path(path: str) -> Optional[str]:
    """Return a reason string if the path is protected, otherwise None. (first NEVER_TOUCH guard)"""
    posix = path.replace("\\", "/").lower()
    segments = [s for s in posix.split("/") if s]
    if ".git" in segments:
        return "GIT_METADATA_PATH"
    for seg in segments:
        if seg in PROTECTED_SEGMENTS:
            return f"PROTECTED_PATH: {seg}"
        if seg.startswith("onedrive"):
            return "PROTECTED_PATH: OneDrive"
    for i in range(len(segments) - 1):
        if segments[i] == "appdata" and segments[i + 1] == "roaming":
            return "PROTECTED_PATH: AppData\\Roaming"
        if segments[i] == "appdata" and segments[i + 1] == "local" and i + 2 < len(segments) and segments[i + 2] == "packages":
            return "PROTECTED_PATH: AppData\\Local\\Packages"
    return None


def is_global_cache_path(path: str) -> bool:
    posix = path.replace("\\", "/").lower()
    return any(posix.endswith(suf) for suf in GLOBAL_CACHE_SUFFIXES)


def is_system_temp_root(path: str) -> bool:
    """Is this the standard temp root itself (e.g. AppData/Local/Temp, Windows/Temp)?"""
    posix = path.replace("\\", "/").lower().rstrip("/")
    return any(posix.endswith(suf) for suf in SYSTEM_TEMP_SUFFIXES)


# ---------------------------------------------------------------------------
# 4. Git safety guards (dirty / unpushed / tracked / index.lock)
# ---------------------------------------------------------------------------

@dataclass
class RepoState:
    ok: bool = False
    dirty: bool = False
    unpushed: bool = False
    error: str = ""


def _run_git(repo: str, args: list[str], timeout: float = 5.0) -> tuple[Optional[int], str, str]:
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"   # keep git from touching the index
    env["LC_ALL"] = "C"
    try:
        proc = subprocess.run(
            ["git", "-C", repo, *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
            timeout=timeout, env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return None, "", "git executable not found"
    except subprocess.TimeoutExpired:
        return None, "", "git timeout"
    except OSError as exc:  # pragma: no cover
        return None, "", str(exc)


class GitGuard:
    """Cached per-repository git state to minimise subprocess calls."""

    def __init__(self, enabled: bool = True, timeout: float = 5.0):
        self.enabled = enabled
        self.timeout = timeout
        self._state_cache: dict[str, RepoState] = {}
        self._tracked_cache: dict[tuple[str, str], Optional[bool]] = {}

    def find_repo(self, path: str) -> Optional[str]:
        """First folder at or above path that contains .git."""
        cur = os.path.abspath(path)
        while True:
            if os.path.exists(os.path.join(cur, ".git")):
                return cur
            parent = os.path.dirname(cur)
            if parent == cur:
                return None
            cur = parent

    def state(self, repo: str) -> RepoState:
        if repo in self._state_cache:
            return self._state_cache[repo]
        res = RepoState()
        rc, out, err = _run_git(repo, ["status", "--porcelain"], self.timeout)
        if rc is None or rc != 0:
            res.error = (err or "git status failed").strip()[:120]
            self._state_cache[repo] = res
            return res
        res.ok = True
        res.dirty = bool(out.strip())
        # compare against upstream
        rc_u, out_u, _ = _run_git(repo, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], self.timeout)
        if rc_u == 0 and out_u.strip():
            rc_c, out_c, _ = _run_git(repo, ["rev-list", "--count", "@{u}..HEAD"], self.timeout)
            if rc_c == 0:
                try:
                    res.unpushed = int(out_c.strip() or "0") > 0
                except ValueError:
                    res.unpushed = True
            else:
                res.unpushed = True
        else:
            # without an upstream, any local commit counts as unpushed
            rc_c, out_c, _ = _run_git(repo, ["rev-list", "--count", "HEAD"], self.timeout)
            if rc_c == 0:
                try:
                    res.unpushed = int(out_c.strip() or "0") > 0
                except ValueError:
                    res.unpushed = True
            # rc_c != 0 -> fresh repository without commits (changes show up as dirty)
        self._state_cache[repo] = res
        return res

    def tracked_under(self, repo: str, candidate: str) -> Optional[bool]:
        """True if at least one file under the candidate folder is tracked by git."""
        rel = os.path.relpath(candidate, repo).replace(os.sep, "/")
        if rel.startswith(".."):
            return False
        key = (repo, rel)
        if key in self._tracked_cache:
            return self._tracked_cache[key]
        rc, out, _ = _run_git(repo, ["ls-files", "--", rel], self.timeout)
        val: Optional[bool] = None if (rc is None or rc != 0) else bool(out.strip())
        self._tracked_cache[key] = val
        return val


# ---------------------------------------------------------------------------
# 5. Single-pass scanner (direct sizes + post-order rollup)
# ---------------------------------------------------------------------------

def _is_reparse_or_link(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        is_junction = getattr(entry, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
        st = entry.stat(follow_symlinks=False)
        # Windows FILE_ATTRIBUTE_REPARSE_POINT (0x400)
        if getattr(st, "st_file_attributes", 0) & 0x400:
            return True
    except OSError:
        return True
    return False


def _consume_file(node: DirNode, path: str, st: os.stat_result, name: str,
                  now: float, lock_fresh_s: float) -> None:
    node.direct_bytes += st.st_size
    node.direct_files += 1
    if st.st_mtime > node.newest_mtime:
        node.newest_mtime = st.st_mtime
    nl = name.lower()
    if is_sensitive_file(nl) and not node.sensitive:
        node.sensitive = name
    if nl in HOLD_NAMES:
        node.hold = True
    if is_diag_bypass_file(name, st.st_size) and not node.diag_bypass:
        node.diag_bypass = name
    if is_lock_like(nl) and (now - st.st_mtime) < lock_fresh_s and st.st_mtime > node.active_lock_mtime:
        node.active_lock = name
        node.active_lock_mtime = st.st_mtime
    if nl in MANIFEST_NAMES or (nl.startswith("requirements") and nl.endswith(".txt")):
        node.manifests.add(nl)


def _walk_root(root: str, nodes: dict[str, DirNode], errors: list[str],
               now: float, lock_fresh_s: float) -> None:
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        errors.append(f"ROOT_NOT_FOUND: {root}")
        return
    stack: list[tuple[str, bool]] = [(root, False)]
    while stack:
        path, visited = stack.pop()
        node = nodes.get(path)
        if node is None:
            node = DirNode()
            nodes[path] = node
            try:
                dm = os.stat(path, follow_symlinks=False).st_mtime
                if dm > node.newest_mtime:
                    node.newest_mtime = dm
            except OSError:
                pass
        if not visited:
            stack.append((path, True))
            try:
                with os.scandir(path) as it:
                    entries = list(it)
            except OSError as exc:
                errors.append(f"READ_ERROR: {path}: {exc}")
                entries = []
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if _is_reparse_or_link(entry):
                            continue
                        nl = entry.name.lower()
                        if nl in SKIP_DIR_NAMES:
                            continue
                        if nl == ".git":
                            node.has_git_entry = True
                            # .git is also included in size totals (to expose repository bloat)
                        child = entry.path
                        if child not in nodes:
                            nodes[child] = DirNode()
                        node.children.append(child)
                        stack.append((child, False))
                    elif entry.is_file(follow_symlinks=False):
                        if entry.name.lower() == ".git":
                            node.has_git_entry = True
                            continue
                        st = entry.stat(follow_symlinks=False)
                        _consume_file(node, entry.path, st, entry.name, now, lock_fresh_s)
                except OSError as exc:
                    errors.append(f"ENTRY_ERROR: {entry.path}: {exc}")
        else:
            # children are already rolled up -> accumulate
            node.total_bytes = node.direct_bytes
            node.files = node.direct_files
            node.has_git_below = node.has_git_entry
            node.manifest_any = bool(node.manifests)
            for child in node.children:
                cn = nodes.get(child)
                if cn is None:
                    continue
                node.total_bytes += cn.total_bytes
                node.files += cn.files
                if cn.newest_mtime > node.newest_mtime:
                    node.newest_mtime = cn.newest_mtime
                if not node.sensitive and cn.sensitive:
                    node.sensitive = cn.sensitive
                if not node.diag_bypass and cn.diag_bypass:
                    node.diag_bypass = cn.diag_bypass
                if cn.hold:
                    node.hold = True
                if not node.has_git_below and cn.has_git_below:
                    node.has_git_below = True
                if cn.manifest_any:
                    node.manifest_any = True
                if cn.active_lock_mtime > node.active_lock_mtime:
                    node.active_lock = cn.active_lock
                    node.active_lock_mtime = cn.active_lock_mtime


def _gitdir_link_broken(git_file: str) -> bool:
    """Does the worktree .git file (`gitdir: ...`) point at a missing path?"""
    try:
        with open(git_file, "r", encoding="utf-8", errors="replace") as fh:
            line = fh.readline().strip()
    except OSError:
        return True
    if not line.lower().startswith("gitdir:"):
        return True
    target = line.split(":", 1)[1].strip()
    if not target:
        return True
    if not os.path.isabs(target):
        target = os.path.join(os.path.dirname(git_file), target)
    return not os.path.exists(os.path.normpath(target))


def _match_scan_node(path: str, nodes: dict[str, DirNode]) -> Optional[str]:
    """Find the scan node key for a path reported by git.

    On Windows `git worktree list` prints forward-slash, canonical (long) paths while
    the scan keys come from os.path.abspath of the possibly-short path, so compare
    case-insensitively and by realpath as a fallback.
    """
    cand = os.path.abspath(path)
    if cand in nodes:
        return cand
    nc = os.path.normcase(cand)
    for k in nodes:
        if os.path.normcase(k) == nc:
            return k
    rp = os.path.normcase(os.path.realpath(cand))
    for k in nodes:
        if os.path.normcase(os.path.realpath(k)) == rp:
            return k
    return None


def _prunable_worktree_paths(nodes: dict[str, DirNode], timeout: float = 5.0) -> list[str]:
    """Collect worktree paths marked prunable from repositories that have `.git/worktrees`."""
    out_paths: list[str] = []
    seen_repos: set[str] = set()
    for p, n in nodes.items():
        if not n.has_git_entry:
            continue
        git_dir = os.path.join(p, ".git")
        if not os.path.isdir(git_dir):
            continue
        wt_admin = os.path.join(git_dir, "worktrees")
        if not os.path.isdir(wt_admin) or p in seen_repos:
            continue
        seen_repos.add(p)
        rc, out, _ = _run_git(p, ["worktree", "list", "--porcelain"], timeout)
        if rc != 0:
            continue
        block: list[str] = []
        blocks: list[list[str]] = []
        for line in out.splitlines():
            if not line.strip():
                if block:
                    blocks.append(block)
                    block = []
            else:
                block.append(line.strip())
        if block:
            blocks.append(block)
        for b in blocks:
            wt_path = None
            prunable = False
            for line in b:
                if line.startswith("worktree "):
                    wt_path = line[len("worktree "):].strip()
                elif line.startswith("prunable"):
                    prunable = True
            if prunable and wt_path:
                matched = _match_scan_node(wt_path, nodes)
                if matched is not None and matched not in out_paths:
                    out_paths.append(matched)
    return out_paths


def _collect_candidate_hints(nodes: dict[str, DirNode], errors: list[str],
                             git_timeout: float = 5.0) -> dict[str, str]:
    """Map candidate path -> hint (kind)."""
    hints: dict[str, str] = {}
    for p, n in nodes.items():
        leaf = os.path.basename(p)
        leaf_l = leaf.lower()
        if leaf_l in SAFE_CACHE_DIR_NAMES:
            hints[p] = "SAFE_CACHE"
        elif is_global_cache_path(p):
            hints[p] = "GLOBAL_CACHE"
        elif leaf_l in DEP_RULES:
            hints[p] = "DEP"
        elif is_temp_name(leaf):
            # AppData/Local/Temp and Windows/Temp roots themselves are never candidates
            # (otherwise nested-candidate collapsing would hide the junk folders inside)
            if not is_system_temp_root(p):
                hints[p] = "TEMP"
        if n.has_git_entry:
            git_path = os.path.join(p, ".git")
            if os.path.isfile(git_path) and _gitdir_link_broken(git_path):
                hints[p] = "GIT_WORKTREE_BROKEN"
    for wt in _prunable_worktree_paths(nodes, git_timeout):
        hints.setdefault(wt, "GIT_WORKTREE_PRUNABLE")
    # Keep only the outermost candidates (nested candidates are counted in their parent)
    ordered = sorted(hints.keys(), key=lambda x: (x.count(os.sep), len(x), x))
    accepted: list[str] = []
    result: dict[str, str] = {}
    for p in ordered:
        if any(p.startswith(a + os.sep) for a in accepted):
            continue
        accepted.append(p)
        result[p] = hints[p]
    return result


def _has_dep_manifest(parent_node: Optional[DirNode], leaf_l: str) -> bool:
    if parent_node is None:
        return False
    required = DEP_RULES.get(leaf_l, ())
    for m in parent_node.manifests:
        if m in required:
            return True
        if leaf_l in (".venv", "venv") and m.startswith("requirements") and m.endswith(".txt"):
            return True
    return False


def _make_finding(path: str, category: str, action: str, reason: str, node: DirNode,
                  now: float, kind: str = "", is_git: bool = False) -> Finding:
    age = max(0.0, (now - node.newest_mtime) / 3600.0) if node.newest_mtime > 0 else float("inf")
    return Finding(
        id=finding_id(path),
        path=path,
        category=category,
        action=action,
        size_bytes=node.total_bytes,
        file_count=node.files,
        newest_mtime=node.newest_mtime,
        age_hours=age,
        reason=reason,
        kind=kind or os.path.basename(path),
        is_git=is_git,
    )


def classify_candidate(path: str, hint: str, nodes: dict[str, DirNode], roots: list[str],
                       now: float, min_age_hours: float, git_guard: Optional[GitGuard],
                       process_checker: Optional[Callable[[str], bool]]) -> Finding:
    """Classify one candidate. The guard order is the safety contract."""
    node = nodes[path]
    leaf = os.path.basename(path)
    leaf_l = leaf.lower()
    parent = os.path.dirname(path)

    # 0) the scan root itself is never a target
    for r in roots:
        if os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(r)):
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP, "SCAN_ROOT", node, now)

    # 1) protected paths: system, documents, .git, etc.
    prot = is_protected_path(path)
    if prot:
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP, prot, node, now)
    if is_system_temp_root(path):
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             "SYSTEM_TEMP_ROOT: the standard temp root itself is never a candidate", node, now)

    # 2) the candidate itself is a git repository / broken worktree / prunable worktree
    if hint == "GIT_WORKTREE_PRUNABLE":
        return _make_finding(path, CATEGORY_ORPHAN, ACTION_REVIEW,
                             "PRUNABLE_WORKTREE: git worktree prune candidate", node, now, is_git=True)
    if node.has_git_entry:
        git_path = os.path.join(path, ".git")
        if os.path.isfile(git_path) and _gitdir_link_broken(git_path):
            return _make_finding(path, CATEGORY_ORPHAN, ACTION_REVIEW,
                                 "BROKEN_WORKTREE_LINK: .git points at a missing gitdir", node, now, is_git=True)
        if is_temp_name(leaf) or hint == "TEMP":
            return _make_finding(path, CATEGORY_ORPHAN, ACTION_REVIEW,
                                 "TEMP_DIR_IS_GIT_REPO: temp-named folder is a git repository - manual review", node, now, is_git=True)
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             "CANDIDATE_IS_GIT_REPO", node, now, is_git=True)

    # 3) subtree contains a git repository
    if node.has_git_below:
        if is_temp_name(leaf):
            return _make_finding(path, CATEGORY_ORPHAN, ACTION_REVIEW,
                                 "CONTAINS_NESTED_GIT_REPO: nested git repository found - manual review", node, now, is_git=True)
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             "CONTAINS_GIT_REPO", node, now, is_git=True)

    # 4) sensitive files inside (.env, keys, databases) -> never
    if node.sensitive:
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             f"PROTECTED_CONTENT_INSIDE: {node.sensitive}", node, now)

    # 4b) DiagOutputDir bypass sentinel (extension-less 0-byte file) -> never
    if node.diag_bypass:
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             f"DIAG_BYPASS_SENTINEL: {node.diag_bypass} (extension-less 0-byte file protects a diagnostic folder)",
                             node, now)

    # 5) manual hold sentinel
    if node.hold:
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             "MANUAL_HOLD: .win_sweep_hold", node, now)

    # 6) active lock / running process
    if node.active_lock:
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             f"ACTIVE_LOCK: {node.active_lock}", node, now)
    if process_checker is not None and process_checker(path):
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             "ACTIVE_PROCESS: a running process references this path", node, now)

    # 7) freshness guard (newest mtime within min_age_hours)
    age = (now - node.newest_mtime) / 3600.0 if node.newest_mtime > 0 else float("inf")
    if age < min_age_hours:
        return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                             f"RECENTLY_MODIFIED: {max(age, 0):.1f}h < {min_age_hours:g}h", node, now)

    # 8) enclosing git repository state (dirty / unpushed / tracked / index.lock)
    repo: Optional[str] = None
    if git_guard is not None and git_guard.enabled:
        repo = git_guard.find_repo(path)
    if repo is not None:
        git_dir = os.path.join(repo, ".git")
        if os.path.exists(os.path.join(git_dir, "index.lock")):
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 "GIT_INDEX_LOCK: git operation in progress", node, now, is_git=True)
        state = git_guard.state(repo)  # type: ignore[union-attr]
        if not state.ok:
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 f"GIT_STATUS_UNKNOWN: {state.error}", node, now, is_git=True)
        if state.dirty:
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 "GIT_DIRTY: uncommitted changes present", node, now, is_git=True)
        if state.unpushed:
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 "GIT_UNPUSHED: unpushed commits present", node, now, is_git=True)
        tracked = git_guard.tracked_under(repo, path)  # type: ignore[union-attr]
        if tracked is None:
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 "GIT_LSFILES_FAILED", node, now, is_git=True)
        if tracked:
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 "TRACKED_IN_GIT: contains files tracked by git", node, now, is_git=True)

    # 9) final classification from the allow-list
    if leaf_l in SAFE_CACHE_DIR_NAMES:
        return _make_finding(path, CATEGORY_SAFE_CACHE, ACTION_RECYCLE, f"CACHE: {leaf}", node, now)
    if hint == "GLOBAL_CACHE" or is_global_cache_path(path):
        return _make_finding(path, CATEGORY_SAFE_CACHE, ACTION_RECYCLE, "GLOBAL_TOOL_CACHE", node, now)
    if leaf_l in DEP_RULES:
        if _has_dep_manifest(nodes.get(parent), leaf_l):
            return _make_finding(path, CATEGORY_REBUILDABLE_DEP, ACTION_RECYCLE,
                                 f"DEP: {leaf} (parent manifest confirmed)", node, now)
        return _make_finding(path, CATEGORY_STALE_TMP, ACTION_REVIEW,
                             f"ORPHAN_DEP_NO_MANIFEST: {leaf} - no project manifest in the parent", node, now)
    if is_temp_name(leaf):
        if node.manifest_any:
            return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP,
                                 "TEMP_NAME_CONTAINS_PROJECT_FILES: contains a project manifest - may be a real project", node, now)
        return _make_finding(path, CATEGORY_STALE_TMP, ACTION_RECYCLE, "STALE_TEMP_DUMP", node, now)
    return _make_finding(path, CATEGORY_NEVER_TOUCH, ACTION_KEEP, "UNCLASSIFIED", node, now)


def scan_roots(
    roots: Iterable[str],
    *,
    now: Optional[float] = None,
    min_age_hours: float = 24.0,
    lock_fresh_minutes: float = 60.0,
    git_enabled: bool = True,
    git_timeout: float = 5.0,
    process_checker: Optional[Callable[[str], bool]] = None,
) -> ScanResult:
    """Scan all roots once and return the classification result."""
    t0 = time.perf_counter()
    now = time.time() if now is None else float(now)
    lock_fresh_s = lock_fresh_minutes * 60.0
    abs_roots: list[str] = []
    for r in roots:
        ar = os.path.abspath(r)
        if ar not in abs_roots:
            abs_roots.append(ar)
    # drop nested roots (a root already inside an accepted root)
    pruned_roots: list[str] = []
    for r in sorted(abs_roots, key=lambda x: len(x)):
        if any(r == p or r.startswith(p + os.sep) for p in pruned_roots):
            continue
        pruned_roots.append(r)

    nodes: dict[str, DirNode] = {}
    errors: list[str] = []
    for r in pruned_roots:
        _walk_root(r, nodes, errors, now, lock_fresh_s)

    hints = _collect_candidate_hints(nodes, errors, git_timeout)
    git_guard = GitGuard(enabled=git_enabled, timeout=git_timeout)
    findings: list[Finding] = []
    for path, hint in hints.items():
        findings.append(classify_candidate(
            path, hint, nodes, pruned_roots, now, min_age_hours, git_guard, process_checker))

    findings.sort(key=lambda f: (
        CATEGORY_ORDER.get(f.category, 9),
        0 if f.action == ACTION_RECYCLE else 1,
        -f.size_bytes if f.action == ACTION_RECYCLE else 0,
        f.path,
    ))

    total_bytes = 0
    total_files = 0
    for r in pruned_roots:
        n = nodes.get(r)
        if n is not None:
            total_bytes += n.total_bytes
            total_files += n.files

    return ScanResult(
        scanned_at=now,
        roots=pruned_roots,
        total_bytes=total_bytes,
        total_files=total_files,
        nodes=nodes,
        findings=findings,
        errors=errors,
        scan_seconds=time.perf_counter() - t0,
    )


# ---------------------------------------------------------------------------
# 6. Snapshots & growth delta
# ---------------------------------------------------------------------------

SNAPSHOT_SCHEMA = 2  # dirs[path] = [total_bytes, direct_bytes, files, newest_mtime_epoch]


def make_snapshot(result: ScanResult) -> dict:
    dirs = {
        p: [n.total_bytes, n.direct_bytes, n.files, int(n.newest_mtime)]
        for p, n in result.nodes.items()
    }
    scanned_iso = _dt.datetime.fromtimestamp(result.scanned_at, tz=_dt.timezone.utc).isoformat()
    return {
        "schema": SNAPSHOT_SCHEMA,
        "scanned_at": scanned_iso,
        "scanned_at_epoch": result.scanned_at,
        "roots": result.roots,
        "total_bytes": result.total_bytes,
        "total_files": result.total_files,
        "dirs": dirs,
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors[:50],
    }


def save_snapshot(snapshot: dict, snapshot_dir: str, *, date_str: Optional[str] = None) -> str:
    """Atomically save as `snapshot-YYYY-MM-DD.json`; a same-day rescan overwrites it."""
    os.makedirs(snapshot_dir, exist_ok=True)
    if date_str is None:
        ts = snapshot.get("scanned_at_epoch")
        dt = _dt.datetime.fromtimestamp(ts) if ts else _dt.datetime.now()
        date_str = dt.strftime("%Y-%m-%d")
    path = os.path.join(snapshot_dir, f"snapshot-{date_str}.json")
    fd, tmp = tempfile.mkstemp(prefix=".snap-", suffix=".tmp", dir=snapshot_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path


def list_snapshots(snapshot_dir: str) -> list[str]:
    if not os.path.isdir(snapshot_dir):
        return []
    names = [n for n in os.listdir(snapshot_dir) if re.match(r"^snapshot-\d{4}-\d{2}-\d{2}\.json$", n)]
    return [os.path.join(snapshot_dir, n) for n in sorted(names)]


def load_snapshot(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "dirs" not in data:
        raise ValueError(f"not a snapshot file: {path}")
    return data


def load_previous_snapshot(snapshot_dir: str, *, exclude_path: Optional[str] = None) -> Optional[tuple[str, dict]]:
    """Return the most recent other snapshot (call before overwriting today's file)."""
    files = list_snapshots(snapshot_dir)
    if exclude_path:
        ex = os.path.normcase(os.path.abspath(exclude_path))
        files = [f for f in files if os.path.normcase(os.path.abspath(f)) != ex]
    for f in reversed(files):
        try:
            return f, load_snapshot(f)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
    return None


def prune_snapshots(snapshot_dir: str, keep: int = 30) -> int:
    files = list_snapshots(snapshot_dir)
    removed = 0
    for f in files[:-keep] if keep > 0 else files:
        try:
            os.unlink(f)
            removed += 1
        except OSError:
            pass
    return removed


def diff_snapshots(prev: dict, curr: dict, *, top_n: int = 10,
                   min_growth_bytes: int = 1) -> dict:
    """
    Compare two snapshots.
    - growth: folders whose direct-file bytes grew -> where new files actually landed.
    - new_dirs / removed_dirs: top-level folder rollups that appeared or disappeared.
    - categories: reclaimable size change per category.
    """
    pd: dict = prev.get("dirs", {})
    cd: dict = curr.get("dirs", {})

    growth = []
    shrunk = []
    for p, cv in cd.items():
        total_c, direct_c, files_c, _ = cv
        pv = pd.get(p)
        direct_p = pv[1] if pv else 0
        total_p = pv[0] if pv else 0
        d_direct = direct_c - direct_p
        if d_direct >= min_growth_bytes:
            growth.append({
                "path": p, "delta_bytes": d_direct, "direct_bytes": direct_c,
                "total_bytes": total_c, "is_new_dir": pv is None,
            })
        elif d_direct <= -min_growth_bytes:
            shrunk.append({
                "path": p, "delta_bytes": d_direct, "direct_bytes": direct_c,
                "total_bytes": total_c, "removed_dir": pv is None,
            })
    growth.sort(key=lambda g: (-g["delta_bytes"], g["path"]))
    shrunk.sort(key=lambda g: (g["delta_bytes"], g["path"]))

    new_dirs = []
    for p, cv in cd.items():
        if p in pd:
            continue
        parent = os.path.dirname(p)
        if parent in pd or parent not in cd:
            new_dirs.append({"path": p, "bytes": cv[0], "files": cv[2]})
    new_dirs.sort(key=lambda d: (-d["bytes"], d["path"]))

    removed_dirs = []
    for p, pv in pd.items():
        if p in cd:
            continue
        parent = os.path.dirname(p)
        if parent in cd or parent not in pd:
            removed_dirs.append({"path": p, "bytes": pv[0], "files": pv[2]})
    removed_dirs.sort(key=lambda d: (-d["bytes"], d["path"]))

    def _cat_totals(snap: dict) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in snap.get("findings", []):
            if f.get("action") == ACTION_RECYCLE or f.get("category") == CATEGORY_ORPHAN:
                out[f["category"]] = out.get(f["category"], 0) + int(f.get("size_bytes", 0))
        return out

    cb = _cat_totals(prev)
    ca = _cat_totals(curr)
    categories = {}
    for cat in sorted(set(cb) | set(ca)):
        categories[cat] = {"before": cb.get(cat, 0), "after": ca.get(cat, 0),
                           "delta": ca.get(cat, 0) - cb.get(cat, 0)}

    return {
        "total_before": int(prev.get("total_bytes", 0)),
        "total_after": int(curr.get("total_bytes", 0)),
        "total_delta_bytes": int(curr.get("total_bytes", 0)) - int(prev.get("total_bytes", 0)),
        "file_delta": int(curr.get("total_files", 0)) - int(prev.get("total_files", 0)),
        "growth": growth[:top_n],
        "shrunk": shrunk[:top_n],
        "new_dirs": new_dirs[:top_n],
        "removed_dirs": removed_dirs[:top_n],
        "categories": categories,
    }


# ---------------------------------------------------------------------------
# 7. Large duplicate file candidates (size + head/tail 64 KiB hash)
# ---------------------------------------------------------------------------

def _sample_hash(path: str, size: int, sample_bytes: int) -> str:
    h = hashlib.blake2b(digest_size=16)
    with open(path, "rb") as fh:
        head = fh.read(sample_bytes)
        h.update(head)
        if size > sample_bytes:
            fh.seek(max(0, size - sample_bytes))
            h.update(fh.read(sample_bytes))
    return h.hexdigest()


def find_large_duplicates(roots: Iterable[str], *, min_size: int = 100 * 1024 * 1024,
                          sample_bytes: int = 65536, top_n: int = 20) -> tuple[list[dict], list[str]]:
    by_size: dict[int, list[str]] = {}
    errors: list[str] = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIR_NAMES]
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(fp):
                        continue
                    st = os.stat(fp, follow_symlinks=False)
                except OSError:
                    continue
                if st.st_size >= min_size:
                    by_size.setdefault(st.st_size, []).append(fp)
    groups: list[dict] = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_hash: dict[str, list[str]] = {}
        for fp in paths:
            try:
                hv = _sample_hash(fp, size, sample_bytes)
            except OSError as exc:
                errors.append(f"HASH_ERROR: {fp}: {exc}")
                continue
            by_hash.setdefault(hv, []).append(fp)
        for hv, dups in by_hash.items():
            if len(dups) > 1:
                groups.append({
                    "size_bytes": size,
                    "count": len(dups),
                    "wasted_bytes": size * (len(dups) - 1),
                    "paths": sorted(dups),
                    "sample_hash": hv,
                })
    groups.sort(key=lambda g: (-g["wasted_bytes"], g["paths"][0]))
    return groups[:top_n], errors


# ---------------------------------------------------------------------------
# 8. Memory report analysis (parser for win-sweep.ps1 -Mode Memory -Json output)
# ---------------------------------------------------------------------------

# Memory Compression is the Windows kernel's own page-compression worker (typically a
# multi-GB working set with ~6 MB private and 0 s CPU). It is normal system behaviour,
# never a runaway process: report it under the informational `Kernel Compression`
# category instead of raising RUNAWAY_PROCESS (parity: win-sweep.ps1 Resolve-MemoryAlerts).
KERNEL_COMPRESSION_NAMES = {"memory compression"}


def analyze_memory_snapshot(snap: dict, *, runaway_mb: float = 2048.0,
                            wsl_warn_mb: float = 1024.0,
                            warn_free_percent: float = 10.0,
                            warn_used_percent: float = 70.0,
                            crit_used_percent: float = 85.0,
                            warn_free_gib: float = 8.0,
                            crit_free_gib: float = 4.0) -> dict:
    """Analyze a win-sweep.ps1 -Mode Memory -Json snapshot.

    Status thresholds (recalibrated 2026-12-30):
      CRITICAL  used >= crit_used_percent (85%) OR free < crit_free_gib (4 GiB)
      WARN      used >= warn_used_percent (70%) OR free < warn_free_gib (8 GiB)
                (any alert - LOW_MEMORY, RUNAWAY_PROCESS, AI_DEV_GROUP_HIGH,
                 WSL_MEMORY - also lifts OK to WARN, but never to CRITICAL)
      OK        otherwise, with no alerts
    `Memory Compression` is reported as informational `Kernel Compression`, not as
    RUNAWAY_PROCESS.
    """
    total_mb = float(snap.get("total_mb", 0.0) or 0.0)
    free_mb = float(snap.get("free_mb", 0.0) or 0.0)
    used_mb = float(snap.get("used_mb", total_mb - free_mb) or 0.0)
    used_pct = snap.get("used_percent")
    if used_pct is None:
        used_pct = (used_mb / total_mb * 100.0) if total_mb > 0 else 0.0
    used_pct = float(used_pct)
    free_pct = 100.0 - used_pct if used_pct <= 100.0 else 0.0

    alerts: list[str] = []
    suggestions: list[str] = []
    if free_pct < warn_free_percent:
        alerts.append(f"LOW_MEMORY: free RAM {free_pct:.1f}% (< {warn_free_percent:g}%), {free_mb:.0f} MB free")

    top_processes = list(snap.get("top_processes") or [])
    runaway_procs = []
    kernel_compression: list[dict] = []
    for p in top_processes:
        ws = float(p.get("working_set_mb", 0.0) or 0.0)
        if ws >= runaway_mb:
            pname = str(p.get("name", "?"))
            if pname.lower() in KERNEL_COMPRESSION_NAMES:
                kc = {
                    "category": "Kernel Compression",
                    "name": pname,
                    "pid": p.get("pid", "?"),
                    "working_set_mb": ws,
                }
                for extra in ("private_mb", "cpu_s"):
                    if extra in p:
                        kc[extra] = p.get(extra)
                kernel_compression.append(kc)
            else:
                runaway_procs.append(p)
                alerts.append(f"RUNAWAY_PROCESS: {pname} (PID {p.get('pid', '?')}) {ws:.0f} MB")

    groups_raw = snap.get("groups_mb") or {}
    groups: list[dict] = []
    for name, mb in groups_raw.items():
        try:
            groups.append({"name": name, "working_set_mb": float(mb)})
        except (TypeError, ValueError):
            continue
    groups.sort(key=lambda g: -g["working_set_mb"])

    ai_dev_names = {"node", "python", "python3", "cargo", "rustc", "codex", "claude", "code", "cursor", "windsurf"}
    wsl_seen = False
    ai_dev_high: list[dict] = []
    for g in groups:
        nl = g["name"].lower()
        if nl in ("vmmemwsl", "vmmem") and g["working_set_mb"] >= wsl_warn_mb:
            wsl_seen = True
            alerts.append(f"WSL_MEMORY: {g['name']} {g['working_set_mb']:.0f} MB")
            msg = ("WSL2 memory reclaim: after saving and closing work inside WSL, run `wsl --shutdown` "
                   "in an elevated/PowerShell prompt (never run automatically - the user decides)")
            if msg not in suggestions:
                suggestions.append(msg)
        elif nl in ai_dev_names and g["working_set_mb"] >= runaway_mb:
            ai_dev_high.append(g)
            alerts.append(f"AI_DEV_GROUP_HIGH: {g['name']} total {g['working_set_mb']:.0f} MB")
    if ai_dev_high:
        names = ", ".join(g["name"] for g in ai_dev_high[:4])
        suggestions.append(f"Large dev/AI process group ({names}) - close idle sessions/terminals or check PIDs with `-Mode Memory -Top 15`")

    free_gib = free_mb / 1024.0
    if used_pct >= crit_used_percent or free_gib < crit_free_gib:
        pressure = "CRITICAL"
    elif used_pct >= warn_used_percent or free_gib < warn_free_gib:
        pressure = "WARN"
    else:
        pressure = "OK"
    status = pressure
    if status == "OK" and alerts:
        status = "WARN"

    return {
        "timestamp": snap.get("timestamp", ""),
        "status": status,
        "pressure": pressure,
        "total_mb": total_mb,
        "free_mb": free_mb,
        "used_mb": used_mb,
        "used_percent": round(used_pct, 1),
        "commit_mb": snap.get("commit_mb"),
        "commit_limit_mb": snap.get("commit_limit_mb"),
        "alerts": alerts,
        "suggestions": suggestions,
        "kernel_compression": kernel_compression,
        "top_groups": groups[:10],
        "runaway_processes": runaway_procs,
        "wsl_warn": wsl_seen,
        "thresholds": {
            "warn_used_percent": warn_used_percent,
            "crit_used_percent": crit_used_percent,
            "warn_free_gib": warn_free_gib,
            "crit_free_gib": crit_free_gib,
            "runaway_mb": runaway_mb,
            "wsl_warn_mb": wsl_warn_mb,
            "warn_free_percent": warn_free_percent,
        },
    }


def render_memory_report(analysis: dict) -> str:
    lines = []
    ts = analysis.get("timestamp") or "-"
    lines.append(f"=== win-sweep Memory [{analysis['status']}] {ts} ===")
    lines.append(f"RAM: used {analysis['used_mb']:.0f} MB / {analysis['total_mb']:.0f} MB "
                 f"({analysis['used_percent']:.1f}%) · free {analysis['free_mb']:.0f} MB")
    if analysis.get("commit_mb") is not None and analysis.get("commit_limit_mb") is not None:
        limit = float(analysis["commit_limit_mb"])
        commit_pct = (float(analysis["commit_mb"]) / limit * 100.0) if limit > 0 else 0.0
        lines.append(f"Commit: {analysis['commit_mb']:.0f} / {analysis['commit_limit_mb']:.0f} MB ({commit_pct:.1f}%)")
    if analysis["top_groups"]:
        top = ", ".join(f"{g['name']} {g['working_set_mb']:.0f} MB" for g in analysis["top_groups"][:6])
        lines.append(f"Top groups: {top}")
    for a in analysis["alerts"]:
        lines.append(f"  ! {a}")
    for k in analysis.get("kernel_compression") or []:
        priv = k.get("private_mb")
        priv_txt = f" (private {float(priv):.0f} MB)" if isinstance(priv, (int, float)) else ""
        lines.append(f"  i [Kernel Compression] {k.get('name', '?')} (PID {k.get('pid', '?')}) "
                     f"{float(k.get('working_set_mb', 0.0)):.0f} MB working set{priv_txt} - Windows kernel "
                     f"memory compression (informational, not a runaway process)")
    for s in analysis["suggestions"]:
        lines.append(f"  -> {s}")
    if not analysis["alerts"]:
        lines.append("  no issues.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8a2. v0.7 MemCheck: RAM pressure + duplicate worker / orphan engine (READ-ONLY)
# ---------------------------------------------------------------------------

DEFAULT_MEMCHECK_TOP = 12
COMMAND_LINE_SUMMARY_MAX = 120
WORKER_SCRIPT_NAMES = ("auto_frontier.py", "run_stockfish_todo.py")
MEMCHECK_NOTE = ("Report only - win-sweep never kills processes. "
                 "Choose a PID yourself: Stop-Process -Id <PID>")


def summarize_command_line(command_line: str, *,
                           max_len: int = COMMAND_LINE_SUMMARY_MAX) -> str:
    """One-line, bounded command line for the MemCheck top-process table."""
    text = " ".join(str(command_line or "").split())
    if len(text) > max_len:
        text = text[:max_len] + "..."
    return text


def worker_script_name(command_line: str) -> str:
    """Return the known worker script basename found in a command line, else ''.

    Matches path/quote boundaries (C:\\x\\auto_frontier.py, "auto_frontier.py")
    and rejects longer names such as my_auto_frontier.py or auto_frontier.py.bak.
    """
    text = str(command_line or "").lower()
    if not text:
        return ""
    for name in WORKER_SCRIPT_NAMES:
        needle = name.lower()
        start = 0
        while True:
            idx = text.find(needle, start)
            if idx < 0:
                break
            end = idx + len(needle)
            before = text[idx - 1] if idx > 0 else ""
            after = text[end] if end < len(text) else ""
            before_ok = (not before) or (not (before.isalnum() or before in "_-"))
            after_ok = (not after) or (not (after.isalnum() or after in "_-."))
            if before_ok and after_ok:
                return name
            start = idx + 1
    return ""


def _proc_int(p: dict, key: str, default: int = 0) -> int:
    try:
        return int(p.get(key, default) or default)
    except (TypeError, ValueError):
        return default


def _proc_float(p: dict, key: str) -> float:
    try:
        return float(p.get(key, 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def detect_duplicate_workers(processes: list[dict]) -> list[dict]:
    """Same worker script running under two or more PIDs ([DUPLICATE_WORKER]).
    REPORT ONLY - win-sweep never kills a process."""
    groups: dict[str, list[dict]] = {}
    seen_pids: set[int] = set()
    for p in processes:
        pid = _proc_int(p, "pid")
        if pid <= 0 or pid in seen_pids:
            continue
        cmd = p.get("command_line") or p.get("cmdline") or ""
        script = worker_script_name(str(cmd))
        if not script:
            continue
        seen_pids.add(pid)
        groups.setdefault(script, []).append(p)
    out: list[dict] = []
    for script in WORKER_SCRIPT_NAMES:
        members = groups.get(script, [])
        if len(members) < 2:
            continue
        pids = sorted(_proc_int(m, "pid") for m in members)
        ws = round(sum(_proc_float(m, "working_set_mb") for m in members), 1)
        out.append({
            "script": script, "count": len(pids), "pids": pids, "working_set_mb": ws,
            "report_only": True,
            "alert": (f"[DUPLICATE_WORKER] {script} x{len(pids)} PIDs "
                      f"{', '.join(str(x) for x in pids)} - stop one yourself: "
                      f"Stop-Process -Id {pids[0]}"),
        })
    return out


ORPHAN_ENGINE_PREFIX = "stockfish"


def detect_orphan_engines(processes: list[dict]) -> list[dict]:
    """Parentless stockfish* engine processes ([ORPHAN_ENGINE]).
    REPORT ONLY - win-sweep never kills a process."""
    pids = {_proc_int(p, "pid") for p in processes if _proc_int(p, "pid") > 0}
    out: list[dict] = []
    for p in processes:
        pid = _proc_int(p, "pid")
        ppid = _proc_int(p, "ppid")
        name = str(p.get("name", "") or "")
        if pid <= 0 or ppid <= 0 or ppid == pid or ppid in pids:
            continue
        if not name.lower().startswith(ORPHAN_ENGINE_PREFIX):
            continue
        ws = round(_proc_float(p, "working_set_mb"), 1)
        priv = round(_proc_float(p, "private_mb"), 1)
        out.append({
            "name": name, "pid": pid, "ppid": ppid, "working_set_mb": ws,
            "private_mb": priv, "start": str(p.get("start", "") or ""),
            "report_only": True,
            "alert": (f"[ORPHAN_ENGINE] {name} PID {pid} (parent {ppid} gone) {ws:.0f} MB"
                      f" - stop it yourself: Stop-Process -Id {pid}"),
        })
    out.sort(key=lambda r: (-r["working_set_mb"], r["pid"]))
    return out


def analyze_memcheck(snapshot: dict, *, top_n: int = DEFAULT_MEMCHECK_TOP,
                     warn_used_percent: float = 70.0, crit_used_percent: float = 85.0,
                     warn_free_gib: float = 8.0, crit_free_gib: float = 4.0) -> dict:
    """v0.7 read-only RAM pressure report: physical RAM (GB / %), Commit/Pagefile %,
    top-N processes with a command-line summary, duplicate workers and orphan engines."""
    total_mb = _proc_float(snapshot, "total_mb")
    free_mb = _proc_float(snapshot, "free_mb")
    used_mb = snapshot.get("used_mb")
    used_mb = (total_mb - free_mb) if used_mb is None else float(used_mb or 0.0)
    used_pct = snapshot.get("used_percent")
    if used_pct is None:
        used_pct = (used_mb / total_mb * 100.0) if total_mb > 0 else 0.0
    used_pct = round(float(used_pct), 1)
    commit_mb = snapshot.get("commit_mb")
    commit_limit_mb = snapshot.get("commit_limit_mb")
    commit_pct = None
    if commit_mb is not None and commit_limit_mb:
        commit_pct = round(float(commit_mb) / float(commit_limit_mb) * 100.0, 1)
    free_gib = free_mb / 1024.0
    if used_pct >= crit_used_percent or free_gib < crit_free_gib:
        pressure = "CRITICAL"
    elif used_pct >= warn_used_percent or free_gib < warn_free_gib:
        pressure = "WARN"
    else:
        pressure = "OK"

    raw: list[dict] = []
    for p in snapshot.get("processes") or []:
        cmd = str(p.get("command_line") or p.get("cmdline") or "")
        raw.append({
            "name": str(p.get("name", "") or ""), "pid": _proc_int(p, "pid"),
            "ppid": _proc_int(p, "ppid"),
            "working_set_mb": round(_proc_float(p, "working_set_mb"), 1),
            "private_mb": round(_proc_float(p, "private_mb"), 1),
            "command_line": cmd, "start": str(p.get("start", "") or ""),
        })
    dup = detect_duplicate_workers(raw)
    orphan = detect_orphan_engines(raw)
    ordered = sorted(raw, key=lambda r: (-r["working_set_mb"], r["pid"]))
    top = [{"name": r["name"], "pid": r["pid"], "working_set_mb": r["working_set_mb"],
            "private_mb": r["private_mb"],
            "command_line_summary": summarize_command_line(r["command_line"])}
           for r in ordered[:max(0, int(top_n))]]
    return {
        "mode": "MemCheck", "read_only": True, "report_only": True,
        "timestamp": str(snapshot.get("timestamp", "") or ""), "status": pressure,
        "ram": {"total_gb": round(total_mb / 1024.0, 2), "used_gb": round(used_mb / 1024.0, 2),
                "free_gb": round(free_mb / 1024.0, 2), "used_percent": used_pct,
                "total_mb": round(total_mb, 1), "used_mb": round(used_mb, 1),
                "free_mb": round(free_mb, 1)},
        "commit": {"used_mb": commit_mb, "limit_mb": commit_limit_mb, "percent": commit_pct},
        "top_processes": top,
        "duplicate_workers": dup, "orphan_engines": orphan,
        "alerts": [d["alert"] for d in dup] + [o["alert"] for o in orphan],
        "note": MEMCHECK_NOTE,
    }


def render_memcheck_report(result: dict) -> str:
    ram = result["ram"]
    cm = result["commit"]
    lines = [f"=== win-sweep MemCheck [{result['status']}] {result.get('timestamp') or '-'} ===",
             f"RAM: used {ram['used_gb']:.2f} GB / {ram['total_gb']:.2f} GB "
             f"({ram['used_percent']:.1f}%) · free {ram['free_gb']:.2f} GB"]
    if cm.get("used_mb") is not None and cm.get("limit_mb") is not None:
        pct = cm.get("percent")
        pct_txt = f" ({float(pct):.1f}%)" if pct is not None else ""
        lines.append(f"Commit/Pagefile: {float(cm['used_mb']):.0f} / "
                     f"{float(cm['limit_mb']):.0f} MB{pct_txt}")
    lines.append("Top 12 memory processes (WS MB / private MB / command line):")
    for p in result["top_processes"]:
        lines.append(f"  {p['name'][:22]:22} PID {p['pid']:<6} WS {p['working_set_mb']:8.0f} MB · "
                     f"private {p['private_mb']:8.0f} MB · {p['command_line_summary'] or '-'}")
    for a in result["alerts"]:
        lines.append("  " + a)
    lines.append("  " + result["note"])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8b. v0.2 monitors (StorageMonitor v2.1 · MemoryMonitor v1.2 · ArchiveVerify · TempDryRun)
# ---------------------------------------------------------------------------
# All of these are READ-ONLY diagnostics. None of them deletes, moves, kills or
# registers anything. The PowerShell script mirrors the same rules.

GIB = 1024.0 * 1024.0 * 1024.0

DEFAULT_TEMP_LIMIT_GIB = 2.0
DEFAULT_GROWTH_LIMIT_GIB = 0.5
DEFAULT_STORAGE_RETENTION_DAYS = 30
DEFAULT_MEMORY_RETENTION_DAYS = 14
DEFAULT_LOW_DISK_FREE_GIB = 100.0
DEFAULT_HIGH_MEMORY_PERCENT = 80.0
DEFAULT_HANDLE_GROWTH_PER_HOUR = 1000.0
DEFAULT_THREAD_GROWTH_PER_HOUR = 100.0

# v0.3 AgentSessions (.claude / .codex) + harvested telemetry thresholds
DEFAULT_AGENT_KEEP_DAYS = 7
DEFAULT_BRAVE_SW_CACHE_WARN_GIB = 5.0
DEFAULT_VS_TEMP_WARN_GIB = 0.5

CLAUDE_CACHE_DIR_NAMES = {"cache", ".cache", "caches", "__pycache__", ".tmp", "tmp"}
CLAUDE_MEMORY_DIR_NAMES = {"memory", "memories"}

CODEX_SAFE_TARGETS = (".tmp", "archived_sessions", "cache", "sessions", "log", "tmp")
CODEX_REPORT_ONLY = ".chatgpt-projects"
CODEX_HARD_PROTECTED = (
    "packages", "plugins", ".sandbox-bin", ".sandbox", ".sandbox-secrets",
    "sqlite", "skills", "memories", "memories_v2", "attachments",
    "dictation-history", "auth.json", "config.toml", "AGENTS.md",
    "instructions.md", "rules",
)
_CODEX_HARD_LOWER = {n.lower() for n in CODEX_HARD_PROTECTED}

# StorageMonitor v2.1 targets (StorageMonitor v2.0/v2.1 policy + 노트북 클리너.md categories).
# `template` placeholders: {local}=LOCALAPPDATA, {user}=USERPROFILE, {win}=SystemRoot,
# {pf86}=ProgramFiles(x86), {programdata}=ProgramData.
STORAGE_TARGET_SPECS: tuple[dict, ...] = (
    {"key": "temp", "name": "User Temp", "template": "{local}\\Temp", "limit_gib": 2.0,
     "note": "user temp root (2 GiB threshold)"},
    {"key": "windows_temp", "name": "Windows Temp", "template": "{win}\\Temp", "limit_gib": 2.0,
     "note": "Windows temp root"},
    {"key": "crash_dumps", "name": "CrashDumps", "template": "{local}\\CrashDumps", "limit_gib": 0.5,
     "note": "system crash dumps"},
    {"key": "wer", "name": "WER Reports", "template": "{local}\\Microsoft\\Windows\\WER", "limit_gib": 0.5,
     "note": "Windows Error Reporting queue"},
    {"key": "visual_studio_installer", "name": "Visual Studio Installer", "template": "{pf86}\\Microsoft Visual Studio\\Installer", "limit_gib": 3.0,
     "note": "installer + download cache"},
    {"key": "notion_updater", "name": "notion-updater", "template": "{local}\\notion-updater", "limit_gib": 2.0,
     "note": "pending .msix installers pile up here"},
    {"key": "spotify_data", "name": "Spotify Data", "template": "{local}\\Spotify\\Data", "limit_gib": 2.0,
     "note": "Spotify cache/storage"},
    {"key": "google_drivefs", "name": "Google DriveFS", "template": "{local}\\Google\\DriveFS", "limit_gib": 20.0,
     "note": "NEVER delete - cache may hold files not yet uploaded"},
    {"key": "ollama", "name": "Ollama", "template": "{user}\\.ollama", "limit_gib": 20.0,
     "note": "model store (models blobs)"},
    {"key": "wsl", "name": "WSL vhdx", "template": "{local}\\wsl", "limit_gib": 30.0,
     "note": "ext4.vhdx virtual disks"},
    {"key": "uv_cache", "name": "uv Cache", "template": "{local}\\uv\\cache", "limit_gib": 2.0,
     "note": "uv package cache"},
    {"key": "pip_cache", "name": "pip Cache", "template": "{local}\\pip\\Cache", "limit_gib": 2.0,
     "note": "pip wheel cache"},
    {"key": "cargo_registry", "name": "Cargo Registry", "template": "{user}\\.cargo\\registry", "limit_gib": 5.0,
     "note": "crates.io registry cache"},
    {"key": "npm_cache", "name": "npm Cache", "template": "{local}\\npm-cache", "limit_gib": 2.0,
     "note": "npm cache"},
    {"key": "actions_runner", "name": "actions-runner", "template": "{user}\\actions-runner", "limit_gib": 5.0,
     "note": "self-hosted runner work dirs"},
    {"key": "lucas_chess_r", "name": "LucasChessR", "template": "{local}\\Programs\\LucasChessR", "limit_gib": 1.0,
     "note": "chess GUI (book db + engines)"},
    {"key": "brave_cache", "name": "Brave Cache", "template": "{local}\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Cache", "limit_gib": 5.0,
     "note": "Brave HTTP cache"},
    {"key": "brave_sw_cache", "name": "Brave Service Worker Cache",
     "template": "{local}\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Service Worker\\CacheStorage", "limit_gib": 5.0,
     "note": "Brave service worker CacheStorage (>5 GiB warning)"},
    {"key": "codex_runtimes", "name": "Codex Runtimes", "template": "{user}\\.cache\\codex-runtimes", "limit_gib": 3.0,
     "note": "Codex runtime cache"},
    {"key": "puccinialin", "name": "puccinialin", "template": "{local}\\puccinialin", "limit_gib": 2.0,
     "note": "Rust build cache"},
    {"key": "codex_projects", "name": "Codex Projects", "template": "{user}\\.codex\\.chatgpt-projects", "limit_gib": 15.0,
     "note": "Codex project workspaces (research data - review only)"},
)


def storage_targets(env: Optional[dict] = None, *, temp_limit_gib: float = DEFAULT_TEMP_LIMIT_GIB) -> list[dict]:
    """Resolve the StorageMonitor target list. `env` maps placeholder names to paths."""
    e = {
        "local": os.environ.get("LOCALAPPDATA", ""),
        "user": os.environ.get("USERPROFILE", os.path.expanduser("~")),
        "win": os.environ.get("SystemRoot", ""),
        "pf86": os.environ.get("ProgramFiles(x86)", ""),
        "programdata": os.environ.get("ProgramData", ""),
    }
    if env:
        e.update(env)
    out: list[dict] = []
    for spec in STORAGE_TARGET_SPECS:
        try:
            path = spec["template"].format(**e)
        except KeyError:
            continue
        if not path or path.startswith("\\"):
            continue
        limit = float(spec["limit_gib"])
        if spec["key"] in ("temp", "windows_temp"):
            limit = float(temp_limit_gib)
        item = dict(spec)
        item["path"] = path
        item["limit_gib"] = limit
        out.append(item)
    return out


def _path_is_reparse(path: str) -> bool:
    try:
        if os.path.islink(path):
            return True
        isjunc = getattr(os.path, "isjunction", None)
        if isjunc is not None and isjunc(path):
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        reparse = getattr(__import__("stat"), "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if attrs & reparse:
            return True
    except OSError:
        return False
    return False


def measure_tree_safe(path: str) -> dict:
    """Reparse-point-safe folder measurement (same rules as StorageMonitor v2.1).

    Any symlink / junction / reparse point in an ancestor -> REPARSE_BLOCKED.
    Links inside the tree are skipped and counted in skipped_links.
    """
    path = os.path.abspath(path)
    result = {
        "path": path, "bytes": 0, "gib": 0.0, "files": 0, "dirs": 0,
        "errors": 0, "skipped_links": 0, "state": "OK",
    }
    # ancestor reparse check (walk up to the filesystem root)
    cur = path
    while True:
        if os.path.exists(cur) and _path_is_reparse(cur):
            result["state"] = "REPARSE_BLOCKED"
            result["skipped_links"] = 1
            return result
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    if not os.path.lexists(path):
        result["state"] = "ABSENT"
        return result
    if not os.path.isdir(path):
        result["state"] = "INACCESSIBLE"
        result["errors"] = 1
        return result

    stack = [path]
    errors = 0
    skipped = 0
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            errors += 1
            continue
        result["dirs"] += 1
        for entry in entries:
            try:
                if _is_reparse_or_link(entry):
                    skipped += 1
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                else:
                    st = entry.stat(follow_symlinks=False)
                    result["bytes"] += st.st_size
                    result["files"] += 1
            except OSError:
                errors += 1
    result["errors"] = errors
    result["skipped_links"] = skipped
    if errors > 0:
        result["state"] = "PARTIAL"
    result["gib"] = round(result["bytes"] / GIB, 4)
    return result


def analyze_storage_monitor(
    targets: list[dict],
    previous: Optional[dict[str, int]] = None,
    *,
    growth_limit_gib: float = DEFAULT_GROWTH_LIMIT_GIB,
    free_disk_gib: Optional[float] = None,
    low_disk_free_gib: float = DEFAULT_LOW_DISK_FREE_GIB,
    now: Optional[float] = None,
) -> dict:
    """One StorageMonitor v2.1 pass: measure every target, compare with the previous OK
    sample, and emit SIZE_LIMIT / RAPID_GROWTH / LOW_DISK / REPARSE_BLOCKED / SCAN_PARTIAL alerts."""
    ts = _dt.datetime.fromtimestamp(time.time() if now is None else now,
                                    _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prev = previous or {}
    rows: list[dict] = []
    alerts: list[dict] = []
    seen: set[str] = set()
    for tgt in targets:
        path = os.path.abspath(tgt["path"])
        if os.path.normcase(path) in seen:
            continue
        seen.add(os.path.normcase(path))
        m = measure_tree_safe(path)
        growth_raw: Optional[float] = None
        growth: Optional[float] = None
        if m["state"] == "OK" and os.path.normcase(path) in prev:
            growth_raw = (m["bytes"] - int(prev[os.path.normcase(path)])) / GIB
            growth = round(growth_raw, 4)
        limit = float(tgt.get("limit_gib", 0.0) or 0.0)
        row = {
            "key": tgt.get("key", ""), "name": tgt.get("name", os.path.basename(path)),
            "path": path, "bytes": m["bytes"], "gib": m["gib"], "files": m["files"],
            "dirs": m["dirs"], "errors": m["errors"], "skipped_links": m["skipped_links"],
            "state": m["state"], "growth_gib": growth, "limit_gib": limit,
            "note": tgt.get("note", ""),
        }
        rows.append(row)
        if m["state"] == "REPARSE_BLOCKED":
            alerts.append({"severity": "WARNING", "name": row["name"], "type": "REPARSE_BLOCKED",
                           "message": f"reparse point blocked: {path}"})
        if m["state"] == "PARTIAL":
            alerts.append({"severity": "INFO", "name": row["name"], "type": "SCAN_PARTIAL",
                           "message": f"access errors: {m['errors']}"})
        if limit > 0 and m["bytes"] >= limit * GIB:
            alerts.append({"severity": "WARNING", "name": row["name"], "type": "SIZE_LIMIT",
                           "message": f"{m['gib']:.3f} GiB >= {limit:g} GiB"})
        if growth_raw is not None and growth_raw >= growth_limit_gib:
            alerts.append({"severity": "WARNING", "name": row["name"], "type": "RAPID_GROWTH",
                           "message": f"increased by {growth_raw:+.4f} GiB since the previous sample"})
    if free_disk_gib is not None and free_disk_gib < low_disk_free_gib:
        alerts.append({"severity": "WARNING", "name": "C:", "type": "LOW_DISK",
                       "message": f"free disk {free_disk_gib:.1f} GiB < {low_disk_free_gib:g} GiB"})
    return {
        "timestamp": ts,
        "rows": rows,
        "alerts": alerts,
        "total_gib": round(sum(r["gib"] for r in rows), 3),
        "free_disk_gib": free_disk_gib,
        "status": "WARN" if alerts else "OK",
        "read_only": True,
    }


def analyze_storage_highlights(*, temp_root: Optional[str] = None,
                               local_root: Optional[str] = None,
                               brave_user_data: Optional[str] = None,
                               brave_warn_gib: float = DEFAULT_BRAVE_SW_CACHE_WARN_GIB,
                               vs_temp_warn_gib: float = DEFAULT_VS_TEMP_WARN_GIB) -> dict:
    """v0.3 harvested monitors: Brave Service Worker Cache (>5 GiB warn) and
    VS Temp repeated installer folders (REPEATED_EXTRACTION). Stat/name only; no file contents."""
    if local_root is None:
        local_root = os.environ.get("LOCALAPPDATA", "")
    if brave_user_data is None:
        brave_user_data = (os.path.join(local_root, "BraveSoftware", "Brave-Browser", "User Data", "Default")
                           if local_root else "")
    brave_dir = os.path.join(brave_user_data, "Service Worker", "CacheStorage") if brave_user_data else ""
    if brave_dir:
        bm = _measure_agent_tree(brave_dir)
    else:
        bm = {"exists": False, "bytes": 0, "files": 0, "state": "ABSENT", "newest_mtime": 0.0}
    b_bytes = int(bm["bytes"])
    b_gib = round(b_bytes / GIB, 4)
    b_warn = bool(bm["exists"] and b_bytes > float(brave_warn_gib) * GIB)
    brave = {
        "key": "brave_sw_cache", "name": "Brave Service Worker Cache", "path": brave_dir,
        "exists": bool(bm["exists"]), "bytes": b_bytes, "gib": b_gib,
        "files": int(bm.get("files", 0)), "limit_gib": float(brave_warn_gib),
        "state": bm["state"], "warn": b_warn, "alert": "SIZE_LIMIT" if b_warn else "",
    }
    if temp_root is None:
        temp_root = os.environ.get("TEMP") or tempfile.gettempdir()
    vs_folders: list[dict] = []
    if temp_root and os.path.isdir(temp_root):
        try:
            with os.scandir(temp_root) as it:
                entries = sorted(list(it), key=lambda x: x.name.lower())
        except OSError:
            entries = []
        for e in entries:
            try:
                if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                    continue
                setup = os.path.join(e.path, "setup.exe")
                is_vs = e.name.lower() == "vs" or (os.path.isfile(setup) and not os.path.islink(setup))
                if not is_vs:
                    continue
                vm = _measure_agent_tree(e.path)
                vs_folders.append({"name": e.name, "path": e.path, "bytes": int(vm["bytes"]),
                                   "files": int(vm["files"]),
                                   "newest_mtime": _iso_from_ts(vm["newest_mtime"])})
            except OSError:
                continue
    vs_folders.sort(key=lambda v: (-v["bytes"], v["name"].lower()))
    vs_bytes = sum(v["bytes"] for v in vs_folders)
    vs_gib = round(vs_bytes / GIB, 4)
    vs_repeated = len(vs_folders) >= 2
    vs_warn = bool(vs_repeated or vs_bytes >= float(vs_temp_warn_gib) * GIB)
    vs_temp = {
        "temp_root": temp_root, "exists": bool(temp_root and os.path.isdir(temp_root)),
        "folder_count": len(vs_folders), "bytes": vs_bytes, "gib": vs_gib,
        "repeated": vs_repeated, "warn": vs_warn,
        "alert": "REPEATED_EXTRACTION" if vs_warn else "", "folders": vs_folders,
    }
    return {"brave_sw_cache": brave, "vs_temp": vs_temp}


def render_storage_highlights(h: dict) -> list[str]:
    """Text lines shared by Status/Scan output."""
    b = h["brave_sw_cache"]
    if b["exists"]:
        btxt = f"Brave Service Worker Cache: {b['gib']:.3f} GiB / {b['limit_gib']:g} GiB limit"
        if b["warn"]:
            btxt += " [SIZE_LIMIT WARNING: > limit]"
        else:
            btxt += " [OK]"
    else:
        btxt = "Brave Service Worker Cache: not found (0 B)"
    v = h["vs_temp"]
    if v["folder_count"] > 0:
        vtxt = (f"VS Temp: {v['folder_count']} installer folders, {v['gib']:.3f} GiB"
                + (" [REPEATED_EXTRACTION WARNING]" if v["warn"] else " [OK]"))
    else:
        vtxt = "VS Temp: no repeated installer folders (0 folders)"
    return [btxt, vtxt]


def render_storage_monitor_report(result: dict) -> str:
    lines: list[str] = []
    lines.append(f"=== win-sweep StorageMonitor [{result['status']}] {result['timestamp']} ===  (read-only)")
    free = result.get("free_disk_gib")
    free_txt = f" · free disk {free:.1f} GiB" if free is not None else ""
    lines.append(f"Targets: {len(result['rows'])} · total {result['total_gib']:.3f} GiB{free_txt}")
    lines.append(f"  {'Name':22} {'GiB':>9} {'Limit':>6} {'Growth':>8} {'Files':>8}  State")
    for r in result["rows"]:
        g = "   n/a" if r["growth_gib"] is None else f"{r['growth_gib']:+.3f}"
        lines.append(f"  {r['name']:22} {r['gib']:9.3f} {r['limit_gib']:6.1f} {g:>8} {r['files']:8d}  {r['state']}")
    for a in result["alerts"]:
        lines.append(f"  ! [{a['severity']}] {a['type']}: {a['name']} - {a['message']}")
    if not result["alerts"]:
        lines.append("  no issues.")
    lines.append("Note: StorageMonitor is read-only. It never deletes or moves files (AutoDeleteManagedFiles=false).")
    return "\n".join(lines)


def read_jsonl(path: str) -> list[dict]:
    out: list[dict] = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                out.append(obj)
    return out


def _parse_iso(ts: str) -> Optional[float]:
    if not ts:
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        d = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d.timestamp()


def prune_jsonl_records(records: list[dict], *, retention_days: int = DEFAULT_STORAGE_RETENTION_DAYS,
                        now: Optional[float] = None, time_key: str = "timestamp") -> list[dict]:
    """Drop records older than retention_days (records without a parseable time are kept)."""
    now_ts = time.time() if now is None else float(now)
    cutoff = now_ts - retention_days * 86400.0
    kept: list[dict] = []
    for rec in records:
        ts = _parse_iso(str(rec.get(time_key, "")))
        if ts is None or ts >= cutoff:
            kept.append(rec)
    return kept


def record_storage_sample(history_path: str, result: dict, *,
                          retention_days: int = DEFAULT_STORAGE_RETENTION_DAYS,
                          now: Optional[float] = None) -> int:
    """Append one StorageMonitor sample (rows+alerts) to a JSONL history, pruning old records.
    Returns the number of history records kept after the append."""
    records = read_jsonl(history_path)
    records.append({
        "timestamp": result["timestamp"],
        "rows": [{"path": r["path"], "bytes": r["bytes"], "state": r["state"], "gib": r["gib"]} for r in result["rows"]],
        "alerts": result["alerts"],
    })
    records = prune_jsonl_records(records, retention_days=retention_days, now=now)
    parent = os.path.dirname(history_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = history_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.replace(tmp, history_path)
    return len(records)


def previous_storage_bytes(records: list[dict], time_key: str = "timestamp") -> dict[str, int]:
    """path (normcase) -> bytes from the most recent record where that path was State OK."""
    prev: dict[str, int] = {}
    for rec in records:
        for row in rec.get("rows", []):
            if row.get("state") == "OK":
                try:
                    prev[os.path.normcase(str(row.get("path", "")))] = int(row.get("bytes", 0))
                except (TypeError, ValueError):
                    continue
    return prev


# --- MemoryMonitor v1.2 ------------------------------------------------

def analyze_memory_trend(
    samples: list[dict],
    *,
    boot_id: Optional[str] = None,
    handle_growth_per_hour: float = DEFAULT_HANDLE_GROWTH_PER_HOUR,
    thread_growth_per_hour: float = DEFAULT_THREAD_GROWTH_PER_HOUR,
    high_memory_percent: float = DEFAULT_HIGH_MEMORY_PERCENT,
    min_samples: int = 2,
    top_n: int = 20,
) -> dict:
    """Leak trend over one boot session: per-group and per-process identity growth
    (FirstGiB -> LastGiB -> DeltaGiB), handle/thread growth alerts and a >=80% RAM cause report.
    PID reuse is prevented by keying on the sample's `identity` (pid + start time)."""
    ordered = sorted(samples, key=lambda s: _parse_iso(str(s.get("time", ""))) or 0.0)
    if ordered:
        boot = boot_id or ordered[-1].get("boot_id") or ""
        ordered = [s for s in ordered if (s.get("boot_id") or "") == boot]
    else:
        boot = boot_id or ""

    group_acc: dict[str, list[tuple[dict, dict]]] = {}
    proc_acc: dict[str, list[tuple[dict, dict]]] = {}
    for s in ordered:
        for g in s.get("groups") or []:
            group_acc.setdefault(str(g.get("name", "")).lower(), []).append((s, g))
        for p in s.get("processes") or []:
            ident = str(p.get("identity") or f"{p.get('pid', '')}|{p.get('start', '')}")
            proc_acc.setdefault(ident, []).append((s, p))

    def _row(seq: list[dict]) -> dict:
        first, last = seq[0], seq[-1]
        fg = float(first.get("private_gib", 0.0) or 0.0)
        lg = float(last.get("private_gib", 0.0) or 0.0)
        vals = [float(x.get("private_gib", 0.0) or 0.0) for x in seq]
        return {
            "samples": len(seq),
            "first_gib": round(fg, 4), "last_gib": round(lg, 4),
            "delta_gib": round(lg - fg, 4),
            "min_gib": round(min(vals), 4), "max_gib": round(max(vals), 4),
            "first_count": int(first.get("count", 1) or 1),
            "last_count": int(last.get("count", 1) or 1),
        }

    groups: list[dict] = []
    for name, pairs in group_acc.items():
        if len(pairs) < min_samples:
            continue
        row = _row([g for _, g in pairs])
        row["name"] = name
        groups.append(row)
    groups.sort(key=lambda r: (-r["delta_gib"], -r["last_gib"], r["name"]))

    processes: list[dict] = []
    for ident, pairs in proc_acc.items():
        if len(pairs) < min_samples:
            continue
        row = _row([p for _, p in pairs])
        row["identity"] = ident
        row["name"] = str(pairs[-1][1].get("name", ""))
        row["pid"] = pairs[-1][1].get("pid")
        row["start"] = pairs[-1][1].get("start", "")
        processes.append(row)
    processes.sort(key=lambda r: (-r["delta_gib"], r["identity"]))
    processes = processes[:top_n]

    alerts: list[dict] = []
    # handle / thread growth per group (needs at least two samples with a positive interval)
    for name, pairs in group_acc.items():
        if len(pairs) < min_samples:
            continue
        seq = [g for _, g in pairs]
        hours = _pairs_duration_hours(pairs)
        if hours <= 0:
            continue
        dh = int(seq[-1].get("handles", 0) or 0) - int(seq[0].get("handles", 0) or 0)
        dt_ = int(seq[-1].get("threads", 0) or 0) - int(seq[0].get("threads", 0) or 0)
        if dh / hours >= handle_growth_per_hour:
            alerts.append({"type": "HANDLE_GROWTH", "name": name,
                           "message": f"+{dh} handles over {hours:.2f}h ({dh / hours:.0f}/h >= {handle_growth_per_hour:g}/h)"})
        if dt_ / hours >= thread_growth_per_hour:
            alerts.append({"type": "THREAD_GROWTH", "name": name,
                           "message": f"+{dt_} threads over {hours:.2f}h ({dt_ / hours:.0f}/h >= {thread_growth_per_hour:g}/h)"})

    # high-memory cause report (Mem Reduct 80%+ question)
    hi_samples = [s for s in ordered if float(s.get("used_percent", 0.0) or 0.0) >= high_memory_percent]
    peak = max(ordered, key=lambda s: float(s.get("used_percent", 0.0) or 0.0)) if ordered else None
    peak_groups: list[dict] = []
    if peak is not None:
        gs = sorted(peak.get("groups") or [], key=lambda g: -float(g.get("private_gib", 0.0) or 0.0))
        peak_groups = [{"name": g.get("name"), "private_gib": float(g.get("private_gib", 0.0) or 0.0),
                        "count": int(g.get("count", 1) or 1)} for g in gs[:5]]
    high_memory = {
        "threshold_percent": high_memory_percent,
        "count": len(hi_samples),
        "percent_of_samples": round(100.0 * len(hi_samples) / len(ordered), 2) if ordered else 0.0,
        "peak_time": peak.get("time") if peak else None,
        "peak_used_percent": float(peak.get("used_percent", 0.0) or 0.0) if peak else 0.0,
        "peak_top_groups": peak_groups,
    }

    notes: list[str] = []
    if hi_samples:
        notes.append("Mem Reduct trims working sets; commit and private bytes stay. The peak samples above show "
                     "which process group actually holds the memory - fix the cause, not the counter.")
    if len(ordered) < 2:
        notes.append("Only one sample in this boot session - trend needs at least two samples (5-minute cadence recommended).")

    last = ordered[-1] if ordered else {}
    return {
        "boot_id": boot,
        "sample_count": len(ordered),
        "discarded_other_boot_samples": len(samples) - len(ordered),
        "first_time": ordered[0].get("time") if ordered else None,
        "last_time": ordered[-1].get("time") if ordered else None,
        "last_used_percent": float(last.get("used_percent", 0.0) or 0.0),
        "last_commit_percent": float(last.get("commit_percent", 0.0) or 0.0),
        "groups": groups,
        "processes": processes,
        "alerts": alerts,
        "high_memory": high_memory,
        "notes": notes,
        "read_only": True,
    }


def _pairs_duration_hours(pairs: list[tuple[dict, dict]]) -> float:
    """Hours between the first and last sample that contained this group."""
    if len(pairs) < 2:
        return 0.0
    t_first = _parse_iso(str(pairs[0][0].get("time", "")))
    t_last = _parse_iso(str(pairs[-1][0].get("time", "")))
    if t_first is None or t_last is None:
        return 0.0
    return max(0.0, (t_last - t_first) / 3600.0)


def render_memory_trend_report(analysis: dict) -> str:
    lines: list[str] = []
    boot = str(analysis.get("boot_id") or "-")[:19]
    lines.append(f"=== win-sweep MemoryTrend [boot {boot}] samples {analysis['sample_count']} · "
                 f"{analysis.get('first_time') or '-'} -> {analysis.get('last_time') or '-'} ===")
    hm = analysis["high_memory"]
    lines.append(f"RAM: last {analysis['last_used_percent']:.1f}% · commit {analysis['last_commit_percent']:.1f}% · "
                 f"samples >= {hm['threshold_percent']:.0f}%: {hm['count']} ({hm['percent_of_samples']:.1f}%)")
    lines.append("")
    lines.append("===== GROUP MEMORY TREND (current boot session) =====")
    lines.append(f"{'Name':18} {'Samples':>7} {'FirstGiB':>9} {'LastGiB':>9} {'DeltaGiB':>9} {'MinGiB':>8} {'MaxGiB':>8} {'FirstCount':>10} {'LastCount':>9}")
    for g in analysis["groups"]:
        lines.append(f"{g['name']:18} {g['samples']:7d} {g['first_gib']:9.4f} {g['last_gib']:9.4f} {g['delta_gib']:+9.4f} "
                     f"{g['min_gib']:8.4f} {g['max_gib']:8.4f} {g['first_count']:10d} {g['last_count']:9d}")
    if not analysis["groups"]:
        lines.append("  (no group has two samples in this boot session yet)")
    if analysis["processes"]:
        lines.append("")
        lines.append("===== PROCESS IDENTITY TREND (pid + start time) =====")
        for p in analysis["processes"][:10]:
            lines.append(f"  {p['name']:16} pid {str(p['pid']):>6} samples {p['samples']:3d}  "
                         f"{p['first_gib']:.3f} -> {p['last_gib']:.3f} GiB ({p['delta_gib']:+.3f})")
    if analysis["alerts"]:
        lines.append("")
        for a in analysis["alerts"]:
            lines.append(f"  ! {a['type']}: {a['name']} - {a['message']}")
    if hm["peak_top_groups"]:
        lines.append("")
        lines.append(f"===== HIGH-MEMORY CAUSE (peak {hm['peak_used_percent']:.1f}% at {hm['peak_time']}) =====")
        for g in hm["peak_top_groups"]:
            lines.append(f"  {g['name']:18} private {g['private_gib']:.2f} GiB  ({g['count']} procs)")
    for n in analysis.get("notes", []):
        lines.append(f"  -> {n}")
    lines.append("Read-only: no process is terminated and no memory is forcibly cleaned.")
    return "\n".join(lines)


def append_memory_sample(samples_path: str, sample: dict, *,
                         retention_days: int = DEFAULT_MEMORY_RETENTION_DAYS,
                         now: Optional[float] = None) -> list[dict]:
    """Append one MemoryMonitor v1.2 sample to a JSONL file, pruning records older than
    retention_days (14 days). Returns the kept samples (oldest first)."""
    samples = read_jsonl(samples_path)
    samples.append(sample)
    samples = prune_jsonl_records(samples, retention_days=retention_days, now=now, time_key="time")
    parent = os.path.dirname(samples_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = samples_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for rec in samples:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.replace(tmp, samples_path)
    return samples


def find_orphan_processes(processes: list[dict]) -> dict:
    """Orphan detection: a process whose parent PID no longer exists (stockfish* flagged HIGH).
    REPORT ONLY - win-sweep never terminates a process.

    Note: Windows recycles PIDs, so a missing parent PID is a hint, not proof; confirm
    start times before acting."""
    pids = set()
    for p in processes:
        try:
            pids.add(int(p.get("pid")))
        except (TypeError, ValueError):
            continue
    orphans: list[dict] = []
    stockfish: list[dict] = []
    for p in processes:
        try:
            pid = int(p.get("pid"))
            ppid = int(p.get("ppid", 0) or 0)
        except (TypeError, ValueError):
            continue
        if ppid <= 0 or ppid == pid or ppid in pids:
            continue
        name = str(p.get("name", ""))
        row = {"pid": pid, "ppid": ppid, "name": name, "start": p.get("start", ""),
               "private_mib": round(float(p.get("private_bytes", 0) or 0) / (1024.0 * 1024.0), 1),
               "priority": "HIGH" if name.lower().startswith("stockfish") else "NORMAL"}
        orphans.append(row)
        if row["priority"] == "HIGH":
            stockfish.append(row)
    orphans.sort(key=lambda r: (0 if r["priority"] == "HIGH" else 1, -r["private_mib"], r["pid"]))
    return {
        "processes_scanned": len(processes),
        "orphans": orphans,
        "stockfish_flagged": stockfish,
        "report_only": True,
        "note": "Report only - no process is terminated. Windows reuses PIDs; confirm start times before acting.",
    }


def render_orphan_report(result: dict) -> str:
    lines = [f"=== win-sweep Orphans (report only) === scanned {result['processes_scanned']} processes · "
             f"orphans {len(result['orphans'])} · stockfish flagged {len(result['stockfish_flagged'])}"]
    for o in result["orphans"]:
        lines.append(f"  [{o['priority']}] {o['name']} pid {o['pid']} (dead parent {o['ppid']}) · "
                     f"private {o['private_mib']:.1f} MiB · started {o.get('start') or '-'}")
    if not result["orphans"]:
        lines.append("  no orphan processes found.")
    lines.append("Report only: win-sweep never kills processes (AutoTerminate=false). Close them yourself if you agree.")
    return "\n".join(lines)


# --- ArchiveVerify (Drive ZIP/SHA-256 round-trip) -----------------------

def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _parse_sha256_txt(path: str) -> tuple[dict[str, str], list[str]]:
    """`<hash>  <filename>` lines -> ({filename: HASH uppercase}, bad_lines).
    A non-empty line that is not `<64-hex> <filename>` marks the file as malformed."""
    out: dict[str, str] = {}
    bad: list[str] = []
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            parts = s.replace("*", " ").split(None, 1)
            if len(parts) == 2 and re.fullmatch(r"[0-9A-Fa-f]{64}", parts[0]):
                out[parts[1].strip()] = parts[0].upper()
            else:
                bad.append(s[:80])
    return out, bad


def _parse_manifest_csv(path: str) -> list[dict]:
    import csv
    rows: list[dict] = []
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for r in reader:
            rel = (r.get("RelativePath") or "").strip()
            if not rel:
                continue
            rows.append({
                "rel": rel.replace("\\", "/"),
                "kind": (r.get("Kind") or "File").strip(),
                "bytes": int((r.get("Bytes") or "0").strip() or 0),
                "sha256": (r.get("SHA256") or "").strip().upper(),
            })
    return rows


def verify_archive_bundle(bundle_dir: str, drive_dir: Optional[str] = None) -> dict:
    """Read-only round-trip verifier for a retired-folder archive bundle.

    Expected in bundle_dir: one `*.zip` or `*.tar.gz` archive, `SHA256.txt`
    (`<hash>  <file>`), `FileManifest-SHA256.csv` (RelativePath,Kind,Bytes,SHA256).
    Checks: archive sha256 vs SHA256.txt; every manifest file's sha256/size inside
    the archive; archive file inventory vs manifest; optional Drive copy sha256 parity.
    Never modifies or deletes anything."""
    checks: list[dict] = []

    def add(name: str, ok: Optional[bool], detail: str) -> None:
        status = "INFO" if ok is None else ("PASS" if ok else "FAIL")
        checks.append({"name": name, "status": status, "detail": detail})

    bundle = os.path.abspath(bundle_dir) if bundle_dir else ""
    if not bundle or not os.path.isdir(bundle):
        add("BUNDLE", False, f"bundle directory not found: {bundle}")
        return {"ok": False, "bundle": bundle, "checks": checks, "summary": "ARCHIVE_VERIFY: FAIL",
                "files_verified": 0, "read_only": True}

    archives = []
    if os.path.isdir(bundle):
        for name in sorted(os.listdir(bundle)):
            low = name.lower()
            full = os.path.join(bundle, name)
            if os.path.isfile(full) and (low.endswith(".zip") or low.endswith(".tar.gz")):
                archives.append(full)
    add("ARCHIVE_PRESENT", len(archives) >= 1,
        ", ".join(os.path.basename(a) for a in archives) or "no *.zip / *.tar.gz archive in bundle")

    sha_txt = os.path.join(bundle, "SHA256.txt")
    manifest_csv = os.path.join(bundle, "FileManifest-SHA256.csv")
    has_sha = os.path.isfile(sha_txt)
    has_manifest = os.path.isfile(manifest_csv)
    add("SHA256.txt", has_sha, sha_txt if has_sha else "missing SHA256.txt")
    add("FileManifest-SHA256.csv", has_manifest, manifest_csv if has_manifest else "missing manifest")
    add("ArchivedPaths.txt", None if not os.path.isfile(os.path.join(bundle, "ArchivedPaths.txt")) else True,
        "present" if os.path.isfile(os.path.join(bundle, "ArchivedPaths.txt")) else "optional file missing")

    expected: dict[str, str] = {}
    if has_sha:
        expected, bad_lines = _parse_sha256_txt(sha_txt)
        add("SHA256_TXT_FORMAT", len(bad_lines) == 0,
            "every line is '<64-hex>  <filename>'" if not bad_lines else f"malformed lines: {bad_lines[:2]}")
        listed_missing = sorted(nm for nm in expected if not os.path.isfile(os.path.join(bundle, nm)))
        add("SHA256_TXT_FILES", len(listed_missing) == 0,
            "all listed files exist" if not listed_missing else f"listed but missing: {listed_missing[:3]}")
    manifest = _parse_manifest_csv(manifest_csv) if has_manifest else []
    manifest_files = {m["rel"]: m for m in manifest if m["kind"].lower() != "directory"}
    files_verified = 0

    for arc in archives:
        base = os.path.basename(arc)
        actual = _sha256_file(arc)
        want = expected.get(base)
        add(f"ARCHIVE_SHA256[{base}]", (want is not None and want == actual) if has_sha else False,
            f"sha256 {actual}" + (f" vs SHA256.txt {want}" if want else " (not listed in SHA256.txt)"))
        # open and hash entries
        member_hashes: dict[str, tuple[int, str]] = {}
        try:
            if base.lower().endswith(".zip"):
                import zipfile
                with zipfile.ZipFile(arc, "r") as zf:
                    bad = zf.testzip()
                    add(f"ZIP_CRC[{base}]", bad is None, "all entries pass CRC" if bad is None else f"corrupt entry: {bad}")
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        rel = info.filename.replace("\\", "/")
                        h = hashlib.sha256()
                        with zf.open(info, "r") as fh:
                            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                                h.update(chunk)
                        member_hashes[rel] = (info.file_size, h.hexdigest().upper())
            else:
                import tarfile
                with tarfile.open(arc, "r:gz") as tf:
                    for info in tf.getmembers():
                        if not info.isfile():
                            continue
                        rel = info.name.replace("\\", "/").lstrip("./")
                        h = hashlib.sha256()
                        fh = tf.extractfile(info)
                        if fh is None:
                            continue
                        with fh:
                            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                                h.update(chunk)
                        member_hashes[rel] = (info.size, h.hexdigest().upper())
        except Exception as exc:  # corrupt archive or unsupported format
            add(f"ARCHIVE_OPEN[{base}]", False, f"{type(exc).__name__}: {exc}")
            continue

        if has_manifest:
            missing = sorted(rel for rel in manifest_files if rel not in member_hashes)
            mismatched = []
            size_bad = []
            for rel, m in manifest_files.items():
                if rel not in member_hashes:
                    continue
                sz, digest = member_hashes[rel]
                if m["sha256"] and digest != m["sha256"]:
                    mismatched.append(rel)
                if m["bytes"] and sz != m["bytes"]:
                    size_bad.append(rel)
            extra = sorted(rel for rel in member_hashes if rel not in manifest_files)
            add(f"MANIFEST_FILES[{base}]", len(missing) == 0, f"{len(manifest_files)} manifest files, missing {len(missing)}"
                + (f": {missing[:3]}" if missing else ""))
            add(f"SHA256_ROUNDTRIP[{base}]", len(mismatched) == 0, f"mismatched {len(mismatched)}"
                + (f": {mismatched[:3]}" if mismatched else " (every file hash matches the manifest)"))
            add(f"BYTES_ROUNDTRIP[{base}]", len(size_bad) == 0, f"size mismatches {len(size_bad)}"
                + (f": {size_bad[:3]}" if size_bad else ""))
            add(f"MANIFEST_EXTRA[{base}]", len(extra) == 0, f"extra members not in manifest: {len(extra)}"
                + (f": {extra[:3]}" if extra else ""))
            files_verified += len(manifest_files) - len(missing)

    drive_ok: Optional[bool] = None
    if drive_dir:
        drive = os.path.abspath(drive_dir)
        if not os.path.isdir(drive):
            drive_ok = False
            add("DRIVE_COPY", False, f"drive directory not found: {drive}")
        else:
            mismatches: list[str] = []
            compared = 0
            for dirpath, _dirs, fnames in os.walk(bundle):
                for fn in fnames:
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, bundle).replace("\\", "/")
                    other = os.path.join(drive, rel.replace("/", os.sep))
                    if not os.path.isfile(other):
                        mismatches.append(f"missing in drive: {rel}")
                        continue
                    if os.path.getsize(other) != os.path.getsize(full) or _sha256_file(other) != _sha256_file(full):
                        mismatches.append(f"hash mismatch: {rel}")
                        continue
                    compared += 1
            drive_ok = not mismatches
            add("DRIVE_COPY", drive_ok, f"{compared} files identical"
                + (f"; {len(mismatches)} problems: {mismatches[:3]}" if mismatches else f" in {drive}"))
    ok = all(c["status"] != "FAIL" for c in checks)
    return {"ok": ok, "bundle": bundle, "drive_dir": os.path.abspath(drive_dir) if drive_dir else None,
            "checks": checks, "summary": "ARCHIVE_VERIFY: PASS" if ok else "ARCHIVE_VERIFY: FAIL",
            "files_verified": files_verified, "drive_ok": drive_ok, "read_only": True}


def render_archive_verify_report(result: dict) -> str:
    lines = [f"=== win-sweep ArchiveVerify (read-only) === {result.get('bundle') or '-'}"]
    for c in result["checks"]:
        lines.append(f"[{c['status']}] {c['name']} · {c['detail']}")
    lines.append(f"Files verified inside archives: {result['files_verified']}")
    if result.get("drive_ok") is not None:
        lines.append(f"DRIVE_COPY: {'PASS' if result['drive_ok'] else 'FAIL'}")
    lines.append(result["summary"])
    lines.append("No files were modified or deleted (read-only).")
    return "\n".join(lines)


# --- v0.5 strict in-use probe (shared by TempDryRun and TempClean) --------
# Default ON, no opt-out: a file held open (sharing violation) or denied and a
# folder containing any such file are IN_USE_SKIPPED (PROTECTED_IN_USE) forever.
# The probe only opens with a read/write flag - it never writes, never closes
# another process's handle and never changes content, mtime or attributes.

IN_USE_PROBE_MAX_FILES = 2000
IN_USE_SKIPPED = "IN_USE_SKIPPED"
IN_USE_REASON = "PROTECTED_IN_USE"


def probe_file_in_use(path: str) -> str:
    """Exclusive open probe for one file (v0.5 IN_USE_SKIPPED guard).

    Returns '' when the file opens exclusively; otherwise a short detail
    (SHARING_VIOLATION ... / ACCESS_DENIED / PROBE_ERROR ...). Any doubt is
    answered conservatively: in use -> skip."""
    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        return ""
    except PermissionError as exc:
        werr = getattr(exc, "winerror", None)
        if werr == 32:
            return "SHARING_VIOLATION 0x80070020"
        if werr == 33:
            return "SHARING_VIOLATION 0x80070021"
        return "ACCESS_DENIED"
    except OSError as exc:
        return f"PROBE_ERROR: {exc.strerror or exc}"
    try:
        os.close(fd)
    except OSError:
        pass
    return ""


def probe_dir_in_use(path: str, *, max_files: int = IN_USE_PROBE_MAX_FILES,
                     file_probe: Optional[Callable[[str], str]] = None) -> str:
    """Conservative folder probe: every file inside must open exclusively.

    Returns '' only when the whole folder passed. Exceeding max_files or any
    enumeration error is treated as in use (whole-folder IN_USE_SKIPPED)."""
    probe = file_probe or probe_file_in_use
    count = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                subs = list(it)
        except OSError as exc:
            return f"ENUMERATION_FAILED: {cur} ({exc.strerror or exc})"
        for s in subs:
            try:
                if _is_reparse_or_link(s):
                    continue
                if s.is_dir(follow_symlinks=False):
                    stack.append(s.path)
                    continue
            except OSError:
                return f"ENUMERATION_FAILED: {s.path}"
            count += 1
            if count > max_files:
                return f"FILE_LIMIT_EXCEEDED: >{max_files} files"
            detail = probe(s.path)
            if detail:
                return f"{detail}: {s.name}"
    return ""


# --- TempDryRun (safe Temp cleanup dry-run) -----------------------------

def analyze_temp_cleanup(temp_root: str, *, min_age_hours: float = 24.0,
                         now: Optional[float] = None,
                         lock_fresh_minutes: float = 60.0,
                         in_use_probe: Optional[Callable[[str, bool], str]] = None) -> dict:
    """Dry-run only: classify the top-level entries of a temp folder.
    Nothing is ever deleted here. DiagOutputDir bypass sentinels are protected.
    v0.5: entries that fail the exclusive in-use probe are IN_USE_SKIPPED
    (PROTECTED_IN_USE) - inject in_use_probe(path, is_dir) to test the parity."""
    now_ts = time.time() if now is None else float(now)
    root = os.path.abspath(temp_root) if temp_root else ""
    items: list[dict] = []
    if root and os.path.isdir(root):
        try:
            with os.scandir(root) as it:
                entries = list(it)
        except OSError:
            entries = []
        for entry in entries:
            name = entry.name
            try:
                is_link = _is_reparse_or_link(entry)
                is_dir = entry.is_dir(follow_symlinks=False) and not is_link
                is_file = entry.is_file(follow_symlinks=False) and not is_link
            except OSError:
                continue
            item = {"name": name, "path": entry.path, "kind": "dir" if is_dir else "file",
                    "bytes": 0, "files": 0, "age_hours": 0.0, "class": "", "vs_installer_extract": False,
                    "root": root, "in_use_detail": "", "reason": ""}
            if is_link:
                item["class"] = "REPARSE_SKIPPED"
                items.append(item)
                continue
            newest = 0.0
            try:
                st = entry.stat(follow_symlinks=False)
                newest = st.st_mtime
                if is_file:
                    item["bytes"] = st.st_size
                    item["files"] = 1
            except OSError:
                continue
            has_hold = False
            has_sensitive = ""
            has_diag = is_diag_bypass_file(name, item["bytes"]) if is_file else False
            fresh_lock = False
            setup_exe = False
            if is_dir:
                stack = [entry.path]
                while stack:
                    cur = stack.pop()
                    try:
                        with os.scandir(cur) as sub:
                            subs = list(sub)
                    except OSError:
                        continue
                    for s in subs:
                        try:
                            if _is_reparse_or_link(s):
                                continue
                            if s.is_dir(follow_symlinks=False):
                                stack.append(s.path)
                                continue
                            st2 = s.stat(follow_symlinks=False)
                            item["bytes"] += st2.st_size
                            item["files"] += 1
                            if st2.st_mtime > newest:
                                newest = st2.st_mtime
                            nl = s.name.lower()
                            if nl in HOLD_NAMES:
                                has_hold = True
                            if is_sensitive_file(nl) and not has_sensitive:
                                has_sensitive = s.name
                            if is_diag_bypass_file(s.name, st2.st_size):
                                has_diag = True
                            if is_lock_like(nl) and (now_ts - st2.st_mtime) < lock_fresh_minutes * 60.0:
                                fresh_lock = True
                            if nl == "setup.exe" and cur == entry.path:
                                setup_exe = True
                        except OSError:
                            continue
            item["bytes"] = int(item["bytes"])
            item["files"] = int(item["files"])
            item["age_hours"] = round(max(0.0, (now_ts - newest) / 3600.0), 2) if newest > 0 else 9999.0
            item["vs_installer_extract"] = bool(is_dir and setup_exe)
            if has_diag or name.lower() in DIAG_BYPASS_NAMES:
                item["class"] = "PROTECTED_DIAG_BYPASS"
            elif has_hold:
                item["class"] = "PROTECTED_HOLD"
            elif has_sensitive:
                item["class"] = "PROTECTED_SENSITIVE"
            elif fresh_lock:
                item["class"] = "ACTIVE_LOCK"
            elif item["age_hours"] < min_age_hours:
                item["class"] = "RECENT"
            else:
                if in_use_probe is not None:
                    detail = in_use_probe(entry.path, is_dir) or ""
                elif is_dir:
                    detail = probe_dir_in_use(entry.path)
                else:
                    detail = probe_file_in_use(entry.path)
                if detail:
                    item["class"] = IN_USE_SKIPPED
                    item["reason"] = IN_USE_REASON
                    item["in_use_detail"] = detail
                else:
                    item["class"] = "CANDIDATE"
            items.append(item)
    candidates = [i for i in items if i["class"] == "CANDIDATE"]
    candidates.sort(key=lambda i: (-i["bytes"], i["name"]))
    others = [i for i in items if i["class"] != "CANDIDATE"]
    others.sort(key=lambda i: (-i["bytes"], i["name"]))
    return {
        "temp_root": root, "min_age_hours": min_age_hours,
        "scanned_at": _dt.datetime.fromtimestamp(now_ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "items": candidates + others,
        "candidate_count": len(candidates),
        "candidate_bytes": sum(i["bytes"] for i in candidates),
        "protected_count": sum(1 for i in items if i["class"].startswith("PROTECTED")
                               or i["class"] == IN_USE_SKIPPED),
        "in_use_count": sum(1 for i in items if i["class"] == IN_USE_SKIPPED),
        "read_only": True,
        "note": "DRY-RUN only - TempDryRun never deletes or moves anything.",
    }


def render_temp_dryrun_report(result: dict) -> str:
    lines = [f"=== win-sweep TempDryRun === root {result['temp_root'] or '-'} · "
             f"entries {len(result['items'])} · candidates {result['candidate_count']} "
             f"({human_bytes(result['candidate_bytes'])}) · protected {result['protected_count']}"]
    lines.append("DRY-RUN - nothing will be deleted. Classify only; delete manually after review.")
    for it in result["items"]:
        extra = " (VS installer extraction folder)" if it.get("vs_installer_extract") else ""
        if it.get("class") == IN_USE_SKIPPED and it.get("in_use_detail"):
            extra += f" · {IN_USE_REASON}: {it['in_use_detail']}"
        lines.append(f"  [{it['class']:22}] {it['name']} · {human_bytes(it['bytes'])} · age {it['age_hours']:.1f}h · "
                     f"files {it['files']}{extra}")
    if not result["items"]:
        lines.append("  (temp root is empty or missing)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8b. v0.4 TempClean (safe Temp cleanup; dry-run default, Recycle Bin apply)
# ---------------------------------------------------------------------------

DEFAULT_TEMP_MIN_AGE_HOURS = 24.0
TEMP_MIN_AGE_FLOOR_HOURS = 1.0
TEMP_CLEAN_PRIORITY = ("VS_INSTALLER", "PYTEST_OF", "VSCODE_STABLE_USER", "PIP_NPM", "TMP_NODE", "OTHER")
_TEMP_CLEAN_PRIORITY_INDEX = {name: idx for idx, name in enumerate(TEMP_CLEAN_PRIORITY)}
_TEMP_AGENT_RE = re.compile(r"(claude|pickle)", re.IGNORECASE)
_TEMP_SSH_RE = re.compile(r"(^ssh-|^ssh$|ssh-agent)", re.IGNORECASE)
_TEMP_SOCKET_RE = re.compile(r"(\.sock$|^sock|socket)", re.IGNORECASE)
_TEMP_AUTH_RE = re.compile(
    r"(^|[-_.])(auth|authn|token|credential|credentials|secret|passwd|password|session)([-_.0-9]|$)",
    re.IGNORECASE,
)


def clamp_temp_min_age_hours(value: float) -> float:
    """TempClean never runs below the 1-hour floor (same guard as win-sweep.ps1)."""
    v = float(value)
    return TEMP_MIN_AGE_FLOOR_HOURS if v < TEMP_MIN_AGE_FLOOR_HOURS else v


def classify_temp_clean_target(name: str, *, is_dir: bool = False,
                               vs_installer_extract: bool = False) -> str:
    """Priority target class for a Temp entry (parity: PS Get-TempCleanTarget)."""
    nl = (name or "").lower()
    if vs_installer_extract or (is_dir and nl == "vs"):
        return "VS_INSTALLER"
    if nl.startswith("pytest-of-"):
        return "PYTEST_OF"
    if nl.startswith("vscode-stable-user-"):
        return "VSCODE_STABLE_USER"
    if nl.startswith("pip-") or nl.startswith("npm-"):
        return "PIP_NPM"
    if (not is_dir) and (nl.endswith(".tmp") or nl.endswith(".node")):
        return "TMP_NODE"
    return "OTHER"


def temp_clean_extra_protection(name: str) -> str:
    """Extra TempClean guards (parity: PS Get-TempExtraProtection). '' means no block."""
    if _TEMP_AGENT_RE.search(name or ""):
        return "PROTECTED_AGENT"
    if _TEMP_SSH_RE.search(name or ""):
        return "PROTECTED_SSH"
    if _TEMP_SOCKET_RE.search(name or ""):
        return "PROTECTED_SOCKET"
    if _TEMP_AUTH_RE.search(name or ""):
        return "PROTECTED_AUTH"
    return ""


def plan_temp_clean(temp_root: str, *, min_age_hours: float = DEFAULT_TEMP_MIN_AGE_HOURS,
                    now: Optional[float] = None, lock_fresh_minutes: float = 60.0,
                    active_paths: Optional[Iterable[str]] = None,
                    in_use_probe: Optional[Callable[[str, bool], str]] = None) -> dict:
    """Classify Temp entries for v0.4 TempClean. Nothing is deleted here.

    On top of the TempDryRun guards (DiagOutputDir bypass, hold, sensitive, fresh
    lock, reparse, v0.5 exclusive in-use probe -> IN_USE_SKIPPED) TempClean blocks
    claude/pickle temp items, SSH agent sockets, socket files and
    auth/token/credential temp items, plus paths mentioned by a running process
    command line (active_paths)."""
    requested = float(min_age_hours)
    effective = clamp_temp_min_age_hours(requested)
    base = analyze_temp_cleanup(temp_root, min_age_hours=effective, now=now,
                                lock_fresh_minutes=lock_fresh_minutes,
                                in_use_probe=in_use_probe)
    active = [str(p).lower() for p in (active_paths or []) if str(p)]
    items = base["items"]
    for it in items:
        it["target"] = classify_temp_clean_target(
            it["name"], is_dir=(it["kind"] == "dir"),
            vs_installer_extract=bool(it.get("vs_installer_extract")))
        it["status"] = "planned"
        if it["class"] == "CANDIDATE":
            prot = temp_clean_extra_protection(it["name"])
            if prot:
                it["class"] = prot
            elif any(a in it["path"].lower() for a in active):
                it["class"] = "ACTIVE_PROCESS"
    candidates = [i for i in items if i["class"] == "CANDIDATE"]
    candidates.sort(key=lambda i: (_TEMP_CLEAN_PRIORITY_INDEX.get(i["target"], 99),
                                   -int(i["bytes"]), i["name"].lower()))
    others = [i for i in items if i["class"] != "CANDIDATE"]
    others.sort(key=lambda i: (-int(i["bytes"]), i["name"].lower()))
    targets = []
    for tname in TEMP_CLEAN_PRIORITY:
        members = [c for c in candidates if c["target"] == tname]
        if members:
            targets.append({"target": tname, "count": len(members),
                            "bytes": sum(int(c["bytes"]) for c in members)})
    return {
        "mode": "TempClean",
        "temp_root": base["temp_root"],
        "min_age_hours": effective,
        "min_age_requested": requested,
        "min_age_clamped": bool(effective != requested),
        "scanned_at": base["scanned_at"],
        "items": candidates + others,
        "candidates": candidates,
        "targets": targets,
        "candidate_count": len(candidates),
        "candidate_bytes": sum(int(c["bytes"]) for c in candidates),
        "protected_count": sum(1 for i in items if i["class"].startswith("PROTECTED")
                               or i["class"] == IN_USE_SKIPPED),
        "active_count": sum(1 for i in items if i["class"] == "ACTIVE_PROCESS"),
        "in_use_count": sum(1 for i in items if i["class"] == IN_USE_SKIPPED),
        "dry_run": True,
        "applied": False,
        "permanent": False,
        "deleted_count": 0,
        "deleted_bytes": 0,
        "locked_count": 0,
        "failed_count": 0,
        "errors": [],
        "note": "DRY-RUN - nothing will be moved. Pass --apply to recycle safe candidates.",
    }


def execute_temp_clean(plan: dict, *, apply: bool = False, permanent: bool = False,
                       recycle_fn: Optional[Callable[[str], None]] = None,
                       delete_fn: Optional[Callable[[str], None]] = None,
                       in_use_probe: Optional[Callable[[str, bool], str]] = None) -> dict:
    """Apply a TempClean plan. Recycle Bin only unless an explicit delete_fn is
    supplied for permanent mode (the Python core never permanently deletes by
    itself). A locked item is counted and skipped - it never aborts the sweep.
    v0.5: every item is re-probed for IN_USE right before the move (PS parity;
    inject in_use_probe(path, is_dir) to test it)."""
    result = json.loads(json.dumps(plan))
    result["applied"] = False
    result["dry_run"] = True
    if not apply:
        return result
    if permanent and delete_fn is None:
        raise ValueError("permanent TempClean needs an explicit delete_fn; default is the Recycle Bin")
    root = result.get("temp_root", "")
    for c in result["candidates"]:
        path = c["path"]
        if not root or not _is_strictly_within(path, root) or is_protected_path(path):
            c["status"] = "refused"
            result["errors"].append(f"REFUSED: {path}")
            continue
        if not os.path.lexists(path):
            c["status"] = "missing"
            continue
        is_dir = c.get("kind") == "dir"
        if in_use_probe is not None:
            detail = in_use_probe(path, is_dir) or ""
        elif is_dir:
            detail = probe_dir_in_use(path)
        else:
            detail = probe_file_in_use(path)
        if detail:
            c["status"] = "in_use_skipped"
            c["reason"] = IN_USE_REASON
            c["in_use_detail"] = detail
            result["in_use_count"] += 1
            continue
        try:
            if permanent:
                delete_fn(path)
                c["status"] = "deleted_permanent"
            else:
                if recycle_fn is None:
                    raise RuntimeError("NO_RECYCLE_HANDLER")
                recycle_fn(path)
                c["status"] = "recycled"
            result["deleted_count"] += 1
            result["deleted_bytes"] += int(c["bytes"])
        except PermissionError as exc:
            c["status"] = "locked"
            c["reason"] = str(exc)
            result["locked_count"] += 1
            result["errors"].append(f"LOCKED: {path}: {exc}")
        except Exception as exc:  # noqa: BLE001 - isolate every item failure
            c["status"] = "failed"
            c["reason"] = str(exc)
            result["failed_count"] += 1
            result["errors"].append(f"FAILED: {path}: {exc}")
    result["applied"] = True
    result["dry_run"] = False
    result["permanent"] = bool(permanent)
    result["note"] = ("APPLIED - recycled safe candidates." if not permanent
                      else "APPLIED - permanent delete of safe candidates.")
    return result


def render_temp_clean_report(result: dict) -> str:
    label = "APPLY" if result.get("applied") else "DRY-RUN"
    lines = [f"=== win-sweep TempClean ({label}) === root {result['temp_root'] or '-'} · "
             f"min age {result['min_age_hours']:g}h · entries {len(result['items'])} · "
             f"candidates {result['candidate_count']} ({human_bytes(result['candidate_bytes'])}) · "
             f"protected {result['protected_count']}"]
    if result.get("min_age_clamped"):
        lines.append(f"note: -TempMinAgeHours clamped to {result['min_age_hours']:g}h "
                     f"(requested {result['min_age_requested']:g}h; floor 1h).")
    if not result.get("applied"):
        lines.append("DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).")
    for it in result["items"]:
        extra = " (VS installer extraction folder)" if it.get("vs_installer_extract") else ""
        if it.get("class") == IN_USE_SKIPPED and it.get("in_use_detail"):
            extra += f" · {IN_USE_REASON}: {it['in_use_detail']}"
        lines.append(f"  [{it['class']:22}] {it['name']} · {human_bytes(it['bytes'])} · "
                     f"age {it['age_hours']:.1f}h · files {it['files']} · target {it.get('target', 'OTHER')}{extra}")
    if not result["items"]:
        lines.append("  (temp root is empty or missing)")
    if result.get("applied"):
        lines.append(f"APPLIED - recycled {result['deleted_count']} · {human_bytes(result['deleted_bytes'])} · "
                     f"locked {result['locked_count']} · failed {result['failed_count']}")
    for err in result.get("errors", []):
        lines.append("  ! " + err)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8b1b. v0.7 stale lock / orphan tmp / .git lock diagnostics (REPORT ONLY / dry-run)
# ---------------------------------------------------------------------------

DEFAULT_LOCK_FRESH_MINUTES = 60.0
STALE_LOCK_ADVICE = ("confirm no process owns this lock, then remove it yourself "
                     "(win-sweep never deletes locks)")
GIT_LOCK_ADVICE = "git -c gc.auto=0 pull"
GIT_DIAG_LIMIT = 25
_LOCK_PID_CONTENT_RE = re.compile(r'(?i)"?pid"?\s*[:=]\s*(\d+)')
_LOCK_PID_NAME_RE = re.compile(r"\.(\d{1,7})\.(?:lock|lck|pid)$", re.IGNORECASE)


def parse_lock_pid(path: str) -> int:
    """PID recorded in a lock file (content `{"pid": N}`, `pid=N`, bare N, or
    name.N.lock). Returns 0 when no PID is recorded."""
    text = ""
    try:
        with open(path, "rb") as fh:
            text = fh.read(512).decode("utf-8", errors="replace").strip()
    except OSError:
        text = ""
    if text:
        m = _LOCK_PID_CONTENT_RE.search(text)
        if m:
            return int(m.group(1))
        if re.fullmatch(r"\d{1,10}", text):
            return int(text)
    m2 = _LOCK_PID_NAME_RE.search(os.path.basename(path))
    if m2:
        return int(m2.group(1))
    return 0


def classify_stale_lock(path: str, *, alive_pids: Optional[Iterable[int]] = None,
                        now: Optional[float] = None,
                        lock_fresh_minutes: float = DEFAULT_LOCK_FRESH_MINUTES) -> Optional[dict]:
    """Return a report-only STALE_LOCK row, else None. A lock is stale when it
    records a PID that is not alive (alive_pids supplied) or when its mtime is
    older than lock_fresh_minutes (no live owner check available / no PID).
    Usually never deleted - win-sweep only reports it."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    now_ts = time.time() if now is None else float(now)
    age_min = max(0.0, (now_ts - st.st_mtime) / 60.0)
    lock_pid = parse_lock_pid(path)
    if lock_pid > 0 and alive_pids is not None:
        if int(lock_pid) in {int(x) for x in alive_pids}:
            return None
        reason = "DEAD_PID"
    elif age_min > float(lock_fresh_minutes):
        reason = "STALE_AGE"
    else:
        return None
    return {"path": path, "name": os.path.basename(path), "pid": lock_pid,
            "age_minutes": round(age_min, 1), "reason": reason,
            "action": "report_only", "delete_candidate": False,
            "advice": STALE_LOCK_ADVICE}


def _git_dir_lock_rows(git_dir: str, limit: int) -> list[dict]:
    rows: list[dict] = []

    def add(kind: str, path: str, detail: str) -> None:
        if len(rows) < limit:
            rows.append({"kind": kind, "path": path, "git_dir": git_dir, "detail": detail,
                         "action": "report_only", "delete_candidate": False,
                         "advice": GIT_LOCK_ADVICE})

    gc_log = os.path.join(git_dir, "gc.log")
    if os.path.isfile(gc_log):
        add("GC_LOG", gc_log, "git auto-gc failed earlier (gc.log present)")
    gc_pid = os.path.join(git_dir, "gc.pid")
    if os.path.isfile(gc_pid):
        pid = parse_lock_pid(gc_pid)
        add("GC_PID", gc_pid, f"gc.pid present (pid {pid})" if pid else "gc.pid present")
    index_lock = os.path.join(git_dir, "index.lock")
    if os.path.isfile(index_lock):
        pid = parse_lock_pid(index_lock)
        add("INDEX_LOCK", index_lock, f"index.lock present (pid {pid})" if pid else "index.lock present")
    pack_dir = os.path.join(git_dir, "objects", "pack")
    try:
        names = sorted(os.listdir(pack_dir))
    except OSError:
        names = []
    for name in names:
        if name.lower().startswith("tmp_"):
            add("TMP_PACK", os.path.join(pack_dir, name),
                "leftover temp pack from an interrupted git gc/pull")
    return rows


def detect_git_lock_diagnostics(root: str, *, max_depth: int = 8,
                                limit: int = GIT_DIAG_LIMIT) -> list[dict]:
    """READ-ONLY .git lock diagnosis under root: gc.log / gc.pid / index.lock /
    objects/pack/tmp_* (Windows git pull unlink failures come from auto-gc).
    Every row is report-only and carries the safe command `git -c gc.auto=0 pull`."""
    out: list[dict] = []
    if not root or not os.path.isdir(root):
        return out
    stack: list[tuple[str, int]] = [(os.path.abspath(root), 0)]
    while stack and len(out) < limit:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            nl = e.name.lower()
            if nl == ".git":
                out.extend(_git_dir_lock_rows(e.path, limit - len(out)))
                continue
            if nl in _WORK_WALK_PRUNE or nl in _WORK_DATA_DIRS:
                continue
            if depth < max_depth:
                stack.append((e.path, depth + 1))
    return out


# ---------------------------------------------------------------------------
# 8b2. v0.5 WorkSweep (agent/project work folders: packages, render cache, test .exe)
#      outputs/ and .git-repo source are NEVER touched; IN_USE_SKIPPED default ON.
# ---------------------------------------------------------------------------

DEFAULT_WORK_ROOT = r"C:\Users\kimwo\Documents\Codex"
DEFAULT_WORK_MIN_AGE_DAYS = 7.0
WORK_MIN_AGE_FLOOR_DAYS = 1.0
WORK_TARGET_PRIORITY = ("PACKAGES", "TEST_EXE", "RENDER_CACHE", "ORPHAN_TMP")
WORK_ORPHAN_TMP_EXT = ".tmp"
_WORK_TARGET_INDEX = {name: idx for idx, name in enumerate(WORK_TARGET_PRIORITY)}
WORK_RENDER_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff", ".pdf", ".svg")
WORK_OUTPUT_SEGMENTS = ("outputs", "output")
_WORK_WALK_PRUNE = ("outputs", "output", ".git", "node_modules", ".venv", "venv", "target", "__pycache__")
# Data/asset folders inside a work tree: real source material, never RENDER_CACHE or
# TEST_EXE candidates (work/acquire, work/examples, work/movies). Applied in the
# work-tree file walk only - the root walk keeps descending into folders with
# these names so a project stored under e.g. examples/ still gets its work/ found.
_WORK_DATA_DIRS = ("acquire", "examples", "movies")
_WORK_DATE_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WORK_SOURCE_RE = re.compile(r"(^|[-_. ])(source|original|input|raw|orig)([-_. ]|$)", re.IGNORECASE)
_WORK_HARD_SYSTEM_SEGMENTS = ("windows", "program files", "program files (x86)", "programdata",
                              "$recycle.bin", "system volume information")


def _record_stale_lock(rows: list[dict], seen: set[str], path: str, *,
                       alive_pids: Optional[Iterable[int]], now_ts: float,
                       lock_fresh_minutes: float) -> None:
    key = os.path.normcase(os.path.abspath(path))
    if key in seen:
        return
    row = classify_stale_lock(path, alive_pids=alive_pids, now=now_ts,
                              lock_fresh_minutes=lock_fresh_minutes)
    if row is not None:
        seen.add(key)
        rows.append(row)


def clamp_work_min_age_days(value: float) -> float:
    """WorkSweep never runs below the 1-day floor (same guard as win-sweep.ps1)."""
    v = float(value)
    return WORK_MIN_AGE_FLOOR_DAYS if v < WORK_MIN_AGE_FLOOR_DAYS else v


def work_path_has_outputs(path: str) -> bool:
    """True when ANY path segment is outputs/output (never touched)."""
    segs = [s.lower() for s in re.split(r"[\\/]+", str(path or "")) if s]
    return any(s in WORK_OUTPUT_SEGMENTS for s in segs)


def is_work_source_name(name: str) -> bool:
    """source.pdf / original.png / raw_01.jpg ... protected when -ProtectSourcePdf is ON."""
    stem = os.path.splitext(os.path.basename(str(name or "")))[0]
    return bool(_WORK_SOURCE_RE.search(stem))


def _work_git_ancestor(start_dir: str, root: str) -> bool:
    """True when start_dir or any parent up to root holds a .git entry."""
    cur = os.path.abspath(start_dir)
    stop = os.path.abspath(root)
    while True:
        if os.path.exists(os.path.join(cur, ".git")):
            return True
        if os.path.normcase(cur) == os.path.normcase(stop):
            return False
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return False
        cur = parent


def _measure_work_dir(path: str) -> dict:
    """Total bytes/files/newest mtime + .win_sweep_hold for one folder candidate."""
    total = 0
    files = 0
    newest = 0.0
    has_hold = False
    err = ""
    try:
        newest = os.stat(path).st_mtime
    except OSError:
        pass
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                subs = list(it)
        except OSError as exc:
            err = f"ENUMERATION_FAILED: {cur} ({exc.strerror or exc})"
            break
        for s in subs:
            try:
                if _is_reparse_or_link(s):
                    continue
                if s.is_dir(follow_symlinks=False):
                    stack.append(s.path)
                    continue
                st = s.stat(follow_symlinks=False)
            except OSError:
                err = f"ENUMERATION_FAILED: {s.path}"
                break
            total += int(st.st_size)
            files += 1
            if st.st_mtime > newest:
                newest = st.st_mtime
            if s.name.lower() in HOLD_NAMES:
                has_hold = True
        if err:
            break
    return {"bytes": total, "files": files, "newest": newest, "has_hold": has_hold, "error": err}


def _work_count_files(path: str) -> int:
    """Count files under a folder; any unreadable folder counts as non-empty."""
    count = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            return 1
        for e in entries:
            try:
                if _is_reparse_or_link(e):
                    continue
                if e.is_dir(follow_symlinks=False):
                    stack.append(e.path)
                    continue
                count += 1
            except OSError:
                return 1
    return count


def plan_work_sweep(work_root: str, *, min_age_days: float = DEFAULT_WORK_MIN_AGE_DAYS,
                    protect_source_pdf: bool = True, now: Optional[float] = None,
                    in_use_probe: Optional[Callable[[str, bool], str]] = None,
                    sync_audit: bool = True,
                    alive_pids: Optional[Iterable[int]] = None,
                    lock_fresh_minutes: float = DEFAULT_LOCK_FRESH_MINUTES) -> dict:
    """Classify WorkSweep targets. Nothing is deleted here (dry-run plan).

    Targets under every `work` folder: `work\\packages` (folder), old test `*.exe`
    (TEST_EXE), old render cache files `.png/.jpg/.pdf/...` (RENDER_CACHE) and old
    orphan `*.tmp` files (ORPHAN_TMP, e.g. *.engine.json.tmp, *.bin.tmp).
    Never touched: any `outputs`/`output` folder, any project under a `.git` root,
    source-like names when protect_source_pdf is ON, and anything that fails the
    v0.5 exclusive in-use probe (IN_USE_SKIPPED / PROTECTED_IN_USE).
    v0.7 report-only: stale `*.lock`/`*.lck`/`*.pid` files (dead PID or old) and
    `.git` lock diagnostics (gc.log / gc.pid / index.lock / tmp pack) - never deleted.

    When the root sits inside a cloud-synced folder (Documents, OneDrive, Dropbox,
    Google Drive, iCloud Drive) and sync_audit is ON, the synced folder is walked
    read-only for .git / target / node_modules / .venv. Those entries are
    report-only SYNC_FOLDER_WARNING items (never candidates, never deleted)."""
    requested = float(min_age_days)
    effective = clamp_work_min_age_days(requested)
    now_ts = time.time() if now is None else float(now)
    root = os.path.abspath(work_root) if work_root else ""
    if not root or not os.path.isdir(root):
        raise ValueError(f"work root not found: {work_root}")
    if work_path_has_outputs(root):
        raise ValueError(f"refusing WorkSweep root inside outputs: {root}")
    segs = [s for s in re.split(r"[\\/]+", root.lower()) if s]
    if any(s in _WORK_HARD_SYSTEM_SEGMENTS for s in segs):
        raise ValueError(f"refusing protected system path: {root}")

    sync_root, sync_marker = find_sync_root(root) if sync_audit else ("", "")
    sync_warnings: list[dict] = []
    sync_count, sync_bytes = 0, 0
    if sync_root:
        sync_warnings, sync_count, sync_bytes = detect_sync_folder_warnings(sync_root, marker=sync_marker)

    items: list[dict] = []
    work_dirs: list[str] = []
    git_protected: list[str] = []
    stale_locks: list[dict] = []
    stale_lock_seen: set[str] = set()

    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if _is_reparse_or_link(e):
                    continue
                if not e.is_dir(follow_symlinks=False):
                    if is_lock_like(e.name.lower()):
                        _record_stale_lock(stale_locks, stale_lock_seen, e.path,
                                           alive_pids=alive_pids, now_ts=now_ts,
                                           lock_fresh_minutes=lock_fresh_minutes)
                    continue
            except OSError:
                continue
            nl = e.name.lower()
            if nl == "work":
                if _work_git_ancestor(cur, root):
                    git_protected.append(e.path)
                else:
                    work_dirs.append(e.path)
                continue
            if nl in _WORK_WALK_PRUNE:
                continue
            stack.append(e.path)
    work_dirs.sort(key=lambda p: p.lower())
    git_protected.sort(key=lambda p: p.lower())

    for wd in work_dirs:
        try:
            with os.scandir(wd) as it:
                wd_entries = list(it)
        except OSError:
            wd_entries = []
        for e in wd_entries:
            try:
                if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if e.name.lower() != "packages":
                continue
            m = _measure_work_dir(e.path)
            detail = ""
            if m["has_hold"]:
                cls = "PROTECTED_HOLD"
            else:
                detail = (in_use_probe(e.path, True) if in_use_probe is not None
                          else probe_dir_in_use(e.path)) or ""
                if not detail and m["error"]:
                    detail = m["error"]
                if detail:
                    cls = IN_USE_SKIPPED
                else:
                    age_days = ((now_ts - m["newest"]) / 86400.0) if m["newest"] > 0 else 9999.0
                    cls = "RECENT" if age_days < effective else "CANDIDATE"
            newest = m["newest"]
            age_days = round(max(0.0, (now_ts - newest) / 86400.0), 2) if newest > 0 else 9999.0
            items.append({
                "name": e.name, "path": e.path, "rel": os.path.relpath(e.path, root),
                "kind": "dir", "target": "PACKAGES", "bytes": int(m["bytes"]),
                "files": int(m["files"]), "age_days": age_days, "class": cls,
                "reason": IN_USE_REASON if cls == IN_USE_SKIPPED else "",
                "in_use_detail": detail, "work_dir": wd, "root": root, "status": "planned",
            })
            break

        fstack = [wd]
        while fstack:
            cur = fstack.pop()
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                continue
            for e in entries:
                try:
                    if _is_reparse_or_link(e):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        nl = e.name.lower()
                        # never walk dependency/build dirs inside a work tree
                        # (node_modules, .venv, target, __pycache__ ...) - same
                        # prune list as the root walk; outputs/.git stay blocked
                        if nl in _WORK_WALK_PRUNE or nl in _WORK_DATA_DIRS:
                            continue
                        if cur == wd and nl == "packages":
                            continue
                        fstack.append(e.path)
                        continue
                    if not e.is_file(follow_symlinks=False):
                        continue
                    nl = e.name.lower()
                    if is_lock_like(nl):
                        _record_stale_lock(stale_locks, stale_lock_seen, e.path,
                                           alive_pids=alive_pids, now_ts=now_ts,
                                           lock_fresh_minutes=lock_fresh_minutes)
                        continue
                    if nl.endswith(WORK_ORPHAN_TMP_EXT):
                        target = "ORPHAN_TMP"
                    elif nl.endswith(".exe"):
                        target = "TEST_EXE"
                    elif os.path.splitext(nl)[1] in WORK_RENDER_EXTS:
                        target = "RENDER_CACHE"
                    else:
                        continue
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                age_days = round(max(0.0, (now_ts - st.st_mtime) / 86400.0), 2)
                detail = ""
                if (target in ("RENDER_CACHE", "ORPHAN_TMP") and protect_source_pdf
                        and is_work_source_name(e.name)):
                    cls = "PROTECTED_SOURCE"
                    reason = "PROTECTED_SOURCE_PDF"
                else:
                    detail = (in_use_probe(e.path, False) if in_use_probe is not None
                              else probe_file_in_use(e.path)) or ""
                    if detail:
                        cls = IN_USE_SKIPPED
                        reason = IN_USE_REASON
                    elif age_days < effective:
                        cls = "RECENT"
                        reason = ""
                    else:
                        cls = "CANDIDATE"
                        reason = ""
                items.append({
                    "name": e.name, "path": e.path, "rel": os.path.relpath(e.path, root),
                    "kind": "file", "target": target, "bytes": int(st.st_size), "files": 1,
                    "age_days": age_days, "class": cls, "reason": reason,
                    "in_use_detail": detail, "work_dir": wd, "root": root, "status": "planned",
                })

    empty_date_folders: list[str] = []
    try:
        with os.scandir(root) as it:
            top = list(it)
    except OSError:
        top = []
    for e in top:
        try:
            if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        if not _WORK_DATE_DIR_RE.match(e.name):
            continue
        if _work_count_files(e.path) == 0:
            empty_date_folders.append(e.path)
    empty_date_folders.sort(key=lambda p: p.lower())

    candidates = [i for i in items if i["class"] == "CANDIDATE"]
    candidates.sort(key=lambda i: (_WORK_TARGET_INDEX.get(i["target"], 99), -int(i["bytes"]),
                                   i["path"].lower()))
    others = [i for i in items if i["class"] != "CANDIDATE"]
    others.sort(key=lambda i: (-int(i["bytes"]), i["path"].lower()))
    targets = []
    for tname in WORK_TARGET_PRIORITY:
        members = [c for c in candidates if c["target"] == tname]
        if members:
            targets.append({"target": tname, "count": len(members),
                            "bytes": sum(int(c["bytes"]) for c in members)})
    stale_locks.sort(key=lambda r: r["path"].lower())
    git_diagnostics = detect_git_lock_diagnostics(root)
    return {
        "mode": "WorkSweep",
        "work_root": root,
        "min_age_days": effective,
        "min_age_requested": requested,
        "min_age_clamped": bool(effective != requested),
        "protect_source_pdf": bool(protect_source_pdf),
        "scanned_at": _dt.datetime.fromtimestamp(now_ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "items": candidates + others,
        "candidates": candidates,
        "targets": targets,
        "candidate_count": len(candidates),
        "candidate_bytes": sum(int(c["bytes"]) for c in candidates),
        "protected_count": sum(1 for i in items if i["class"].startswith("PROTECTED")
                               or i["class"] == IN_USE_SKIPPED),
        "in_use_count": sum(1 for i in items if i["class"] == IN_USE_SKIPPED),
        "git_protected": git_protected,
        "empty_date_folders": empty_date_folders,
        "stale_locks": stale_locks,
        "stale_lock_count": len(stale_locks),
        "git_diagnostics": git_diagnostics,
        "git_diagnostic_count": len(git_diagnostics),
        "sync_audit": bool(sync_audit),
        "sync_root": sync_root,
        "sync_marker": sync_marker,
        "sync_warnings": sync_warnings,
        "sync_warning_count": sync_count,
        "sync_warning_bytes": sync_bytes,
        "dry_run": True, "applied": False, "permanent": False,
        "deleted_count": 0, "deleted_bytes": 0, "locked_count": 0, "failed_count": 0,
        "errors": [],
        "note": "DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).",
    }


def execute_work_sweep(plan: dict, *, apply: bool = False, permanent: bool = False,
                       recycle_fn: Optional[Callable[[str], None]] = None,
                       delete_fn: Optional[Callable[[str], None]] = None) -> dict:
    """Apply a WorkSweep plan (Recycle Bin only unless an explicit delete_fn is given)."""
    result = json.loads(json.dumps(plan))
    result["applied"] = False
    result["dry_run"] = True
    if not apply:
        return result
    if permanent and delete_fn is None:
        raise ValueError("permanent WorkSweep needs an explicit delete_fn; default is the Recycle Bin")
    root = result.get("work_root", "")
    for c in result["candidates"]:
        path = c["path"]
        if not root or not _is_strictly_within(path, root) or work_path_has_outputs(path):
            c["status"] = "refused"
            result["errors"].append(f"REFUSED: {path}")
            continue
        if not os.path.lexists(path):
            c["status"] = "missing"
            continue
        detail = probe_dir_in_use(path) if c.get("kind") == "dir" else probe_file_in_use(path)
        if detail:
            c["status"] = "in_use_skipped"
            c["reason"] = IN_USE_REASON
            c["in_use_detail"] = detail
            result["in_use_count"] += 1
            continue
        try:
            if permanent:
                delete_fn(path)
                c["status"] = "deleted_permanent"
            else:
                if recycle_fn is None:
                    raise RuntimeError("NO_RECYCLE_HANDLER")
                recycle_fn(path)
                c["status"] = "recycled"
            result["deleted_count"] += 1
            result["deleted_bytes"] += int(c["bytes"])
        except PermissionError as exc:
            c["status"] = "locked"
            c["reason"] = str(exc)
            result["locked_count"] += 1
            result["errors"].append(f"LOCKED: {path}: {exc}")
        except Exception as exc:  # noqa: BLE001 - isolate every item failure
            c["status"] = "failed"
            c["reason"] = str(exc)
            result["failed_count"] += 1
            result["errors"].append(f"FAILED: {path}: {exc}")
    result["applied"] = True
    result["dry_run"] = False
    result["permanent"] = bool(permanent)
    result["note"] = ("APPLIED - recycled safe candidates." if not permanent
                      else "APPLIED - permanent delete of safe candidates.")
    return result


def render_work_sweep_report(result: dict) -> str:
    label = "APPLY" if result.get("applied") else "DRY-RUN"
    lines = [f"=== win-sweep WorkSweep ({label}) === root {result.get('work_root') or '-'} · "
             f"min age {result.get('min_age_days', DEFAULT_WORK_MIN_AGE_DAYS):g}d · "
             f"entries {len(result.get('items', []))} · candidates {result.get('candidate_count', 0)} "
             f"({human_bytes(result.get('candidate_bytes', 0))}) · protected {result.get('protected_count', 0)} · "
             f"in-use {result.get('in_use_count', 0)}"]
    if result.get("min_age_clamped"):
        lines.append(f"note: -WorkMinAgeDays clamped to {result['min_age_days']:g}d "
                     f"(requested {result['min_age_requested']:g}d; floor 1d).")
    if not result.get("applied"):
        lines.append("DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).")
    lines.append(f"ProtectSourcePdf: {'ON' if result.get('protect_source_pdf', True) else 'OFF'} "
                 "(source/original/input/raw names are never candidates)")
    for it in result.get("items", []):
        extra = ""
        if it.get("class") == IN_USE_SKIPPED and it.get("in_use_detail"):
            extra += f" · {IN_USE_REASON}: {it['in_use_detail']}"
        lines.append(f"  [{it['class']:22}] {it.get('rel', it['name'])} · {human_bytes(it['bytes'])} · "
                     f"age {it.get('age_days', 0):.1f}d · target {it.get('target', 'OTHER')}{extra}")
    if not result.get("items"):
        lines.append("  (no WorkSweep targets found)")
    for gp in result.get("git_protected", []):
        lines.append(f"  [REPORT_ONLY: PROTECTED_GIT_REPO] {gp} - work folder under a .git root is never touched")
    for ed in result.get("empty_date_folders", []):
        lines.append(f"  [REPORT_ONLY: EMPTY_DATE_DIR] {ed} - empty date folder (nothing deleted)")
    for sl in result.get("stale_locks", []):
        lines.append(f"  [REPORT_ONLY: STALE_LOCK] {sl['name']} · pid {sl.get('pid') or '?'} · "
                     f"{sl['reason']} · age {sl['age_minutes']:.0f}m - {sl['advice']}")
    for gd in result.get("git_diagnostics", []):
        lines.append(f"  [REPORT_ONLY: GIT_LOCK] {gd['kind']} · {gd['path']} - {gd['detail']} · "
                     f"safe: {gd['advice']}")
    if result.get("sync_root"):
        lines.append(f"  [SYNC_FOLDER] {result['sync_root']} ({result.get('sync_marker', '')}) is cloud-synced - "
                     f"{result.get('sync_warning_count', 0)} build cache dir(s) "
                     f"{human_bytes(result.get('sync_warning_bytes', 0))} (REPORT ONLY, never deleted)")
        for w in result.get("sync_warnings", []):
            lines.append(f"  [REPORT_ONLY: SYNC_FOLDER_WARNING] {w['rel']} · {human_bytes(w['bytes'])} · "
                         f"{w['kind']} · {w['severity']} - {w['advice']}")
    if result.get("applied"):
        lines.append(f"APPLIED - recycled {result['deleted_count']} · {human_bytes(result['deleted_bytes'])} · "
                     f"locked {result['locked_count']} · failed {result['failed_count']}")
    for err in result.get("errors", []):
        lines.append("  ! " + err)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8b3. v0.6 VenvAudit (read-only virtualenv inventory: MB, Python version, key packages)
# ---------------------------------------------------------------------------

VENV_KEY_PACKAGES = ("chess", "pytest", "numpy", "pandas", "scipy", "torch",
                     "pymupdf", "fitz", "PIL", "requests")
_VENV_PKG_ALIASES = {
    "chess": ("chess", "python_chess", "python-chess"),
    "pytest": ("pytest", "_pytest"),
    "numpy": ("numpy",),
    "pandas": ("pandas",),
    "scipy": ("scipy",),
    "torch": ("torch",),
    "pymupdf": ("pymupdf",),
    "fitz": ("fitz",),
    "PIL": ("pil", "pillow"),
    "requests": ("requests",),
}
_VENV_KEY_BY_STEM = {alias: key for key, aliases in _VENV_PKG_ALIASES.items() for alias in aliases}
DEFAULT_VENV_MAX_DEPTH = 4
_VENV_PYTHON_RELS = (("Scripts", "python.exe"), ("bin", "python"), ("bin", "python3"))


def venv_python_path(venv_dir: str) -> str:
    """Return the interpreter path of a virtualenv folder (Scripts/python.exe or bin/python), else ''."""
    for parts in _VENV_PYTHON_RELS:
        cand = os.path.join(venv_dir, *parts)
        if os.path.isfile(cand):
            return cand
    return ""


def is_venv_dir(path: str) -> bool:
    """A folder is a virtualenv when it holds Scripts/python.exe (bin/python) or a pyvenv.cfg marker."""
    if os.path.isfile(os.path.join(path, "pyvenv.cfg")):
        return True
    return bool(venv_python_path(path))


def venv_python_version(venv_dir: str) -> str:
    """Read `version` / `version_info` from pyvenv.cfg - no interpreter is started (read-only)."""
    cfg = os.path.join(venv_dir, "pyvenv.cfg")
    version, info = "", ""
    try:
        with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                key, sep, value = line.partition("=")
                if not sep:
                    continue
                k = key.strip().lower()
                if k == "version" and not version:
                    version = value.strip()
                elif k == "version_info" and not info:
                    info = ".".join(value.strip().split(".")[:3])
    except OSError:
        return "unknown"
    return version or info or "unknown"


def venv_site_packages(venv_dir: str) -> str:
    """Windows `Lib\\site-packages` or POSIX `lib/pythonX.Y/site-packages` - '' when missing."""
    win = os.path.join(venv_dir, "Lib", "site-packages")
    if os.path.isdir(win):
        return win
    lib = os.path.join(venv_dir, "lib")
    try:
        names = sorted(os.listdir(lib))
    except OSError:
        return ""
    for name in names:
        cand = os.path.join(lib, name, "site-packages")
        if os.path.isdir(cand):
            return cand
    return ""


def venv_key_packages(site_packages: str) -> list[str]:
    """Key packages present in site-packages, matched by folder name (dist-info/egg-info included)."""
    if not site_packages:
        return []
    try:
        entries = os.listdir(site_packages)
    except OSError:
        return []
    found: set[str] = set()
    for entry in entries:
        nl = entry.lower()
        if nl.endswith(".dist-info") or nl.endswith(".egg-info"):
            nl = nl.rsplit(".", 1)[0].split("-")[0]
        key = _VENV_KEY_BY_STEM.get(nl)
        if key:
            found.add(key)
    return [p for p in VENV_KEY_PACKAGES if p in found]


def analyze_venv_audit(roots: Iterable[str], *, max_depth: int = DEFAULT_VENV_MAX_DEPTH) -> dict:
    """Read-only inventory of Python virtualenvs under roots. Never creates, moves or deletes.

    A folder is a virtualenv when it holds `Scripts/python.exe` (or `bin/python`) or a
    `pyvenv.cfg` marker; the walk stops descending at a virtualenv and never follows
    reparse points or symlinks. Size is the whole folder (same roll-up as WorkSweep)."""
    root_list = [os.path.abspath(str(r)) for r in (roots or []) if str(r or "").strip()]
    venvs: list[dict] = []
    errors: list[str] = []
    seen: set[str] = set()
    for root in root_list:
        if not os.path.isdir(root):
            errors.append(f"ROOT_NOT_FOUND: {root}")
            continue
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            cur, depth = stack.pop()
            if is_venv_dir(cur):
                key = os.path.normcase(os.path.realpath(cur))
                if key not in seen:
                    seen.add(key)
                    m = _measure_work_dir(cur)
                    sp = venv_site_packages(cur)
                    b = int(m["bytes"])
                    venvs.append({
                        "path": cur, "name": os.path.basename(cur),
                        "python": venv_python_path(cur),
                        "python_version": venv_python_version(cur),
                        "packages": venv_key_packages(sp),
                        "bytes": b, "mb": round(b / 1048576.0, 1),
                        "files": int(m["files"]), "site_packages": bool(sp),
                    })
                continue
            if depth >= max_depth:
                continue
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                continue
            for e in entries:
                try:
                    if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                if e.name.lower() in SKIP_DIR_NAMES:
                    continue
                stack.append((e.path, depth + 1))
    venvs.sort(key=lambda v: (-int(v["bytes"]), v["path"].lower()))
    total = sum(int(v["bytes"]) for v in venvs)
    by_pkg: dict[str, list[str]] = {}
    for v in venvs:
        for p in v["packages"]:
            by_pkg.setdefault(p, []).append(v["path"])
    duplicates = [{"package": p, "count": len(paths), "venvs": paths}
                  for p, paths in by_pkg.items() if len(paths) > 1]
    duplicates.sort(key=lambda d: (-int(d["count"]), VENV_KEY_PACKAGES.index(d["package"])))
    warnings: list[str] = []
    if len(venvs) > 1:
        warnings.append(f"{len(venvs)} virtualenvs total {round(total / 1048576.0, 1)} MB - one shared venv "
                        "can serve several repos (nothing is deleted here)")
    for d in duplicates:
        warnings.append(f"DUPLICATE {d['package']}: installed in {d['count']} venvs - reuse one copy instead")
    return {
        "mode": "VenvAudit", "read_only": True,
        "roots": root_list, "max_depth": int(max_depth),
        "venvs": venvs, "count": len(venvs),
        "total_bytes": total, "total_mb": round(total / 1048576.0, 1),
        "duplicates": duplicates, "warnings": warnings, "errors": errors,
    }


def render_venv_audit_report(result: dict) -> str:
    lines = [f"=== win-sweep VenvAudit (READ-ONLY) === roots {len(result.get('roots', []))} · "
             f"venvs {result.get('count', 0)} · total {result.get('total_mb', 0.0):.1f} MB · "
             f"max depth {result.get('max_depth', DEFAULT_VENV_MAX_DEPTH)}"]
    for v in result.get("venvs", []):
        pkgs = ",".join(v.get("packages") or []) or "-"
        lines.append(f"  {v.get('mb', 0.0):8.1f} MB  py {str(v.get('python_version', 'unknown')):<8}  "
                     f"{pkgs}  {v.get('path')}")
    if not result.get("venvs"):
        lines.append("  (no virtualenv found under these roots)")
    for w in result.get("warnings", []):
        lines.append("  ! " + w)
    for e in result.get("errors", []):
        lines.append("  ! " + e)
    lines.append("READ-ONLY - nothing was created, moved or deleted.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8b4. v0.6 Cloud-synced folder warnings (read-only: .git / target / node_modules / .venv)
# ---------------------------------------------------------------------------

SYNC_FOLDER_MARKERS = ("documents", "문서", "onedrive", "dropbox", "google drive", "내 드라이브",
                       "my drive", "icloud drive")
SYNC_RISK_DIRS = {".git": "GIT_DIR", "target": "RUST_TARGET", "node_modules": "NODE_MODULES",
                  ".venv": "VENV", "venv": "VENV"}
SYNC_RISK_ADVICE = {
    "GIT_DIR": "git history inside a cloud-synced folder - keep the repo on a non-synced path (e.g. C:\\Dev)",
    "RUST_TARGET": "Rust build cache inside a cloud-synced folder - move the project out (e.g. C:\\Dev), then delete it by hand",
    "NODE_MODULES": "node dependency tree inside a cloud-synced folder - move the project out (e.g. C:\\Dev)",
    "VENV": "Python virtualenv inside a cloud-synced folder - reuse one shared venv outside the synced folder",
}
SYNC_WARN_SEVERITY_BYTES = 100 * 1024 * 1024
SYNC_WARN_LIMIT = 25


def find_sync_root(path: str) -> tuple[str, str]:
    """Return (sync_root, marker) when path sits inside a cloud-synced folder, else ('', '').

    Markers are matched per path segment (case-insensitive): Documents, OneDrive, Dropbox,
    Google Drive, iCloud Drive. The returned root uses forward slashes (fine on Windows too)."""
    norm = str(path or "").replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    for i, seg in enumerate(parts):
        low = seg.lower()
        if any(m in low for m in SYNC_FOLDER_MARKERS):
            lead = "/" if norm.startswith("/") else ""
            return lead + "/".join(parts[:i + 1]), seg
    return "", ""


def detect_sync_folder_warnings(sync_root: str, *, marker: str = "",
                                severity_bytes: int = SYNC_WARN_SEVERITY_BYTES,
                                limit: int = SYNC_WARN_LIMIT) -> tuple[list[dict], int, int]:
    """Read-only walk of a cloud-synced folder for .git / target / node_modules / .venv.

    Returns (warnings (top `limit` by size), total count, total bytes). Nothing is deleted,
    moved or marked as a delete candidate: every entry is action=report_only."""
    found: list[dict] = []
    if not sync_root or not os.path.isdir(sync_root):
        return found, 0, 0
    stack = [sync_root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            nl = e.name.lower()
            if nl in SKIP_DIR_NAMES:
                continue
            kind = SYNC_RISK_DIRS.get(nl)
            if not kind:
                stack.append(e.path)
                continue
            m = _measure_work_dir(e.path)
            b = int(m["bytes"])
            rel = os.path.relpath(e.path, sync_root).replace("\\", "/")
            found.append({
                "kind": kind, "path": e.path, "rel": rel, "bytes": b, "files": int(m["files"]),
                "severity": "WARN" if b >= int(severity_bytes) else "INFO",
                "sync_root": sync_root, "marker": marker, "action": "report_only",
                "delete_candidate": False, "advice": SYNC_RISK_ADVICE[kind],
            })
    found.sort(key=lambda w: (-int(w["bytes"]), w["path"].lower()))
    total_bytes = sum(int(w["bytes"]) for w in found)
    return found[:max(0, int(limit))], len(found), total_bytes


# ---------------------------------------------------------------------------
# 8c. v0.4 Hygiene (recurrence prevention: Spotify prefs, Brave Cache, VS Temp)
# ---------------------------------------------------------------------------

DEFAULT_BRAVE_MAX_GB = 5.0
DEFAULT_VS_HYGIENE_GIB = 2.0
SPOTIFY_STORAGE_SIZE_VALUE = "512"
SPOTIFY_STORAGE_NOTE = "2026 Spotify clients may ignore storage.size - treat the change as advisory."
BRAVE_CACHE_DIRS = ("Service Worker\\CacheStorage", "Code Cache", "GPUCache", "Cache\\Cache_Data")
BRAVE_UNTOUCHED = ("Login Data", "Cookies", "Bookmarks", "Extensions", "Local State")
VS_HYGIENE_CAUSE = ("Visual Studio installer (setup.exe / vs_installer) extracts its payload into %TEMP% on "
                    "each update or repair; interrupted runs leave several extraction folders behind.")
VS_HYGIENE_RECOMMENDATION = ("Run: powershell -NoProfile -ExecutionPolicy Bypass -File .\\win-sweep.ps1 "
                             "-Mode TempClean -Apply  (Recycle Bin default), or let the Visual Studio Installer "
                             "finish and reboot.")
_SPOTIFY_SIZE_RE = re.compile(r"(?m)^\s*storage\.size\s*=\s*(\S*)\s*$")


def _vs_temp_hygiene(temp_root: str) -> dict:
    folders: list[dict] = []
    if temp_root and os.path.isdir(temp_root):
        try:
            with os.scandir(temp_root) as it:
                entries = sorted(list(it), key=lambda x: x.name.lower())
        except OSError:
            entries = []
        for e in entries:
            try:
                if _is_reparse_or_link(e) or not e.is_dir(follow_symlinks=False):
                    continue
                setup = os.path.join(e.path, "setup.exe")
                is_vs = e.name.lower() == "vs" or (os.path.isfile(setup) and not os.path.islink(setup))
                if not is_vs:
                    continue
                vm = _measure_agent_tree(e.path)
                folders.append({"name": e.name, "path": e.path, "bytes": int(vm["bytes"]),
                                "files": int(vm["files"])})
            except OSError:
                continue
    folders.sort(key=lambda v: (-v["bytes"], v["name"].lower()))
    return folders


def analyze_hygiene(*, spotify_prefs: Optional[str] = None, brave_user_data: Optional[str] = None,
                    temp_root: Optional[str] = None, brave_max_gb: float = DEFAULT_BRAVE_MAX_GB,
                    vs_hygiene_gib: float = DEFAULT_VS_HYGIENE_GIB,
                    brave_running: bool = False) -> dict:
    """v0.4 -Mode Hygiene analysis (read-only). Only Spotify prefs can be written,
    and only through execute_hygiene(apply=True) after a .bak backup."""
    if spotify_prefs is None:
        appdata = os.environ.get("APPDATA", "")
        spotify_prefs = os.path.join(appdata, "Spotify", "prefs") if appdata else ""
    if brave_user_data is None:
        local = os.environ.get("LOCALAPPDATA", "")
        brave_user_data = (os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default")
                           if local else "")
    if temp_root is None:
        temp_root = os.environ.get("TEMP") or tempfile.gettempdir()

    sp = {"path": os.path.abspath(spotify_prefs) if spotify_prefs else "", "exists": False,
          "current": "", "target": SPOTIFY_STORAGE_SIZE_VALUE, "ok": False, "changed": False,
          "backup_path": "", "action": "none", "note": SPOTIFY_STORAGE_NOTE}
    if sp["path"] and os.path.isfile(sp["path"]):
        sp["exists"] = True
        try:
            with open(sp["path"], "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            text = ""
        m = _SPOTIFY_SIZE_RE.search(text)
        sp["current"] = m.group(1) if m else ""
        sp["ok"] = sp["current"] == SPOTIFY_STORAGE_SIZE_VALUE
        sp["action"] = "none" if sp["ok"] else "set_storage_size_512"

    dirs: list[dict] = []
    total = 0
    for rel in BRAVE_CACHE_DIRS:
        full = os.path.join(brave_user_data, *rel.split("\\")) if brave_user_data else ""
        m = _measure_agent_tree(full) if full else {"exists": False, "bytes": 0, "files": 0}
        b = int(m["bytes"])
        total += b
        dirs.append({"name": rel, "path": full, "exists": bool(m["exists"]), "bytes": b,
                     "files": int(m.get("files", 0))})
    limit_bytes = float(brave_max_gb) * GIB
    warn = bool(total > limit_bytes and total > 0)
    guidance = ""
    if warn and brave_running:
        guidance = ("Brave is running: quit Brave yourself (menu > Exit) before clearing cache; "
                    "win-sweep never kills processes.")
    elif warn:
        guidance = ("Brave is not running: clear cache in Brave Settings > Privacy > Clear browsing data "
                    "(Cached images and files) or remove only the listed cache folders.")
    brave = {"path": brave_user_data, "exists": bool(total > 0), "total_bytes": total,
             "total_gb": round(total / GIB, 4), "limit_gb": float(brave_max_gb), "warn": warn,
             "running": bool(brave_running), "dirs": dirs, "untouched": list(BRAVE_UNTOUCHED),
             "guidance": guidance, "alert": "SIZE_LIMIT" if warn else ""}

    folders = _vs_temp_hygiene(temp_root)
    vs_bytes = sum(f["bytes"] for f in folders)
    vs_warn = bool(vs_bytes > float(vs_hygiene_gib) * GIB and vs_bytes > 0)
    vs_temp = {"temp_root": temp_root, "folder_count": len(folders), "bytes": vs_bytes,
               "gib": round(vs_bytes / GIB, 4), "limit_gib": float(vs_hygiene_gib),
               "repeated": len(folders) >= 2, "warn": vs_warn,
               "alert": "REPEATED_EXTRACTION" if vs_warn else "", "folders": folders,
               "cause": VS_HYGIENE_CAUSE if vs_warn else "",
               "recommendation": VS_HYGIENE_RECOMMENDATION if vs_warn else ""}
    return {"mode": "Hygiene", "scanned_at": _iso_from_ts(time.time()), "dry_run": True,
            "applied": False, "read_only": True, "spotify": sp, "brave": brave, "vs_temp": vs_temp,
            "scheduled_task_script": "", "errors": [],
            "note": "DRY-RUN - pass --apply to set Spotify storage.size=512 after a .bak backup. Brave and VS Temp stay report-only."}


def execute_hygiene(plan: dict, *, apply: bool = False) -> dict:
    """Apply only the safe action: Spotify prefs backup (.bak) then storage.size=512.
    Brave cache/login/cookies/bookmarks/extensions and VS Temp are never touched."""
    result = json.loads(json.dumps(plan))
    result["applied"] = False
    result["dry_run"] = True
    if not apply:
        return result
    sp = result["spotify"]
    if sp["exists"] and not sp["ok"]:
        path = sp["path"]
        try:
            with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
                text = fh.read()
            backup = path + ".bak"
            with open(backup, "w", encoding="utf-8", errors="replace", newline="") as fh:
                fh.write(text)
            if _SPOTIFY_SIZE_RE.search(text):
                new_text = _SPOTIFY_SIZE_RE.sub("storage.size=" + SPOTIFY_STORAGE_SIZE_VALUE, text)
            else:
                sep = "" if (not text or text.endswith("\n")) else "\n"
                new_text = text + sep + "storage.size=" + SPOTIFY_STORAGE_SIZE_VALUE + "\n"
            tmp = path + ".win-sweep.tmp"
            with open(tmp, "w", encoding="utf-8", newline="") as fh:
                fh.write(new_text)
            os.replace(tmp, path)
            sp["backup_path"] = backup
            sp["changed"] = True
            sp["current"] = SPOTIFY_STORAGE_SIZE_VALUE
            sp["ok"] = True
            sp["action"] = "applied"
        except OSError as exc:
            sp["action"] = "error"
            result["errors"].append(f"spotify prefs: {exc}")
    result["applied"] = True
    result["dry_run"] = False
    result["note"] = "APPLIED - Spotify prefs updated after .bak backup (Brave and VS Temp stay report-only)."
    return result


def render_scheduled_task_script() -> str:
    """Opt-in scheduled task script TEXT only - win-sweep never registers it."""
    return "\n".join([
        "# win-sweep v0.4 opt-in scheduled task script - NOT registered automatically.",
        "# Review it, then register it yourself with the schtasks line below (never by win-sweep):",
        '#   schtasks /Create /TN "WinSweep-Hygiene" /SC WEEKLY /D SUN /ST 12:00 /TR "wscript.exe //B //NoLogo \\"<repo>\\scripts\\hidden-run.vbs\\" TempClean -Apply -Quiet" /F',
        '# Remove with: schtasks /Delete /TN "WinSweep-Hygiene" /F',
        '$ErrorActionPreference = "Continue"',
        '$exe = Join-Path $env:SystemRoot "System32\\WindowsPowerShell\\v1.0\\powershell.exe"',
        '$here = Split-Path -Parent $MyInvocation.MyCommand.Path',
        '$script = Join-Path $here "win-sweep.ps1"',
        '& $exe -NoProfile -ExecutionPolicy Bypass -File $script -Mode TempClean -Apply -Quiet',
        '$code = $LASTEXITCODE',
        '& $exe -NoProfile -ExecutionPolicy Bypass -File $script -Mode Hygiene -Quiet',
        'if ($LASTEXITCODE -ne 0 -and $code -eq 0) { $code = $LASTEXITCODE }',
        'exit $code',
    ])


def render_hygiene_report(result: dict) -> str:
    label = "APPLY" if result.get("applied") else "DRY-RUN"
    lines = [f"=== win-sweep Hygiene ({label}) ==="]
    sp = result["spotify"]
    if sp["exists"]:
        state = "OK (512)" if sp["ok"] else f"CURRENT {sp['current'] or '(missing)'} -> target 512"
        lines.append(f"Spotify prefs: {sp['path']} · {state} · action {sp['action']}")
        if sp.get("changed"):
            lines.append(f"  backup: {sp['backup_path']}")
        lines.append(f"  note: {sp['note']}")
    else:
        lines.append(f"Spotify prefs: not found ({sp['path'] or '-'}) - nothing to check")
    br = result["brave"]
    if br["exists"]:
        st = "SIZE_LIMIT WARNING" if br["warn"] else "OK"
        lines.append(f"Brave Cache: {br['total_gb']:.3f} GB / {br['limit_gb']:g} GB limit [{st}] · "
                     f"running Brave: {'yes' if br['running'] else 'no'}")
        for d in br["dirs"]:
            suffix = "" if d["exists"] else " (absent)"
            lines.append(f"  - {d['name']}: {human_bytes(d['bytes'])} · files {d['files']}{suffix}")
        if br.get("guidance"):
            lines.append("  guidance: " + br["guidance"])
        lines.append("  untouched: " + ", ".join(br["untouched"]))
    else:
        lines.append(f"Brave Cache: not found ({br['path'] or '-'})")
    vs = result["vs_temp"]
    st = "REPEATED_EXTRACTION SIZE_LIMIT WARNING" if vs["warn"] else "OK"
    lines.append(f"VS Temp: {vs['folder_count']} installer folders · {vs['gib']:.3f} GiB / "
                 f"{vs['limit_gib']:g} GiB threshold [{st}]")
    if vs["warn"]:
        lines.append("  cause: " + vs["cause"])
        lines.append("  recommendation: " + vs["recommendation"])
    lines.append("Scheduled task script: NOT registered - pass -EmitScheduledTaskScript to print the opt-in script "
                 "(registration is always manual).")
    if result.get("scheduled_task_script"):
        lines.append("--- opt-in scheduled task script (review, then register yourself) ---")
        lines.append(result["scheduled_task_script"])
    for err in result.get("errors", []):
        lines.append("  ! " + err)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8d. v0.4 RepoAudit (Documents duplicate candidates / protected repos - REPORT ONLY)
# ---------------------------------------------------------------------------

DEFAULT_PROTECTED_REPOS = ("K-PoF RnE",)
_REPO_SUFFIX_RE = re.compile(r"[-_ ](main|master|lab|dev|backup|copy|old|new|work|test|beta|alpha|v\d+)$",
                             re.IGNORECASE)


def repo_base_name(name: str) -> str:
    """'MCP-Hub-main' / 'MCP-Hub' -> 'mcp-hub'; 'OCR-Forge-Lab' -> 'ocr-forge' (parity: PS Get-RepoBaseName)."""
    n = (name or "").strip().lower()
    while True:
        m = _REPO_SUFFIX_RE.search(n)
        if not m or m.start() == 0:
            break
        n = n[:m.start()]
    return n


def normalize_remote(url: str) -> str:
    u = (url or "").strip().lower().rstrip("/")
    if u.endswith(".git"):
        u = u[:-4]
    return u


def _default_origin_reader(repo: str) -> str:
    code, out, _err = _run_git(repo, ["remote", "get-url", "origin"])
    if code != 0:
        return ""
    return out.strip()


def analyze_repo_audit(documents_root: str, *, protected_repos: Iterable[str] = DEFAULT_PROTECTED_REPOS,
                       origin_reader: Optional[Callable[[str], str]] = None) -> dict:
    """REPORT-ONLY scan of Documents: similar folder names (X vs X-main / X-Lab) and
    repositories sharing the same git 'origin' remote. Never deletes, moves or writes."""
    reader = origin_reader or _default_origin_reader
    root = os.path.abspath(documents_root) if documents_root else ""
    prot_list = [str(p).strip() for p in protected_repos if str(p).strip()]
    prot_set = {p.lower() for p in prot_list}
    entries: list[dict] = []
    if root and os.path.isdir(root):
        try:
            with os.scandir(root) as it:
                dirs = [e for e in it if e.is_dir(follow_symlinks=False) and not _is_reparse_or_link(e)]
            dirs.sort(key=lambda e: e.name.lower())
        except OSError:
            dirs = []
        for e in dirs:
            is_git = False
            origin = ""
            try:
                is_git = os.path.exists(os.path.join(e.path, ".git"))
                if is_git:
                    origin = reader(e.path) or ""
            except OSError:
                origin = ""
            entries.append({"name": e.name, "path": e.path, "is_git": bool(is_git),
                            "origin": origin, "protected": e.name.strip().lower() in prot_set,
                            "base": repo_base_name(e.name)})
    name_groups: dict[str, list[dict]] = {}
    remote_groups: dict[str, list[dict]] = {}
    for en in entries:
        name_groups.setdefault(repo_base_name(en["name"]), []).append(en)
        nr = normalize_remote(en["origin"])
        if nr:
            remote_groups.setdefault(nr, []).append(en)
    groups: list[dict] = []
    for key in sorted(name_groups):
        mem = name_groups[key]
        if len(mem) >= 2:
            groups.append({"kind": "SIMILAR_NAME", "key": key, "members": [m["name"] for m in mem],
                           "protected_members": [m["name"] for m in mem if m["protected"]],
                           "recommendation": "REPORT-ONLY: review manually; protected main projects are never touched."})
    for key in sorted(remote_groups):
        mem = remote_groups[key]
        if len(mem) >= 2:
            groups.append({"kind": "SAME_REMOTE", "key": key, "members": [m["name"] for m in mem],
                           "protected_members": [m["name"] for m in mem if m["protected"]],
                           "recommendation": "REPORT-ONLY: same git origin; keep one working copy and archive the other yourself."})
    dup: set[str] = set()
    for g in groups:
        dup.update(g["members"])
    return {"mode": "RepoAudit", "read_only": True, "documents_root": root,
            "scanned_at": _iso_from_ts(time.time()), "protected_repos": prot_list,
            "entries": entries, "groups": groups, "group_count": len(groups),
            "duplicate_candidate_count": len(dup),
            "note": "REPORT-ONLY - RepoAudit never deletes, moves or modifies anything."}


def render_repo_audit_report(result: dict) -> str:
    lines = [f"=== win-sweep RepoAudit === root {result['documents_root'] or '-'} · folders "
             f"{len(result['entries'])} · duplicate groups {result['group_count']} · protected "
             f"{', '.join(result['protected_repos']) or '-'}"]
    for en in result["entries"]:
        flags = []
        if en["is_git"]:
            flags.append("git")
        if en["protected"]:
            flags.append("PROTECTED")
        if en["origin"]:
            flags.append("origin " + en["origin"])
        extra = (" (" + " · ".join(flags) + ")") if flags else ""
        lines.append(f"  - {en['name']}{extra}")
    lines.append("Duplicate candidates (report only):")
    if not result["groups"]:
        lines.append("  (none)")
    for g in result["groups"]:
        prot = (" · protected: " + ", ".join(g["protected_members"])) if g["protected_members"] else ""
        lines.append(f"  [{g['kind']}] {g['key']} → {', '.join(g['members'])}{prot}")
    lines.append("REPORT-ONLY - nothing was deleted or moved.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8e. AgentSessions v0.3 (.claude / .codex session cleanup; dry-run default)
# ---------------------------------------------------------------------------

def _iso_from_ts(ts: float) -> str:
    if not ts or ts <= 0:
        return ""
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_claude_protected_name(name: str, parent_name: str = "") -> bool:
    """Claude files AgentSessions never targets: CLAUDE.md, settings*.json, memory files."""
    nl = (name or "").lower()
    pl = (parent_name or "").lower()
    if not nl:
        return False
    if nl in ("claude.md", "memory.md"):
        return True
    if nl.startswith("settings") and nl.endswith(".json"):
        return True
    if "memory" in nl and (nl.endswith(".md") or nl.endswith(".json") or nl.endswith(".txt")):
        return True
    if pl in CLAUDE_MEMORY_DIR_NAMES or nl in CLAUDE_MEMORY_DIR_NAMES:
        return True
    return False


def is_codex_hard_protected_name(name: str) -> bool:
    return (name or "").lower() in _CODEX_HARD_LOWER


def _measure_agent_tree(path: str) -> dict:
    """Reparse-safe stat-only measurement: bytes, files, newest mtime. Never opens file contents."""
    out = {"path": path, "exists": False, "bytes": 0, "files": 0, "dirs": 0,
           "newest_mtime": 0.0, "state": "OK", "skipped_links": 0}
    if not path:
        out["state"] = "ABSENT"
        return out
    try:
        st = os.lstat(path)
    except OSError:
        out["state"] = "ABSENT"
        return out
    if os.path.islink(path) or _path_is_reparse(path):
        out["state"] = "REPARSE_BLOCKED"
        out["skipped_links"] = 1
        return out
    out["exists"] = True
    if not os.path.isdir(path):
        out["bytes"] = int(st.st_size)
        out["files"] = 1
        out["newest_mtime"] = float(st.st_mtime)
        return out
    out["newest_mtime"] = float(st.st_mtime)
    stack = [path]
    while stack:
        cur = stack.pop()
        out["dirs"] += 1
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if _is_reparse_or_link(e):
                    out["skipped_links"] += 1
                    continue
                est = e.stat(follow_symlinks=False)
                if est.st_mtime > out["newest_mtime"]:
                    out["newest_mtime"] = float(est.st_mtime)
                if e.is_dir(follow_symlinks=False):
                    stack.append(e.path)
                else:
                    out["bytes"] += int(est.st_size)
                    out["files"] += 1
            except OSError:
                continue
    return out


def _agent_candidate_id(path: str) -> str:
    norm = os.path.normcase(os.path.abspath(path)).replace("\\", "/")
    return "a_" + hashlib.sha1(norm.encode("utf-8")).hexdigest()[:8]


def _agent_arcname(provider: str, root: str, path: str) -> str:
    try:
        rel = os.path.relpath(path, root) if root else os.path.basename(path)
    except ValueError:
        rel = os.path.basename(path)
    rel = rel.replace("\\", "/")
    while rel.startswith("../"):
        rel = rel[3:]
    return f"{provider}/{rel}"


def _agent_candidate(provider: str, root: str, path: str, kind: str, size: int, files: int,
                     newest: float, now_ts: float, bucket: str, reason: str) -> dict:
    return {
        "id": _agent_candidate_id(path), "provider": provider, "bucket": bucket, "path": path,
        "kind": kind, "bytes": int(size), "files": int(files),
        "newest_mtime": _iso_from_ts(newest),
        "age_days": round(max(0.0, (now_ts - newest) / 86400.0), 2) if newest else 0.0,
        "action": "delete", "status": "planned", "reason": reason,
        "arcname": _agent_arcname(provider, root, path),
    }


def _claude_tree_has_protected(path: str) -> bool:
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        parent = os.path.basename(cur)
        for e in entries:
            try:
                if _is_reparse_or_link(e):
                    continue
                if is_claude_protected_name(e.name, parent):
                    return True
                if e.is_dir(follow_symlinks=False):
                    stack.append(e.path)
            except OSError:
                continue
    return False


def _scan_claude_agent(root: str, *, keep_days: int, project_filter: str,
                       now_ts: float, protected_out: list[dict]) -> dict:
    import fnmatch
    cutoff = now_ts - keep_days * 86400.0
    abs_root = os.path.abspath(root) if root else ""
    info = {"root": abs_root, "exists": bool(abs_root and os.path.isdir(abs_root)),
            "project_count": 0, "projects": [], "candidates": [], "protected": []}
    projects_dir = os.path.join(abs_root, "projects") if abs_root else ""
    if not projects_dir or not os.path.isdir(projects_dir):
        return info
    try:
        with os.scandir(projects_dir) as it:
            proj_entries = [e for e in it if e.is_dir(follow_symlinks=False) and not _is_reparse_or_link(e)]
    except OSError:
        proj_entries = []
    pat = (project_filter or "*").lower()
    matched = [e for e in sorted(proj_entries, key=lambda x: x.name.lower())
               if fnmatch.fnmatch(e.name.lower(), pat)]
    info["project_count"] = len(matched)
    for pd in matched:
        m = _measure_agent_tree(pd.path)
        stats = {"name": pd.name, "path": pd.path, "bytes": m["bytes"], "files": m["files"],
                 "newest_mtime": _iso_from_ts(m["newest_mtime"]), "transcripts": 0, "candidates": 0}
        bucket = f"claude:{pd.name}"
        stack = [pd.path]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    entries = sorted(list(it), key=lambda x: x.name.lower())
            except OSError:
                continue
            parent_name = os.path.basename(cur)
            for e in entries:
                try:
                    if _is_reparse_or_link(e):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name.lower() in CLAUDE_CACHE_DIR_NAMES:
                            if not _claude_tree_has_protected(e.path):
                                cm = _measure_agent_tree(e.path)
                                if cm["exists"] and cm["newest_mtime"] < cutoff:
                                    cand = _agent_candidate("claude", abs_root, e.path, "dir",
                                                            cm["bytes"], cm["files"], cm["newest_mtime"],
                                                            now_ts, bucket, "STALE_CLAUDE_CACHE")
                                    info["candidates"].append(cand)
                                    stats["candidates"] += 1
                                    continue
                            stack.append(e.path)
                        else:
                            stack.append(e.path)
                    else:
                        st = e.stat(follow_symlinks=False)
                        if e.name.lower().endswith(".jsonl"):
                            stats["transcripts"] += 1
                        if is_claude_protected_name(e.name, parent_name):
                            entry = {"provider": "claude", "path": e.path, "name": e.name,
                                     "reason": "CLAUDE_PROTECTED"}
                            info["protected"].append(entry)
                            protected_out.append(entry)
                            continue
                        if e.name.lower().endswith(".jsonl") and st.st_mtime < cutoff:
                            cand = _agent_candidate("claude", abs_root, e.path, "file",
                                                    st.st_size, 1, st.st_mtime, now_ts,
                                                    bucket, "STALE_CLAUDE_TRANSCRIPT")
                            info["candidates"].append(cand)
                            stats["candidates"] += 1
                except OSError:
                    continue
        info["projects"].append(stats)
    return info


def _scan_codex_agent(root: str, *, keep_days: int, now_ts: float,
                      protected_out: list[dict]) -> dict:
    cutoff = now_ts - keep_days * 86400.0
    abs_root = os.path.abspath(root) if root else ""
    info = {"root": abs_root, "exists": bool(abs_root and os.path.isdir(abs_root)),
            "targets": [], "candidates": [], "protected": [], "hard_protected": [],
            "report_only": [],
            "report_only_totals": {"name": CODEX_REPORT_ONLY, "path": "", "exists": False,
                                   "bytes": 0, "mib": 0.0, "files": 0, "rows": 0,
                                   "latest_mtime": ""}}
    for name in CODEX_HARD_PROTECTED:
        hp = os.path.join(abs_root, name) if abs_root else ""
        info["hard_protected"].append({"name": name, "path": hp,
                                        "present": bool(hp and os.path.lexists(hp))})
    if not info["exists"]:
        return info
    for tname in CODEX_SAFE_TARGETS:
        tpath = os.path.join(abs_root, tname)
        tm = _measure_agent_tree(tpath)
        target = {"name": tname, "path": tpath, "exists": tm["exists"], "bytes": tm["bytes"],
                  "files": tm["files"], "newest_mtime": _iso_from_ts(tm["newest_mtime"]),
                  "candidate_count": 0, "candidate_bytes": 0}
        if tm["exists"] and os.path.isdir(tpath):
            stack = [tpath]
            while stack:
                cur = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        entries = sorted(list(it), key=lambda x: x.name.lower())
                except OSError:
                    continue
                for e in entries:
                    try:
                        if _is_reparse_or_link(e):
                            continue
                        if is_codex_hard_protected_name(e.name):
                            entry = {"provider": "codex", "path": e.path, "name": e.name,
                                     "reason": "CODEX_HARD_PROTECTED"}
                            info["protected"].append(entry)
                            protected_out.append(entry)
                            continue
                        em = _measure_agent_tree(e.path)
                        if not em["exists"]:
                            continue
                        if em["newest_mtime"] < cutoff:
                            isdir = e.is_dir(follow_symlinks=False)
                            cand = _agent_candidate("codex", abs_root, e.path,
                                                    "dir" if isdir else "file", em["bytes"],
                                                    em["files"], em["newest_mtime"], now_ts,
                                                    f"codex:{tname}", "STALE_CODEX_TARGET")
                            info["candidates"].append(cand)
                            target["candidate_count"] += 1
                            target["candidate_bytes"] += cand["bytes"]
                        elif e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                    except OSError:
                        continue
        info["targets"].append(target)
    rpath = os.path.join(abs_root, CODEX_REPORT_ONLY)
    rm = _measure_agent_tree(rpath)
    totals = info["report_only_totals"]
    totals["path"] = rpath
    totals["exists"] = rm["exists"]
    totals["bytes"] = int(rm["bytes"])
    totals["mib"] = round(rm["bytes"] / (1024.0 * 1024.0), 2)
    totals["files"] = int(rm["files"])
    totals["latest_mtime"] = _iso_from_ts(rm["newest_mtime"])
    rows = []
    if rm["exists"] and os.path.isdir(rpath):
        try:
            with os.scandir(rpath) as it:
                entries = [e for e in it if not _is_reparse_or_link(e)]
        except OSError:
            entries = []
        for e in entries:
            em = _measure_agent_tree(e.path)
            if not em["exists"]:
                continue
            rows.append({"name": e.name, "path": e.path,
                         "kind": "dir" if e.is_dir(follow_symlinks=False) else "file",
                         "bytes": int(em["bytes"]),
                         "mib": round(em["bytes"] / (1024.0 * 1024.0), 2),
                         "files": int(em["files"]),
                         "latest_mtime": _iso_from_ts(em["newest_mtime"])})
    rows.sort(key=lambda r: (-r["bytes"], r["name"].lower()))
    info["report_only"] = rows
    totals["rows"] = len(rows)
    return info


def analyze_agent_sessions(claude_root: Optional[str] = None, codex_root: Optional[str] = None, *,
                           providers: Iterable[str] = ("claude", "codex"),
                           keep_days: int = DEFAULT_AGENT_KEEP_DAYS,
                           project_filter: str = "*",
                           now: Optional[float] = None) -> dict:
    """Read-only plan for Claude/Codex session cleanup. Nothing is deleted here.
    Report-only (.chatgpt-projects) and hard-protected items are never candidates."""
    now_ts = time.time() if now is None else float(now)
    prov: list[str] = []
    for p in providers:
        p = str(p).strip().lower()
        if p and p not in prov:
            prov.append(p)
    unknown = [p for p in prov if p not in ("claude", "codex")]
    if unknown:
        raise ValueError(f"unknown provider(s): {', '.join(unknown)} (supported: claude, codex)")
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    croot = claude_root if claude_root is not None else os.path.join(home, ".claude")
    xroot = codex_root if codex_root is not None else os.path.join(home, ".codex")
    protected_all: list[dict] = []
    result: dict = {
        "mode": "AgentSessions",
        "scanned_at": _iso_from_ts(now_ts),
        "providers": prov,
        "keep_days": int(keep_days),
        "project_filter": project_filter,
        "read_only": True,
        "dry_run": True,
        "applied": False,
        "claude": None,
        "codex": None,
        "candidates": [],
        "candidate_count": 0,
        "candidate_bytes": 0,
        "claude_candidate_count": 0,
        "codex_candidate_count": 0,
        "report_only_count": 0,
        "report_only_bytes": 0,
        "report_only_files": 0,
        "protected_count": 0,
        "all_protected": [],
    }
    if "claude" in prov:
        result["claude"] = _scan_claude_agent(croot, keep_days=int(keep_days),
                                              project_filter=project_filter, now_ts=now_ts,
                                              protected_out=protected_all)
        result["candidates"].extend(result["claude"]["candidates"])
        result["claude_candidate_count"] = len(result["claude"]["candidates"])
    if "codex" in prov:
        result["codex"] = _scan_codex_agent(xroot, keep_days=int(keep_days), now_ts=now_ts,
                                            protected_out=protected_all)
        result["candidates"].extend(result["codex"]["candidates"])
        result["codex_candidate_count"] = len(result["codex"]["candidates"])
        result["report_only_count"] = len(result["codex"]["report_only"])
        result["report_only_bytes"] = int(result["codex"]["report_only_totals"]["bytes"])
        result["report_only_files"] = int(result["codex"]["report_only_totals"]["files"])
    result["candidates"].sort(key=lambda c: (-c["bytes"], c["path"].lower()))
    result["candidate_count"] = len(result["candidates"])
    result["candidate_bytes"] = sum(c["bytes"] for c in result["candidates"])
    result["protected_count"] = len(protected_all)
    result["all_protected"] = protected_all
    result["note"] = ("DRY-RUN only - pass --apply / -Apply to delete. "
                      "Protected, recent and report-only items are never touched.")
    return result


def _collect_archive_files(result: dict) -> list[tuple[str, str]]:
    files: list[tuple[str, str]] = []
    for c in result["candidates"]:
        if c["kind"] == "file":
            files.append((c["arcname"], c["path"]))
        else:
            base_arc = c["arcname"].rstrip("/")
            stack = [c["path"]]
            while stack:
                cur = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        entries = sorted(list(it), key=lambda x: x.name.lower())
                except OSError:
                    continue
                for e in entries:
                    try:
                        if _is_reparse_or_link(e):
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            rel = os.path.relpath(e.path, c["path"]).replace(os.sep, "/")
                            files.append((base_arc + "/" + rel, e.path))
                    except OSError:
                        continue
    return files


def _verify_agent_archive(zip_path: str, expected: dict[str, tuple[int, str]]) -> tuple[bool, str]:
    """Re-open the ZIP and compare member bytes + SHA-256 against pre-archive source hashes."""
    import zipfile
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            if len(names) != len(expected) or set(names) != set(expected.keys()):
                return False, f"member set mismatch ({len(names)} vs {len(expected)})"
            for name in names:
                exp_size, exp_hash = expected[name]
                h = hashlib.sha256()
                size = 0
                with zf.open(name, "r") as fh:
                    while True:
                        chunk = fh.read(1024 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        h.update(chunk)
                if size != exp_size or h.hexdigest().lower() != exp_hash.lower():
                    return False, f"hash mismatch: {name}"
    except Exception as exc:  # noqa: BLE001 - any archive/read failure is a verification failure
        return False, f"{type(exc).__name__}: {exc}"
    return True, ""


def _is_within(path: str, root: str) -> bool:
    try:
        p = os.path.normcase(os.path.abspath(path))
        r = os.path.normcase(os.path.abspath(root))
        return p == r or p.startswith(r.rstrip("\\/") + os.sep)
    except (OSError, ValueError):
        return False


def _is_strictly_within(path: str, root: str) -> bool:
    """Strict containment: the root itself is never a candidate.
    Parity with win-sweep.ps1 Test-TempPathWithin (returns $false when path == root)."""
    if not _is_within(path, root):
        return False
    try:
        return os.path.normcase(os.path.abspath(path)) != os.path.normcase(os.path.abspath(root))
    except (OSError, ValueError):
        return False


def execute_agent_sessions(plan: dict, *, apply: bool = False,
                           archive_to: Optional[str] = None) -> dict:
    """Apply or dry-run an AgentSessions plan. Deletes ONLY when apply=True.
    With archive_to: ZIP -> SHA-256 round-trip verify -> only then delete."""
    result = json.loads(json.dumps(plan))  # deep copy
    result["applied"] = False
    result["deleted_count"] = 0
    result["deleted_bytes"] = 0
    result["errors"] = []
    result["archive"] = None
    if not apply:
        if archive_to:
            result["archive"] = {"path": os.path.abspath(archive_to),
                                 "created": False, "verified": False,
                                 "note": "DRY-RUN - archive not created"}
        return result
    roots: dict[str, str] = {}
    if result.get("claude"):
        roots["claude"] = result["claude"]["root"]
    if result.get("codex"):
        roots["codex"] = result["codex"]["root"]
    protected_paths = {os.path.normcase(os.path.abspath(p["path"]))
                       for p in result.get("all_protected", [])}
    valid: list[dict] = []
    for c in result["candidates"]:
        root = roots.get(c["provider"], "")
        if (not root or not _is_within(c["path"], root)
                or os.path.normcase(os.path.abspath(c["path"])) in protected_paths):
            result["errors"].append(f"REFUSED: {c['path']}")
            c["status"] = "refused"
            continue
        valid.append(c)
    if archive_to:
        archive_path = os.path.abspath(archive_to)
        parent = os.path.dirname(archive_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.path.exists(archive_path):
            os.remove(archive_path)
        files = _collect_archive_files({**result, "candidates": valid})
        expected: dict[str, tuple[int, str]] = {}
        for arc, src in files:
            expected[arc] = (os.path.getsize(src), _sha256_file(src))
        import zipfile
        try:
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arc, src in files:
                    zf.write(src, arc)
        except Exception as exc:  # noqa: BLE001
            result["archive"] = {"path": archive_path, "created": False, "verified": False,
                                 "error": f"{type(exc).__name__}: {exc}"}
            result["errors"].append("ARCHIVE_WRITE_FAILED")
            return result
        verified, verr = _verify_agent_archive(archive_path, expected)
        result["archive"] = {"path": archive_path, "bytes": os.path.getsize(archive_path),
                             "sha256": _sha256_file(archive_path), "verified": bool(verified),
                             "member_count": len(files), "created": True}
        if not verified:
            result["archive"]["error"] = verr
            result["errors"].append("ARCHIVE_VERIFY_FAILED: " + verr)
            return result
    for c in valid:
        if not os.path.lexists(c["path"]):
            c["status"] = "missing"
            continue
        try:
            if c["kind"] == "dir":
                shutil.rmtree(c["path"])
            else:
                os.unlink(c["path"])
            c["status"] = "deleted"
            result["deleted_count"] += 1
            result["deleted_bytes"] += int(c["bytes"])
        except OSError as exc:
            c["status"] = "error"
            result["errors"].append(f"{c['path']}: {exc}")
    result["applied"] = True
    result["dry_run"] = False
    result["note"] = ("APPLIED - verified archive created before deletion." if archive_to
                      else "APPLIED - candidate deletion completed.")
    return result


def render_agent_sessions_report(result: dict) -> str:
    dry = not result.get("applied", False)
    label = "DRY-RUN" if dry else "APPLY"
    lines = [f"=== win-sweep AgentSessions ({label}) ===  keepDays {result['keep_days']} · "
             f"providers {','.join(result.get('providers', []))} · filter {result.get('project_filter', '*')}"]
    cl = result.get("claude")
    if cl is not None:
        ccnt = len(cl.get("candidates", []))
        cbytes = sum(c["bytes"] for c in cl.get("candidates", []))
        tr = sum(int(p.get("transcripts", 0)) for p in cl.get("projects", []))
        lines.append(f"Claude root: {cl['root']} · exists {cl['exists']} · projects {cl['project_count']} · "
                     f"transcripts {tr} · candidates {ccnt} ({human_bytes(cbytes)})")
    cx = result.get("codex")
    if cx is not None:
        xcnt = len(cx.get("candidates", []))
        xbytes = sum(c["bytes"] for c in cx.get("candidates", []))
        tot = cx.get("report_only_totals", {})
        lines.append(f"Codex root: {cx['root']} · exists {cx['exists']} · candidates {xcnt} ({human_bytes(xbytes)}) · "
                     f".chatgpt-projects report-only {tot.get('mib', 0.0):.2f} MiB ({tot.get('files', 0)} files)")
    lines.append("")
    for c in result.get("candidates", []):
        tag = c.get("status", "planned")
        lines.append(f"  [{tag:8}] {c['provider']:6} · {c['kind']:4} · {human_bytes(c['bytes'])} · "
                     f"{c['age_days']:.1f}d · {c['bucket']} · {c['path']}")
    if not result.get("candidates"):
        lines.append("  (no stale candidates)")
    for r in (cx or {}).get("report_only", [])[:10]:
        lines.append(f"  [report-only] {CODEX_REPORT_ONLY}/{r['name']} · {r['mib']:.2f} MiB · "
                     f"{r['files']} files · latest {r['latest_mtime']}")
    for p in result.get("all_protected", [])[:20]:
        lines.append(f"  [protected] {p['provider']} · {p['name']} ({p['reason']}) · {p['path']}")
    if cx:
        present = [h["name"] for h in cx.get("hard_protected", []) if h.get("present")]
        if present:
            lines.append("  [hard-protected, never touched] " + ", ".join(present))
    arch = result.get("archive")
    if arch:
        if arch.get("verified"):
            lines.append(f"Archive: {arch['path']} · {human_bytes(arch.get('bytes', 0))} · "
                         f"sha256 {arch.get('sha256', '')} · verified ({arch.get('member_count', 0)} members)")
        elif arch.get("created") is False:
            lines.append(f"Archive: {arch['path']} (not created in dry-run)")
        else:
            lines.append(f"Archive: {arch.get('path', '')} · VERIFY FAILED · {arch.get('error', '')}")
    if dry:
        lines.append(f"Summary: {result['candidate_count']} candidates ({human_bytes(result['candidate_bytes'])}) · "
                     f"report-only {result.get('report_only_files', 0)} files · protected {result.get('protected_count', 0)} · "
                     f"nothing was deleted (DRY-RUN; pass -Apply to delete)")
    else:
        lines.append(f"Summary: deleted {result.get('deleted_count', 0)}/{result['candidate_count']} candidates "
                     f"({human_bytes(result.get('deleted_bytes', 0))}) · errors {len(result.get('errors', []))}")
        for e in result.get("errors", []):
            lines.append("  ! " + e)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 9. Safe PowerShell command generator (injection-resistant quoting)
# ---------------------------------------------------------------------------

class UnsafePathError(ValueError):
    """A path that cannot be represented safely as a PowerShell literal."""


# PowerShell treats both the ASCII single quote and Unicode typographic single
# quotes as string delimiters -> each one must be doubled to escape it.
_PS_SINGLE_QUOTE_DOUBLES = {
    "'": "''",
    "\u2018": "\u2018\u2018",
    "\u2019": "\u2019\u2019",
    "\u201a": "\u201a\u201a",
    "\u201b": "\u201b\u201b",
}


def ps_single_quote(value: str) -> str:
    """Quote a value safely as a PowerShell single-quoted literal.
    - Doubles `'` and the four Unicode smart single quotes.
    - Inside single quotes `$`, backtick and `"` are not expanded, so the literal is safe.
    - Control characters (NUL, newline, ...) are rejected outright.
    """
    if value == "":
        raise UnsafePathError("an empty path cannot be quoted as a PowerShell literal.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise UnsafePathError(f"path contains a control character (U+{code:04X}); refusing to generate a command.")
    escaped = "".join(_PS_SINGLE_QUOTE_DOUBLES.get(ch, ch) for ch in value)
    return "'" + escaped + "'"


def ps_preview_command(path: str, *, is_dir: bool = True) -> str:
    """Dry-run preview: Remove-Item -WhatIf."""
    q = ps_single_quote(path)
    rec = " -Recurse" if is_dir else ""
    return f"Remove-Item -LiteralPath {q}{rec} -Force -WhatIf"


def ps_recycle_command(path: str, *, is_dir: bool = True) -> str:
    """Move to the Windows Recycle Bin (.NET Microsoft.VisualBasic.FileIO.FileSystem)."""
    q = ps_single_quote(path)
    fn = "DeleteDirectory" if is_dir else "DeleteFile"
    ui = "[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs"
    rec = "[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin"
    return f"Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::{fn}({q}, {ui}, {rec})"


def _safe_comment(text: str) -> str:
    return "".join(" " if (ord(c) < 0x20 or ord(c) == 0x7F) else c for c in text)


def build_ps_commands(findings: Iterable[Finding], *, script_name: str = r".\win-sweep.ps1") -> list[dict]:
    """Build a reviewable PowerShell command bundle per finding (skips NEVER_TOUCH)."""
    out: list[dict] = []
    for f in findings:
        if f.category == CATEGORY_NEVER_TOUCH:
            continue
        q = ps_single_quote(f.path)
        item = {
            "id": f.id,
            "category": f.category,
            "action": f.action,
            "path": f.path,
            "size_bytes": f.size_bytes,
            "size_human": human_bytes(f.size_bytes),
            "reason": f.reason,
            "preview_cmd": None,
            "cleaner_preview_cmd": None,
            "cleaner_apply_cmd": None,
            "recycle_cmd": None,
            "review_cmds": [],
        }
        if f.action == ACTION_RECYCLE:
            item["preview_cmd"] = ps_preview_command(f.path, is_dir=True)
            item["cleaner_preview_cmd"] = f"{script_name} -Mode Clean -Id {ps_single_quote(f.id)} -WhatIf"
            item["cleaner_apply_cmd"] = f"{script_name} -Mode Clean -Apply -Id {ps_single_quote(f.id)}"
            item["recycle_cmd"] = ps_recycle_command(f.path, is_dir=True)
        else:
            review = [f"Get-ChildItem -LiteralPath {q} -Force | Select-Object -First 20 Name,Length,LastWriteTime"]
            if f.is_git:
                review += [
                    f"git -C {q} status --short",
                    f"git -C {q} log --oneline -5",
                    f"git -C {q} worktree list",
                ]
            item["review_cmds"] = review
        out.append(item)
    return out


def render_ps_bundle(commands: list[dict], *, header_note: str = "") -> str:
    """PowerShell script text that a human reviews before copying and running."""
    lines: list[str] = []
    lines.append("# ============================================================")
    lines.append("# win-sweep GenCommands — review bundle")
    lines.append("# Rule: (1) preview (-WhatIf) first -> (2) move to Recycle Bin after checking")
    lines.append("#   (no permanent-delete commands are generated - Recycle Bin / quarantine only)")
    if header_note:
        lines.append(f"# {_safe_comment(header_note)}")
    lines.append("# ============================================================")
    lines.append("")
    for idx, c in enumerate(commands, 1):
        lines.append("")
        lines.append(f"# [{idx}/{len(commands)}] {c['category']} · {c['size_human']} · {_safe_comment(c['path'])}")
        lines.append(f"# reason: {_safe_comment(c['reason'])}  (id: {c['id']})")
        if c["action"] == ACTION_RECYCLE:
            lines.append("# preview (nothing is deleted):")
            lines.append(c["preview_cmd"])
            lines.append("# win-sweep preview -> apply (Recycle Bin move + audit log):")
            lines.append("# " + c["cleaner_preview_cmd"])
            lines.append("# " + c["cleaner_apply_cmd"])
            lines.append("# direct Recycle Bin move (uncomment after checking the preview above):")
            lines.append("# " + c["recycle_cmd"])
        else:
            lines.append("# manual review only (not an automatic cleanup target):")
            for rc in c["review_cmds"]:
                lines.append(rc)
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 10. Safe execution (dry-run default · quarantine move only, no permanent delete)
# ---------------------------------------------------------------------------

def _current_newest_mtime(path: str) -> float:
    newest = 0.0
    try:
        st = os.stat(path, follow_symlinks=False)
        newest = st.st_mtime
    except OSError:
        return 0.0
    if os.path.isdir(path) and not os.path.islink(path):
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            for d in dirnames:
                try:
                    m = os.stat(os.path.join(dirpath, d), follow_symlinks=False).st_mtime
                    if m > newest:
                        newest = m
                except OSError:
                    pass
            for fn in filenames:
                try:
                    m = os.stat(os.path.join(dirpath, fn), follow_symlinks=False).st_mtime
                    if m > newest:
                        newest = m
                except OSError:
                    pass
    return newest


def _unique_dest(run_dir: str, name: str) -> str:
    dest = os.path.join(run_dir, name)
    if not os.path.exists(dest):
        return dest
    i = 2
    while True:
        cand = os.path.join(run_dir, f"{name}__{i}")
        if not os.path.exists(cand):
            return cand
        i += 1


def execute_clean(
    findings: Iterable[Finding],
    *,
    apply: bool = False,
    quarantine_dir: Optional[str] = None,
    recycle_fn: Optional[Callable[[str], Optional[bool]]] = None,
    now: Optional[float] = None,
    min_age_hours: float = 24.0,
    only_ids: Optional[set[str]] = None,
) -> dict:
    """
    Dry-run by default. Even with apply=True nothing is permanently deleted:
      - if quarantine_dir is given, move items there (reversible)
      - otherwise call recycle_fn (equivalent to the Recycle Bin move in win-sweep.ps1)
    NEVER_TOUCH / review findings are never touched under any circumstances.
    """
    now = time.time() if now is None else float(now)
    eligible: list[Finding] = []
    for f in findings:
        if only_ids is not None and f.id not in only_ids:
            continue
        if f.action == ACTION_RECYCLE and f.category in (
            CATEGORY_SAFE_CACHE, CATEGORY_REBUILDABLE_DEP, CATEGORY_STALE_TMP
        ):
            eligible.append(f)

    items: list[dict] = []
    planned = sum(f.size_bytes for f in eligible)
    if not apply:
        for f in eligible:
            items.append({"id": f.id, "path": f.path, "category": f.category,
                          "status": "planned", "bytes": f.size_bytes})
        return {"dry_run": True, "items": items, "planned_bytes": planned,
                "reclaimed_bytes": 0, "quarantine_run_dir": None}

    if not quarantine_dir and recycle_fn is None:
        raise ValueError("apply=True requires quarantine_dir or recycle_fn (there is no permanent-delete mode).")

    run_dir: Optional[str] = None
    manifest: list[dict] = []
    reclaimed = 0
    if quarantine_dir:
        stamp = _dt.datetime.fromtimestamp(now).strftime("%Y%m%d-%H%M%S")
        run_dir = os.path.join(os.path.abspath(quarantine_dir), stamp)
        os.makedirs(run_dir, exist_ok=True)

    for f in eligible:
        path = f.path
        rec = {"id": f.id, "path": path, "category": f.category, "bytes": f.size_bytes}
        if not os.path.lexists(path):
            rec.update(status="missing")
            items.append(rec)
            continue
        if os.path.islink(path):
            rec.update(status="skipped", reason="SYMLINK_NOT_ALLOWED")
            items.append(rec)
            continue
        newest = _current_newest_mtime(path)
        if newest > 0 and (now - newest) / 3600.0 < min_age_hours:
            rec.update(status="skipped", reason="CHANGED_SINCE_SCAN")
            items.append(rec)
            continue
        try:
            if quarantine_dir is not None and run_dir is not None:
                dest = _unique_dest(run_dir, os.path.basename(path.rstrip(os.sep)) or "item")
                shutil.move(path, dest)
                rec.update(status="quarantined", quarantine_path=dest)
                manifest.append({"original_path": path, "quarantine_path": dest,
                                 "category": f.category, "bytes": f.size_bytes, "id": f.id})
            else:
                res = recycle_fn(path)  # type: ignore[misc]
                if res is False:
                    rec.update(status="failed", reason="RECYCLE_FN_RETURNED_FALSE")
                else:
                    rec.update(status="recycled")
            if rec["status"] in ("quarantined", "recycled"):
                reclaimed += f.size_bytes
        except Exception as exc:  # noqa: BLE001 - one failed item must not stop the batch
            rec.update(status="failed", reason=str(exc))
        items.append(rec)

    if run_dir is not None:
        with open(os.path.join(run_dir, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"created_at": now, "items": manifest}, fh, ensure_ascii=False, indent=2)

    return {
        "dry_run": False,
        "items": items,
        "planned_bytes": planned,
        "reclaimed_bytes": reclaimed,
        "quarantine_run_dir": run_dir,
    }


# ---------------------------------------------------------------------------
# 11. Human-readable report rendering
# ---------------------------------------------------------------------------

def render_scan_report(result: ScanResult, *, top: int = 20) -> str:
    lines = [f"=== win-sweep Scan === roots {len(result.roots)} · "
             f"total {human_bytes(result.total_bytes)} · files {result.total_files:,} · "
             f"took {result.scan_seconds:.2f}s"]
    reclaim_total = sum(f.size_bytes for f in result.findings if f.action == ACTION_RECYCLE)
    by_cat: dict[str, int] = {}
    for f in result.findings:
        by_cat[f.category] = by_cat.get(f.category, 0) + f.size_bytes
    lines.append(f"Reclaimable (Recycle Bin candidates): {human_bytes(reclaim_total)}")
    for cat in (CATEGORY_SAFE_CACHE, CATEGORY_REBUILDABLE_DEP, CATEGORY_STALE_TMP, CATEGORY_ORPHAN, CATEGORY_NEVER_TOUCH):
        if cat in by_cat:
            cnt = sum(1 for f in result.findings if f.category == cat)
            lines.append(f"  - {cat}: {human_bytes(by_cat[cat])} ({cnt})")
    lines.append("")
    shown = 0
    for f in result.findings:
        if shown >= top:
            break
        tag = f.action.upper()
        lines.append(f"[{tag}] {f.category} · {human_bytes(f.size_bytes)} · {f.path}")
        lines.append(f"         reason: {f.reason} · files {f.file_count} · age {f.age_hours:.1f}h · id {f.id}")
        shown += 1
    if len(result.findings) > shown:
        lines.append(f"... and {len(result.findings) - shown} more (use --json for all)")
    if result.errors:
        lines.append(f"{len(result.errors)} read errors (e.g. {result.errors[0]})")
    return "\n".join(lines)


def render_delta_report(delta: dict, *, top: int = 10) -> str:
    sign = "+" if delta["total_delta_bytes"] >= 0 else ""
    lines = [f"=== win-sweep Storage Delta === "
             f"{human_bytes(delta['total_before'])} → {human_bytes(delta['total_after'])} "
             f"({sign}{human_bytes(delta['total_delta_bytes'])}, files {delta['file_delta']:+d})"]
    lines.append("")
    lines.append("[Folders that grew - direct files]")
    if delta["growth"]:
        for g in delta["growth"][:top]:
            new = " (new folder)" if g["is_new_dir"] else ""
            lines.append(f"  +{human_bytes(g['delta_bytes'])}  {g['path']}{new}")
    else:
        lines.append("  (no growth / below threshold)")
    lines.append("")
    lines.append("[New top-level folders]")
    if delta["new_dirs"]:
        for d in delta["new_dirs"][:top]:
            lines.append(f"  +{human_bytes(d['bytes'])}  {d['path']}  ({d['files']:,} files)")
    else:
        lines.append("  (none)")
    if delta["shrunk"]:
        lines.append("")
        lines.append("[Folders that shrank]")
        for s in delta["shrunk"][:top]:
            lines.append(f"  {human_bytes(s['delta_bytes'])}  {s['path']}")
    if delta["removed_dirs"]:
        lines.append("")
        lines.append("[Removed top-level folders]")
        for d in delta["removed_dirs"][:top]:
            lines.append(f"  -{human_bytes(d['bytes'])}  {d['path']}")
    if delta["categories"]:
        lines.append("")
        lines.append("[Reclaimable candidates by category]")
        for cat, v in delta["categories"].items():
            lines.append(f"  {cat}: {human_bytes(v['before'])} → {human_bytes(v['after'])} "
                         f"({'+' if v['delta'] >= 0 else ''}{human_bytes(v['delta'])})")
    return "\n".join(lines)


def render_command_plan(items: list[dict]) -> str:
    lines = ["=== win-sweep Clean Plan ==="]
    if not items:
        lines.append("  No items eligible for cleanup.")
        return "\n".join(lines)
    for it in items:
        lines.append(f"  [{it['status']}] {it.get('category', '')} · {human_bytes(it.get('bytes', 0))} · {it['path']}"
                     + (f" — {it['reason']}" if it.get("reason") else ""))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 12. CLI
# ---------------------------------------------------------------------------

def _load_findings_from_snapshot(snap: dict) -> list[Finding]:
    out = []
    for d in snap.get("findings", []):
        out.append(Finding(**{k: d.get(k) for k in Finding.__dataclass_fields__ if k in d}))
    return out


def _cmd_scan(args: argparse.Namespace) -> int:
    res = scan_roots(args.root, min_age_hours=args.min_age_hours)
    snap = make_snapshot(res)
    delta = None
    prev_path = None
    saved_path = None
    if args.compare:
        prev_path, prev = args.compare, load_snapshot(args.compare)
        delta = diff_snapshots(prev, snap, top_n=args.top)
    elif args.snapshot_dir:
        os.makedirs(args.snapshot_dir, exist_ok=True)
        today = _dt.datetime.fromtimestamp(res.scanned_at).strftime("%Y-%m-%d")
        today_path = os.path.join(args.snapshot_dir, f"snapshot-{today}.json")
        prev_found = load_previous_snapshot(args.snapshot_dir, exclude_path=today_path)
        if prev_found:
            prev_path, prev = prev_found
            delta = diff_snapshots(prev, snap, top_n=args.top)
        saved_path = save_snapshot(snap, args.snapshot_dir, date_str=today)
        prune_snapshots(args.snapshot_dir, keep=30)
    if args.json:
        out = {"snapshot_path": saved_path, "delta": delta, "scan": snap}
        print(json.dumps(out, ensure_ascii=False))
        return 0
    print(render_scan_report(res, top=args.top))
    if delta:
        print()
        print(render_delta_report(delta, top=args.top))
        if prev_path:
            print(f"\nBaseline snapshot: {prev_path}")
    if saved_path:
        print(f"Snapshot saved: {saved_path}")
    return 0


def _cmd_clean(args: argparse.Namespace) -> int:
    res = scan_roots(args.root, min_age_hours=args.min_age_hours)
    only = set(args.id) if args.id else None
    result = execute_clean(
        res.findings, apply=args.apply, quarantine_dir=args.quarantine_dir,
        min_age_hours=args.min_age_hours, only_ids=only,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
        return 0
    print(render_command_plan(result["items"]))
    if result["dry_run"]:
        print(f"\nDRY-RUN - nothing was moved. Planned size: {human_bytes(result['planned_bytes'])}")
        print("Apply for real (quarantine move): --apply --quarantine-dir <folder>")
    else:
        print(f"\nMoved: {human_bytes(result['reclaimed_bytes'])} · quarantine location: {result['quarantine_run_dir']}")
    return 0


def _cmd_delta(args: argparse.Namespace) -> int:
    prev = load_snapshot(args.before)
    curr = load_snapshot(args.after)
    delta = diff_snapshots(prev, curr, top_n=args.top)
    if args.json:
        print(json.dumps(delta, ensure_ascii=False))
    else:
        print(render_delta_report(delta, top=args.top))
    return 0


def _cmd_gen_cmds(args: argparse.Namespace) -> int:
    res = scan_roots(args.root, min_age_hours=args.min_age_hours)
    cmds = build_ps_commands(res.findings)
    bundle = render_ps_bundle(cmds, header_note=f"roots: {', '.join(res.roots)}")
    if args.out:
        with open(args.out, "w", encoding="utf-8-sig", newline="\n") as fh:
            fh.write(bundle)
        print(f"PowerShell command bundle saved: {args.out} ({len(cmds)} items, preview first)")
    else:
        print(bundle)
    return 0


def _cmd_memory(args: argparse.Namespace) -> int:
    with open(args.file, "r", encoding="utf-8-sig") as fh:
        snap = json.load(fh)
    analysis = analyze_memory_snapshot(
        snap, runaway_mb=args.runaway_mb, warn_free_percent=args.warn_free,
        warn_used_percent=args.warn_used, crit_used_percent=args.crit_used,
        warn_free_gib=args.warn_free_gib, crit_free_gib=args.crit_free_gib,
    )
    if args.json:
        print(json.dumps(analysis, ensure_ascii=False))
    else:
        print(render_memory_report(analysis))
    return 0


def _cmd_memcheck(args: argparse.Namespace) -> int:
    with open(args.file, "r", encoding="utf-8-sig") as fh:
        snap = json.load(fh)
    result = analyze_memcheck(snap, top_n=args.top)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_memcheck_report(result))
    return 0


def _cmd_duplicates(args: argparse.Namespace) -> int:
    groups, errors = find_large_duplicates(
        args.root, min_size=int(args.min_mb * 1024 * 1024), top_n=args.top)
    if args.json:
        print(json.dumps({"groups": groups, "errors": errors}, ensure_ascii=False))
    else:
        print(f"=== Large duplicate file candidates (>= {args.min_mb:g} MB) - {len(groups)} groups ===")
        for g in groups:
            print(f"  wasted {human_bytes(g['wasted_bytes'])} · {g['count']} x {human_bytes(g['size_bytes'])}")
            for p in g["paths"][:6]:
                print(f"    - {p}")
    return 0


def _cmd_storage_monitor(args: argparse.Namespace) -> int:
    env = None
    targets = storage_targets(env, temp_limit_gib=args.temp_limit_gib)
    if args.root:
        # test hook: --root key=path[:limit_gib] replaces the target list
        cr = []
        for spec in args.root:
            bits = spec.split("=", 1)
            key = bits[0]
            rest = bits[1] if len(bits) > 1 else ""
            if ":" in rest and rest.rsplit(":", 1)[1].replace(".", "", 1).isdigit():
                path, lim = rest.rsplit(":", 1)
                lim = float(lim)
            else:
                path, lim = rest, 1e9
            cr.append({"key": key, "name": key, "path": path, "limit_gib": lim})
        targets = cr
    history = args.history
    previous = {}
    if history and os.path.exists(history):
        previous = previous_storage_bytes(read_jsonl(history))
    result = analyze_storage_monitor(targets, previous, growth_limit_gib=args.growth_limit_gib)
    if history:
        record_storage_sample(history, result)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_storage_monitor_report(result))
    return 0


def _cmd_memory_trend(args: argparse.Namespace) -> int:
    if args.samples:
        samples = read_jsonl(args.samples)
    elif args.file:
        with open(args.file, "r", encoding="utf-8-sig") as fh:
            samples = json.load(fh)
    else:
        samples = []
    analysis = analyze_memory_trend(samples, boot_id=args.boot_id, high_memory_percent=args.high_memory_percent)
    if args.json:
        print(json.dumps(analysis, ensure_ascii=False))
    else:
        print(render_memory_trend_report(analysis))
    return 0


def _cmd_orphans(args: argparse.Namespace) -> int:
    if args.procs:
        procs = read_jsonl(args.procs)
    else:
        with open(args.file, "r", encoding="utf-8-sig") as fh:
            procs = json.load(fh)
    result = find_orphan_processes(procs)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_orphan_report(result))
    return 0


def _cmd_archive_verify(args: argparse.Namespace) -> int:
    result = verify_archive_bundle(args.bundle, args.drive)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_archive_verify_report(result))
    return 0 if result["ok"] else 2


def _cmd_temp_dryrun(args: argparse.Namespace) -> int:
    result = analyze_temp_cleanup(args.temp_root, min_age_hours=args.min_age_hours)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_temp_dryrun_report(result))
    return 0


def _cmd_temp_clean(args: argparse.Namespace) -> int:
    result = plan_temp_clean(args.temp_root, min_age_hours=args.min_age_hours,
                             active_paths=args.active_path or [])
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_temp_clean_report(result))
    return 0


def _cmd_hygiene(args: argparse.Namespace) -> int:
    plan = analyze_hygiene(spotify_prefs=args.spotify_prefs, brave_user_data=args.brave_user_data,
                           temp_root=args.temp_root, brave_max_gb=args.brave_max_gb,
                           vs_hygiene_gib=args.vs_hygiene_gib, brave_running=bool(args.brave_running))
    if args.emit_scheduled_task_script:
        plan["scheduled_task_script"] = render_scheduled_task_script()
    result = execute_hygiene(plan, apply=bool(args.apply))
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_hygiene_report(result))
    return 0


def _cmd_repo_audit(args: argparse.Namespace) -> int:
    prots = args.protected_repo if args.protected_repo else list(DEFAULT_PROTECTED_REPOS)
    result = analyze_repo_audit(args.documents_root, protected_repos=prots)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_repo_audit_report(result))
    return 0


def _cmd_work_sweep(args: argparse.Namespace) -> int:
    try:
        result = plan_work_sweep(args.work_root, min_age_days=args.min_age_days,
                                 protect_source_pdf=bool(args.protect_source_pdf),
                                 sync_audit=not bool(args.no_sync_audit))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_work_sweep_report(result))
    return 0


def _cmd_venv_audit(args: argparse.Namespace) -> int:
    roots = args.root if args.root else [os.path.join(os.path.expanduser("~"), "Documents")]
    result = analyze_venv_audit(roots, max_depth=args.max_depth)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_venv_audit_report(result))
    return 0


def _cmd_agent_sessions(args: argparse.Namespace) -> int:
    providers = [p.strip().lower() for p in str(args.providers or "claude,codex").split(",") if p.strip()]
    try:
        plan = analyze_agent_sessions(args.claude_root, args.codex_root, providers=providers,
                                      keep_days=args.keep_days, project_filter=args.project_filter)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = execute_agent_sessions(plan, apply=bool(args.apply), archive_to=args.archive_to)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_agent_sessions_report(result))
    if result.get("errors"):
        return 2
    return 0


def _cmd_highlights(args: argparse.Namespace) -> int:
    result = analyze_storage_highlights(temp_root=args.temp_root, local_root=args.local_root,
                                        brave_user_data=args.brave_user_data,
                                        brave_warn_gib=args.brave_warn_gib,
                                        vs_temp_warn_gib=args.vs_temp_warn_gib)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print("=== win-sweep Storage Highlights ===")
        for line in render_storage_highlights(result):
            print(line)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cleaner_core.py", description="win-sweep cross-platform reference core")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan folders + classify (+ snapshot/delta)")
    s.add_argument("--root", action="append", required=True)
    s.add_argument("--snapshot-dir", default=None)
    s.add_argument("--compare", default=None, help="previous snapshot JSON to compare against")
    s.add_argument("--min-age-hours", type=float, default=24.0)
    s.add_argument("--top", type=int, default=15)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_cmd_scan)

    c = sub.add_parser("clean", help="dry-run by default · --apply moves to quarantine only")
    c.add_argument("--root", action="append", required=True)
    c.add_argument("--min-age-hours", type=float, default=24.0)
    c.add_argument("--apply", action="store_true")
    c.add_argument("--quarantine-dir", default=None)
    c.add_argument("--id", action="append", default=None)
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=_cmd_clean)

    d = sub.add_parser("delta", help="growth delta between two snapshots")
    d.add_argument("--before", required=True)
    d.add_argument("--after", required=True)
    d.add_argument("--top", type=int, default=10)
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=_cmd_delta)

    g = sub.add_parser("gen-cmds", help="generate reviewable PowerShell commands (WhatIf first)")
    g.add_argument("--root", action="append", required=True)
    g.add_argument("--min-age-hours", type=float, default=24.0)
    g.add_argument("--out", default=None)
    g.set_defaults(func=_cmd_gen_cmds)

    m = sub.add_parser("memory", help="analyze win-sweep.ps1 memory JSON")
    m.add_argument("--file", required=True)
    m.add_argument("--runaway-mb", type=float, default=2048.0)
    m.add_argument("--warn-free", type=float, default=10.0)
    m.add_argument("--warn-used", type=float, default=70.0)
    m.add_argument("--crit-used", type=float, default=85.0)
    m.add_argument("--warn-free-gib", type=float, default=8.0)
    m.add_argument("--crit-free-gib", type=float, default=4.0)
    m.add_argument("--json", action="store_true")
    m.set_defaults(func=_cmd_memory)

    mc = sub.add_parser("memcheck", help="v0.7 read-only RAM pressure + duplicate worker/orphan engine report")
    mc.add_argument("--file", required=True, help="memory snapshot JSON (RAM fields + processes)")
    mc.add_argument("--top", type=int, default=DEFAULT_MEMCHECK_TOP)
    mc.add_argument("--json", action="store_true")
    mc.set_defaults(func=_cmd_memcheck)

    q = sub.add_parser("duplicates", help="large duplicate file candidates")
    q.add_argument("--root", action="append", required=True)
    q.add_argument("--min-mb", type=float, default=100.0)
    q.add_argument("--top", type=int, default=20)
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=_cmd_duplicates)

    sm = sub.add_parser("storage-monitor", help="StorageMonitor v2.1 read-only pass (SIZE_LIMIT/RAPID_GROWTH)")
    sm.add_argument("--root", action="append", default=None, help="override target: key=path[:limit_gib]")
    sm.add_argument("--history", default=None, help="JSONL history file (30-day retention)")
    sm.add_argument("--temp-limit-gib", type=float, default=DEFAULT_TEMP_LIMIT_GIB)
    sm.add_argument("--growth-limit-gib", type=float, default=DEFAULT_GROWTH_LIMIT_GIB)
    sm.add_argument("--json", action="store_true")
    sm.set_defaults(func=_cmd_storage_monitor)

    mt = sub.add_parser("memory-trend", help="MemoryMonitor v1.2 leak trend (FirstGiB/LastGiB/DeltaGiB)")
    mt.add_argument("--samples", default=None, help="samples JSONL (one MemoryTrend sample per line)")
    mt.add_argument("--file", default=None, help="samples JSON array")
    mt.add_argument("--boot-id", default=None)
    mt.add_argument("--high-memory-percent", type=float, default=DEFAULT_HIGH_MEMORY_PERCENT)
    mt.add_argument("--json", action="store_true")
    mt.set_defaults(func=_cmd_memory_trend)

    orp = sub.add_parser("orphans", help="orphan process report (report only, never kills)")
    orp.add_argument("--file", default=None, help="processes JSON array")
    orp.add_argument("--procs", default=None, help="processes JSONL")
    orp.add_argument("--json", action="store_true")
    orp.set_defaults(func=_cmd_orphans)

    av = sub.add_parser("archive-verify", help="retired folder Drive ZIP/SHA-256 round-trip verifier (read-only)")
    av.add_argument("--bundle", required=True)
    av.add_argument("--drive", default=None)
    av.add_argument("--json", action="store_true")
    av.set_defaults(func=_cmd_archive_verify)

    td = sub.add_parser("temp-dryrun", help="safe Temp cleanup dry-run (never deletes)")
    td.add_argument("--temp-root", required=True)
    td.add_argument("--min-age-hours", type=float, default=24.0)
    td.add_argument("--json", action="store_true")
    td.set_defaults(func=_cmd_temp_dryrun)

    tc = sub.add_parser("temp-clean", help="v0.4 TempClean plan (dry-run; apply lives in win-sweep.ps1)")
    tc.add_argument("--temp-root", required=True)
    tc.add_argument("--min-age-hours", type=float, default=DEFAULT_TEMP_MIN_AGE_HOURS)
    tc.add_argument("--active-path", action="append", default=None,
                    help="path mentioned by a running process (marks ACTIVE_PROCESS)")
    tc.add_argument("--json", action="store_true")
    tc.set_defaults(func=_cmd_temp_clean)

    ws = sub.add_parser("work-sweep", help="v0.5 WorkSweep plan (work\\packages, render cache, test .exe; dry-run)")
    ws.add_argument("--work-root", default=DEFAULT_WORK_ROOT)
    ws.add_argument("--min-age-days", type=float, default=DEFAULT_WORK_MIN_AGE_DAYS)
    ws.add_argument("--no-protect-source-pdf", dest="protect_source_pdf", action="store_false", default=True)
    ws.add_argument("--no-sync-audit", dest="no_sync_audit", action="store_true",
                    help="skip the read-only cloud-synced folder warning walk entirely")
    ws.add_argument("--json", action="store_true")
    ws.set_defaults(func=_cmd_work_sweep)

    va = sub.add_parser("venv-audit", help="v0.6 read-only .venv inventory (MB, Python version, key packages)")
    va.add_argument("--root", action="append", default=None, help="folder to search (repeatable; default ~/Documents)")
    va.add_argument("--max-depth", type=int, default=DEFAULT_VENV_MAX_DEPTH)
    va.add_argument("--json", action="store_true")
    va.set_defaults(func=_cmd_venv_audit)

    hy = sub.add_parser("hygiene", help="v0.4 recurrence prevention (Spotify prefs / Brave Cache / VS Temp)")
    hy.add_argument("--spotify-prefs", default=None)
    hy.add_argument("--brave-user-data", default=None)
    hy.add_argument("--temp-root", default=None)
    hy.add_argument("--brave-max-gb", type=float, default=DEFAULT_BRAVE_MAX_GB)
    hy.add_argument("--vs-hygiene-gib", type=float, default=DEFAULT_VS_HYGIENE_GIB)
    hy.add_argument("--brave-running", action="store_true")
    hy.add_argument("--emit-scheduled-task-script", action="store_true")
    hy.add_argument("--apply", action="store_true")
    hy.add_argument("--json", action="store_true")
    hy.set_defaults(func=_cmd_hygiene)

    ra = sub.add_parser("repo-audit", help="v0.4 Documents duplicate/protected repo audit (report only)")
    ra.add_argument("--documents-root", required=True)
    ra.add_argument("--protected-repo", action="append", default=None,
                    help="protected main project folder name (repeatable; default K-PoF RnE)")
    ra.add_argument("--json", action="store_true")
    ra.set_defaults(func=_cmd_repo_audit)

    ag = sub.add_parser("agent-sessions",
                        help="v0.3 Claude/Codex session cleanup (dry-run default; --apply to delete)")
    ag.add_argument("--providers", default="claude,codex")
    ag.add_argument("--claude-root", default=None)
    ag.add_argument("--codex-root", default=None)
    ag.add_argument("--keep-days", type=int, default=DEFAULT_AGENT_KEEP_DAYS)
    ag.add_argument("--project-filter", default="*")
    ag.add_argument("--archive-to", default=None)
    ag.add_argument("--apply", action="store_true")
    ag.add_argument("--json", action="store_true")
    ag.set_defaults(func=_cmd_agent_sessions)

    hl = sub.add_parser("highlights", help="v0.3 Brave Service Worker Cache + VS Temp telemetry")
    hl.add_argument("--temp-root", default=None)
    hl.add_argument("--local-root", default=None)
    hl.add_argument("--brave-user-data", default=None)
    hl.add_argument("--brave-warn-gib", type=float, default=DEFAULT_BRAVE_SW_CACHE_WARN_GIB)
    hl.add_argument("--vs-temp-warn-gib", type=float, default=DEFAULT_VS_TEMP_WARN_GIB)
    hl.add_argument("--json", action="store_true")
    hl.set_defaults(func=_cmd_highlights)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
