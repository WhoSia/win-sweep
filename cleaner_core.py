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
            if prunable and wt_path and os.path.abspath(wt_path) in nodes:
                out_paths.append(os.path.abspath(wt_path))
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

def analyze_memory_snapshot(snap: dict, *, runaway_mb: float = 2048.0,
                            wsl_warn_mb: float = 1024.0,
                            warn_free_percent: float = 10.0) -> dict:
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
    for p in top_processes:
        ws = float(p.get("working_set_mb", 0.0) or 0.0)
        if ws >= runaway_mb:
            runaway_procs.append(p)
            alerts.append(f"RUNAWAY_PROCESS: {p.get('name', '?')} (PID {p.get('pid', '?')}) {ws:.0f} MB")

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

    if len(alerts) == 0:
        status = "OK"
    elif free_pct < warn_free_percent / 2 or any(a.startswith("RUNAWAY") for a in alerts):
        status = "CRITICAL"
    else:
        status = "WARN"

    return {
        "timestamp": snap.get("timestamp", ""),
        "status": status,
        "total_mb": total_mb,
        "free_mb": free_mb,
        "used_mb": used_mb,
        "used_percent": round(used_pct, 1),
        "commit_mb": snap.get("commit_mb"),
        "commit_limit_mb": snap.get("commit_limit_mb"),
        "alerts": alerts,
        "suggestions": suggestions,
        "top_groups": groups[:10],
        "runaway_processes": runaway_procs,
        "wsl_warn": wsl_seen,
    }


def render_memory_report(analysis: dict) -> str:
    lines = []
    ts = analysis.get("timestamp") or "-"
    lines.append(f"=== win-sweep Memory [{analysis['status']}] {ts} ===")
    lines.append(f"RAM: used {analysis['used_mb']:.0f} MB / {analysis['total_mb']:.0f} MB "
                 f"({analysis['used_percent']:.1f}%) · free {analysis['free_mb']:.0f} MB")
    if analysis.get("commit_mb") is not None and analysis.get("commit_limit_mb") is not None:
        lines.append(f"Commit: {analysis['commit_mb']:.0f} / {analysis['commit_limit_mb']:.0f} MB")
    if analysis["top_groups"]:
        top = ", ".join(f"{g['name']} {g['working_set_mb']:.0f} MB" for g in analysis["top_groups"][:6])
        lines.append(f"Top groups: {top}")
    for a in analysis["alerts"]:
        lines.append(f"  ! {a}")
    for s in analysis["suggestions"]:
        lines.append(f"  -> {s}")
    if not analysis["alerts"]:
        lines.append("  no issues.")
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
    analysis = analyze_memory_snapshot(snap, runaway_mb=args.runaway_mb, warn_free_percent=args.warn_free)
    if args.json:
        print(json.dumps(analysis, ensure_ascii=False))
    else:
        print(render_memory_report(analysis))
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
    m.add_argument("--json", action="store_true")
    m.set_defaults(func=_cmd_memory)

    q = sub.add_parser("duplicates", help="large duplicate file candidates")
    q.add_argument("--root", action="append", required=True)
    q.add_argument("--min-mb", type=float, default=100.0)
    q.add_argument("--top", type=int, default=20)
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=_cmd_duplicates)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
