#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
win-sweep core unit tests (stdlib unittest only).
Run:  python3 -B -m unittest -v test_cleaner_core.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cleaner_core as cc  # noqa: E402
from cleaner_core import (  # noqa: E402
    Finding, UnsafePathError, analyze_memory_snapshot, build_ps_commands,
    diff_snapshots, execute_clean, find_large_duplicates, human_bytes,
    load_snapshot, make_snapshot, ps_preview_command, ps_recycle_command,
    ps_single_quote, render_delta_report, render_memory_report,
    render_ps_bundle, render_scan_report, save_snapshot, scan_roots,
    prune_snapshots,
)

DEFAULT_IGNORE = "node_modules/\n__pycache__/\n.pytest_cache/\n.venv/\nvenv/\ntarget/\n"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def write_bytes(path: str, data: bytes) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def write_text(path: str, text: str) -> str:
    return write_bytes(path, text.encode("utf-8"))


def _set_mtime(path: str, t: float) -> None:
    """Best-effort utime for aged test fixtures.

    On Windows ``os.utime(..., follow_symlinks=False)`` raises NotImplementedError
    (cpython#90648), so use the plain call for real files/folders there; symlinks
    are left untouched.
    """
    if os.path.islink(path):
        try:
            os.utime(path, (t, t), follow_symlinks=False)
        except (OSError, NotImplementedError):
            pass
        return
    try:
        os.utime(path, (t, t))
    except OSError:
        pass


def age_tree(path: str, hours: float, now: float | None = None) -> None:
    """Set every mtime in the tree (files and folders) to now - hours."""
    now = time.time() if now is None else now
    t = now - hours * 3600.0
    for dirpath, dirnames, filenames in os.walk(path, topdown=False):
        for fn in filenames:
            _set_mtime(os.path.join(dirpath, fn), t)
        for d in dirnames:
            dp = os.path.join(dirpath, d)
            if os.path.islink(dp):
                continue
            _set_mtime(dp, t)
    _set_mtime(path, t)


def git(args: list[str], cwd: str | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(["git", *args], cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc


def init_clean_repo(work_root: str, remotes_root: str, name: str = "app",
                    files: dict[str, str] | None = None,
                    ignore: str = DEFAULT_IGNORE, push: bool = True,
                    extra_commit: bool = False, dirty: bool = False) -> str:
    """Create a clean (by default) and pushed git repository."""
    repo = os.path.join(work_root, name)
    remote = os.path.join(remotes_root, name + ".git")
    os.makedirs(repo, exist_ok=True)
    git(["init", "--bare", "-q", remote])
    git(["init", "-q", "-b", "main", repo])
    git(["-C", repo, "config", "user.email", "test@example.com"])
    git(["-C", repo, "config", "user.name", "Tester"])
    git(["-C", repo, "config", "commit.gpgsign", "false"])
    write_text(os.path.join(repo, ".gitignore"), ignore)
    for rel, content in (files or {"src/app.py": "print('hello')\n"}).items():
        write_text(os.path.join(repo, rel), content)
    git(["-C", repo, "add", "-A"])
    git(["-C", repo, "commit", "-qm", "init"])
    if push:
        git(["-C", repo, "remote", "add", "origin", remote])
        git(["-C", repo, "push", "-q", "-u", "origin", "main"])
    if extra_commit:
        write_text(os.path.join(repo, "src", "extra.py"), "x = 1\n")
        git(["-C", repo, "add", "-A"])
        git(["-C", repo, "commit", "-qm", "unpushed"])
    if dirty:
        write_text(os.path.join(repo, "src", "app.py"), "print('changed')\n")
    return repo


def find(findings: list[Finding], path: str) -> Finding:
    for f in findings:
        if os.path.normcase(f.path) == os.path.normcase(os.path.abspath(path)):
            return f
    raise AssertionError(f"finding not found: {path}\ncurrent: {[x.path for x in findings]}")


def find_absent(findings: list[Finding], path: str) -> None:
    for f in findings:
        if os.path.normcase(f.path) == os.path.normcase(os.path.abspath(path)):
            raise AssertionError(f"must not be a candidate: {path} -> {f.category} {f.reason}")


PS_QUOTES = {"'", "\u2018", "\u2019", "\u201a", "\u201b"}


def ps_decode(token: str) -> str:
    """Decode a PowerShell single-quoted literal with the same rules (round-trip check)."""
    assert len(token) >= 2 and token[0] == "'" and token[-1] == "'", token
    inner = token[1:-1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch in PS_QUOTES:
            if i + 1 >= len(inner) or inner[i + 1] != ch:
                raise AssertionError(f"unescaped single quote: {token!r}")
            out.append(ch)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="win_sweep_test_")
        self.root = os.path.join(self.tmp, "scan")
        self.remotes = os.path.join(self.tmp, "remotes")
        os.makedirs(self.root)
        os.makedirs(self.remotes)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# 1. Safety guards & classification
# ---------------------------------------------------------------------------

class SafetyAndClassificationTests(TempCase):

    def test_safe_cache_classified_and_recyclable(self):
        pc = os.path.join(self.root, "Projects", "app", "__pycache__")
        write_bytes(os.path.join(pc, "mod.cpython-312.pyc"), b"x" * 300)
        write_bytes(os.path.join(self.root, "Projects", "app", "src", "main.py"), b"print(1)")
        age_tree(pc, 48)
        res = scan_roots([self.root])
        f = find(res.findings, pc)
        self.assertEqual(f.category, cc.CATEGORY_SAFE_CACHE)
        self.assertEqual(f.action, cc.ACTION_RECYCLE)
        self.assertEqual(f.size_bytes, len(b"x" * 300))
        self.assertEqual(f.file_count, 1)

    def test_clean_git_repo_allows_cache_and_rebuildable_deps(self):
        repo = init_clean_repo(self.root, self.remotes, "app", files={
            "src/app.py": "print(1)\n", "package.json": '{"name":"demo"}\n',
            "Cargo.toml": "[package]\nname='demo'\n", "pyproject.toml": "[project]\nname='demo'\n",
        })
        nm = os.path.join(repo, "node_modules")
        write_bytes(os.path.join(nm, "pkg", "index.js"), b"a" * 500)
        target = os.path.join(repo, "target")
        write_bytes(os.path.join(target, "debug", "demo.exe"), b"b" * 900)
        venv = os.path.join(repo, ".venv")
        write_bytes(os.path.join(venv, "lib", "site.py"), b"c" * 200)
        cache = os.path.join(repo, ".pytest_cache")
        write_bytes(os.path.join(cache, "README.md"), b"d" * 50)
        for p in (nm, target, venv, cache):
            age_tree(p, 48)
        res = scan_roots([self.root])
        self.assertEqual(find(res.findings, nm).category, cc.CATEGORY_REBUILDABLE_DEP)
        self.assertEqual(find(res.findings, target).category, cc.CATEGORY_REBUILDABLE_DEP)
        self.assertEqual(find(res.findings, venv).category, cc.CATEGORY_REBUILDABLE_DEP)
        self.assertEqual(find(res.findings, cache).category, cc.CATEGORY_SAFE_CACHE)
        self.assertEqual(find(res.findings, nm).size_bytes, 500)
        # source files are never candidates
        find_absent(res.findings, os.path.join(repo, "src"))
        find_absent(res.findings, os.path.join(repo, "src", "app.py"))

    def test_orphan_dep_without_manifest_is_review_only(self):
        nm = os.path.join(self.root, "loose", "node_modules")
        write_bytes(os.path.join(nm, "pkg", "a.js"), b"x" * 100)
        age_tree(nm, 48)
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_STALE_TMP)
        self.assertEqual(f.action, cc.ACTION_REVIEW)
        self.assertIn("ORPHAN_DEP_NO_MANIFEST", f.reason)
        # execute_clean must not move review items
        q = os.path.join(self.tmp, "quarantine")
        out = execute_clean(res.findings, apply=True, quarantine_dir=q, now=time.time())
        self.assertEqual(out["reclaimed_bytes"], 0)
        self.assertTrue(os.path.isdir(nm))

    def test_temp_dump_and_korean_new_folder_classified_stale(self):
        d1 = os.path.join(self.root, "Desktop", "tmp_agent_dump")
        write_bytes(os.path.join(d1, "notes.txt"), b"1" * 400)
        d2 = os.path.join(self.root, "Desktop", "새 폴더")
        write_bytes(os.path.join(d2, "copy.txt"), b"2" * 250)
        d3 = os.path.join(self.root, "Downloads", "claude_tmp_sandbox")
        write_bytes(os.path.join(d3, "out.log"), b"3" * 100)
        for d in (d1, d2, d3):
            age_tree(d, 48)
        res = scan_roots([self.root])
        for d, size in ((d1, 400), (d2, 250), (d3, 100)):
            f = find(res.findings, d)
            self.assertEqual(f.category, cc.CATEGORY_STALE_TMP, d)
            self.assertEqual(f.action, cc.ACTION_RECYCLE, d)
            self.assertEqual(f.size_bytes, size, d)
            self.assertIn("STALE_TEMP_DUMP", f.reason)

    def test_temp_name_with_manifest_is_never_touch(self):
        d = os.path.join(self.root, "Home", "tmp_real_project")
        write_text(os.path.join(d, "package.json"), '{"name":"keep"}')
        write_bytes(os.path.join(d, "index.js"), b"x" * 100)
        age_tree(d, 48)
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("TEMP_NAME_CONTAINS_PROJECT_FILES", f.reason)

    def test_temp_dir_with_sensitive_env_and_db_blocked(self):
        d1 = os.path.join(self.root, "Desktop", "tmp_env_dump")
        write_text(os.path.join(d1, ".env"), "API_KEY=secret\n")
        age_tree(d1, 48)
        d2 = os.path.join(self.root, "Desktop", "tmp_db_dump")
        write_bytes(os.path.join(d2, "cache.sqlite3"), b"SQLite format 3")
        age_tree(d2, 48)
        res = scan_roots([self.root])
        f1 = find(res.findings, d1)
        f2 = find(res.findings, d2)
        self.assertEqual(f1.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("PROTECTED_CONTENT_INSIDE", f1.reason)
        self.assertIn(".env", f1.reason)
        self.assertEqual(f2.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn(".sqlite3", f2.reason)

    def test_documents_tree_blocked(self):
        pc = os.path.join(self.root, "Documents", "project", "__pycache__")
        write_bytes(os.path.join(pc, "a.pyc"), b"x" * 100)
        nm = os.path.join(self.root, "Documents", "project", "node_modules")
        write_text(os.path.join(self.root, "Documents", "project", "package.json"), "{}")
        write_bytes(os.path.join(nm, "a.js"), b"x" * 100)
        for d in (pc, nm):
            age_tree(d, 48)
        res = scan_roots([self.root])
        for d in (pc, nm):
            f = find(res.findings, d)
            self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
            self.assertIn("PROTECTED_PATH", f.reason)

    def test_recently_modified_blocked(self):
        nm = os.path.join(self.root, "Projects", "app", "node_modules")
        write_text(os.path.join(self.root, "Projects", "app", "package.json"), "{}")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)  # just created -> mtime is now
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("RECENTLY_MODIFIED", f.reason)

    def test_active_lock_file_blocked(self):
        nm = os.path.join(self.root, "Projects", "app", "node_modules")
        write_text(os.path.join(self.root, "Projects", "app", "package.json"), "{}")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        age_tree(nm, 48)
        write_bytes(os.path.join(nm, ".lock"), b"")  # fresh lock file
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("ACTIVE_LOCK", f.reason)

    def test_old_lock_file_does_not_block(self):
        nm = os.path.join(self.root, "Projects", "app", "node_modules")
        write_text(os.path.join(self.root, "Projects", "app", "package.json"), "{}")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        write_bytes(os.path.join(nm, ".lock"), b"")
        age_tree(nm, 48)
        res = scan_roots([self.root])
        self.assertEqual(find(res.findings, nm).category, cc.CATEGORY_REBUILDABLE_DEP)

    def test_manual_hold_sentinel_blocked(self):
        d = os.path.join(self.root, "Desktop", "tmp_keep_me")
        write_bytes(os.path.join(d, "data.bin"), b"x" * 100)
        write_bytes(os.path.join(d, ".win_sweep_hold"), b"")
        age_tree(d, 48)
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("MANUAL_HOLD", f.reason)

    def test_active_process_blocked(self):
        nm = os.path.join(self.root, "Projects", "app", "node_modules")
        write_text(os.path.join(self.root, "Projects", "app", "package.json"), "{}")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        age_tree(nm, 48)
        res = scan_roots([self.root], process_checker=lambda p: p == nm)
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("ACTIVE_PROCESS", f.reason)

    def test_git_dirty_repo_blocked(self):
        repo = init_clean_repo(self.root, self.remotes, "dirty", dirty=True)
        nm = os.path.join(repo, "node_modules")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        age_tree(nm, 48)
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("GIT_DIRTY", f.reason)

    def test_git_unpushed_repo_blocked(self):
        repo = init_clean_repo(self.root, self.remotes, "unpushed", extra_commit=True)
        nm = os.path.join(repo, "node_modules")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        age_tree(nm, 48)
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("GIT_UNPUSHED", f.reason)

    def test_git_no_upstream_with_commit_blocked(self):
        repo = init_clean_repo(self.root, self.remotes, "nopush", push=False)
        nm = os.path.join(repo, "node_modules")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        age_tree(nm, 48)
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("GIT_UNPUSHED", f.reason)

    def test_git_tracked_files_blocked(self):
        repo = init_clean_repo(
            self.root, self.remotes, "tracked",
            ignore="__pycache__/\n",
            files={"Cargo.toml": "[package]\nname='t'\n", "target/keep.txt": "tracked\n"},
        )
        target = os.path.join(repo, "target")
        age_tree(target, 48)
        res = scan_roots([self.root])
        f = find(res.findings, target)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("TRACKED_IN_GIT", f.reason)

    def test_git_index_lock_blocked(self):
        repo = init_clean_repo(self.root, self.remotes, "locked")
        nm = os.path.join(repo, "node_modules")
        write_bytes(os.path.join(nm, "pkg.js"), b"x" * 100)
        age_tree(nm, 48)
        write_bytes(os.path.join(repo, ".git", "index.lock"), b"")
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("GIT_INDEX_LOCK", f.reason)

    def test_broken_worktree_link_is_orphan_review(self):
        wt = os.path.join(self.root, "Home", "feature-wt")
        write_text(os.path.join(wt, ".git"), "gitdir: /nonexistent/repo/.git/worktrees/feature-wt\n")
        write_bytes(os.path.join(wt, "code.py"), b"x" * 100)
        age_tree(wt, 48)
        res = scan_roots([self.root])
        f = find(res.findings, wt)
        self.assertEqual(f.category, cc.CATEGORY_ORPHAN)
        self.assertEqual(f.action, cc.ACTION_REVIEW)
        self.assertIn("BROKEN_WORKTREE_LINK", f.reason)
        self.assertTrue(f.is_git)

    def test_prunable_worktree_is_orphan_review(self):
        repo = init_clean_repo(self.root, self.remotes, "mainrepo")
        wt = os.path.join(self.root, "Home", "wt_feature")
        git(["-C", repo, "worktree", "add", "-q", wt, "-b", "feature"])
        os.unlink(os.path.join(wt, ".git"))  # makes git mark the worktree as prunable
        write_bytes(os.path.join(wt, "feature.py"), b"x" * 100)
        age_tree(wt, 48)
        res = scan_roots([self.root])
        f = find(res.findings, wt)
        self.assertEqual(f.category, cc.CATEGORY_ORPHAN)
        self.assertEqual(f.action, cc.ACTION_REVIEW)
        self.assertIn("PRUNABLE_WORKTREE", f.reason)

    def test_temp_dir_containing_git_repo_is_orphan_review(self):
        d = os.path.join(self.root, "Desktop", "tmp_cloned_repo")
        write_bytes(os.path.join(d, ".git", "HEAD"), b"ref: refs/heads/main\n")
        write_bytes(os.path.join(d, "readme.md"), b"x" * 100)
        age_tree(d, 48)
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_ORPHAN)
        self.assertEqual(f.action, cc.ACTION_REVIEW)
        self.assertIn("TEMP_DIR_IS_GIT_REPO", f.reason)

    def test_git_metadata_never_listed_as_finding(self):
        repo = init_clean_repo(self.root, self.remotes, "meta")
        write_bytes(os.path.join(repo, ".git", "objects", "blob"), b"x" * 20)
        res = scan_roots([self.root])
        for f in res.findings:
            self.assertNotEqual(os.path.basename(f.path).lower(), ".git")
            self.assertFalse(f.action == cc.ACTION_RECYCLE and ".git" in f.path.replace("\\", "/").split("/"))

    def test_nested_candidates_collapse_to_outermost(self):
        nm = os.path.join(self.root, "Projects", "app", "node_modules")
        write_text(os.path.join(self.root, "Projects", "app", "package.json"), "{}")
        write_bytes(os.path.join(nm, "pkg", "index.js"), b"x" * 100)
        nested_cache = os.path.join(nm, "pkg", "__pycache__")
        write_bytes(os.path.join(nested_cache, "z.pyc"), b"y" * 50)
        age_tree(nm, 48)
        res = scan_roots([self.root])
        f = find(res.findings, nm)
        self.assertEqual(f.category, cc.CATEGORY_REBUILDABLE_DEP)
        self.assertEqual(f.size_bytes, 150)
        find_absent(res.findings, nested_cache)

    def test_global_tool_cache_pip_npm_classified(self):
        pip_cache = os.path.join(self.root, "AppData", "Local", "pip", "cache")
        write_bytes(os.path.join(pip_cache, "wheels", "pkg.whl"), b"x" * 1000)
        npm_cache = os.path.join(self.root, "AppData", "Local", "npm-cache")
        write_bytes(os.path.join(npm_cache, "_cacache", "blob"), b"y" * 600)
        age_tree(pip_cache, 48)
        age_tree(npm_cache, 48)
        res = scan_roots([self.root])
        for d, size in ((pip_cache, 1000), (npm_cache, 600)):
            f = find(res.findings, d)
            self.assertEqual(f.category, cc.CATEGORY_SAFE_CACHE, d)
            self.assertEqual(f.action, cc.ACTION_RECYCLE, d)
            self.assertEqual(f.size_bytes, size, d)
            self.assertIn("GLOBAL_TOOL_CACHE", f.reason)

    def test_protected_system_segments_blocked(self):
        for rel in ("Windows/__pycache__", "AppData/Roaming/app/__pycache__",
                    "AppData/Local/Packages/app/__pycache__", "OneDrive/__pycache__",
                    ".ssh/__pycache__"):
            d = os.path.join(self.root, *rel.split("/"))
            write_bytes(os.path.join(d, "a.bin"), b"x" * 10)
            age_tree(d, 48)
        res = scan_roots([self.root])
        for rel in ("Windows/__pycache__", "AppData/Roaming/app/__pycache__",
                    "AppData/Local/Packages/app/__pycache__", "OneDrive/__pycache__",
                    ".ssh/__pycache__"):
            d = os.path.join(self.root, *rel.split("/"))
            f = find(res.findings, d)
            self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH, rel)
            self.assertIn("PROTECTED_PATH", f.reason, rel)

    def test_system_temp_root_itself_excluded_but_named_children_allowed(self):
        temp_root = os.path.join(self.root, "AppData", "Local", "Temp")
        write_bytes(os.path.join(temp_root, "oldfile.tmp"), b"x" * 50)
        age_tree(temp_root, 48)
        child = os.path.join(temp_root, "tmp_agent_leftover")
        write_bytes(os.path.join(child, "dump.bin"), b"y" * 120)
        age_tree(child, 48)
        win_temp = os.path.join(self.root, "Windows", "Temp")
        write_bytes(os.path.join(win_temp, "old.tmp"), b"z" * 30)
        age_tree(win_temp, 48)
        res = scan_roots([self.root])
        # the standard temp root itself is not a candidate (so nested collapsing cannot hide children)
        find_absent(res.findings, temp_root)
        find_absent(res.findings, win_temp)
        # junk folders with recognizable names inside it are still classified
        fc = find(res.findings, child)
        self.assertEqual(fc.category, cc.CATEGORY_STALE_TMP)
        self.assertEqual(fc.action, cc.ACTION_RECYCLE)
        self.assertEqual(fc.size_bytes, 120)

    def test_total_bytes_rollup_and_reclaimable_totals(self):
        # clean project: __pycache__ 100 + .pytest_cache 50 -> reclaimable
        proj = os.path.join(self.root, "Projects", "p")
        write_text(os.path.join(proj, "package.json"), "{}")
        write_bytes(os.path.join(proj, "src", "a.js"), b"a" * 1000)
        write_bytes(os.path.join(proj, "__pycache__", "a.pyc"), b"b" * 100)
        write_bytes(os.path.join(proj, ".pytest_cache", "x"), b"c" * 50)
        write_bytes(os.path.join(proj, "node_modules", "m", "i.js"), b"d" * 500)
        dump = os.path.join(self.root, "Desktop", "tmp_dump")
        write_bytes(os.path.join(dump, "big.bin"), b"e" * 300)
        for d in (os.path.join(proj, "__pycache__"), os.path.join(proj, ".pytest_cache"),
                  os.path.join(proj, "node_modules"), dump):
            age_tree(d, 48)
        res = scan_roots([self.root])
        expected_total = len("{}") + 1000 + 100 + 50 + 500 + 300  # includes package.json (2 B)
        self.assertEqual(res.total_bytes, expected_total)
        reclaim = sum(f.size_bytes for f in res.findings if f.action == cc.ACTION_RECYCLE)
        self.assertEqual(reclaim, 100 + 50 + 500 + 300)
        # recyclable candidates sort first
        self.assertEqual(res.findings[0].action, cc.ACTION_RECYCLE)

    def test_missing_root_records_error(self):
        missing = os.path.join(self.tmp, "does_not_exist")
        res = scan_roots([missing])
        self.assertTrue(any("ROOT_NOT_FOUND" in e for e in res.errors))
        self.assertEqual(res.findings, [])


# ---------------------------------------------------------------------------
# 2. Snapshots & growth delta
# ---------------------------------------------------------------------------

class SnapshotDeltaTests(TempCase):

    def _base_tree(self) -> tuple[str, str]:
        proj = os.path.join(self.root, "Projects", "app")
        write_text(os.path.join(proj, "package.json"), "{}")
        write_bytes(os.path.join(proj, "src", "main.js"), b"a" * 100)
        data = os.path.join(proj, "data")
        write_bytes(os.path.join(data, "old.bin"), b"b" * 200)
        desktop = os.path.join(self.root, "Desktop")
        write_bytes(os.path.join(desktop, "readme.txt"), b"c" * 10)
        return proj, desktop

    def test_snapshot_roundtrip_and_prune(self):
        res = scan_roots([self.root])
        snap = make_snapshot(res)
        sd = os.path.join(self.tmp, "snaps")
        p = save_snapshot(snap, sd, date_str="2026-12-26")
        loaded = load_snapshot(p)
        self.assertEqual(loaded["total_bytes"], snap["total_bytes"])
        self.assertEqual(loaded["schema"], cc.SNAPSHOT_SCHEMA)
        self.assertEqual(set(loaded["dirs"]), set(snap["dirs"]))
        # no temp files left behind
        self.assertFalse(any(n.startswith(".snap-") for n in os.listdir(sd)))
        # prune: 35 -> 30 kept
        for day in range(1, 35):
            save_snapshot(snap, sd, date_str=f"2026-11-{day:02d}")
        save_snapshot(snap, sd, date_str="2026-12-26")  # another day
        removed = prune_snapshots(sd, keep=30)
        self.assertGreater(removed, 0)
        self.assertEqual(len(cc.list_snapshots(sd)), 30)

    def test_delta_detects_new_file_growth_and_new_dirs(self):
        proj, desktop = self._base_tree()
        snap_a = make_snapshot(scan_roots([self.root]))
        # 8000 B in a new folder, 700 B added to an existing folder
        write_bytes(os.path.join(desktop, "big_dump", "run1", "part1.bin"), b"x" * 5000)
        write_bytes(os.path.join(desktop, "big_dump", "run2", "part2.bin"), b"y" * 3000)
        write_bytes(os.path.join(proj, "data", "new.bin"), b"z" * 700)
        snap_b = make_snapshot(scan_roots([self.root]))
        delta = diff_snapshots(snap_a, snap_b, top_n=10)
        self.assertEqual(delta["total_delta_bytes"], 5000 + 3000 + 700)
        growth_paths = [g["path"] for g in delta["growth"]]
        run1 = os.path.join(desktop, "big_dump", "run1")
        data_dir = os.path.join(proj, "data")
        self.assertEqual(growth_paths[0], run1)
        self.assertEqual(delta["growth"][0]["delta_bytes"], 5000)
        self.assertIn(data_dir, growth_paths)
        self.assertTrue(delta["growth"][0]["is_new_dir"])
        # new top-level folder: Desktop exists -> big_dump is top-level
        self.assertEqual(delta["new_dirs"][0]["path"], os.path.join(desktop, "big_dump"))
        self.assertEqual(delta["new_dirs"][0]["bytes"], 8000)
        self.assertEqual(delta["new_dirs"][0]["files"], 2)
        # paths show up in the text report
        report = render_delta_report(delta)
        self.assertIn("run1", report)
        self.assertIn("big_dump", report)

    def test_delta_detects_removed_dir_and_shrink(self):
        proj, desktop = self._base_tree()
        old_dump = os.path.join(self.root, "Downloads", "old_dump")
        write_bytes(os.path.join(old_dump, "a.bin"), b"a" * 4000)
        write_bytes(os.path.join(self.root, "Downloads", "keep", "k.bin"), b"k" * 1000)
        snap_a = make_snapshot(scan_roots([self.root]))
        shutil.rmtree(old_dump)
        write_bytes(os.path.join(self.root, "Downloads", "keep", "k.bin"), b"k" * 100)  # 900 B smaller
        snap_b = make_snapshot(scan_roots([self.root]))
        delta = diff_snapshots(snap_a, snap_b, top_n=10)
        removed_paths = [d["path"] for d in delta["removed_dirs"]]
        self.assertIn(old_dump, removed_paths)
        self.assertEqual(delta["removed_dirs"][0]["bytes"], 4000)
        shrunk_paths = {s["path"]: s["delta_bytes"] for s in delta["shrunk"]}
        self.assertEqual(shrunk_paths.get(os.path.join(self.root, "Downloads", "keep")), -900)

    def test_delta_categories_diff(self):
        proj, _ = self._base_tree()
        snap_a = make_snapshot(scan_roots([self.root]))
        pc = os.path.join(proj, "__pycache__")
        write_bytes(os.path.join(pc, "m.pyc"), b"x" * 1234)
        age_tree(pc, 48)
        snap_b = make_snapshot(scan_roots([self.root]))
        delta = diff_snapshots(snap_a, snap_b)
        cat = delta["categories"][cc.CATEGORY_SAFE_CACHE]
        self.assertEqual(cat["before"], 0)
        self.assertEqual(cat["after"], 1234)
        self.assertEqual(cat["delta"], 1234)

    def test_delta_direct_attribution_leaf_only(self):
        proj, _ = self._base_tree()
        deep = os.path.join(proj, "src", "nested", "deep")
        os.makedirs(deep)
        snap_a = make_snapshot(scan_roots([self.root]))
        write_bytes(os.path.join(deep, "huge.bin"), b"h" * 2048)
        snap_b = make_snapshot(scan_roots([self.root]))
        delta = diff_snapshots(snap_a, snap_b, top_n=10)
        # growth is attributed only to the deep folder that holds the file -> no parent duplicate
        self.assertEqual(len(delta["growth"]), 1)
        self.assertEqual(delta["growth"][0]["path"], deep)
        self.assertEqual(delta["growth"][0]["delta_bytes"], 2048)


# ---------------------------------------------------------------------------
# 3. Dry-run · quarantine execution
# ---------------------------------------------------------------------------

class CleanExecutionTests(TempCase):

    def _mixed_workspace(self) -> dict[str, str]:
        repo = init_clean_repo(self.root, self.remotes, "app", files={
            "src/app.py": "print(1)\n", "package.json": "{}", "Cargo.toml": "[package]\nname='a'\n",
        })
        nm = os.path.join(repo, "node_modules")
        write_bytes(os.path.join(nm, "pkg", "i.js"), b"a" * 600)
        pc = os.path.join(repo, "__pycache__")
        write_bytes(os.path.join(pc, "a.pyc"), b"b" * 200)
        stray = os.path.join(self.root, "Home", "tmp_stray_dump")
        write_bytes(os.path.join(stray, "x.bin"), b"c" * 300)
        sensitive = os.path.join(self.root, "Home", "tmp_sensitive")
        write_text(os.path.join(sensitive, ".env"), "SECRET=1\n")
        docs = os.path.join(self.root, "Documents", "__pycache__")
        write_bytes(os.path.join(docs, "d.pyc"), b"d" * 100)
        fresh = os.path.join(self.root, "Home", "tmp_fresh")
        write_bytes(os.path.join(fresh, "f.bin"), b"e" * 100)
        orphan = os.path.join(self.root, "Home", "tmp_git_thing")
        write_bytes(os.path.join(orphan, ".git", "HEAD"), b"ref: refs/heads/main\n")
        for p in (nm, pc, stray, sensitive, docs, orphan):
            age_tree(p, 48)
        dirty_repo = init_clean_repo(self.root, self.remotes, "dirty", dirty=True)
        dirty_nm = os.path.join(dirty_repo, "node_modules")
        write_bytes(os.path.join(dirty_nm, "pkg", "i.js"), b"f" * 400)
        age_tree(dirty_nm, 48)
        return {"nm": nm, "pc": pc, "stray": stray, "sensitive": sensitive, "docs": docs,
                "fresh": fresh, "orphan": orphan, "dirty_nm": dirty_nm}

    def test_dry_run_never_mutates(self):
        paths = self._mixed_workspace()
        res = scan_roots([self.root])
        q = os.path.join(self.tmp, "quarantine")
        before = sorted(os.listdir(self.root))
        out = execute_clean(res.findings, apply=False, quarantine_dir=q, now=time.time())
        self.assertTrue(out["dry_run"])
        self.assertFalse(os.path.exists(q))  # the quarantine folder is not even created
        self.assertEqual(sorted(os.listdir(self.root)), before)
        for k in ("nm", "pc", "stray"):
            self.assertTrue(os.path.isdir(paths[k]), k)
        self.assertEqual(out["reclaimed_bytes"], 0)
        expected = find(res.findings, paths["nm"]).size_bytes + find(res.findings, paths["pc"]).size_bytes + find(res.findings, paths["stray"]).size_bytes
        self.assertEqual(out["planned_bytes"], expected)
        self.assertTrue(all(it["status"] == "planned" for it in out["items"]))

    def test_apply_quarantine_moves_only_recyclable(self):
        paths = self._mixed_workspace()
        res = scan_roots([self.root])
        q = os.path.join(self.tmp, "quarantine")
        out = execute_clean(res.findings, apply=True, quarantine_dir=q, now=time.time(), min_age_hours=24)
        self.assertFalse(out["dry_run"])
        moved = {it["path"] for it in out["items"] if it["status"] == "quarantined"}
        expected_moved = {os.path.abspath(paths["nm"]), os.path.abspath(paths["pc"]), os.path.abspath(paths["stray"])}
        self.assertEqual(moved, expected_moved)
        for k in ("nm", "pc", "stray"):
            self.assertFalse(os.path.exists(paths[k]), k)
        for k in ("sensitive", "docs", "fresh", "orphan", "dirty_nm"):
            self.assertTrue(os.path.exists(paths[k]), k)
        self.assertEqual(out["reclaimed_bytes"], 600 + 200 + 300)
        run_dir = out["quarantine_run_dir"]
        self.assertTrue(os.path.isdir(run_dir))
        self.assertTrue(os.path.isdir(os.path.join(run_dir, "node_modules")))
        self.assertTrue(os.path.isdir(os.path.join(run_dir, "__pycache__")))
        self.assertTrue(os.path.isdir(os.path.join(run_dir, "tmp_stray_dump")))
        with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual({m["original_path"] for m in manifest["items"]}, expected_moved)
        self.assertEqual(len(manifest["items"]), 3)

    def test_apply_respects_only_ids(self):
        paths = self._mixed_workspace()
        res = scan_roots([self.root])
        pick = find(res.findings, paths["pc"])
        q = os.path.join(self.tmp, "quarantine")
        out = execute_clean(res.findings, apply=True, quarantine_dir=q, now=time.time(),
                            only_ids={pick.id})
        self.assertEqual([it["path"] for it in out["items"]], [os.path.abspath(paths["pc"])])
        self.assertFalse(os.path.exists(paths["pc"]))
        self.assertTrue(os.path.exists(paths["nm"]))

    def test_apply_requires_destination(self):
        paths = self._mixed_workspace()
        res = scan_roots([self.root])
        with self.assertRaises(ValueError):
            execute_clean(res.findings, apply=True, now=time.time())

    def test_apply_skips_changed_since_scan(self):
        d = os.path.join(self.root, "Home", "tmp_will_change")
        write_bytes(os.path.join(d, "old.bin"), b"x" * 300)
        age_tree(d, 48)
        res = scan_roots([self.root])
        # a new file is added after the scan -> blocked by the pre-apply freshness recheck
        time.sleep(0.01)
        write_bytes(os.path.join(d, "new.bin"), b"y" * 10)
        q = os.path.join(self.tmp, "quarantine")
        out = execute_clean(res.findings, apply=True, quarantine_dir=q, now=time.time(), min_age_hours=24)
        self.assertEqual(out["reclaimed_bytes"], 0)
        self.assertTrue(os.path.isdir(d))
        self.assertEqual(out["items"][0]["status"], "skipped")
        self.assertEqual(out["items"][0]["reason"], "CHANGED_SINCE_SCAN")

    def test_recycle_fn_called_only_for_eligible(self):
        paths = self._mixed_workspace()
        res = scan_roots([self.root])
        called: list[str] = []

        def fake_recycle(p: str) -> bool:
            called.append(p)
            return True

        out = execute_clean(res.findings, apply=True, recycle_fn=fake_recycle, now=time.time())
        self.assertEqual({os.path.abspath(c) for c in called},
                         {os.path.abspath(paths["nm"]), os.path.abspath(paths["pc"]), os.path.abspath(paths["stray"])})
        self.assertTrue(all(it["status"] == "recycled" for it in out["items"]))
        self.assertEqual(out["reclaimed_bytes"], 1100)


# ---------------------------------------------------------------------------
# 4. PowerShell command generator / quoting safety
# ---------------------------------------------------------------------------

class PsCommandGeneratorTests(unittest.TestCase):

    def test_ps_quote_plain_space_korean_roundtrip(self):
        for p in (r"C:\Users\alice\Desktop\새 폴더\node_modules",
                  r"C:\Program Files (x86)\My App\target",
                  r"D:\a b c\__pycache__"):
            tok = ps_single_quote(p)
            self.assertEqual(ps_decode(tok), p)
            self.assertEqual(tok[0], "'")
            self.assertEqual(tok[-1], "'")

    def test_ps_quote_dollar_backtick_doublequote_literal_roundtrip(self):
        p = r'C:\tmp\$env:PATH `whoami` "quoted" $(calc.exe) @{x=1} %TEMP% & | > <'
        tok = ps_single_quote(p)
        self.assertEqual(ps_decode(tok), p)
        # inside single quotes $/backtick/double quote are not expanded -> no extra escaping
        self.assertEqual(tok, "'" + p + "'")

    def test_ps_quote_ascii_and_unicode_single_quotes_doubled(self):
        p = "C:\\Users\\alice\\O'Brien\\it\u2019s\\smart\u2018q\u201aq\u201bq"
        tok = ps_single_quote(p)
        inner = tok[1:-1]
        self.assertIn("O''Brien", inner)
        self.assertIn("it\u2019\u2019s", inner)
        self.assertIn("\u2018\u2018q", inner)
        self.assertIn("\u201a\u201aq", inner)
        self.assertIn("\u201b\u201bq", inner)
        self.assertEqual(ps_decode(tok), p)

    def test_ps_quote_injection_stays_single_literal(self):
        evil = "C:\\Users\\alice\\tmp\\x'; Remove-Item -LiteralPath 'C:\\' -Recurse -Force; # $(calc); `n"
        evil = evil.replace("`n", "")
        cmd = ps_preview_command(evil, is_dir=True)
        prefix = "Remove-Item -LiteralPath "
        suffix = " -Recurse -Force -WhatIf"
        self.assertTrue(cmd.startswith(prefix))
        self.assertTrue(cmd.endswith(suffix))
        token = cmd[len(prefix):-len(suffix)]
        # the command does not break out of the string; the whole path round-trips as one literal
        self.assertEqual(ps_decode(token), evil)
        self.assertEqual(cmd, prefix + token + suffix)
        rec = ps_recycle_command(evil, is_dir=True)
        self.assertEqual(rec.count("DeleteDirectory"), 1)

    def test_ps_quote_rejects_control_chars_and_empty(self):
        for bad in ("", "C:\\tmp\\a\nb", "C:\\tmp\\a\rb", "C:\\tmp\\a\x00b", "C:\\tmp\\a\tb"):
            with self.assertRaises(UnsafePathError, msg=repr(bad)):
                ps_single_quote(bad)

    def test_ps_preview_and_recycle_commands_format(self):
        p = r"C:\Users\alice\Projects\app\node_modules"
        prev = ps_preview_command(p, is_dir=True)
        self.assertEqual(prev, f"Remove-Item -LiteralPath {ps_single_quote(p)} -Recurse -Force -WhatIf")
        rec = ps_recycle_command(p, is_dir=True)
        self.assertIn("Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(", rec)
        self.assertIn("SendToRecycleBin", rec)
        self.assertIn(ps_single_quote(p), rec)

    def _findings(self):
        return [
            Finding(id="f_aaaaaaaa", path="C:\\Users\\alice\\Projects\\app\\node_modules",
                    category=cc.CATEGORY_REBUILDABLE_DEP, action=cc.ACTION_RECYCLE,
                    size_bytes=1_200_000, file_count=50, newest_mtime=1.0, age_hours=48.0,
                    reason="DEP: node_modules (parent manifest confirmed)", kind="node_modules"),
            Finding(id="f_bbbbbbbb", path="C:\\Users\\alice\\Desktop\\tmp broken's dump",
                    category=cc.CATEGORY_STALE_TMP, action=cc.ACTION_RECYCLE,
                    size_bytes=2000, file_count=2, newest_mtime=1.0, age_hours=50.0,
                    reason="STALE_TEMP_DUMP", kind="tmp broken's dump"),
            Finding(id="f_cccccccc", path="C:\\Users\\alice\\Home\\feature-wt",
                    category=cc.CATEGORY_ORPHAN, action=cc.ACTION_REVIEW,
                    size_bytes=0, file_count=0, newest_mtime=1.0, age_hours=90.0,
                    reason="BROKEN_WORKTREE_LINK", kind="feature-wt", is_git=True),
            Finding(id="f_dddddddd", path="C:\\Users\\alice\\Desktop\\tmp_secret",
                    category=cc.CATEGORY_NEVER_TOUCH, action=cc.ACTION_KEEP,
                    size_bytes=999, file_count=1, newest_mtime=1.0, age_hours=90.0,
                    reason="PROTECTED_CONTENT_INSIDE: .env", kind="tmp_secret"),
        ]

    def test_bundle_whatif_first_and_review_no_preview(self):
        cmds = build_ps_commands(self._findings())
        self.assertEqual([c["id"] for c in cmds], ["f_aaaaaaaa", "f_bbbbbbbb", "f_cccccccc"])
        recycle_items = [c for c in cmds if c["action"] == cc.ACTION_RECYCLE]
        review_items = [c for c in cmds if c["action"] == cc.ACTION_REVIEW]
        for c in recycle_items:
            self.assertTrue(c["preview_cmd"].endswith("-WhatIf"))
            self.assertIn(c["id"], c["cleaner_preview_cmd"])
            self.assertIn("-WhatIf", c["cleaner_preview_cmd"])
            self.assertIn("-Mode Clean -Apply", c["cleaner_apply_cmd"])
            self.assertIn("DeleteDirectory", c["recycle_cmd"])
        self.assertEqual(len(review_items), 1)
        self.assertIsNone(review_items[0]["preview_cmd"])
        self.assertIsNone(review_items[0]["recycle_cmd"])
        self.assertTrue(any("git -C" in x for x in review_items[0]["review_cmds"]))
        text = render_ps_bundle(cmds)
        # in the first recycle block the preview (-WhatIf) comes before the apply command
        self.assertLess(text.index("Remove-Item -LiteralPath"), text.index("cleaner_apply_cmd") if "cleaner_apply_cmd" in text else text.index("-Mode Clean -Apply"))
        self.assertIn("manual review only", text)
        self.assertIn("broken''s", text)  # single quote in the file name is escaped
        self.assertIn("win-sweep GenCommands", text)

    def test_bundle_excludes_never_touch(self):
        cmds = build_ps_commands(self._findings())
        self.assertNotIn("f_dddddddd", [c["id"] for c in cmds])
        text = render_ps_bundle(cmds)
        self.assertNotIn("tmp_secret", text)


# ---------------------------------------------------------------------------
# 5. Memory report parser
# ---------------------------------------------------------------------------

class MemoryParserTests(unittest.TestCase):

    def _critical(self) -> dict:
        return {
            "timestamp": "2026-12-26T13:05:00+09:00",
            "total_mb": 16384.0, "free_mb": 800.0, "used_mb": 15584.0, "used_percent": 95.1,
            "commit_mb": 18200.0, "commit_limit_mb": 22500.0,
            "top_processes": [
                {"name": "node", "pid": 1234, "working_set_mb": 2300.0, "private_mb": 2000.0, "cpu_s": 320.0},
                {"name": "msedge", "pid": 4321, "working_set_mb": 900.0, "private_mb": 700.0, "cpu_s": 40.0},
            ],
            "groups_mb": {"node": 5200.0, "msedge": 3100.0, "vmmemWSL": 3500.0, "claude": 500.0},
        }

    def _normal(self) -> dict:
        return {
            "timestamp": "2026-12-26T13:10:00+09:00",
            "total_mb": 16384.0, "free_mb": 9500.0, "used_mb": 6884.0, "used_percent": 42.0,
            "commit_mb": 9000.0, "commit_limit_mb": 22500.0,
            "top_processes": [{"name": "msedge", "pid": 1, "working_set_mb": 800.0}],
            "groups_mb": {"node": 900.0, "msedge": 1500.0, "vmmemWSL": 300.0},
        }

    def _simple(self, used_percent: float, free_mb: float, *, total_mb: float = 16384.0,
                top_processes=None, groups_mb=None) -> dict:
        return {
            "timestamp": "2026-12-30T23:56:28+09:00",
            "total_mb": total_mb, "free_mb": free_mb,
            "used_mb": total_mb - free_mb, "used_percent": used_percent,
            "commit_mb": 9000.0, "commit_limit_mb": 22500.0,
            "top_processes": top_processes or [],
            "groups_mb": groups_mb or {},
        }

    def test_memory_critical_alerts_and_wsl_suggestion(self):
        a = analyze_memory_snapshot(self._critical(), runaway_mb=2048.0, warn_free_percent=10.0)
        self.assertEqual(a["status"], "CRITICAL")
        joined = "\n".join(a["alerts"])
        self.assertIn("LOW_MEMORY", joined)
        self.assertIn("RUNAWAY_PROCESS", joined)
        self.assertIn("node", joined)
        self.assertIn("WSL_MEMORY", joined)
        self.assertIn("AI_DEV_GROUP_HIGH", joined)
        self.assertTrue(a["wsl_warn"])
        self.assertTrue(any("wsl --shutdown" in s for s in a["suggestions"]))
        self.assertEqual(a["top_groups"][0]["name"], "node")

    def test_memory_normal_is_ok(self):
        a = analyze_memory_snapshot(self._normal())
        self.assertEqual(a["status"], "OK")
        self.assertEqual(a["alerts"], [])
        self.assertFalse(a["wsl_warn"])

    def test_memory_render_contains_key_lines(self):
        text = render_memory_report(analyze_memory_snapshot(self._critical()))
        self.assertIn("win-sweep Memory [CRITICAL]", text)
        self.assertIn("RAM:", text)
        self.assertIn("wsl --shutdown", text)
        self.assertIn("Commit: 18200 / 22500 MB (80.9%)", text)

    def test_memory_compression_is_kernel_compression_not_runaway(self):
        # Real Windows log (2026-12-30): RAM 65.1% used, free 11231 MB,
        # Memory Compression 2465 MB (private 6 MB, CPU 0s) flagged as RUNAWAY_PROCESS + CRITICAL.
        snap = self._simple(
            65.1, 11231.0, total_mb=31744.0,
            top_processes=[
                {"name": "Memory Compression", "pid": 3788, "working_set_mb": 2465.0, "private_mb": 6.0, "cpu_s": 0.0},
                {"name": "brave", "pid": 19172, "working_set_mb": 1073.0, "private_mb": 800.0, "cpu_s": 45.0},
            ],
            groups_mb={"brave": 4610.0, "Memory Compression": 2465.0, "svchost": 1915.0},
        )
        a = analyze_memory_snapshot(snap)
        self.assertEqual(a["status"], "OK")
        self.assertEqual(a["pressure"], "OK")
        self.assertEqual(a["alerts"], [])
        self.assertEqual(a["runaway_processes"], [])
        self.assertEqual(len(a["kernel_compression"]), 1)
        kc = a["kernel_compression"][0]
        self.assertEqual(kc["category"], "Kernel Compression")
        self.assertEqual(kc["name"], "Memory Compression")
        self.assertEqual(kc["pid"], 3788)
        self.assertEqual(kc["working_set_mb"], 2465.0)
        self.assertEqual(kc["private_mb"], 6.0)
        text = render_memory_report(a)
        self.assertIn("win-sweep Memory [OK]", text)
        self.assertIn("[Kernel Compression] Memory Compression (PID 3788) 2465 MB working set (private 6 MB)", text)
        self.assertNotIn("RUNAWAY_PROCESS", text)

    def test_memory_thresholds_warn_band(self):
        # used >= 70% (free still above 8 GiB) -> WARN
        a = analyze_memory_snapshot(self._simple(72.0, 9175.0, total_mb=32768.0))
        self.assertEqual(a["pressure"], "WARN")
        self.assertEqual(a["status"], "WARN")
        self.assertEqual(a["alerts"], [])
        # free < 8 GiB (used below 70%) -> WARN
        a = analyze_memory_snapshot(self._simple(60.0, 6554.0))
        self.assertEqual(a["pressure"], "WARN")
        self.assertEqual(a["status"], "WARN")
        self.assertEqual(a["alerts"], [])

    def test_memory_thresholds_critical_band(self):
        # used >= 85% (free still above 4 GiB) -> CRITICAL even with no alerts
        a = analyze_memory_snapshot(self._simple(85.4, 4784.0, total_mb=32768.0))
        self.assertEqual(a["pressure"], "CRITICAL")
        self.assertEqual(a["status"], "CRITICAL")
        self.assertEqual(a["alerts"], [])
        # free < 4 GiB (used below 85%) -> CRITICAL
        a = analyze_memory_snapshot(self._simple(78.0, 3604.0))
        self.assertEqual(a["pressure"], "CRITICAL")
        self.assertEqual(a["status"], "CRITICAL")

    def test_memory_runaway_process_warns_but_is_not_critical_by_itself(self):
        snap = self._simple(60.0, 13107.0, total_mb=32768.0,
                            top_processes=[{"name": "node", "pid": 42, "working_set_mb": 2600.0}])
        a = analyze_memory_snapshot(snap)
        self.assertEqual(a["pressure"], "OK")
        self.assertEqual(a["status"], "WARN")
        self.assertEqual(len(a["runaway_processes"]), 1)
        self.assertTrue(any(x.startswith("RUNAWAY_PROCESS: node (PID 42) 2600 MB") for x in a["alerts"]))

    def test_memory_thresholds_are_overridable(self):
        snap = self._simple(72.0, 9175.0, total_mb=32768.0)
        a = analyze_memory_snapshot(snap, warn_used_percent=75.0, crit_used_percent=90.0)
        self.assertEqual(a["pressure"], "OK")
        self.assertEqual(a["status"], "OK")
        self.assertEqual(a["thresholds"]["warn_used_percent"], 75.0)
        self.assertEqual(a["thresholds"]["crit_used_percent"], 90.0)


# ---------------------------------------------------------------------------
# 6. Large duplicate detection
# ---------------------------------------------------------------------------

class DuplicateTests(TempCase):

    def test_find_large_duplicates_groups_and_wasted(self):
        content = os.urandom(4096)
        write_bytes(os.path.join(self.root, "a", "one.bin"), content)
        write_bytes(os.path.join(self.root, "b", "two.bin"), content)
        write_bytes(os.path.join(self.root, "c", "three.bin"), content)
        write_bytes(os.path.join(self.root, "d", "unique.bin"), os.urandom(4096))
        write_bytes(os.path.join(self.root, "e", "small.bin"), content[:512])
        groups, errors = find_large_duplicates([self.root], min_size=2048, sample_bytes=128)
        self.assertEqual(errors, [])
        self.assertEqual(len(groups), 1)
        g = groups[0]
        self.assertEqual(g["count"], 3)
        self.assertEqual(g["size_bytes"], 4096)
        self.assertEqual(g["wasted_bytes"], 8192)
        self.assertEqual(len(g["paths"]), 3)

    def test_find_large_duplicates_unique_none(self):
        write_bytes(os.path.join(self.root, "a.bin"), os.urandom(4096))
        write_bytes(os.path.join(self.root, "b.bin"), os.urandom(4096))
        groups, _ = find_large_duplicates([self.root], min_size=1024)
        self.assertEqual(groups, [])


# ---------------------------------------------------------------------------
# 7. CLI & benchmark smoke
# ---------------------------------------------------------------------------

class CliAndSmokeTests(TempCase):

    def test_cli_scan_snapshot_json_and_clean_dry(self):
        d = os.path.join(self.root, "Desktop", "tmp_cli_dump")
        write_bytes(os.path.join(d, "a.bin"), b"x" * 500)
        age_tree(d, 48)
        sd = os.path.join(self.tmp, "snaps")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["scan", "--root", self.root, "--snapshot-dir", sd, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(os.path.isfile(data["snapshot_path"]))
        self.assertEqual(len(data["scan"]["findings"]), 1)
        # second scan on the same day: the current file is excluded, no previous snapshot -> delta None
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cc.main(["scan", "--root", self.root, "--snapshot-dir", sd, "--json"])
        self.assertEqual(rc2, 0)
        # clean dry-run
        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = cc.main(["clean", "--root", self.root, "--json"])
        self.assertEqual(rc3, 0)
        out = json.loads(buf3.getvalue())
        self.assertTrue(out["dry_run"])
        self.assertTrue(os.path.isdir(d))

    def test_scan_synthetic_tree_smoke(self):
        base = os.path.join(self.root, "messy")
        n = 0
        for i in range(5):
            proj = os.path.join(base, "Projects", f"p{i}")
            write_text(os.path.join(proj, "package.json"), "{}")
            write_bytes(os.path.join(proj, "src", "index.js"), b"a" * 200)
            net = os.path.join(proj, "node_modules")
            for j in range(10):
                write_bytes(os.path.join(net, f"pkg{j}", "index.js"), b"b" * 300)
                n += 1
            pc = os.path.join(proj, "__pycache__")
            write_bytes(os.path.join(pc, "m.pyc"), b"c" * 100)
            age_tree(net, 48)
            age_tree(pc, 48)
            n += 3  # package.json, src/index.js, __pycache__/m.pyc (+ the 10 files in the loop above)
        for i in range(10):
            d = os.path.join(base, "Desktop", f"tmp_dump_{i}")
            write_bytes(os.path.join(d, "x.bin"), b"d" * 100)
            age_tree(d, 48)
            n += 1
        t0 = time.perf_counter()
        res = scan_roots([base])
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 5.0)
        self.assertGreaterEqual(res.total_files, n)
        self.assertEqual(sum(1 for f in res.findings if f.category == cc.CATEGORY_REBUILDABLE_DEP), 5)
        self.assertEqual(sum(1 for f in res.findings if f.category == cc.CATEGORY_SAFE_CACHE), 5)
        self.assertEqual(sum(1 for f in res.findings if f.category == cc.CATEGORY_STALE_TMP), 10)


# ---------------------------------------------------------------------------
# 8. v0.2 guards and monitors (DiagOutputDir bypass · StorageMonitor · MemoryTrend · Orphans · ArchiveVerify · TempDryRun)
# ---------------------------------------------------------------------------

class DiagBypassTests(TempCase):

    def test_is_diag_bypass_file_rules(self):
        self.assertTrue(cc.is_diag_bypass_file("DiagOutputDir", 0))
        self.assertTrue(cc.is_diag_bypass_file("diagoutputdir", 0))
        self.assertTrue(cc.is_diag_bypass_file("RdClientAutoTrace", 0))
        self.assertTrue(cc.is_diag_bypass_file("notes", 0))          # extension-less 0-byte file
        self.assertFalse(cc.is_diag_bypass_file("notes.txt", 0))     # has an extension
        self.assertFalse(cc.is_diag_bypass_file("data.bin", 10))
        self.assertFalse(cc.is_diag_bypass_file("", 0))
        self.assertFalse(cc.is_diag_bypass_file("   ", 0))

    def test_dir_with_bypass_sentinel_is_never_touch(self):
        d = os.path.join(self.root, "Desktop", "tmp_diag")
        write_bytes(os.path.join(d, "DiagOutputDir"), b"")
        write_bytes(os.path.join(d, "junk.bin"), b"x" * 500)
        age_tree(d, 48)
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertEqual(f.action, cc.ACTION_KEEP)
        self.assertIn("DIAG_BYPASS_SENTINEL", f.reason)
        self.assertIn("DiagOutputDir", f.reason)

    def test_extensionless_zero_byte_file_inside_candidate_blocks(self):
        d = os.path.join(self.root, "Desktop", "tmp_dump")
        write_bytes(os.path.join(d, "LICENSE"), b"")
        write_bytes(os.path.join(d, "big.bin"), b"x" * 1000)
        age_tree(d, 48)
        res = scan_roots([self.root])
        self.assertIn("DIAG_BYPASS_SENTINEL", find(res.findings, d).reason)

    def test_zero_byte_file_with_extension_does_not_block(self):
        d = os.path.join(self.root, "Desktop", "tmp_dump")
        write_bytes(os.path.join(d, "empty.log"), b"")
        write_bytes(os.path.join(d, "big.bin"), b"x" * 1000)
        age_tree(d, 48)
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_STALE_TMP)
        self.assertEqual(f.action, cc.ACTION_RECYCLE)

    def test_bypass_protects_parent_folder_too(self):
        d = os.path.join(self.root, "Desktop", "tmp_dump")
        write_bytes(os.path.join(d, "nested", "DiagOutputDir"), b"")
        write_bytes(os.path.join(d, "nested", "junk.bin"), b"y" * 200)
        age_tree(d, 48)
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("DIAG_BYPASS_SENTINEL", f.reason)

    def test_bypass_guard_wins_over_freshness(self):
        d = os.path.join(self.root, "Desktop", "tmp_dump")
        write_bytes(os.path.join(d, "DiagOutputDir"), b"")
        # mtime is now (fresh): the bypass guard must still win over RECENTLY_MODIFIED
        res = scan_roots([self.root])
        f = find(res.findings, d)
        self.assertEqual(f.category, cc.CATEGORY_NEVER_TOUCH)
        self.assertIn("DIAG_BYPASS_SENTINEL", f.reason)


class StorageMonitorTests(TempCase):

    def _target(self, path, limit_gib=2.0, key="t", name="T"):
        return {"key": key, "name": name, "path": path, "limit_gib": limit_gib, "note": ""}

    def test_measure_tree_safe_counts_files_and_skips_symlink(self):
        d = os.path.join(self.tmp, "tree")
        write_bytes(os.path.join(d, "a.bin"), b"x" * 600)
        write_bytes(os.path.join(d, "sub", "b.bin"), b"y" * 400)
        os.symlink(os.path.join(d, "a.bin"), os.path.join(d, "link.bin"))
        m = cc.measure_tree_safe(d)
        self.assertEqual(m["state"], "OK")
        self.assertEqual(m["bytes"], 1000)
        self.assertEqual(m["files"], 2)
        self.assertEqual(m["skipped_links"], 1)
        self.assertEqual(m["gib"], round(1000 / cc.GIB, 4))
        self.assertGreater(m["gib"], 0.0) if 1000 / cc.GIB > 0.00005 else None

    def test_measure_tree_absent_state(self):
        m = cc.measure_tree_safe(os.path.join(self.tmp, "nope"))
        self.assertEqual(m["state"], "ABSENT")
        self.assertEqual(m["bytes"], 0)

    def test_measure_tree_reparse_ancestor_blocked(self):
        real = os.path.join(self.tmp, "real")
        os.makedirs(os.path.join(real, "sub"))
        write_bytes(os.path.join(real, "sub", "f.bin"), b"z" * 10)
        link = os.path.join(self.tmp, "linkdir")
        os.symlink(real, link)
        m = cc.measure_tree_safe(os.path.join(link, "sub"))
        self.assertEqual(m["state"], "REPARSE_BLOCKED")
        self.assertEqual(m["skipped_links"], 1)
        self.assertEqual(m["bytes"], 0)

    def test_size_limit_alert(self):
        d = os.path.join(self.tmp, "big")
        write_bytes(os.path.join(d, "f.bin"), b"x" * 2048)
        r = cc.analyze_storage_monitor([self._target(d, limit_gib=0.000001)])
        types = [a["type"] for a in r["alerts"]]
        self.assertIn("SIZE_LIMIT", types)
        self.assertEqual(r["status"], "WARN")

    def test_rapid_growth_alert_against_previous_sample(self):
        d = os.path.join(self.tmp, "grow")
        write_bytes(os.path.join(d, "f.bin"), b"x" * (3 * 1024 * 1024))
        prev_bytes = 1 * 1024 * 1024
        prev = {os.path.normcase(os.path.abspath(d)): prev_bytes}
        r = cc.analyze_storage_monitor([self._target(d)], prev, growth_limit_gib=0.0005)
        row = r["rows"][0]
        self.assertIsNotNone(row["growth_gib"])
        self.assertGreater(row["growth_gib"], 0.001)
        self.assertIn("RAPID_GROWTH", [a["type"] for a in r["alerts"]])
        # below threshold -> no alert
        r2 = cc.analyze_storage_monitor([self._target(d)], prev, growth_limit_gib=10.0)
        self.assertNotIn("RAPID_GROWTH", [a["type"] for a in r2["alerts"]])

    def test_no_growth_when_previous_state_was_not_ok(self):
        d = os.path.join(self.tmp, "absent")
        prev = {os.path.normcase(os.path.abspath(d)): 123}
        r = cc.analyze_storage_monitor([self._target(d)], prev, growth_limit_gib=0.0001)
        self.assertEqual(r["rows"][0]["state"], "ABSENT")
        self.assertIsNone(r["rows"][0]["growth_gib"])
        self.assertNotIn("RAPID_GROWTH", [a["type"] for a in r["alerts"]])

    def test_previous_storage_bytes_uses_last_ok_record(self):
        recs = [
            {"timestamp": "t1", "rows": [{"path": "/x", "bytes": 10, "state": "OK"}]},
            {"timestamp": "t2", "rows": [{"path": "/x", "bytes": 20, "state": "PARTIAL"}]},
            {"timestamp": "t3", "rows": [{"path": "/x", "bytes": 30, "state": "OK"}]},
        ]
        prev = cc.previous_storage_bytes(recs)
        self.assertEqual(prev[os.path.normcase("/x")], 30)

    def test_record_storage_sample_prunes_old_records(self):
        d = os.path.join(self.tmp, "hist")
        hist = os.path.join(self.tmp, "storage-history.jsonl")
        now = time.time()
        old = {"timestamp": "2020-01-01T00:00:00Z", "rows": [], "alerts": []}
        with open(hist, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(old) + "\n")
        res = cc.analyze_storage_monitor([self._target(d)], None, now=now)
        kept = cc.record_storage_sample(hist, res, retention_days=30, now=now)
        recs = cc.read_jsonl(hist)
        self.assertEqual(kept, 1)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["timestamp"], res["timestamp"])

    def test_storage_targets_resolves_placeholders(self):
        env = {"local": "L", "user": "U", "win": "W", "pf86": "PF86", "programdata": "PD"}
        targets = cc.storage_targets(env, temp_limit_gib=1.5)
        keys = {t["key"] for t in targets}
        for k in ("temp", "crash_dumps", "visual_studio_installer", "notion_updater", "spotify_data",
                  "google_drivefs", "ollama", "wsl", "uv_cache", "pip_cache", "cargo_registry",
                  "npm_cache", "actions_runner", "lucas_chess_r"):
            self.assertIn(k, keys)
        by_key = {t["key"]: t for t in targets}
        self.assertEqual(by_key["temp"]["path"], "L\\Temp")
        self.assertEqual(by_key["temp"]["limit_gib"], 1.5)
        self.assertEqual(by_key["windows_temp"]["limit_gib"], 1.5)
        self.assertEqual(by_key["visual_studio_installer"]["path"],
                         "PF86\\Microsoft Visual Studio\\Installer")
        self.assertEqual(by_key["google_drivefs"]["path"], "L\\Google\\DriveFS")
        self.assertEqual(by_key["lucas_chess_r"]["path"], "L\\Programs\\LucasChessR")

    def test_render_storage_report_has_header_columns_and_alert(self):
        d = os.path.join(self.tmp, "r")
        write_bytes(os.path.join(d, "f.bin"), b"x" * 2048)
        r = cc.analyze_storage_monitor([self._target(d, limit_gib=0.000001, name="User Temp")])
        text = cc.render_storage_monitor_report(r)
        self.assertIn("win-sweep StorageMonitor", text)
        self.assertIn("read-only", text)
        self.assertIn("User Temp", text)
        self.assertIn("SIZE_LIMIT", text)
        self.assertIn("never deletes", text)


class MemoryTrendTests(unittest.TestCase):

    def _sample(self, t, boot, used, groups, procs):
        return {"time": t, "boot_id": boot, "used_percent": used, "commit_percent": 55.0,
                "groups": groups, "processes": procs}

    def _g(self, name, count, private, handles, threads, ws=None):
        return {"name": name, "count": count, "private_gib": private,
                "working_set_gib": ws if ws is not None else private, "handles": handles, "threads": threads}

    def _p(self, identity, pid, start, name, private, handles=100, threads=10):
        return {"identity": identity, "pid": pid, "start": start, "name": name,
                "private_gib": private, "working_set_gib": private, "handles": handles, "threads": threads}

    def test_group_trend_columns(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                          [self._g("brave", 25, 6.8, 1000, 100)], [])
        s2 = self._sample("2026-12-30T11:00:00Z", "B1", 72.0,
                          [self._g("brave", 26, 13.5, 1100, 110)], [])
        a = cc.analyze_memory_trend([s1, s2])
        self.assertEqual(a["sample_count"], 2)
        g = a["groups"][0]
        self.assertEqual(g["name"], "brave")
        self.assertEqual(g["samples"], 2)
        self.assertAlmostEqual(g["first_gib"], 6.8, places=4)
        self.assertAlmostEqual(g["last_gib"], 13.5, places=4)
        self.assertAlmostEqual(g["delta_gib"], 6.7, places=4)
        self.assertAlmostEqual(g["min_gib"], 6.8, places=4)
        self.assertAlmostEqual(g["max_gib"], 13.5, places=4)
        self.assertEqual((g["first_count"], g["last_count"]), (25, 26))

    def test_boot_session_filtering(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0, [self._g("brave", 25, 6.0, 10, 10)], [])
        s2 = self._sample("2026-12-30T11:00:00Z", "B1", 71.0, [self._g("brave", 25, 7.0, 10, 10)], [])
        s3 = self._sample("2026-12-31T01:00:00Z", "B2", 50.0, [self._g("brave", 5, 1.0, 10, 10)], [])
        a = cc.analyze_memory_trend([s1, s2, s3])
        self.assertEqual(a["boot_id"], "B2")           # latest boot session
        self.assertEqual(a["sample_count"], 1)
        self.assertEqual(a["discarded_other_boot_samples"], 2)
        a1 = cc.analyze_memory_trend([s1, s2, s3], boot_id="B1")
        self.assertEqual(a1["sample_count"], 2)
        self.assertEqual(a1["groups"][0]["delta_gib"], 1.0)

    def test_pid_reuse_creates_separate_identities(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0, [], [self._p("42|t1", 42, "t1", "brave", 1.0)])
        s2 = self._sample("2026-12-30T10:05:00Z", "B1", 70.0, [], [self._p("42|t2", 42, "t2", "brave", 0.2)])
        s3 = self._sample("2026-12-30T10:10:00Z", "B1", 70.0, [], [self._p("42|t2", 42, "t2", "brave", 0.9)])
        a = cc.analyze_memory_trend([s1, s2, s3])
        ids = [p["identity"] for p in a["processes"]]
        self.assertEqual(ids, ["42|t2"])               # reused pid with a single sample is dropped
        p = a["processes"][0]
        self.assertEqual(p["samples"], 2)
        self.assertAlmostEqual(p["delta_gib"], 0.7, places=4)
        self.assertEqual(p["pid"], 42)

    def test_handle_growth_alert(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                          [self._g("explorer", 1, 1.0, 1000, 100)], [])
        s2 = self._sample("2026-12-30T11:00:00Z", "B1", 70.0,
                          [self._g("explorer", 1, 1.0, 3000, 100)], [])
        a = cc.analyze_memory_trend([s1, s2])
        alerts = [x for x in a["alerts"] if x["type"] == "HANDLE_GROWTH"]
        self.assertEqual(len(alerts), 1)
        self.assertIn("+2000 handles", alerts[0]["message"])

    def test_thread_growth_alert(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                          [self._g("brave", 25, 1.0, 100, 100)], [])
        s2 = self._sample("2026-12-30T11:00:00Z", "B1", 70.0,
                          [self._g("brave", 25, 1.0, 100, 400)], [])
        a = cc.analyze_memory_trend([s1, s2])
        self.assertIn("THREAD_GROWTH", [x["type"] for x in a["alerts"]])

    def test_high_memory_cause_report(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                          [self._g("brave", 25, 6.0, 10, 10)], [])
        s2 = self._sample("2026-12-30T10:05:00Z", "B1", 84.0,
                          [self._g("brave", 26, 13.5, 10, 10), self._g("codex", 3, 0.4, 10, 10)], [])
        a = cc.analyze_memory_trend([s1, s2])
        hm = a["high_memory"]
        self.assertEqual(hm["threshold_percent"], 80.0)
        self.assertEqual(hm["count"], 1)
        self.assertAlmostEqual(hm["percent_of_samples"], 50.0, places=2)
        self.assertAlmostEqual(hm["peak_used_percent"], 84.0, places=2)
        self.assertEqual(hm["peak_top_groups"][0]["name"], "brave")
        self.assertTrue(any("Mem Reduct" in n for n in a["notes"]))

    def test_min_samples_filter(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                          [self._g("brave", 25, 6.0, 10, 10), self._g("codex", 2, 0.4, 10, 10)], [])
        a = cc.analyze_memory_trend([s1])
        self.assertEqual(a["groups"], [])
        self.assertEqual(a["sample_count"], 1)

    def test_render_report_header_and_delta_column(self):
        s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                          [self._g("brave", 25, 6.8, 10, 10)], [])
        s2 = self._sample("2026-12-30T11:00:00Z", "B1", 72.0,
                          [self._g("brave", 26, 13.5, 10, 10)], [])
        text = cc.render_memory_trend_report(cc.analyze_memory_trend([s1, s2]))
        self.assertIn("win-sweep MemoryTrend", text)
        self.assertIn("FirstGiB", text)
        self.assertIn("DeltaGiB", text)
        self.assertIn("FirstCount", text)
        self.assertIn("Read-only", text)

    def test_append_memory_sample_retention_14_days(self):
        path = os.path.join(tempfile.mkdtemp(prefix="win_sweep_mt_"), "samples.jsonl")
        try:
            now = time.time()
            old = self._sample("2020-01-01T00:00:00Z", "B0", 50.0, [], [])
            new = self._sample("2026-12-30T10:00:00Z", "B1", 70.0, [], [])
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(old) + "\n")
            kept = cc.append_memory_sample(path, new, retention_days=14,
                                           now=cc._parse_iso("2026-12-30T10:05:00Z"))
            self.assertEqual(len(kept), 1)
            self.assertEqual(cc.read_jsonl(path)[0]["boot_id"], "B1")
            self.assertGreater(now, 0)
        finally:
            shutil.rmtree(os.path.dirname(path), ignore_errors=True)

    def test_cli_memory_trend_json(self):
        path = os.path.join(self.tmp_dir(), "samples.jsonl")
        try:
            s1 = self._sample("2026-12-30T10:00:00Z", "B1", 70.0,
                              [self._g("brave", 25, 6.8, 10, 10)], [])
            s2 = self._sample("2026-12-30T11:00:00Z", "B1", 72.0,
                              [self._g("brave", 26, 13.5, 10, 10)], [])
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(s1) + "\n" + json.dumps(s2) + "\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cc.main(["memory-trend", "--samples", path, "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["groups"][0]["name"], "brave")
        finally:
            shutil.rmtree(os.path.dirname(path), ignore_errors=True)

    def tmp_dir(self) -> str:
        d = tempfile.mkdtemp(prefix="win_sweep_mt_")
        self.addCleanup(shutil.rmtree, d, True)
        return d


class OrphanTests(unittest.TestCase):

    def test_orphan_when_parent_missing(self):
        procs = [
            {"pid": 1, "ppid": 0, "name": "System"},
            {"pid": 100, "ppid": 1, "name": "explorer"},
            {"pid": 500, "ppid": 999, "name": "child"},
        ]
        r = cc.find_orphan_processes(procs)
        self.assertEqual(r["processes_scanned"], 3)
        self.assertEqual(len(r["orphans"]), 1)
        self.assertEqual(r["orphans"][0]["pid"], 500)
        self.assertEqual(r["orphans"][0]["priority"], "NORMAL")

    def test_no_orphan_when_parent_alive(self):
        procs = [
            {"pid": 1, "ppid": 0, "name": "System"},
            {"pid": 100, "ppid": 1, "name": "explorer"},
            {"pid": 200, "ppid": 100, "name": "codex"},
        ]
        r = cc.find_orphan_processes(procs)
        self.assertEqual(r["orphans"], [])

    def test_stockfish_flagged_high(self):
        procs = [
            {"pid": 100, "ppid": 1, "name": "explorer"},
            {"pid": 300, "ppid": 555, "name": "stockfish-windows-x86-64-universal.exe",
             "private_bytes": 10 * 1024 * 1024},
            {"pid": 301, "ppid": 556, "name": "STOCKFISH 17"},
        ]
        r = cc.find_orphan_processes(procs)
        self.assertEqual(len(r["stockfish_flagged"]), 2)
        self.assertEqual(r["orphans"][0]["priority"], "HIGH")
        self.assertTrue(r["report_only"])

    def test_ppid_zero_and_self_parent_ignored(self):
        procs = [
            {"pid": 4, "ppid": 0, "name": "System"},
            {"pid": 7, "ppid": 7, "name": "weird"},
        ]
        r = cc.find_orphan_processes(procs)
        self.assertEqual(r["orphans"], [])

    def test_render_report_says_report_only(self):
        procs = [{"pid": 300, "ppid": 555, "name": "stockfish.exe"}]
        text = cc.render_orphan_report(cc.find_orphan_processes(procs))
        self.assertIn("win-sweep Orphans", text)
        self.assertIn("report only", text.lower())
        self.assertIn("never kills", text)
        self.assertIn("HIGH", text)

    def test_cli_orphans_json(self):
        d = tempfile.mkdtemp(prefix="win_sweep_orp_")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "procs.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump([{"pid": 9, "ppid": 8, "name": "stockfish.exe"}], fh)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["orphans", "--file", path, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data["stockfish_flagged"]), 1)


class ArchiveVerifyTests(TempCase):

    def _make_bundle(self, kind: str = "zip") -> str:
        import hashlib
        import tarfile
        import zipfile
        bundle = os.path.join(self.tmp, f"bundle-{kind}")
        src = os.path.join(self.tmp, f"src-{kind}")
        os.makedirs(bundle, exist_ok=True)
        files = {"a/one.txt": b"alpha", "two.txt": b"bravo"}
        for rel, data in files.items():
            write_bytes(os.path.join(src, rel.replace("/", os.sep)), data)
        if kind == "zip":
            arc_name = "Retired_Workspace_test.zip"
            arc_path = os.path.join(bundle, arc_name)
            with zipfile.ZipFile(arc_path, "w") as zf:
                for rel in files:
                    zf.write(os.path.join(src, rel.replace("/", os.sep)), rel)
        else:
            arc_name = "Retired_Workspace_test.tar.gz"
            arc_path = os.path.join(bundle, arc_name)
            with tarfile.open(arc_path, "w:gz") as tf:
                for rel in files:
                    tf.add(os.path.join(src, rel.replace("/", os.sep)), arcname=rel)
        rows = ["RelativePath,Kind,Bytes,SHA256"]
        for rel, data in files.items():
            rows.append(f"{rel},File,{len(data)},{hashlib.sha256(data).hexdigest().upper()}")
        write_bytes(os.path.join(bundle, "FileManifest-SHA256.csv"), ("\n".join(rows) + "\n").encode())
        write_bytes(os.path.join(bundle, "SHA256.txt"),
                    f"{cc._sha256_file(arc_path)}  {arc_name}\n".encode())
        write_bytes(os.path.join(bundle, "ArchivedPaths.txt"), b"a\ntwo.txt\n")
        write_bytes(os.path.join(bundle, "README.txt"), b"test bundle\n")
        return bundle

    def test_valid_zip_bundle_passes(self):
        b = self._make_bundle("zip")
        r = cc.verify_archive_bundle(b)
        self.assertTrue(r["ok"])
        self.assertEqual(r["summary"], "ARCHIVE_VERIFY: PASS")
        self.assertEqual(r["files_verified"], 2)
        self.assertTrue(all(c["status"] != "FAIL" for c in r["checks"]))

    def test_tampered_archive_hash_fails(self):
        b = self._make_bundle("zip")
        # append a byte to the zip -> its sha256 no longer matches SHA256.txt
        with open(os.path.join(b, "Retired_Workspace_test.zip"), "ab") as fh:
            fh.write(b"\x00")
        r = cc.verify_archive_bundle(b)
        self.assertFalse(r["ok"])
        self.assertEqual(r["summary"], "ARCHIVE_VERIFY: FAIL")
        names = [c["name"] for c in r["checks"] if c["status"] == "FAIL"]
        self.assertTrue(any(n.startswith("ARCHIVE_SHA256") for n in names))

    def test_malformed_sha256_txt_fails(self):
        b = self._make_bundle("zip")
        with open(os.path.join(b, "SHA256.txt"), "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        r = cc.verify_archive_bundle(b)
        self.assertFalse(r["ok"])
        names = [c["name"] for c in r["checks"] if c["status"] == "FAIL"]
        self.assertIn("SHA256_TXT_FORMAT", names)

    def test_manifest_sha_mismatch_fails(self):
        b = self._make_bundle("zip")
        mf = os.path.join(b, "FileManifest-SHA256.csv")
        with open(mf, encoding="utf-8") as fh:
            text = fh.read()
        lines = text.splitlines()
        lines[1] = lines[1].rsplit(",", 1)[0] + ",0000" + "0" * 60
        write_bytes(mf, ("\n".join(lines) + "\n").encode())
        r = cc.verify_archive_bundle(b)
        self.assertFalse(r["ok"])
        names = [c["name"] for c in r["checks"] if c["status"] == "FAIL"]
        self.assertTrue(any(n.startswith("SHA256_ROUNDTRIP") for n in names))

    def test_missing_member_fails(self):
        b = self._make_bundle("zip")
        mf = os.path.join(b, "FileManifest-SHA256.csv")
        with open(mf, "a", encoding="utf-8") as fh:
            fh.write("a/missing.txt,File,3,0000000000000000000000000000000000000000000000000000000000000000\n")
        r = cc.verify_archive_bundle(b)
        self.assertFalse(r["ok"])
        names = [c["name"] for c in r["checks"] if c["status"] == "FAIL"]
        self.assertTrue(any(n.startswith("MANIFEST_FILES") for n in names))

    def test_drive_copy_mismatch_fails(self):
        b = self._make_bundle("zip")
        drive = os.path.join(self.tmp, "drive-bad")
        shutil.copytree(b, drive)
        write_bytes(os.path.join(drive, "README.txt"), b"different\n")
        r = cc.verify_archive_bundle(b, drive)
        self.assertFalse(r["ok"])
        self.assertFalse(r["drive_ok"])
        self.assertIn("DRIVE_COPY", [c["name"] for c in r["checks"] if c["status"] == "FAIL"])

    def test_drive_copy_identical_passes(self):
        b = self._make_bundle("zip")
        drive = os.path.join(self.tmp, "drive-ok")
        shutil.copytree(b, drive)
        r = cc.verify_archive_bundle(b, drive)
        self.assertTrue(r["ok"])
        self.assertTrue(r["drive_ok"])

    def test_tar_gz_bundle_passes(self):
        b = self._make_bundle("tgz")
        r = cc.verify_archive_bundle(b)
        self.assertTrue(r["ok"], [c for c in r["checks"] if c["status"] == "FAIL"])
        self.assertEqual(r["files_verified"], 2)

    def test_read_only_no_mtime_change(self):
        b = self._make_bundle("zip")
        before = {n: os.stat(os.path.join(b, n)).st_mtime_ns for n in os.listdir(b)}
        cc.verify_archive_bundle(b)
        after = {n: os.stat(os.path.join(b, n)).st_mtime_ns for n in os.listdir(b)}
        self.assertEqual(before, after)

    def test_render_report_pass_lines(self):
        b = self._make_bundle("zip")
        text = cc.render_archive_verify_report(cc.verify_archive_bundle(b))
        self.assertIn("[PASS] ARCHIVE_PRESENT", text)
        self.assertIn("ARCHIVE_VERIFY: PASS", text)
        self.assertIn("read-only", text)

    def test_cli_archive_verify_exit_code(self):
        b = self._make_bundle("zip")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["archive-verify", "--bundle", b, "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["ok"])
        write_bytes(os.path.join(b, "SHA256.txt"), b"garbage\n")
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cc.main(["archive-verify", "--bundle", b, "--json"])
        self.assertEqual(rc2, 2)


class TempDryRunTests(TempCase):

    def _touch(self, path: str, age_hours: float) -> None:
        age_tree(path, age_hours)

    def test_old_dir_candidate(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", "x.bin"), b"x" * 300)
        self._touch(os.path.join(d, "old_dir"), 72)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        items = {i["name"]: i for i in r["items"]}
        self.assertEqual(items["old_dir"]["class"], "CANDIDATE")
        self.assertEqual(r["candidate_count"], 1)
        self.assertEqual(r["candidate_bytes"], 300)

    def test_recent_skipped(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "fresh_dir", "x.bin"), b"x" * 10)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        self.assertEqual(r["items"][0]["class"], "RECENT")
        self.assertEqual(r["candidate_count"], 0)

    def test_diag_bypass_protected(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "DiagOutputDir", "RdClientAutoTrace"), b"")
        write_bytes(os.path.join(d, "plain_bypass_file"), b"")
        self._touch(os.path.join(d, "DiagOutputDir"), 100)
        self._touch(os.path.join(d, "plain_bypass_file"), 100)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        by = {i["name"]: i for i in r["items"]}
        self.assertEqual(by["DiagOutputDir"]["class"], "PROTECTED_DIAG_BYPASS")
        self.assertEqual(by["plain_bypass_file"]["class"], "PROTECTED_DIAG_BYPASS")
        self.assertEqual(r["protected_count"], 2)

    def test_sensitive_inside_protected(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", ".env"), b"SECRET=1")
        self._touch(os.path.join(d, "old_dir"), 72)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        by = {i["name"]: i for i in r["items"]}
        self.assertEqual(by["old_dir"]["class"], "PROTECTED_SENSITIVE")

    def test_hold_marker_protected(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", ".win_sweep_hold"), b"")
        self._touch(os.path.join(d, "old_dir"), 72)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        self.assertEqual(r["items"][0]["class"], "PROTECTED_HOLD")

    def test_symlink_skipped(self):
        d = os.path.join(self.tmp, "troot")
        os.makedirs(d, exist_ok=True)
        target = os.path.join(self.tmp, "outside.txt")
        write_bytes(target, b"x")
        os.symlink(target, os.path.join(d, "link.txt"))
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        self.assertEqual(r["items"][0]["class"], "REPARSE_SKIPPED")

    def test_vs_installer_extract_flag(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "g1s4lmv2.xzu", "setup.exe"), b"x" * 20)
        write_bytes(os.path.join(d, "g1s4lmv2.xzu", "pkg.msi"), b"y" * 20)
        self._touch(os.path.join(d, "g1s4lmv2.xzu"), 72)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        self.assertTrue(r["items"][0]["vs_installer_extract"])
        self.assertEqual(r["items"][0]["class"], "CANDIDATE")

    def test_fresh_lock_active_lock(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", "worker.pid"), b"123")
        write_bytes(os.path.join(d, "old_dir", "x.bin"), b"x" * 10)
        self._touch(os.path.join(d, "old_dir"), 72)
        now = time.time()
        os.utime(os.path.join(d, "old_dir", "worker.pid"), (now, now))   # fresh lock only
        r = cc.analyze_temp_cleanup(d, min_age_hours=24, now=now + 1)
        by = {i["name"]: i for i in r["items"]}
        self.assertEqual(by["old_dir"]["class"], "ACTIVE_LOCK")

    def test_in_use_locked_file_is_in_use_skipped(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "locked.tmp"), b"l" * 10)
        write_bytes(os.path.join(d, "free.tmp"), b"f" * 10)
        self._touch(d, 72)

        def probe(path: str, is_dir: bool) -> str:
            return "SHARING_VIOLATION 0x80070020" if path.endswith("locked.tmp") else ""

        r = cc.analyze_temp_cleanup(d, min_age_hours=24, in_use_probe=probe)
        by = {i["name"]: i for i in r["items"]}
        self.assertEqual(by["locked.tmp"]["class"], "IN_USE_SKIPPED")
        self.assertEqual(by["locked.tmp"]["reason"], "PROTECTED_IN_USE")
        self.assertIn("SHARING_VIOLATION", by["locked.tmp"]["in_use_detail"])
        self.assertEqual(by["free.tmp"]["class"], "CANDIDATE")
        self.assertEqual(r["candidate_count"], 1)
        self.assertEqual(r["in_use_count"], 1)
        self.assertEqual(r["protected_count"], 1)
        text = cc.render_temp_dryrun_report(r)
        self.assertIn("[IN_USE_SKIPPED", text)
        self.assertIn("PROTECTED_IN_USE", text)

    def test_in_use_folder_with_one_locked_file_skips_whole_folder(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", "a.bin"), b"a" * 10)
        write_bytes(os.path.join(d, "old_dir", "locked.bin"), b"b" * 10)
        write_bytes(os.path.join(d, "other.tmp"), b"o" * 10)
        self._touch(d, 72)

        def probe(path: str, is_dir: bool) -> str:
            if is_dir:
                return "SHARING_VIOLATION 0x80070020: locked.bin" if path.endswith("old_dir") else ""
            return ""

        r = cc.analyze_temp_cleanup(d, min_age_hours=24, in_use_probe=probe)
        by = {i["name"]: i for i in r["items"]}
        self.assertEqual(by["old_dir"]["class"], "IN_USE_SKIPPED")
        self.assertEqual(by["old_dir"]["reason"], "PROTECTED_IN_USE")
        self.assertEqual(by["other.tmp"]["class"], "CANDIDATE")
        self.assertEqual(r["candidate_count"], 1)
        self.assertEqual(r["in_use_count"], 1)

    def test_nothing_deleted_and_render_has_dry_run(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", "x.bin"), b"x" * 10)
        self._touch(os.path.join(d, "old_dir"), 72)
        r = cc.analyze_temp_cleanup(d, min_age_hours=24)
        text = cc.render_temp_dryrun_report(r)
        self.assertIn("DRY-RUN - nothing will be deleted", text)
        self.assertIn("[CANDIDATE", text)
        self.assertTrue(os.path.isdir(os.path.join(d, "old_dir")))
        self.assertTrue(os.path.isfile(os.path.join(d, "old_dir", "x.bin")))
        self.assertTrue(r["read_only"])

    def test_cli_temp_dryrun_json(self):
        d = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(d, "old_dir", "x.bin"), b"x" * 10)
        self._touch(os.path.join(d, "old_dir"), 72)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["temp-dryrun", "--temp-root", d, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["candidate_count"], 1)


class AgentSessionsTests(TempCase):
    """v0.3 -Mode AgentSessions (.claude projects + .codex telemetry guards)."""

    def _age(self, path, days=30):
        t = time.time() - days * 86400.0
        os.utime(path, (t, t))

    def _build_fixture(self):
        claude = os.path.join(self.tmp, ".claude")
        codex = os.path.join(self.tmp, ".codex")
        a = os.path.join(claude, "projects", "proj-alpha")
        b = os.path.join(claude, "projects", "proj-beta")
        write_text(os.path.join(a, "old-session.jsonl"), '{"old":1}\n')
        write_text(os.path.join(a, "recent-session.jsonl"), '{"recent":1}\n')
        write_text(os.path.join(a, "CLAUDE.md"), "rules\n")
        write_text(os.path.join(a, "settings.json"), "{}\n")
        write_text(os.path.join(a, "memory", "notes.md"), "mem\n")
        write_text(os.path.join(a, "cache", "old.tmp"), "cache\n")
        write_text(os.path.join(b, "old-session.jsonl"), '{"beta":1}\n')
        for rel in ("proj-alpha/old-session.jsonl", "proj-alpha/CLAUDE.md",
                    "proj-alpha/settings.json", "proj-alpha/memory/notes.md",
                    "proj-alpha/memory", "proj-alpha/cache/old.tmp", "proj-alpha/cache",
                    "proj-beta/old-session.jsonl"):
            self._age(os.path.join(claude, "projects", rel))
        # Codex safe stale targets
        write_text(os.path.join(codex, ".tmp", "old.bin"), "t" * 50)
        write_text(os.path.join(codex, "archived_sessions", "old.jsonl"), "a" * 60)
        write_text(os.path.join(codex, "cache", "old.dat"), "c" * 70)
        write_text(os.path.join(codex, "sessions", "2025", "old-rollout.jsonl"), "s" * 80)
        write_text(os.path.join(codex, "sessions", "2026", "recent-rollout.jsonl"), "r" * 10)
        write_text(os.path.join(codex, "log", "old.log"), "l" * 20)
        write_text(os.path.join(codex, "tmp", "old.tmp"), "p" * 30)
        for rel in (".tmp/old.bin", "archived_sessions/old.jsonl", "cache/old.dat",
                    "sessions/2025/old-rollout.jsonl", "sessions/2025", "log/old.log", "tmp/old.tmp"):
            self._age(os.path.join(codex, rel))
        # Report-only .chatgpt-projects
        write_bytes(os.path.join(codex, ".chatgpt-projects", "bigproj", "data.bin"), b"d" * 2048)
        self._age(os.path.join(codex, ".chatgpt-projects", "bigproj", "data.bin"))
        self._age(os.path.join(codex, ".chatgpt-projects", "bigproj"))
        # Hard-protected files (old mtimes so age never saves them)
        write_text(os.path.join(codex, "auth.json"), '{"token":"SECRET-AUTH-TOKEN-DO-NOT-TOUCH"}\n')
        write_text(os.path.join(codex, "config.toml"), "model = 'x'\n")
        write_text(os.path.join(codex, "AGENTS.md"), "rules\n")
        write_text(os.path.join(codex, "skills", "s.md"), "skill\n")
        write_text(os.path.join(codex, "memories", "m.md"), "mem\n")
        write_text(os.path.join(codex, "rules", "r.md"), "rule\n")
        for rel in ("auth.json", "config.toml", "AGENTS.md", "skills/s.md", "memories/m.md", "rules/r.md"):
            self._age(os.path.join(codex, rel))
        return claude, codex

    def test_dry_run_default_never_deletes(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        self.assertEqual(plan["candidate_count"], 9)
        self.assertTrue(plan["dry_run"])
        self.assertFalse(plan["applied"])
        res = cc.execute_agent_sessions(plan, apply=False)
        self.assertFalse(res["applied"])
        self.assertEqual(res["deleted_count"], 0)
        self.assertTrue(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "old-session.jsonl")))
        self.assertTrue(os.path.exists(os.path.join(codex, ".tmp", "old.bin")))
        text = cc.render_agent_sessions_report(res)
        self.assertIn("DRY-RUN", text)
        self.assertIn("nothing was deleted", text)

    def test_claude_targets_only_stale_jsonl_and_cache(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex, providers=("claude",))
        paths = [c["path"] for c in plan["candidates"]]
        self.assertEqual(plan["candidate_count"], 3)
        joined = "\n".join(paths)
        self.assertIn("old-session.jsonl", joined)
        self.assertIn(os.path.join("proj-alpha", "cache"), joined)
        self.assertNotIn("recent-session.jsonl", joined)
        self.assertNotIn("CLAUDE.md", joined)
        self.assertNotIn("settings.json", joined)
        self.assertNotIn("notes.md", joined)
        names = [p["name"] for p in plan["claude"]["protected"]]
        self.assertIn("CLAUDE.md", names)
        self.assertIn("settings.json", names)
        self.assertIn("notes.md", names)

    def test_codex_safe_targets_and_recent_kept(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex, providers=("codex",))
        paths = [c["path"].replace("\\", "/") for c in plan["candidates"]]
        self.assertEqual(plan["candidate_count"], 6)
        for frag in ("/.tmp/old.bin", "/archived_sessions/old.jsonl", "/cache/old.dat",
                     "/sessions/2025", "/log/old.log", "/tmp/old.tmp"):
            self.assertTrue(any(p.endswith(frag) for p in paths), frag)
        self.assertFalse(any("recent-rollout" in p for p in paths))

    def test_codex_hard_protected_never_candidate_and_auth_never_opened(self):
        claude, codex = self._build_fixture()
        auth = os.path.abspath(os.path.join(codex, "auth.json"))
        opened = []
        real_open = open

        def tracking_open(file, *a, **k):
            if isinstance(file, (str, os.PathLike)):
                opened.append(os.path.abspath(os.fspath(file)))
            return real_open(file, *a, **k)

        archive = os.path.join(self.tmp, "out", "agent.zip")
        with mock.patch("builtins.open", side_effect=tracking_open):
            plan = cc.analyze_agent_sessions(claude, codex)
            dumped = json.dumps(plan)
            res = cc.execute_agent_sessions(plan, apply=True, archive_to=archive)
        self.assertNotIn(auth, opened)
        self.assertNotIn("SECRET-AUTH-TOKEN", dumped)
        self.assertNotIn("SECRET-AUTH-TOKEN", json.dumps(res))
        cand_paths = [os.path.abspath(c["path"]) for c in plan["candidates"]]
        self.assertNotIn(auth, cand_paths)
        hp = {h["name"]: h["present"] for h in plan["codex"]["hard_protected"]}
        self.assertTrue(hp["auth.json"])
        self.assertTrue(hp["config.toml"])
        self.assertTrue(hp["rules"])
        self.assertTrue(os.path.exists(auth))

    def test_chatgpt_projects_report_only_never_deleted(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        cx = plan["codex"]
        self.assertEqual(cx["report_only_totals"]["files"], 1)
        self.assertEqual(cx["report_only_totals"]["bytes"], 2048)
        self.assertGreaterEqual(cx["report_only_totals"]["rows"], 1)
        row = [r for r in cx["report_only"] if r["name"] == "bigproj"][0]
        self.assertEqual(row["bytes"], 2048)
        self.assertEqual(row["files"], 1)
        self.assertTrue(row["latest_mtime"])
        self.assertFalse(any("chatgpt-projects" in c["path"] for c in plan["candidates"]))
        res = cc.execute_agent_sessions(plan, apply=True)
        self.assertEqual(res["deleted_count"], 9)
        self.assertTrue(os.path.exists(os.path.join(codex, ".chatgpt-projects", "bigproj", "data.bin")))

    def test_keep_days_filters_old_sessions(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex, keep_days=60)
        self.assertEqual(plan["candidate_count"], 0)
        plan2 = cc.analyze_agent_sessions(claude, codex, keep_days=1)
        self.assertEqual(plan2["candidate_count"], 9)
        self.assertFalse(any("recent-session" in c["path"] for c in plan2["candidates"]))

    def test_project_filter_and_providers(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex, providers=("claude",),
                                         project_filter="*alpha*")
        self.assertEqual(plan["candidate_count"], 2)
        self.assertEqual(plan["claude"]["project_count"], 1)
        self.assertTrue(all("proj-alpha" in c["path"] for c in plan["candidates"]))
        self.assertIsNone(plan["codex"])
        with self.assertRaises(ValueError):
            cc.analyze_agent_sessions(claude, codex, providers=("bogus",))

    def test_apply_deletes_only_candidates(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        res = cc.execute_agent_sessions(plan, apply=True)
        self.assertTrue(res["applied"])
        self.assertEqual(res["deleted_count"], 9)
        self.assertEqual(res["errors"], [])
        # gone
        self.assertFalse(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "old-session.jsonl")))
        self.assertFalse(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "cache")))
        self.assertFalse(os.path.exists(os.path.join(codex, ".tmp", "old.bin")))
        self.assertFalse(os.path.exists(os.path.join(codex, "sessions", "2025")))
        # kept
        for rel in (".claude/projects/proj-alpha/recent-session.jsonl",
                    ".claude/projects/proj-alpha/CLAUDE.md",
                    ".claude/projects/proj-alpha/settings.json",
                    ".claude/projects/proj-alpha/memory/notes.md",
                    ".codex/sessions/2026/recent-rollout.jsonl",
                    ".codex/auth.json", ".codex/config.toml",
                    ".codex/.chatgpt-projects/bigproj/data.bin"):
            self.assertTrue(os.path.exists(os.path.join(self.tmp, rel)), rel)

    def test_archive_to_dry_run_does_not_create_zip(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        zpath = os.path.join(self.tmp, "dryrun.zip")
        res = cc.execute_agent_sessions(plan, apply=False, archive_to=zpath)
        self.assertFalse(os.path.exists(zpath))
        self.assertFalse(res["archive"]["created"])
        self.assertEqual(res["deleted_count"], 0)
        self.assertTrue(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "old-session.jsonl")))

    def test_apply_archive_sha256_verify_then_delete(self):
        import zipfile
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        zpath = os.path.join(self.tmp, "out", "agent-archive.zip")
        res = cc.execute_agent_sessions(plan, apply=True, archive_to=zpath)
        self.assertTrue(res["applied"])
        self.assertTrue(res["archive"]["verified"])
        self.assertTrue(os.path.isfile(zpath))
        self.assertEqual(res["archive"]["sha256"], cc._sha256_file(zpath))
        self.assertEqual(res["archive"]["member_count"], 9)
        with zipfile.ZipFile(zpath, "r") as zf:
            names = zf.namelist()
            self.assertEqual(len(names), 9)
            self.assertIn("claude/projects/proj-alpha/old-session.jsonl", names)
            self.assertIn("codex/sessions/2025/old-rollout.jsonl", names)
            self.assertEqual(zf.read("claude/projects/proj-alpha/old-session.jsonl"), b'{"old":1}\n')
            self.assertEqual(zf.read("codex/archived_sessions/old.jsonl"), b"a" * 60)
        self.assertFalse(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "old-session.jsonl")))
        self.assertTrue(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "recent-session.jsonl")))
        self.assertTrue(os.path.exists(os.path.join(codex, "auth.json")))

    def test_archive_verify_failure_blocks_deletion(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        zpath = os.path.join(self.tmp, "bad.zip")
        with mock.patch.object(cc, "_verify_agent_archive", return_value=(False, "simulated mismatch")):
            res = cc.execute_agent_sessions(plan, apply=True, archive_to=zpath)
        self.assertFalse(res["applied"])
        self.assertFalse(res["archive"]["verified"])
        self.assertTrue(any("ARCHIVE_VERIFY_FAILED" in e for e in res["errors"]))
        self.assertEqual(res["deleted_count"], 0)
        self.assertTrue(os.path.exists(os.path.join(claude, "projects", "proj-alpha", "old-session.jsonl")))
        self.assertTrue(os.path.exists(os.path.join(codex, ".tmp", "old.bin")))

    def test_render_report_sections(self):
        claude, codex = self._build_fixture()
        plan = cc.analyze_agent_sessions(claude, codex)
        text = cc.render_agent_sessions_report(plan)
        self.assertIn("win-sweep AgentSessions (DRY-RUN)", text)
        self.assertIn(".chatgpt-projects report-only", text)
        self.assertIn("[report-only]", text)
        self.assertIn("[hard-protected, never touched]", text)
        res = cc.execute_agent_sessions(plan, apply=True, archive_to=os.path.join(self.tmp, "r.zip"))
        text2 = cc.render_agent_sessions_report(res)
        self.assertIn("win-sweep AgentSessions (APPLY)", text2)
        self.assertIn("sha256", text2)
        self.assertIn("deleted 9/9", text2)

    def test_cli_agent_sessions_json_dry_run_and_apply(self):
        claude, codex = self._build_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["agent-sessions", "--claude-root", claude, "--codex-root", codex, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["candidate_count"], 9)
        self.assertFalse(data["applied"])
        zpath = os.path.join(self.tmp, "cli.zip")
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cc.main(["agent-sessions", "--claude-root", claude, "--codex-root", codex,
                           "--apply", "--archive-to", zpath, "--json"])
        self.assertEqual(rc2, 0)
        data2 = json.loads(buf2.getvalue())
        self.assertTrue(data2["applied"])
        self.assertTrue(data2["archive"]["verified"])
        self.assertEqual(data2["deleted_count"], 9)

    def test_symlink_inside_project_is_not_followed_or_deleted(self):
        claude, codex = self._build_fixture()
        outside = os.path.join(self.tmp, "outside-secret.jsonl")
        write_text(outside, "outside\n")
        self._age(outside)
        link = os.path.join(claude, "projects", "proj-beta", "link.jsonl")
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unsupported")
        plan = cc.analyze_agent_sessions(claude, codex)
        self.assertFalse(any("link.jsonl" in c["path"] for c in plan["candidates"]))
        res = cc.execute_agent_sessions(plan, apply=True)
        self.assertTrue(os.path.exists(outside))
        self.assertEqual(res["deleted_count"], 9)

    def test_save_snapshot_cleans_tmp_on_replace_failure(self):
        snap_dir = os.path.join(self.tmp, "snaps")
        os.makedirs(snap_dir)
        snap = {"dirs": {}, "scanned_at_epoch": time.time()}
        with mock.patch.object(cc.os, "replace", side_effect=OSError("replace failed")):
            with self.assertRaises(OSError):
                cc.save_snapshot(snap, snap_dir)
        self.assertEqual(os.listdir(snap_dir), [])


class StorageHighlightsTests(TempCase):
    """v0.3 harvested telemetry: Brave Service Worker Cache (>5 GiB) and VS Temp repeated installers."""

    def test_brave_sw_cache_target_in_storage_targets(self):
        env = {"local": "L", "user": "U", "win": "W", "pf86": "PF86", "programdata": "PD"}
        by_key = {t["key"]: t for t in cc.storage_targets(env)}
        self.assertIn("brave_sw_cache", by_key)
        t = by_key["brave_sw_cache"]
        self.assertEqual(t["name"], "Brave Service Worker Cache")
        self.assertEqual(t["limit_gib"], 5.0)
        self.assertEqual(t["path"],
                         "L\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Service Worker\\CacheStorage")

    def test_brave_sw_cache_warn_over_limit(self):
        brave_user = os.path.join(self.tmp, "Default")
        cache = os.path.join(brave_user, "Service Worker", "CacheStorage")
        write_bytes(os.path.join(cache, "big.bin"), b"x" * 4096)
        h = cc.analyze_storage_highlights(temp_root=self.tmp, brave_user_data=brave_user,
                                          brave_warn_gib=0.000001)
        b = h["brave_sw_cache"]
        self.assertTrue(b["exists"])
        self.assertEqual(b["bytes"], 4096)
        self.assertTrue(b["warn"])
        self.assertEqual(b["alert"], "SIZE_LIMIT")
        text = "\n".join(cc.render_storage_highlights(h))
        self.assertIn("Brave Service Worker Cache", text)
        self.assertIn("SIZE_LIMIT", text)
        h2 = cc.analyze_storage_highlights(temp_root=self.tmp, brave_user_data=brave_user)
        self.assertFalse(h2["brave_sw_cache"]["warn"])

    def test_brave_sw_cache_absent(self):
        h = cc.analyze_storage_highlights(temp_root=self.tmp,
                                          brave_user_data=os.path.join(self.tmp, "nope"))
        self.assertFalse(h["brave_sw_cache"]["exists"])
        self.assertFalse(h["brave_sw_cache"]["warn"])

    def test_vs_temp_repeated_installer_folders(self):
        troot = os.path.join(self.tmp, "temp")
        write_bytes(os.path.join(troot, "inst1", "setup.exe"), b"x" * 100)
        write_bytes(os.path.join(troot, "inst1", "pkg.msi"), b"y" * 200)
        write_bytes(os.path.join(troot, "inst2", "setup.exe"), b"x" * 100)
        write_bytes(os.path.join(troot, "other", "file.txt"), b"z" * 10)
        h = cc.analyze_storage_highlights(temp_root=troot, brave_user_data=os.path.join(self.tmp, "nope"))
        v = h["vs_temp"]
        self.assertEqual(v["folder_count"], 2)
        self.assertTrue(v["repeated"])
        self.assertTrue(v["warn"])
        self.assertEqual(v["alert"], "REPEATED_EXTRACTION")
        self.assertEqual(v["bytes"], 400)
        text = "\n".join(cc.render_storage_highlights(h))
        self.assertIn("VS Temp: 2 installer folders", text)
        self.assertIn("REPEATED_EXTRACTION", text)

    def test_vs_temp_single_folder_not_repeated(self):
        troot = os.path.join(self.tmp, "temp")
        write_bytes(os.path.join(troot, "inst1", "setup.exe"), b"x" * 100)
        h = cc.analyze_storage_highlights(temp_root=troot, brave_user_data=os.path.join(self.tmp, "nope"))
        v = h["vs_temp"]
        self.assertEqual(v["folder_count"], 1)
        self.assertFalse(v["repeated"])
        self.assertFalse(v["warn"])

    def test_cli_highlights_json(self):
        troot = os.path.join(self.tmp, "temp")
        write_bytes(os.path.join(troot, "inst1", "setup.exe"), b"x" * 100)
        write_bytes(os.path.join(troot, "inst2", "setup.exe"), b"x" * 100)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["highlights", "--temp-root", troot, "--local-root", self.tmp, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["vs_temp"]["folder_count"], 2)
        self.assertIn("brave_sw_cache", data)


class TempCleanTests(TempCase):
    """v0.4 -Mode TempClean: target classes, extra Temp guards, skip-on-lock apply."""

    def _build(self) -> str:
        troot = os.path.join(self.tmp, "troot")
        write_bytes(os.path.join(troot, "vs_extract_1", "setup.exe"), b"x" * 100)
        write_bytes(os.path.join(troot, "vs_extract_1", "payload.msi"), b"p" * 200)
        write_bytes(os.path.join(troot, "pytest-of-runner", "pytest-0", "test.bin"), b"t" * 50)
        write_bytes(os.path.join(troot, "vscode-stable-user-x64", "data.bin"), b"v" * 60)
        write_bytes(os.path.join(troot, "pip-build-abc", "wheel.whl"), b"w" * 70)
        write_bytes(os.path.join(troot, "npm-cache-xyz", "pkg.tgz"), b"n" * 80)
        write_bytes(os.path.join(troot, "leftover.tmp"), b"a" * 10)
        write_bytes(os.path.join(troot, "addon.node"), b"b" * 20)
        write_bytes(os.path.join(troot, "old_misc", "x.bin"), b"m" * 30)
        write_bytes(os.path.join(troot, "claude-temp-dir", "x.bin"), b"c" * 10)
        write_bytes(os.path.join(troot, "pickle-cache", "x.bin"), b"k" * 10)
        write_bytes(os.path.join(troot, "ssh-abc123", "agent.sock"), b"s" * 5)
        write_bytes(os.path.join(troot, "active.sock"), b"o" * 5)
        write_bytes(os.path.join(troot, "auth-token.tmp"), b"q" * 5)
        write_bytes(os.path.join(troot, "DiagOutputDir", "RdClientAutoTrace"), b"")
        write_bytes(os.path.join(troot, "hold_dir", ".win_sweep_hold"), b"")
        write_bytes(os.path.join(troot, "secret_dir", ".env"), b"SECRET=1")
        write_bytes(os.path.join(troot, "fresh.tmp"), b"f" * 5)
        age_tree(troot, 72)
        _set_mtime(os.path.join(troot, "fresh.tmp"), time.time())
        return troot

    def test_target_classes_and_priority(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["vs_extract_1"]["target"], "VS_INSTALLER")
        self.assertEqual(by["pytest-of-runner"]["target"], "PYTEST_OF")
        self.assertEqual(by["vscode-stable-user-x64"]["target"], "VSCODE_STABLE_USER")
        self.assertEqual(by["pip-build-abc"]["target"], "PIP_NPM")
        self.assertEqual(by["npm-cache-xyz"]["target"], "PIP_NPM")
        self.assertEqual(by["leftover.tmp"]["target"], "TMP_NODE")
        self.assertEqual(by["addon.node"]["target"], "TMP_NODE")
        self.assertEqual(by["old_misc"]["target"], "OTHER")
        self.assertEqual(plan["candidate_count"], 8)
        targets = [c["target"] for c in plan["candidates"]]
        self.assertEqual(targets[0], "VS_INSTALLER")
        self.assertEqual(targets[1], "PYTEST_OF")
        self.assertEqual(targets[2], "VSCODE_STABLE_USER")
        self.assertEqual(targets[3:5], ["PIP_NPM", "PIP_NPM"])
        self.assertEqual(targets[5:7], ["TMP_NODE", "TMP_NODE"])
        self.assertEqual(targets[7], "OTHER")
        self.assertEqual([t["target"] for t in plan["targets"]],
                         ["VS_INSTALLER", "PYTEST_OF", "VSCODE_STABLE_USER", "PIP_NPM", "TMP_NODE", "OTHER"])

    def test_extra_protections_block_candidates(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["claude-temp-dir"]["class"], "PROTECTED_AGENT")
        self.assertEqual(by["pickle-cache"]["class"], "PROTECTED_AGENT")
        self.assertEqual(by["ssh-abc123"]["class"], "PROTECTED_SSH")
        self.assertEqual(by["active.sock"]["class"], "PROTECTED_SOCKET")
        self.assertEqual(by["auth-token.tmp"]["class"], "PROTECTED_AUTH")
        self.assertEqual(by["DiagOutputDir"]["class"], "PROTECTED_DIAG_BYPASS")
        self.assertEqual(by["hold_dir"]["class"], "PROTECTED_HOLD")
        self.assertEqual(by["secret_dir"]["class"], "PROTECTED_SENSITIVE")
        self.assertEqual(by["fresh.tmp"]["class"], "RECENT")
        names = [c["name"] for c in plan["candidates"]]
        for blocked in ("claude-temp-dir", "pickle-cache", "ssh-abc123", "active.sock",
                        "auth-token.tmp", "DiagOutputDir", "hold_dir", "secret_dir", "fresh.tmp"):
            self.assertNotIn(blocked, names)

    def test_active_process_marks_candidate(self):
        troot = self._build()
        busy = os.path.join(troot, "old_misc")
        plan = cc.plan_temp_clean(troot, active_paths=[busy])
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["old_misc"]["class"], "ACTIVE_PROCESS")
        self.assertEqual(plan["active_count"], 1)
        self.assertEqual(plan["candidate_count"], 7)

    def test_in_use_sharing_violation_skips_whole_folder_on_apply(self):
        troot = self._build()

        def probe(path: str, is_dir: bool) -> str:
            if is_dir and path.endswith("old_misc"):
                return "SHARING_VIOLATION 0x80070020: x.bin"
            return ""

        plan = cc.plan_temp_clean(troot, in_use_probe=probe)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["old_misc"]["class"], "IN_USE_SKIPPED")
        self.assertEqual(by["old_misc"]["reason"], "PROTECTED_IN_USE")
        self.assertEqual(plan["in_use_count"], 1)
        self.assertEqual(plan["protected_count"], 9)
        self.assertEqual(plan["candidate_count"], 7)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)
        res = cc.execute_temp_clean(plan, apply=True,
                                    recycle_fn=lambda p: shutil.move(p, os.path.join(bin_dir, os.path.basename(p))))
        self.assertEqual(res["deleted_count"], 7)
        self.assertTrue(os.path.isdir(os.path.join(troot, "old_misc")))
        self.assertTrue(os.path.isfile(os.path.join(troot, "old_misc", "x.bin")))
        self.assertIn("PROTECTED_IN_USE", cc.render_temp_clean_report(res))

    def test_in_use_access_denied_file_is_skipped(self):
        troot = self._build()

        def probe(path: str, is_dir: bool) -> str:
            return "ACCESS_DENIED" if path.endswith("addon.node") else ""

        plan = cc.plan_temp_clean(troot, in_use_probe=probe)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["addon.node"]["class"], "IN_USE_SKIPPED")
        self.assertEqual(by["addon.node"]["in_use_detail"], "ACCESS_DENIED")
        self.assertEqual(plan["candidate_count"], 7)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)
        res = cc.execute_temp_clean(plan, apply=True,
                                    recycle_fn=lambda p: shutil.move(p, os.path.join(bin_dir, os.path.basename(p))))
        self.assertEqual(res["deleted_count"], 7)
        self.assertTrue(os.path.isfile(os.path.join(troot, "addon.node")))

    def test_in_use_probe_default_on_treats_readonly_denied(self):
        # Real default probe: a file the process cannot open read/write is skipped.
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        self.assertEqual(plan["in_use_count"], 0)
        self.assertEqual(plan["candidate_count"], 8)

    def test_apply_reprobes_in_use_and_skips_item_that_became_busy(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        self.assertEqual(plan["candidate_count"], 8)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)

        def probe(path: str, is_dir: bool) -> str:
            if path.endswith("old_misc"):
                return "SHARING_VIOLATION 0x80070020: x.bin"
            return ""

        res = cc.execute_temp_clean(plan, apply=True, in_use_probe=probe,
                                    recycle_fn=lambda p: shutil.move(p, os.path.join(bin_dir, os.path.basename(p))))
        self.assertEqual(res["deleted_count"], 7)
        self.assertEqual(res["in_use_count"], 1)
        busy = [c for c in res["candidates"] if c["name"] == "old_misc"][0]
        self.assertEqual(busy["status"], "in_use_skipped")
        self.assertEqual(busy["reason"], "PROTECTED_IN_USE")
        self.assertIn("SHARING_VIOLATION", busy["in_use_detail"])
        self.assertTrue(os.path.isfile(os.path.join(troot, "old_misc", "x.bin")))
        self.assertFalse(os.path.exists(os.path.join(troot, "addon.node")))

    def test_probe_helpers(self):
        d = os.path.join(self.tmp, "probe_dir")
        for i in range(4):
            write_bytes(os.path.join(d, "f%d.txt" % i), b"x")
        self.assertEqual(cc.IN_USE_PROBE_MAX_FILES, 2000)
        self.assertEqual(cc.probe_dir_in_use(d, max_files=4), "")
        self.assertIn("FILE_LIMIT_EXCEEDED", cc.probe_dir_in_use(d, max_files=3))
        hit = cc.probe_dir_in_use(d, file_probe=lambda p: "SHARING_VIOLATION 0x80070020"
                                  if p.endswith("f2.txt") else "")
        self.assertIn("SHARING_VIOLATION", hit)
        self.assertIn("f2.txt", hit)
        self.assertIn("ENUMERATION_FAILED", cc.probe_dir_in_use(os.path.join(self.tmp, "nope")))
        free = os.path.join(self.tmp, "probe_free.txt")
        write_bytes(free, b"z")
        self.assertEqual(cc.probe_file_in_use(free), "")
        self.assertEqual(cc.probe_file_in_use(os.path.join(self.tmp, "missing.txt")), "")

    def test_min_age_floor_is_one_hour(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot, min_age_hours=0.1)
        self.assertEqual(plan["min_age_hours"], 1.0)
        self.assertTrue(plan["min_age_clamped"])
        self.assertEqual(plan["min_age_requested"], 0.1)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["fresh.tmp"]["class"], "RECENT")
        normal = cc.plan_temp_clean(troot, min_age_hours=24)
        self.assertFalse(normal["min_age_clamped"])
        self.assertEqual(normal["min_age_hours"], 24.0)

    def test_dry_run_deletes_nothing(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        res = cc.execute_temp_clean(plan)
        self.assertFalse(res["applied"])
        self.assertEqual(res["deleted_count"], 0)
        self.assertTrue(os.path.isdir(os.path.join(troot, "vs_extract_1")))
        text = cc.render_temp_clean_report(res)
        self.assertIn("win-sweep TempClean (DRY-RUN)", text)
        self.assertIn("VS_INSTALLER", text)
        self.assertIn("PROTECTED_AGENT", text)

    def test_apply_recycles_only_candidates(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir)

        def fake_recycle(path: str) -> None:
            shutil.move(path, os.path.join(bin_dir, os.path.basename(path) + "_" + str(len(os.listdir(bin_dir)))))

        res = cc.execute_temp_clean(plan, apply=True, recycle_fn=fake_recycle)
        self.assertTrue(res["applied"])
        self.assertEqual(res["deleted_count"], 8)
        self.assertEqual(res["locked_count"], 0)
        for name in ("vs_extract_1", "pytest-of-runner", "vscode-stable-user-x64", "pip-build-abc",
                     "npm-cache-xyz", "leftover.tmp", "addon.node", "old_misc"):
            self.assertFalse(os.path.exists(os.path.join(troot, name)), name)
        for keep in ("claude-temp-dir", "pickle-cache", "ssh-abc123", "active.sock", "auth-token.tmp",
                     "DiagOutputDir", "hold_dir", "secret_dir", "fresh.tmp"):
            self.assertTrue(os.path.exists(os.path.join(troot, keep)), keep)
        self.assertIn("TempClean (APPLY)", cc.render_temp_clean_report(res))

    def test_locked_item_is_skipped_and_sweep_continues(self):
        troot = self._build()
        plan = cc.plan_temp_clean(troot)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir)

        def flaky_recycle(path: str) -> None:
            if os.path.basename(path) == "vs_extract_1":
                raise PermissionError("file is in use")
            shutil.move(path, os.path.join(bin_dir, os.path.basename(path)))

        res = cc.execute_temp_clean(plan, apply=True, recycle_fn=flaky_recycle)
        self.assertTrue(res["applied"])
        self.assertEqual(res["locked_count"], 1)
        self.assertEqual(res["failed_count"], 0)
        self.assertEqual(res["deleted_count"], 7)
        self.assertTrue(os.path.isdir(os.path.join(troot, "vs_extract_1")))
        self.assertTrue(any(e.startswith("LOCKED:") for e in res["errors"]))

    def test_protected_path_refused_on_apply(self):
        docs = os.path.join(self.tmp, "Documents", "troot")
        write_bytes(os.path.join(docs, "old_dir", "x.bin"), b"x" * 10)
        age_tree(docs, 72)
        plan = cc.plan_temp_clean(docs)
        self.assertEqual(plan["candidate_count"], 1)
        res = cc.execute_temp_clean(plan, apply=True, recycle_fn=lambda p: None)
        self.assertEqual(res["deleted_count"], 0)
        self.assertEqual(res["candidates"][0]["status"], "refused")
        self.assertTrue(os.path.isdir(os.path.join(docs, "old_dir")))

    def test_root_itself_candidate_refused_on_apply(self):
        docs = os.path.join(self.tmp, "troot_self")
        write_bytes(os.path.join(docs, "old_dir", "x.bin"), b"x" * 10)
        age_tree(docs, 72)
        plan = cc.plan_temp_clean(docs)
        self.assertEqual(plan["candidate_count"], 1)
        tampered = json.loads(json.dumps(plan))
        tampered["candidates"][0]["path"] = docs
        res = cc.execute_temp_clean(tampered, apply=True, recycle_fn=lambda p: None)
        self.assertEqual(res["deleted_count"], 0)
        self.assertEqual(res["candidates"][0]["status"], "refused")
        self.assertTrue(os.path.isdir(docs))

    def test_strict_within_rejects_root_and_sibling_prefix(self):
        root = os.path.join(self.tmp, "r")
        self.assertTrue(cc._is_strictly_within(os.path.join(root, "child"), root))
        self.assertFalse(cc._is_strictly_within(root, root))
        self.assertFalse(cc._is_strictly_within(os.path.join(self.tmp, "r-evil", "child"), root))

    def test_cli_temp_clean_json(self):
        troot = self._build()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["temp-clean", "--temp-root", troot, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["candidate_count"], 8)
        self.assertEqual(data["mode"], "TempClean")


class HygieneTests(TempCase):
    """v0.4 -Mode Hygiene: Spotify prefs (.bak + storage.size=512), Brave Cache, VS Temp."""

    def _empty(self) -> str:
        d = os.path.join(self.tmp, "empty_temp")
        os.makedirs(d, exist_ok=True)
        return d

    def test_spotify_prefs_ok(self):
        prefs = os.path.join(self.tmp, "prefs")
        write_text(prefs, "volume=5\nstorage.size=512\n")
        r = cc.analyze_hygiene(spotify_prefs=prefs, brave_user_data=os.path.join(self.tmp, "nobrave"),
                               temp_root=self._empty())
        sp = r["spotify"]
        self.assertTrue(sp["exists"])
        self.assertTrue(sp["ok"])
        self.assertEqual(sp["current"], "512")
        self.assertEqual(sp["action"], "none")

    def test_spotify_prefs_dry_run_then_apply_with_bak(self):
        prefs = os.path.join(self.tmp, "prefs")
        write_text(prefs, "volume=5\nstorage.size=0\n")
        plan = cc.analyze_hygiene(spotify_prefs=prefs, brave_user_data=os.path.join(self.tmp, "nobrave"),
                                  temp_root=self._empty())
        self.assertFalse(plan["spotify"]["ok"])
        self.assertEqual(plan["spotify"]["current"], "0")
        self.assertEqual(plan["spotify"]["action"], "set_storage_size_512")
        dry = cc.execute_hygiene(plan)
        self.assertFalse(dry["applied"])
        self.assertFalse(dry["spotify"]["changed"])
        with open(prefs, encoding="utf-8") as fh:
            self.assertIn("storage.size=0", fh.read())
        res = cc.execute_hygiene(plan, apply=True)
        self.assertTrue(res["applied"])
        self.assertTrue(res["spotify"]["changed"])
        self.assertEqual(res["spotify"]["current"], "512")
        self.assertTrue(res["spotify"]["backup_path"].endswith(".bak"))
        with open(prefs, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("storage.size=512", body)
        self.assertIn("volume=5", body)
        with open(prefs + ".bak", encoding="utf-8") as fh:
            self.assertIn("storage.size=0", fh.read())
        text = cc.render_hygiene_report(res)
        self.assertIn("win-sweep Hygiene (APPLY)", text)
        self.assertIn("Spotify prefs", text)

    def test_spotify_prefs_appends_missing_line(self):
        prefs = os.path.join(self.tmp, "prefs")
        write_text(prefs, "volume=5\n")
        plan = cc.analyze_hygiene(spotify_prefs=prefs, brave_user_data=os.path.join(self.tmp, "nobrave"),
                                  temp_root=self._empty())
        self.assertEqual(plan["spotify"]["current"], "")
        res = cc.execute_hygiene(plan, apply=True)
        self.assertTrue(res["spotify"]["changed"])
        with open(prefs, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("volume=5", body)
        self.assertIn("storage.size=512", body)

    def test_spotify_missing_file_is_not_created(self):
        prefs = os.path.join(self.tmp, "no-such-prefs")
        plan = cc.analyze_hygiene(spotify_prefs=prefs, brave_user_data=os.path.join(self.tmp, "nobrave"),
                                  temp_root=self._empty())
        self.assertFalse(plan["spotify"]["exists"])
        res = cc.execute_hygiene(plan, apply=True)
        self.assertFalse(res["spotify"]["changed"])
        self.assertFalse(os.path.exists(prefs))

    def test_brave_cache_dirs_sum_warn_and_guidance(self):
        brave = os.path.join(self.tmp, "Default")
        for rel in ("Service Worker\\CacheStorage", "Code Cache", "GPUCache", "Cache\\Cache_Data"):
            write_bytes(os.path.join(brave, *rel.split("\\"), "f.bin"), b"x" * 1000)
        write_bytes(os.path.join(brave, "Login Data"), b"logins")
        r = cc.analyze_hygiene(spotify_prefs=os.path.join(self.tmp, "nope"), brave_user_data=brave,
                               temp_root=self._empty(), brave_max_gb=0.000001)
        br = r["brave"]
        self.assertEqual(len(br["dirs"]), 4)
        self.assertEqual(br["total_bytes"], 4000)
        self.assertTrue(br["warn"])
        self.assertEqual(br["alert"], "SIZE_LIMIT")
        self.assertIn("Login Data", br["untouched"])
        self.assertIn("Cached images and files", br["guidance"])
        self.assertTrue(os.path.exists(os.path.join(brave, "Login Data")))
        r_run = cc.analyze_hygiene(spotify_prefs=os.path.join(self.tmp, "nope"), brave_user_data=brave,
                                   temp_root=self._empty(), brave_max_gb=0.000001, brave_running=True)
        self.assertTrue(r_run["brave"]["running"])
        self.assertIn("quit Brave yourself", r_run["brave"]["guidance"])
        r_ok = cc.analyze_hygiene(spotify_prefs=os.path.join(self.tmp, "nope"), brave_user_data=brave,
                                  temp_root=self._empty())
        self.assertFalse(r_ok["brave"]["warn"])
        self.assertEqual(r_ok["brave"]["total_gb"], round(4000 / cc.GIB, 4))
        text = cc.render_hygiene_report(r_run)
        self.assertIn("Brave Cache", text)
        self.assertIn("SIZE_LIMIT WARNING", text)

    def test_vs_temp_repeated_over_threshold(self):
        troot = os.path.join(self.tmp, "temp_vs")
        write_bytes(os.path.join(troot, "inst1", "setup.exe"), b"x" * 100)
        write_bytes(os.path.join(troot, "inst2", "setup.exe"), b"x" * 100)
        write_bytes(os.path.join(troot, "other", "file.txt"), b"z" * 10)
        r = cc.analyze_hygiene(spotify_prefs=os.path.join(self.tmp, "nope"),
                               brave_user_data=os.path.join(self.tmp, "nobrave"), temp_root=troot,
                               vs_hygiene_gib=0.0000001)
        vs = r["vs_temp"]
        self.assertEqual(vs["folder_count"], 2)
        self.assertTrue(vs["repeated"])
        self.assertTrue(vs["warn"])
        self.assertEqual(vs["alert"], "REPEATED_EXTRACTION")
        self.assertIn("Visual Studio installer", vs["cause"])
        self.assertIn("-Mode TempClean -Apply", vs["recommendation"])
        text = cc.render_hygiene_report(r)
        self.assertIn("VS Temp: 2 installer folders", text)
        self.assertIn("recommendation:", text)
        r_ok = cc.analyze_hygiene(spotify_prefs=os.path.join(self.tmp, "nope"),
                                  brave_user_data=os.path.join(self.tmp, "nobrave"), temp_root=troot)
        self.assertFalse(r_ok["vs_temp"]["warn"])

    def test_scheduled_task_script_text_only(self):
        txt = cc.render_scheduled_task_script()
        self.assertIn("NOT registered automatically", txt)
        self.assertIn("schtasks /Create", txt)
        self.assertIn("TempClean -Apply", txt)
        self.assertIn("-Mode Hygiene", txt)
        self.assertNotIn("Register-ScheduledTask", txt)

    def test_cli_hygiene_apply_json(self):
        prefs = os.path.join(self.tmp, "prefs")
        write_text(prefs, "storage.size=1024\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["hygiene", "--spotify-prefs", prefs,
                          "--brave-user-data", os.path.join(self.tmp, "nobrave"),
                          "--temp-root", self._empty(), "--emit-scheduled-task-script",
                          "--apply", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["applied"])
        self.assertTrue(data["spotify"]["changed"])
        self.assertIn("schtasks /Create", data["scheduled_task_script"])


class RepoAuditTests(TempCase):
    """v0.4 -Mode RepoAudit: Documents similar-name / same-remote report (report only)."""

    def _mk(self, docs: str, name: str, origin: str = "", git_init: bool = True) -> str:
        p = os.path.join(docs, name)
        os.makedirs(p, exist_ok=True)
        if git_init:
            git(["init", "-q", p])
            if origin:
                git(["-C", p, "remote", "add", "origin", origin])
        return p

    def _docs(self) -> str:
        docs = os.path.join(self.tmp, "Documents")
        os.makedirs(docs, exist_ok=True)
        return docs

    def test_repo_base_name_rules(self):
        self.assertEqual(cc.repo_base_name("MCP-Hub-main"), "mcp-hub")
        self.assertEqual(cc.repo_base_name("OCR-Forge-Lab"), "ocr-forge")
        self.assertEqual(cc.repo_base_name("K-PoF RnE"), "k-pof rne")
        self.assertEqual(cc.repo_base_name("main"), "main")
        self.assertEqual(cc.repo_base_name("proj-dev-old"), "proj")
        self.assertEqual(cc.normalize_remote("https://GitHub.com/x/mcp-hub.git/"), "https://github.com/x/mcp-hub")

    def test_similar_names_and_same_remote(self):
        docs = self._docs()
        self._mk(docs, "K-PoF RnE", "https://github.com/x/kpof.git")
        self._mk(docs, "MCP-Hub", "https://github.com/x/mcp-hub.git")
        self._mk(docs, "MCP-Hub-main", "https://github.com/x/mcp-hub.git")
        self._mk(docs, "OCR-Forge", git_init=False)
        self._mk(docs, "OCR-Forge-Lab", git_init=False)
        self._mk(docs, "Notes", git_init=False)
        r = cc.analyze_repo_audit(docs)
        by = {e["name"]: e for e in r["entries"]}
        self.assertTrue(by["K-PoF RnE"]["protected"])
        self.assertTrue(by["K-PoF RnE"]["is_git"])
        self.assertEqual(by["K-PoF RnE"]["origin"], "https://github.com/x/kpof.git")
        self.assertFalse(by["Notes"]["protected"])
        self.assertFalse(by["Notes"]["is_git"])
        kinds = {(g["kind"], g["key"]) for g in r["groups"]}
        self.assertIn(("SIMILAR_NAME", "mcp-hub"), kinds)
        self.assertIn(("SIMILAR_NAME", "ocr-forge"), kinds)
        self.assertIn(("SAME_REMOTE", "https://github.com/x/mcp-hub"), kinds)
        self.assertEqual(r["duplicate_candidate_count"], 4)
        self.assertTrue(r["read_only"])
        for n in ("MCP-Hub", "MCP-Hub-main", "OCR-Forge", "OCR-Forge-Lab"):
            self.assertTrue(os.path.isdir(os.path.join(docs, n)))
        text = cc.render_repo_audit_report(r)
        self.assertIn("win-sweep RepoAudit", text)
        self.assertIn("REPORT-ONLY - nothing was deleted or moved.", text)
        self.assertIn("PROTECTED", text)

    def test_protected_repo_listed_in_group_but_never_acted_on(self):
        docs = self._docs()
        self._mk(docs, "K-PoF RnE", git_init=False)
        self._mk(docs, "K-PoF RnE-Dev", git_init=False)
        r = cc.analyze_repo_audit(docs, protected_repos=["K-PoF RnE"])
        groups = [g for g in r["groups"] if g["kind"] == "SIMILAR_NAME"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["protected_members"], ["K-PoF RnE"])
        self.assertTrue(os.path.isdir(os.path.join(docs, "K-PoF RnE")))

    def test_cli_repo_audit_json_and_text(self):
        docs = self._docs()
        self._mk(docs, "MCP-Hub", "https://github.com/x/mcp-hub.git")
        self._mk(docs, "MCP-Hub-main", "https://github.com/x/mcp-hub.git")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["repo-audit", "--documents-root", docs, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["group_count"], 2)
        self.assertEqual(data["protected_repos"], ["K-PoF RnE"])
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cc.main(["repo-audit", "--documents-root", docs, "--protected-repo", "K-PoF RnE"])
        self.assertEqual(rc2, 0)
        self.assertIn("win-sweep RepoAudit", buf2.getvalue())


class WorkSweepTests(TempCase):
    """v0.5 -Mode WorkSweep: work\\packages, render cache, test .exe; outputs/ and .git protected."""

    def _build(self) -> str:
        root = os.path.join(self.tmp, "Codex")
        proj = os.path.join(root, "2026-11-13", "physics-paper")
        w = os.path.join(proj, "work")
        write_bytes(os.path.join(w, "packages", "pkg", "a.dll"), b"d" * 300)
        write_bytes(os.path.join(w, "source.pdf"), b"s" * 200)
        write_bytes(os.path.join(w, "question_render.pdf"), b"p" * 120)
        write_bytes(os.path.join(w, "packed_01.png"), b"i" * 80)
        write_bytes(os.path.join(w, "readability-check", "1392.exe"), b"e" * 60)
        write_bytes(os.path.join(w, "work-check.exe"), b"e" * 50)
        write_bytes(os.path.join(w, "notes.txt"), b"n" * 10)
        write_bytes(os.path.join(proj, "outputs", "result.docx"), b"o" * 400)
        write_bytes(os.path.join(w, "outputs", "keep.png"), b"k" * 70)
        write_bytes(os.path.join(w, "fresh-check.exe"), b"f" * 20)
        gp = os.path.join(root, "2026-08-31", "git-proj")
        write_bytes(os.path.join(gp, ".git", "HEAD"), b"ref: refs/heads/main")
        write_bytes(os.path.join(gp, "work", "packages", "x.dll"), b"g" * 90)
        write_bytes(os.path.join(gp, "work", "old-render.png"), b"r" * 30)
        os.makedirs(os.path.join(root, "2026-12-15"), exist_ok=True)
        age_tree(root, 240)
        _set_mtime(os.path.join(w, "fresh-check.exe"), time.time())
        return root

    def test_plan_targets_and_protections(self):
        root = self._build()
        plan = cc.plan_work_sweep(root)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["packages"]["target"], "PACKAGES")
        self.assertEqual(by["packages"]["class"], "CANDIDATE")
        self.assertEqual(by["packages"]["bytes"], 300)
        self.assertEqual(by["packages"]["kind"], "dir")
        self.assertEqual(by["question_render.pdf"]["target"], "RENDER_CACHE")
        self.assertEqual(by["packed_01.png"]["target"], "RENDER_CACHE")
        self.assertEqual(by["1392.exe"]["target"], "TEST_EXE")
        self.assertEqual(by["work-check.exe"]["target"], "TEST_EXE")
        self.assertEqual(by["source.pdf"]["class"], "PROTECTED_SOURCE")
        self.assertEqual(by["source.pdf"]["reason"], "PROTECTED_SOURCE_PDF")
        self.assertEqual(by["fresh-check.exe"]["class"], "RECENT")
        self.assertNotIn("notes.txt", by)
        self.assertEqual(plan["candidate_count"], 5)
        self.assertEqual([t["target"] for t in plan["targets"]],
                         ["PACKAGES", "TEST_EXE", "RENDER_CACHE"])
        self.assertEqual(plan["protected_count"], 1)
        self.assertEqual(plan["in_use_count"], 0)
        names = [c["name"] for c in plan["candidates"]]
        for blocked in ("source.pdf", "fresh-check.exe", "result.docx", "keep.png"):
            self.assertNotIn(blocked, names)
        self.assertTrue(plan["dry_run"])

    def test_outputs_and_git_never_in_items(self):
        root = self._build()
        plan = cc.plan_work_sweep(root)
        for it in plan["items"]:
            self.assertNotIn("outputs", [s.lower() for s in it["rel"].replace("\\", "/").split("/")],
                             it["rel"])
            self.assertNotIn("git-proj", it["path"])
        self.assertEqual(len(plan["git_protected"]), 1)
        self.assertTrue(plan["git_protected"][0].endswith(os.path.join("git-proj", "work")))
        self.assertTrue(os.path.isdir(os.path.join(root, "2026-08-31", "git-proj", "work", "packages")))

    def test_dependency_dirs_inside_work_are_never_walked(self):
        root = self._build()
        w = os.path.join(root, "2026-11-13", "physics-paper", "work")
        old = time.time() - 240 * 3600
        for rel in (os.path.join("node_modules", "shop-pkg", "logo.png"),
                    os.path.join("node_modules", "bin", "tool.exe"),
                    os.path.join(".venv", "Scripts", "python.exe"),
                    os.path.join("target", "release", "build.exe"),
                    os.path.join("__pycache__", "mod.cpython-312.pyc")):
            _set_mtime(write_bytes(os.path.join(w, rel), b"z" * 40), old)
        plan = cc.plan_work_sweep(root)
        rels = [i["rel"].replace("\\", "/") for i in plan["items"]]
        for dep in ("node_modules", ".venv", "target", "__pycache__"):
            self.assertFalse(any(dep in r.split("/") for r in rels), dep)
        self.assertEqual(plan["candidate_count"], 5)

    def test_data_dirs_inside_work_are_never_candidates(self):
        root = self._build()
        w = os.path.join(root, "2026-11-13", "physics-paper", "work")
        old = time.time() - 240 * 3600
        for rel in (os.path.join("acquire", "a09.pdf"),
                    os.path.join("examples", "movies", "clip.tif"),
                    os.path.join("movies", "poster.jpg")):
            _set_mtime(write_bytes(os.path.join(w, rel), b"a" * 40), old)
        plan = cc.plan_work_sweep(root)
        rels = [i["rel"].replace("\\", "/") for i in plan["items"]]
        for data in ("acquire", "examples", "movies"):
            self.assertFalse(any(data in r.split("/") for r in rels), data)
        self.assertEqual(plan["candidate_count"], 5)
        # the root walk still descends into a folder named examples/ (work/ found)
        ex = os.path.join(root, "examples", "proj", "work")
        _set_mtime(write_bytes(os.path.join(ex, "chart_render.png"), b"c" * 30), old)
        plan2 = cc.plan_work_sweep(root)
        self.assertIn("chart_render.png", [i["name"] for i in plan2["candidates"]])

    def test_data_dir_real_names_a09_and_modelTissueFlow_stay_protected(self):
        """Hardening (Q386): the real Q350 false positives - acquire/a09_*.pdf, examples/modelTissueFlow/*.tif."""
        root = self._build()
        w = os.path.join(root, "2026-11-13", "physics-paper", "work")
        old = time.time() - 240 * 3600
        protected = (
            os.path.join("acquire", "a09_2026_scan.pdf"),
            os.path.join("acquire", "paper", "a09_cover.PNG"),
            os.path.join("examples", "modelTissueFlow", "slice_001.tif"),
            os.path.join("examples", "modelTissueFlow", "nested", "slice_002.TIFF"),
            os.path.join("movies", "demo", "poster.JPG"),
            os.path.join("Acquire", "a09_x.pdf"),
        )
        for rel in protected:
            _set_mtime(write_bytes(os.path.join(w, rel), b"a" * 40), old)
        plan = cc.plan_work_sweep(root)
        got = {os.path.normcase(i["path"]) for i in plan["items"]}
        for rel in protected:
            self.assertNotIn(os.path.normcase(os.path.join(w, rel)), got, rel)
        self.assertEqual(plan["candidate_count"], 5)
        self.assertEqual(sorted(c["name"] for c in plan["candidates"]),
                         ["1392.exe", "packages", "packed_01.png", "question_render.pdf", "work-check.exe"])
        # not over-protected: a .tif outside the data dirs is still a RENDER_CACHE candidate
        _set_mtime(write_bytes(os.path.join(w, "modelTissueFlow", "slice_003.tif"), b"a" * 40), old)
        plan2 = cc.plan_work_sweep(root)
        self.assertIn("slice_003.tif", [c["name"] for c in plan2["candidates"]])
        self.assertEqual(plan2["candidate_count"], 6)

    def test_empty_date_folder_is_report_only(self):
        root = self._build()
        plan = cc.plan_work_sweep(root)
        self.assertEqual([os.path.basename(p) for p in plan["empty_date_folders"]], ["2026-12-15"])
        self.assertFalse(any(i["name"] == "2026-12-15" for i in plan["items"]))

    def test_min_age_floor_is_one_day(self):
        root = self._build()
        plan = cc.plan_work_sweep(root, min_age_days=0.1)
        self.assertEqual(plan["min_age_days"], 1.0)
        self.assertTrue(plan["min_age_clamped"])
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["fresh-check.exe"]["class"], "RECENT")
        normal = cc.plan_work_sweep(root, min_age_days=7)
        self.assertFalse(normal["min_age_clamped"])
        self.assertEqual(normal["min_age_days"], 7.0)

    def test_protect_source_pdf_off_and_name_rule(self):
        root = self._build()
        plan = cc.plan_work_sweep(root, protect_source_pdf=False)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["source.pdf"]["class"], "CANDIDATE")
        self.assertEqual(by["source.pdf"]["target"], "RENDER_CACHE")
        self.assertEqual(plan["candidate_count"], 6)
        for good in ("source.pdf", "original.png", "raw_01.jpg", "input-scan.pdf", "orig.pdf"):
            self.assertTrue(cc.is_work_source_name(good), good)
        for bad in ("resource.pdf", "sources.png", "questions_render.pdf"):
            self.assertFalse(cc.is_work_source_name(bad), bad)

    def test_in_use_locked_file_and_folder_skip_whole(self):
        root = self._build()

        def probe(path: str, is_dir: bool) -> str:
            if is_dir and path.endswith("packages"):
                return "SHARING_VIOLATION 0x80070020: a.dll"
            if path.endswith("packed_01.png"):
                return "SHARING_VIOLATION 0x80070020"
            return ""

        plan = cc.plan_work_sweep(root, in_use_probe=probe)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["packages"]["class"], "IN_USE_SKIPPED")
        self.assertEqual(by["packages"]["reason"], "PROTECTED_IN_USE")
        self.assertEqual(by["packed_01.png"]["class"], "IN_USE_SKIPPED")
        self.assertEqual(by["packed_01.png"]["reason"], "PROTECTED_IN_USE")
        self.assertIn("PROTECTED_IN_USE", cc.render_work_sweep_report(plan))
        self.assertEqual(plan["in_use_count"], 2)
        self.assertEqual(plan["protected_count"], 3)
        self.assertEqual(plan["candidate_count"], 3)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)

        def fake_recycle(p: str) -> None:
            dest = os.path.join(bin_dir, os.path.basename(p) + "_" + str(len(os.listdir(bin_dir))))
            shutil.move(p, dest)

        res = cc.execute_work_sweep(plan, apply=True, recycle_fn=fake_recycle)
        self.assertEqual(res["deleted_count"], 3)
        w = os.path.join(root, "2026-11-13", "physics-paper", "work")
        self.assertTrue(os.path.isdir(os.path.join(w, "packages")))
        self.assertTrue(os.path.isfile(os.path.join(w, "packages", "pkg", "a.dll")))
        self.assertTrue(os.path.isfile(os.path.join(w, "packed_01.png")))
        self.assertFalse(os.path.exists(os.path.join(w, "question_render.pdf")))
        self.assertFalse(os.path.exists(os.path.join(w, "work-check.exe")))

    def test_apply_recycles_only_candidates_and_protects_outputs(self):
        root = self._build()
        plan = cc.plan_work_sweep(root)
        dry = cc.execute_work_sweep(plan)
        self.assertFalse(dry["applied"])
        self.assertEqual(dry["deleted_count"], 0)
        self.assertTrue(os.path.isfile(os.path.join(root, "2026-11-13", "physics-paper", "outputs", "result.docx")))
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)

        def fake_recycle(p: str) -> None:
            dest = os.path.join(bin_dir, os.path.basename(p) + "_" + str(len(os.listdir(bin_dir))))
            shutil.move(p, dest)

        res = cc.execute_work_sweep(plan, apply=True, recycle_fn=fake_recycle)
        self.assertTrue(res["applied"])
        self.assertEqual(res["deleted_count"], 5)
        w = os.path.join(root, "2026-11-13", "physics-paper", "work")
        for gone in ("packages", "question_render.pdf", "packed_01.png", "work-check.exe",
                     os.path.join("readability-check", "1392.exe")):
            self.assertFalse(os.path.exists(os.path.join(w, gone)), gone)
        for keep in ("source.pdf", "fresh-check.exe", "notes.txt", os.path.join("outputs", "keep.png")):
            self.assertTrue(os.path.exists(os.path.join(w, keep)), keep)
        self.assertTrue(os.path.isfile(os.path.join(root, "2026-11-13", "physics-paper", "outputs", "result.docx")))
        gp = os.path.join(root, "2026-08-31", "git-proj", "work")
        self.assertTrue(os.path.isfile(os.path.join(gp, "packages", "x.dll")))
        self.assertTrue(os.path.isfile(os.path.join(gp, "old-render.png")))
        self.assertTrue(os.path.isdir(os.path.join(root, "2026-12-15")))
        text = cc.render_work_sweep_report(res)
        self.assertIn("WorkSweep (APPLY)", text)
        self.assertIn("REPORT_ONLY: PROTECTED_GIT_REPO", text)
        self.assertIn("REPORT_ONLY: EMPTY_DATE_DIR", text)

    def test_refuses_outputs_and_system_root(self):
        root = self._build()
        with self.assertRaises(ValueError):
            cc.plan_work_sweep(os.path.join(root, "2026-11-13", "physics-paper", "outputs"))
        sysdir = os.path.join(self.tmp, "Windows", "System32")
        os.makedirs(sysdir, exist_ok=True)
        with self.assertRaises(ValueError):
            cc.plan_work_sweep(sysdir)

    def test_root_itself_candidate_refused_on_apply(self):
        root = self._build()
        plan = cc.plan_work_sweep(root)
        self.assertGreaterEqual(plan["candidate_count"], 1)
        tampered = json.loads(json.dumps(plan))
        tampered["candidates"][0]["path"] = root
        res = cc.execute_work_sweep(tampered, apply=True, recycle_fn=lambda p: None)
        self.assertEqual(res["deleted_count"], plan["candidate_count"] - 1)
        self.assertEqual(res["candidates"][0]["status"], "refused")
        self.assertTrue(os.path.isdir(root))

    def test_cli_work_sweep_json_and_text(self):
        root = self._build()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["work-sweep", "--work-root", root, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["mode"], "WorkSweep")
        self.assertEqual(data["candidate_count"], 5)
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cc.main(["work-sweep", "--work-root", root])
        self.assertEqual(rc2, 0)
        self.assertIn("win-sweep WorkSweep (DRY-RUN)", buf2.getvalue())
        self.assertIn("PROTECTED_SOURCE", buf2.getvalue())


class VenvAuditTests(TempCase):
    """v0.6 VenvAudit: read-only .venv inventory (MB, pyvenv.cfg version, key packages, duplicates)."""

    def _venv(self, docs: str, rel: str, cfg: str, entries: list[str]) -> str:
        v = os.path.join(docs, *rel.split("/"))
        write_bytes(os.path.join(v, "Scripts", "python.exe"), b"p" * 512)
        write_text(os.path.join(v, "pyvenv.cfg"), cfg)
        for name in entries:
            if name.endswith(".dist-info"):
                write_bytes(os.path.join(v, "Lib", "site-packages", name, "METADATA"), b"m" * 100)
            else:
                write_bytes(os.path.join(v, "Lib", "site-packages", name, "__init__.py"), b"m" * 100)
        return v

    def test_inventory_sizes_versions_packages_and_duplicates(self):
        docs = os.path.join(self.tmp, "Documents")
        a = self._venv(docs, "OCR-Forge/.venv", "home = C:\\Python314\nversion = 3.14.2\n",
                       ["pytest-8.3.4.dist-info", "numpy-2.1.0.dist-info", "fitz", "PIL",
                        "requests-2.32.3.dist-info"])
        b = self._venv(docs, "VANE-Q/.venv", "home = C:\\Python312\nversion_info = 3.12.10.final.0\n",
                       ["numpy-1.26.0.dist-info", "pandas", "scipy"])
        c = self._venv(docs, "verichess/.venv", "version = 3.12.10\n", ["chess-1.11.2.dist-info"])
        r = cc.analyze_venv_audit([docs])
        self.assertEqual(r["mode"], "VenvAudit")
        self.assertTrue(r["read_only"])
        self.assertEqual(r["count"], 3)
        self.assertEqual(r["total_bytes"], sum(v["bytes"] for v in r["venvs"]))
        self.assertEqual(r["total_mb"], round(r["total_bytes"] / 1048576.0, 1))
        by = {v["path"]: v for v in r["venvs"]}
        va, vb, vc = (by[os.path.abspath(p)] for p in (a, b, c))
        self.assertEqual(va["python_version"], "3.14.2")
        self.assertEqual(vb["python_version"], "3.12.10")
        self.assertEqual(vc["python_version"], "3.12.10")
        self.assertEqual(va["packages"], ["pytest", "numpy", "fitz", "PIL", "requests"])
        self.assertEqual(vb["packages"], ["numpy", "pandas", "scipy"])
        self.assertEqual(vc["packages"], ["chess"])
        self.assertEqual(va["python"], os.path.join(va["path"], "Scripts", "python.exe"))
        self.assertEqual([d["package"] for d in r["duplicates"]], ["numpy"])
        self.assertEqual(r["duplicates"][0]["count"], 2)
        self.assertIn("3 virtualenvs total", r["warnings"][0])
        self.assertTrue(any(w.startswith("DUPLICATE numpy: installed in 2 venvs") for w in r["warnings"]))
        # read-only: every fixture file is still there
        for p in (a, b, c):
            self.assertTrue(os.path.isfile(os.path.join(p, "Scripts", "python.exe")))
            self.assertTrue(os.path.isfile(os.path.join(p, "pyvenv.cfg")))

    def test_alias_names_posix_layout_and_depth_limit(self):
        docs = os.path.join(self.tmp, "Documents")
        v = os.path.join(docs, "proj", ".venv")
        write_bytes(os.path.join(v, "bin", "python"), b"p" * 64)
        write_text(os.path.join(v, "pyvenv.cfg"), "version_info = 3.11.9.final.0\n")
        sp = os.path.join(v, "lib", "python3.11", "site-packages")
        for name in ("PyMuPDF-1.24.0.dist-info", "python_chess-1.11.2.dist-info",
                     "pillow-11.0.0.dist-info", "_pytest"):
            write_bytes(os.path.join(sp, name, "f.bin"), b"z" * 10)
        deep = self._venv(docs, "a/b/c/.venv", "version = 3.10.0\n", ["torch"])
        r = cc.analyze_venv_audit([docs], max_depth=4)
        self.assertEqual(r["count"], 2)
        by = {x["path"]: x for x in r["venvs"]}
        vv = by[os.path.abspath(v)]
        self.assertEqual(vv["packages"], ["chess", "pytest", "pymupdf", "PIL"])
        self.assertEqual(vv["python_version"], "3.11.9")
        self.assertEqual(vv["python"], os.path.join(vv["path"], "bin", "python"))
        self.assertTrue(vv["site_packages"])
        self.assertIn(os.path.abspath(deep), by)
        shallow = cc.analyze_venv_audit([docs], max_depth=2)
        self.assertEqual([x["name"] for x in shallow["venvs"]], [".venv"])
        self.assertNotIn(os.path.abspath(deep), [x["path"] for x in shallow["venvs"]])

    def test_missing_root_pyvenv_only_venv_and_cli(self):
        docs = os.path.join(self.tmp, "Documents")
        bare = os.path.join(docs, "broken", ".venv")
        write_text(os.path.join(bare, "pyvenv.cfg"), "version = 3.12.1\n")
        missing = os.path.join(self.tmp, "nope")
        r = cc.analyze_venv_audit([docs, missing])
        self.assertEqual(r["count"], 1)
        self.assertEqual(r["venvs"][0]["python_version"], "3.12.1")
        self.assertEqual(r["venvs"][0]["packages"], [])
        self.assertEqual(r["venvs"][0]["python"], "")
        self.assertEqual(r["errors"], [f"ROOT_NOT_FOUND: {missing}"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["venv-audit", "--root", docs, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["count"], 1)
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cc.main(["venv-audit", "--root", docs])
        self.assertEqual(rc2, 0)
        text = buf2.getvalue()
        self.assertIn("win-sweep VenvAudit (READ-ONLY)", text)
        self.assertIn("READ-ONLY - nothing was created, moved or deleted.", text)
        self.assertIn("py 3.12.1", text)


class SyncFolderWarningTests(TempCase):
    """v0.6 SYNC_FOLDER_WARNING: .git/target/node_modules/.venv in a cloud-synced folder are report-only."""

    def _docs(self) -> str:
        docs = os.path.join(self.tmp, "Documents")
        proj = os.path.join(docs, "PolyWDL_DATA", "PolyWDL")
        write_bytes(os.path.join(proj, "target", "release", "polywdl.exe"), b"t" * 5000)
        write_bytes(os.path.join(proj, ".git", "HEAD"), b"ref: refs/heads/main")
        write_bytes(os.path.join(docs, "webapp", "node_modules", "pkg", "index.js"), b"n" * 300)
        write_bytes(os.path.join(docs, "OCR-Forge", ".venv", "Scripts", "python.exe"), b"v" * 700)
        wr = os.path.join(docs, "Codex")
        w = os.path.join(wr, "2026-11-13", "physics-paper", "work")
        write_bytes(os.path.join(w, "old_render.png"), b"i" * 80)
        write_bytes(os.path.join(w, "source.pdf"), b"s" * 200)
        age_tree(wr, 240)
        return docs

    def test_find_sync_root_markers(self):
        self.assertEqual(cc.find_sync_root(r"C:\Users\kimwo\Documents\PolyWDL_DATA\PolyWDL"),
                         ("C:/Users/kimwo/Documents", "Documents"))
        self.assertEqual(cc.find_sync_root("/home/u/OneDrive - Personal/proj/x"),
                         ("/home/u/OneDrive - Personal", "OneDrive - Personal"))
        self.assertEqual(cc.find_sync_root("/mnt/g/\ub0b4 \ub4dc\ub77c\uc774\ube0c/x"), ("/mnt/g/\ub0b4 \ub4dc\ub77c\uc774\ube0c", "\ub0b4 \ub4dc\ub77c\uc774\ube0c"))
        for plain in ("/home/u/projects/x", "", None):
            self.assertEqual(cc.find_sync_root(plain), ("", ""))

    def test_sync_warnings_are_report_only_never_candidates(self):
        docs = self._docs()
        wr = os.path.join(docs, "Codex")
        plan = cc.plan_work_sweep(wr)
        self.assertEqual(plan["sync_root"], docs.replace("\\", "/"))
        self.assertEqual(plan["sync_marker"], "Documents")
        self.assertEqual(plan["sync_warning_count"], 4)
        self.assertEqual(sorted(w["kind"] for w in plan["sync_warnings"]),
                         ["GIT_DIR", "NODE_MODULES", "RUST_TARGET", "VENV"])
        for w in plan["sync_warnings"]:
            self.assertEqual(w["action"], "report_only")
            self.assertFalse(w["delete_candidate"])
            self.assertEqual(w["severity"], "INFO")
            self.assertTrue(w["advice"], w["kind"])
        item_paths = [os.path.normcase(i["path"]) for i in plan["items"]]
        for w in plan["sync_warnings"]:
            self.assertNotIn(os.path.normcase(w["path"]), item_paths)
        self.assertEqual(plan["candidate_count"], 1)
        self.assertEqual(plan["candidate_bytes"], 80)
        text = cc.render_work_sweep_report(plan)
        self.assertIn("[SYNC_FOLDER]", text)
        self.assertIn("[REPORT_ONLY: SYNC_FOLDER_WARNING]", text)
        self.assertIn("RUST_TARGET", text)
        for w in plan["sync_warnings"]:
            self.assertTrue(os.path.isdir(w["path"]), w["path"])

    def test_apply_recycles_candidates_only_not_sync_warnings(self):
        docs = self._docs()
        wr = os.path.join(docs, "Codex")
        plan = cc.plan_work_sweep(wr)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)

        def fake_recycle(p: str) -> None:
            dest = os.path.join(bin_dir, os.path.basename(p) + "_" + str(len(os.listdir(bin_dir))))
            shutil.move(p, dest)

        res = cc.execute_work_sweep(plan, apply=True, recycle_fn=fake_recycle)
        self.assertEqual(res["deleted_count"], 1)
        self.assertEqual(len(os.listdir(bin_dir)), 1)
        for w in res["sync_warnings"]:
            self.assertTrue(os.path.isdir(w["path"]), w["path"])

    def test_severity_threshold_limit_optout_and_non_synced_root(self):
        docs = os.path.join(self.tmp, "Documents")
        write_bytes(os.path.join(docs, "big", "target", "f.bin"), b"x" * (200 * 1024))
        w, count, total = cc.detect_sync_folder_warnings(docs, marker="Documents", severity_bytes=100 * 1024)
        self.assertEqual((count, total), (1, 200 * 1024))
        self.assertEqual(w[0]["severity"], "WARN")
        w2, _, _ = cc.detect_sync_folder_warnings(docs, severity_bytes=1024 * 1024)
        self.assertEqual(w2[0]["severity"], "INFO")
        limited, c3, t3 = cc.detect_sync_folder_warnings(docs, limit=0)
        self.assertEqual((len(limited), c3, t3), (0, 1, 200 * 1024))
        plain = os.path.join(self.tmp, "Codex")
        write_bytes(os.path.join(plain, "2026-11-13", "p", "work", "old.png"), b"i" * 80)
        age_tree(plain, 240)
        p = cc.plan_work_sweep(plain)
        self.assertEqual((p["sync_root"], p["sync_warning_count"], p["sync_warnings"]), ("", 0, []))
        self.assertEqual(p["candidate_count"], 1)
        off = cc.plan_work_sweep(os.path.join(docs, "big"), sync_audit=False)
        self.assertEqual((off["sync_audit"], off["sync_root"], off["sync_warning_count"]), (False, "", 0))


class MemCheckTests(unittest.TestCase):
    """v0.7 MemCheck: RAM pressure, duplicate workers, orphan stockfish engines (report only)."""

    def test_duplicate_workers_detected_for_known_scripts(self):
        procs = [
            {"pid": 222, "ppid": 1, "name": "python.exe", "working_set_mb": 300.0,
             "command_line": r"python.exe C:\work\auto_frontier.py --wave 7"},
            {"pid": 111, "ppid": 1, "name": "python.exe", "working_set_mb": 250.0,
             "command_line": 'python.exe "C:\\work\\auto_frontier.py" --wave 8'},
            {"pid": 333, "ppid": 1, "name": "python.exe", "working_set_mb": 90.0,
             "command_line": "python.exe run_stockfish_todo.py"},
            {"pid": 444, "ppid": 1, "name": "python.exe", "working_set_mb": 10.0,
             "command_line": "python.exe other_tool.py"},
        ]
        dup = cc.detect_duplicate_workers(procs)
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0]["script"], "auto_frontier.py")
        self.assertEqual(dup[0]["pids"], [111, 222])
        self.assertEqual(dup[0]["count"], 2)
        self.assertIn("[DUPLICATE_WORKER]", dup[0]["alert"])
        self.assertIn("Stop-Process -Id 111", dup[0]["alert"])
        self.assertTrue(dup[0]["report_only"])

    def test_worker_name_boundary_matching(self):
        self.assertEqual(cc.worker_script_name(r"C:\x\auto_frontier.py --a"), "auto_frontier.py")
        self.assertEqual(cc.worker_script_name("python run_stockfish_todo.py"), "run_stockfish_todo.py")
        self.assertEqual(cc.worker_script_name("python my_auto_frontier.py"), "")
        self.assertEqual(cc.worker_script_name("python auto_frontier.py.bak"), "")
        self.assertEqual(cc.worker_script_name(""), "")
        single = [{"pid": 9, "command_line": "python auto_frontier.py"}]
        self.assertEqual(cc.detect_duplicate_workers(single), [])

    def test_orphan_stockfish_engine_detected_alive_parent_ignored(self):
        procs = [
            {"pid": 10, "ppid": 1, "name": "explorer.exe", "working_set_mb": 100.0},
            {"pid": 20, "ppid": 10, "name": "stockfish-windows-x86-64.exe",
             "working_set_mb": 1200.0, "private_mb": 900.0},
            {"pid": 30, "ppid": 999, "name": "stockfish.exe", "working_set_mb": 800.0,
             "private_mb": 500.0},
            {"pid": 31, "ppid": 999, "name": "notepad.exe", "working_set_mb": 5.0},
        ]
        orphan = cc.detect_orphan_engines(procs)
        self.assertEqual([o["pid"] for o in orphan], [30])
        self.assertIn("[ORPHAN_ENGINE]", orphan[0]["alert"])
        self.assertIn("Stop-Process -Id 30", orphan[0]["alert"])
        self.assertTrue(orphan[0]["report_only"])

    def _snapshot(self):
        procs = []
        for i in range(15):
            procs.append({
                "pid": 1000 + i, "ppid": 1, "name": f"proc{i}.exe",
                "working_set_mb": 100.0 * (i + 1), "private_mb": 50.0 * (i + 1),
                "command_line": "python.exe C:\\long\\" + ("x" * 150) + f"\\tool{i}.py --flag",
            })
        procs.append({"pid": 2001, "ppid": 1, "name": "python.exe", "working_set_mb": 400.0,
                      "command_line": "python auto_frontier.py"})
        procs.append({"pid": 2002, "ppid": 1, "name": "python.exe", "working_set_mb": 350.0,
                      "command_line": "python auto_frontier.py"})
        procs.append({"pid": 2003, "ppid": 4242, "name": "stockfish.exe",
                      "working_set_mb": 900.0, "private_mb": 700.0})
        return {"timestamp": "2027-01-02T10:00:00Z", "total_mb": 16384.0, "free_mb": 1024.0,
                "used_mb": 15360.0, "used_percent": 93.8, "commit_mb": 12000.0,
                "commit_limit_mb": 20000.0, "processes": procs}

    def test_memcheck_analysis_top12_ram_commit(self):
        res = cc.analyze_memcheck(self._snapshot())
        self.assertEqual((res["mode"], res["read_only"], res["report_only"]),
                         ("MemCheck", True, True))
        self.assertEqual(res["status"], "CRITICAL")
        self.assertEqual((res["ram"]["total_gb"], res["ram"]["used_gb"], res["ram"]["free_gb"]),
                         (16.0, 15.0, 1.0))
        self.assertEqual(res["commit"]["percent"], 60.0)
        self.assertEqual(len(res["top_processes"]), 12)
        ws = [p["working_set_mb"] for p in res["top_processes"]]
        self.assertEqual(ws, sorted(ws, reverse=True))
        self.assertEqual(res["top_processes"][0]["pid"], 1014)
        self.assertTrue(all(len(p["command_line_summary"]) <= 123 for p in res["top_processes"]))
        self.assertTrue(res["top_processes"][0]["command_line_summary"].endswith("..."))
        self.assertEqual(len(res["duplicate_workers"]), 1)
        self.assertEqual([o["pid"] for o in res["orphan_engines"]], [2003])
        self.assertEqual(len(res["alerts"]), 2)

    def test_memcheck_render_and_cli(self):
        res = cc.analyze_memcheck(self._snapshot())
        text = cc.render_memcheck_report(res)
        for needle in ("win-sweep MemCheck [CRITICAL]", "RAM: used 15.00 GB / 16.00 GB (93.8%)",
                       "Commit/Pagefile: 12000 / 20000 MB (60.0%)", "Top 12 memory processes",
                       "[DUPLICATE_WORKER]", "[ORPHAN_ENGINE]", "Stop-Process -Id 2001",
                       "never kills processes"):
            self.assertIn(needle, text)
        d = tempfile.mkdtemp(prefix="win_sweep_mc_")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "mem.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self._snapshot(), fh)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cc.main(["memcheck", "--file", path, "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["mode"], "MemCheck")
        self.assertEqual(len(data["top_processes"]), 12)


class StaleLockDiagnosticsTests(TempCase):
    """v0.7 stale .lock / orphan .tmp / .git lock diagnostics (report only)."""

    def test_parse_lock_pid_variants(self):
        cases = [("a.lock", '{"pid": 4242}'), ("b.lock", "pid=777"), ("c.pid", "12345"),
                 ("d.lock", "started_at 2027-01-02"), ("e.9999.lock", "")]
        expected = [4242, 777, 12345, 0, 9999]
        for (name, text), want in zip(cases, expected):
            p = write_text(os.path.join(self.tmp, name), text)
            self.assertEqual(cc.parse_lock_pid(p), want, name)

    def test_classify_stale_lock_dead_alive_and_age(self):
        now = time.time()
        dead = write_text(os.path.join(self.tmp, ".auto_frontier.lock"), '{"pid": 4242}')
        _set_mtime(dead, now)
        row = cc.classify_stale_lock(dead, alive_pids={1, 2}, now=now)
        self.assertEqual((row["reason"], row["pid"], row["action"], row["delete_candidate"]),
                         ("DEAD_PID", 4242, "report_only", False))
        self.assertIsNone(cc.classify_stale_lock(dead, alive_pids={1, 4242}, now=now))
        old_alive = cc.classify_stale_lock(dead, alive_pids={1, 4242}, now=now + 7200)
        self.assertIsNone(old_alive, "live owner keeps its lock even when old")
        nopid = write_text(os.path.join(self.tmp, "plain.lock"), "busy")
        _set_mtime(nopid, now)
        self.assertIsNone(cc.classify_stale_lock(nopid, alive_pids={1}, now=now))
        aged = cc.classify_stale_lock(nopid, alive_pids={1}, now=now + 7200)
        self.assertEqual(aged["reason"], "STALE_AGE")
        self.assertEqual(cc.classify_stale_lock(nopid, now=now + 7200)["reason"], "STALE_AGE")

    def test_detect_git_lock_diagnostics(self):
        root = os.path.join(self.tmp, "Codex")
        g = os.path.join(root, "proj", ".git")
        write_text(os.path.join(g, "gc.log"), "gc failed")
        write_text(os.path.join(g, "gc.pid"), "4242")
        write_text(os.path.join(g, "index.lock"), "")
        write_text(os.path.join(g, "objects", "pack", "tmp_pack_abc"), "x")
        clean = os.path.join(root, "ok", ".git")
        write_text(os.path.join(clean, "HEAD"), "ref: refs/heads/main")
        write_text(os.path.join(root, "proj", "node_modules", "x", ".git", "gc.log"), "ignored")
        rows = cc.detect_git_lock_diagnostics(root)
        self.assertEqual(sorted(r["kind"] for r in rows),
                         ["GC_LOG", "GC_PID", "INDEX_LOCK", "TMP_PACK"])
        for r in rows:
            self.assertEqual((r["advice"], r["action"], r["delete_candidate"]),
                             ("git -c gc.auto=0 pull", "report_only", False))
        self.assertEqual(cc.detect_git_lock_diagnostics(os.path.join(self.tmp, "missing")), [])


class WorkSweepV07Tests(TempCase):
    """v0.7 WorkSweep: orphan *.tmp candidates (recyclable), stale locks/git lock report only."""

    def _fixture(self) -> str:
        root = os.path.join(self.tmp, "Codex")
        w = os.path.join(root, "2027-01-02", "poly", "work")
        write_bytes(os.path.join(w, "best.engine.json.tmp"), b"t" * 120)
        write_bytes(os.path.join(w, "net.bin.tmp"), b"t" * 80)
        write_bytes(os.path.join(w, "source.pdf.tmp"), b"t" * 50)
        write_bytes(os.path.join(w, "fresh.tmp"), b"t" * 10)
        write_bytes(os.path.join(w, "notes.txt"), b"n")
        age_tree(root, 240)
        _set_mtime(os.path.join(w, "fresh.tmp"), time.time())
        return root

    def test_orphan_tmp_candidates_and_source_guard(self):
        root = self._fixture()
        plan = cc.plan_work_sweep(root)
        by = {i["name"]: i for i in plan["items"]}
        self.assertEqual(by["best.engine.json.tmp"]["target"], "ORPHAN_TMP")
        self.assertEqual(by["best.engine.json.tmp"]["class"], "CANDIDATE")
        self.assertEqual(by["net.bin.tmp"]["target"], "ORPHAN_TMP")
        self.assertEqual(by["source.pdf.tmp"]["class"], "PROTECTED_SOURCE")
        self.assertEqual(by["fresh.tmp"]["class"], "RECENT")
        self.assertNotIn("notes.txt", by)
        self.assertEqual(sorted(c["name"] for c in plan["candidates"]),
                         ["best.engine.json.tmp", "net.bin.tmp"])
        self.assertEqual(plan["targets"][-1]["target"], "ORPHAN_TMP")
        self.assertEqual(plan["candidate_count"], 2)

    def test_orphan_tmp_apply_recycles_and_q454_root_guard_survives(self):
        root = self._fixture()
        plan = cc.plan_work_sweep(root)
        bin_dir = os.path.join(self.tmp, "recycle-bin")
        os.makedirs(bin_dir, exist_ok=True)

        def fake_recycle(p: str) -> None:
            dest = os.path.join(bin_dir, os.path.basename(p) + "_" + str(len(os.listdir(bin_dir))))
            shutil.move(p, dest)

        tampered = json.loads(json.dumps(plan))
        for c in tampered["candidates"]:
            c["path"] = root
        res2 = cc.execute_work_sweep(tampered, apply=True, recycle_fn=fake_recycle)
        self.assertEqual([c["status"] for c in res2["candidates"]], ["refused", "refused"])
        self.assertTrue(os.path.isdir(root))
        self.assertEqual(res2["deleted_count"], 0)
        res = cc.execute_work_sweep(plan, apply=True, recycle_fn=fake_recycle)
        self.assertEqual(res["deleted_count"], 2)
        self.assertEqual(len(os.listdir(bin_dir)), 2)
        self.assertTrue(os.path.exists(os.path.join(root, "2027-01-02", "poly", "work", "source.pdf.tmp")))

    def test_stale_locks_and_git_diagnostics_are_report_only(self):
        root = os.path.join(self.tmp, "Codex")
        proj = os.path.join(root, "2027-01-02", "poly")
        w = os.path.join(proj, "work")
        write_text(os.path.join(proj, ".auto_frontier.lock"), '{"pid": 4242}')
        write_text(os.path.join(w, ".run.7777.lock"), "")
        write_text(os.path.join(w, "live.lock"), '{"pid": 1111}')
        write_text(os.path.join(root, "2027-01-02", "repo", ".git", "gc.log"), "gc failed")
        write_text(os.path.join(root, "2027-01-02", "repo", ".git", "index.lock"), "")
        age_tree(root, 240)
        plan = cc.plan_work_sweep(root, alive_pids={1111})
        locks = {r["name"]: r for r in plan["stale_locks"]}
        self.assertEqual(sorted(locks), [".auto_frontier.lock", ".run.7777.lock"])
        self.assertEqual((locks[".auto_frontier.lock"]["pid"], locks[".auto_frontier.lock"]["reason"]),
                         (4242, "DEAD_PID"))
        self.assertEqual((locks[".run.7777.lock"]["pid"], locks[".run.7777.lock"]["reason"]),
                         (7777, "DEAD_PID"))
        self.assertEqual(plan["stale_lock_count"], 2)
        self.assertEqual(sorted(g["kind"] for g in plan["git_diagnostics"]), ["GC_LOG", "INDEX_LOCK"])
        self.assertTrue(all(g["advice"] == "git -c gc.auto=0 pull" for g in plan["git_diagnostics"]))
        self.assertEqual(plan["candidate_count"], 0)
        names = [i["name"] for i in plan["items"]]
        for lock_name in (".auto_frontier.lock", ".run.7777.lock", "live.lock"):
            self.assertNotIn(lock_name, names)
        text = cc.render_work_sweep_report(plan)
        for needle in ("[REPORT_ONLY: STALE_LOCK]", "[REPORT_ONLY: GIT_LOCK]",
                       "git -c gc.auto=0 pull", "DEAD_PID"):
            self.assertIn(needle, text)
        res = cc.execute_work_sweep(plan, apply=True, recycle_fn=lambda p: (_ for _ in ()).throw(AssertionError(p)))
        self.assertEqual(res["deleted_count"], 0)
        self.assertTrue(os.path.exists(os.path.join(proj, ".auto_frontier.lock")))
        self.assertTrue(os.path.exists(os.path.join(w, ".run.7777.lock")))


if __name__ == "__main__":
    unittest.main()
