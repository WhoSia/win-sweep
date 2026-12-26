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


def age_tree(path: str, hours: float, now: float | None = None) -> None:
    """Set every mtime in the tree (files and folders) to now - hours."""
    now = time.time() if now is None else now
    t = now - hours * 3600.0
    for dirpath, dirnames, filenames in os.walk(path, topdown=False):
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                os.utime(fp, (t, t), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
        for d in dirnames:
            dp = os.path.join(dirpath, d)
            if os.path.islink(dp):
                continue
            try:
                os.utime(dp, (t, t), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
    try:
        os.utime(path, (t, t), follow_symlinks=False)
    except (OSError, NotImplementedError):
        pass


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
            "total_mb": 16384.0, "free_mb": 8000.0, "used_mb": 8384.0, "used_percent": 51.2,
            "commit_mb": 9000.0, "commit_limit_mb": 22500.0,
            "top_processes": [{"name": "msedge", "pid": 1, "working_set_mb": 800.0}],
            "groups_mb": {"node": 900.0, "msedge": 1500.0, "vmmemWSL": 300.0},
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
        self.assertIn("Commit:", text)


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


if __name__ == "__main__":
    unittest.main()
