#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
win-sweep core synthetic benchmark — builds a "messy laptop" tree in a temp folder and
measures scan speed, classification, snapshot size, growth delta and duplicate detection.
Run:  python3 -B benchmark_cleaner.py [--keep]
The temp folder is deleted automatically on exit (unless --keep).
"""
from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cleaner_core as cc  # noqa: E402


def touch_file(path: str, size: int, *, sparse: bool = False, data: bytes | None = None,
               prefix: bytes | None = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        if data is not None:
            fh.write(data)
        elif sparse:
            if prefix:
                fh.write(prefix)
            fh.truncate(size)
        else:
            fh.write(b"x" * size)


def age_tree(path: str, hours: float = 72.0) -> None:
    t = time.time() - hours * 3600.0
    for dirpath, dirnames, filenames in os.walk(path, topdown=False):
        for fn in filenames:
            os.utime(os.path.join(dirpath, fn), (t, t))
        for d in dirnames:
            os.utime(os.path.join(dirpath, d), (t, t))
    os.utime(path, (t, t))


def build_messy_laptop(base: str) -> dict:
    counts = {"files": 0, "dirs": 0}
    n_projects = 12
    # 1) 12 projects: source + node_modules + target + __pycache__ + .venv
    for i in range(n_projects):
        proj = os.path.join(base, "Projects", f"project_{i:02d}")
        os.makedirs(proj, exist_ok=True)
        touch_file(os.path.join(proj, "package.json"), 0, data=b'{"name":"p"}\n')
        touch_file(os.path.join(proj, "Cargo.toml"), 0, data=b"[package]\nname='p'\n")
        touch_file(os.path.join(proj, "pyproject.toml"), 0, data=b"[project]\nname='p'\n")
        counts["files"] += 3
        for s in range(30):  # source files (must never be touched)
            touch_file(os.path.join(proj, "src", f"mod_{s:02d}.py"), 2048, sparse=True)
            counts["files"] += 1
        nm = os.path.join(proj, "node_modules")
        for pkg in range(60):
            for f in range(15):
                touch_file(os.path.join(nm, f"pkg_{pkg:02d}", f"file_{f:02d}.js"), 4096, sparse=True)
                counts["files"] += 1
        target = os.path.join(proj, "target")
        for d in ("debug", "debug/deps", "release"):
            for f in range(60):
                touch_file(os.path.join(target, d, f"obj_{f:02d}.rlib"), 20480, sparse=True)
                counts["files"] += 1
        pc = os.path.join(proj, "__pycache__")
        for f in range(20):
            touch_file(os.path.join(pc, f"mod_{f:02d}.cpython-312.pyc"), 3072, sparse=True)
            counts["files"] += 1
        venv = os.path.join(proj, ".venv")
        for d in ("lib/site-packages", "lib/site-packages/pip", "Scripts"):
            for f in range(26):
                touch_file(os.path.join(venv, d, f"m_{f:02d}.py"), 5120, sparse=True)
                counts["files"] += 1
        for sub in (nm, target, pc, venv):
            age_tree(sub, 72)

    # 2) 40 agent junk folders (Desktop / Downloads / Home)
    for i in range(40):
        parent = ("Desktop", "Downloads", "Home")[i % 3]
        d = os.path.join(base, parent, f"tmp_agent_dump_{i:02d}")
        for f in range(8):
            touch_file(os.path.join(d, f"out_{f:02d}.bin"), 10240, sparse=True)
            counts["files"] += 1
        age_tree(d, 60)

    # 3) protected Documents tree (scanned, but strictly NEVER_TOUCH)
    for i in range(40):
        d = os.path.join(base, "Documents", f"report_{i:02d}")
        for f in range(20):
            touch_file(os.path.join(d, f"doc_{f:02d}.txt"), 1024, sparse=True)
            counts["files"] += 1

    # 4) 2500 assorted user files
    for i in range(2500):
        d = os.path.join(base, "Users", "demo", "misc", f"dir_{i // 50:02d}")
        touch_file(os.path.join(d, f"file_{i:04d}.dat"), 512, sparse=True)
        counts["files"] += 1

    counts["dirs"] = sum(len(dn) for _, dn, _ in os.walk(base))
    return counts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the temp folder (debug)")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="win_sweep_bench_")
    try:
        t_setup0 = time.perf_counter()
        counts = build_messy_laptop(tmp)
        setup_s = time.perf_counter() - t_setup0

        # ---- first scan ----
        t0 = time.perf_counter()
        res_a = cc.scan_roots([tmp])
        scan_s = time.perf_counter() - t0
        snap_a = cc.make_snapshot(res_a)

        t0 = time.perf_counter()
        json_str = json.dumps(snap_a, ensure_ascii=False, separators=(",", ":"))
        snap_json_s = time.perf_counter() - t0
        snap_mb = len(json_str.encode("utf-8")) / 1024 / 1024

        reclaim = sum(f.size_bytes for f in res_a.findings if f.action == cc.ACTION_RECYCLE)
        cats = {}
        for f in res_a.findings:
            cats[f.category] = cats.get(f.category, 0) + 1

        # ---- change simulation: a new junk folder + build output growing in an existing target folder ----
        new_dump = os.path.join(tmp, "Desktop", "tmp_agent_run_20261226")
        for f in range(40):
            touch_file(os.path.join(new_dump, "frames", f"frame_{f:03d}.bin"), 2 * 1024 * 1024, sparse=True)
        grown = os.path.join(tmp, "Projects", "project_03", "target", "debug", "newrun")
        for f in range(12):
            touch_file(os.path.join(grown, f"artifact_{f:02d}.rlib"), 5 * 1024 * 1024,
                       sparse=True, prefix=f"unique-build-{f:02d}-".encode())
        # inside project_03 (which has package.json), so it may merge with the existing target candidate (intended)
        huge_a = os.path.join(tmp, "Downloads", "big_iso", "a.bin")
        huge_b = os.path.join(tmp, "Downloads", "big_iso", "b.bin")
        touch_file(huge_a, 0, data=b"\0" * (8 * 1024 * 1024))
        shutil.copyfile(huge_a, huge_b)

        # ---- second scan + delta ----
        t0 = time.perf_counter()
        res_b = cc.scan_roots([tmp])
        scan2_s = time.perf_counter() - t0
        snap_b = cc.make_snapshot(res_b)
        t0 = time.perf_counter()
        delta = cc.diff_snapshots(snap_a, snap_b, top_n=5)
        delta_s = time.perf_counter() - t0

        # ---- large duplicate candidates ----
        t0 = time.perf_counter()
        dup_groups, _ = cc.find_large_duplicates([tmp], min_size=4 * 1024 * 1024, top_n=5)
        dup_s = time.perf_counter() - t0

        rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        summary = {
            "synthetic_tree": counts,
            "setup_s": round(setup_s, 3),
            "scan1_files": res_a.total_files,
            "scan1_bytes": res_a.total_bytes,
            "scan1_seconds": round(scan_s, 4),
            "scan1_files_per_sec": round(res_a.total_files / scan_s) if scan_s > 0 else None,
            "scan1_mb_per_sec": round(res_a.total_bytes / 1024 / 1024 / scan_s, 1) if scan_s > 0 else None,
            "scan1_findings": len(res_a.findings),
            "scan1_categories": cats,
            "reclaimable_bytes": reclaim,
            "reclaimable_human": cc.human_bytes(reclaim),
            "snapshot_dirs": len(snap_a["dirs"]),
            "snapshot_json_mb": round(snap_mb, 3),
            "snapshot_json_s": round(snap_json_s, 4),
            "scan2_seconds": round(scan2_s, 4),
            "delta_s": round(delta_s, 4),
            "delta_total_bytes": delta["total_delta_bytes"],
            "delta_top_growth": delta["growth"][:3],
            "delta_top_new_dirs": delta["new_dirs"][:3],
            "duplicate_groups": len(dup_groups),
            "duplicate_seconds": round(dup_s, 4),
            "peak_rss_mb": round(rss_mb, 1),
        }
        print(cc.render_scan_report(res_a, top=6))
        print()
        print(cc.render_delta_report(delta, top=5))
        print()
        print("=== BENCHMARK SUMMARY (JSON) ===")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    finally:
        if args.keep:
            print(f"[keep] {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
