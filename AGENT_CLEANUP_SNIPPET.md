# AGENT_CLEANUP_SNIPPET — a 12-line sprawl-prevention contract for Codex and Claude Code

> Purpose: stop the agent from creating junk folders in Home, Desktop, Downloads and the repo root
> **before** `win-sweep` has to clean up after it. Copy the block as is.

## Where to paste it

| Agent | File | Scope |
|---|---|---|
| **Codex CLI** | `AGENTS.md` (project root) or `~/.codex/AGENTS.md` (global) | per repository / every project |
| **Claude Code** | `CLAUDE.md` (project root) or `~/.claude/CLAUDE.md` (global) | per repository / every project |

- Put the **same 12-line block** into both files so both agents follow one rule set.
- Pasting it into the global files (`~/.codex/AGENTS.md`, `~/.claude/CLAUDE.md`) saves repeating it for every new project.
- If the project already has `AGENTS.md` / `CLAUDE.md`, append it as a `## Scratch & Cleanup Contract` section at the end.

## The 12-line drop-in block (shared by `AGENTS.md` / `CLAUDE.md`)

```markdown
## Scratch & Cleanup Contract (Hard Rule - applies to every task)
1. Create temporary files only under `.scratch/<task-id>_<YYYYMMDD>/` in the repo root, or `$env:TEMP\agent_<task-id>\` outside a repo. Never create new folders in Home, Desktop, Downloads or the repo root.
2. Print the target path before writing, reuse an existing folder or file, and move with `Move-Item -LiteralPath` instead of copying.
3. Never leave folders or files named `tmp*`, `temp*`, `output*`, `dump*`, `backup*`, `new*`, `scratch*` in the repo root, Home, Desktop or Downloads.
4. Read-only: `.git/`, `.env*`, lock files, `node_modules/`, `.venv/`, `target/`, and user documents (Documents, Pictures, ...). Never modify or delete them.
5. Delete only inside the `.scratch/<task-id>_<YYYYMMDD>/` folder you created in this task, using `-LiteralPath`. No `rm -rf` / `Remove-Item -Recurse` anywhere else.
6. Delete generated files, caches and downloads of 20 MB or more as soon as verification finishes, and report the path and the space reclaimed.
7. If a command fails or is retried, clean up the partial output first, then run it again.
8. When the destination is ambiguous, do not invent a new top-level folder: propose the path and ask first.
9. Before finishing, check `git status --short` and `.scratch/` leftovers, and delete the temporary folders you created.
10. Keep outputs of 20 MB or more outside tracked folders (`src/`, `docs/`) and never commit while temporary patterns are missing from `.gitignore`.
Clean up the paths, caches and intermediate output you created before you leave.
```

- The block is exactly **12 lines** (1 title + 10 rules + 1 closing line).
- Adding `.scratch/` to the repository's `.gitignore` keeps `git status` clean.
- `win-sweep.ps1 -Mode Scan` catches folders that break these rules — `tmp*`, `새 폴더`, `claude_tmp*` — as `STALE_WORKTREE_OR_TMP` Recycle Bin candidates.

## Why these 12 lines work

- **Print the path before writing + no new top-level folders** removes the direct cause of "the agent guessed a path and moved files into yet another junk folder".
- **One scratch namespace (`.scratch/<task-id>_<date>/`)** makes leftovers identifiable by session, so the 24 h age guard, the lock guard and the git guard of `win-sweep` can reclaim them safely.
- **Deletion is limited to the agent's own scratch directory** prevents a wide `Remove-Item -Recurse` from wiping a repository or documents.
- **Reclaim 20 MB+ artifacts immediately and report the size** stops large PDFs, videos and build caches from piling up in the home directory.
- **Check `git status` before finishing** keeps untracked outputs and temporary folders out of commits.
