"""Ephemeral Git Worktree Forge with transactional quarantine and rollback."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time


class SandboxError(RuntimeError):
    """Raised when git worktree isolation cannot be established safely."""


def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )


class WorktreeSandbox:
    """Runs all autonomous code mutations inside a disposable workspace, leaving target repo clean."""

    def __init__(self, target_repo: Path, run_id: str, scratch_root: Path | None = None) -> None:
        self.target_repo = Path(target_repo).resolve()
        if not self.target_repo.exists() or not self.target_repo.is_dir():
            raise SandboxError(f"Target repository directory does not exist: {self.target_repo}")

        self.run_id = run_id
        self.base_state_dir = Path(scratch_root or (self.target_repo / ".atropos")).resolve()
        self.worktree_dir = self.base_state_dir / "worktrees" / run_id
        self.quarantine_dir = self.base_state_dir / "quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.branch_name = f"atropos/{run_id}"
        self._used_native_worktree = False
        self._active = False
        self._lock = threading.RLock()

    def create(self) -> Path:
        """Create isolated forge copy (native `git worktree` for standalone repos, isolated git copy for subfolders)."""
        if self.worktree_dir.exists():
            shutil.rmtree(self.worktree_dir, ignore_errors=True)
        self.worktree_dir.parent.mkdir(parents=True, exist_ok=True)

        if (self.target_repo / ".git").exists():
            self._used_native_worktree = True
            _run_git(["worktree", "prune"], cwd=self.target_repo)
            _run_git(["branch", "-D", self.branch_name], cwd=self.target_repo)
            res = _run_git(
                ["worktree", "add", "-b", self.branch_name, str(self.worktree_dir), "HEAD"],
                cwd=self.target_repo,
            )
            if res.returncode != 0:
                raise SandboxError(f"git worktree add failed: {res.stderr.strip()}")
        else:
            # Target is a subdirectory (e.g. ./sandbox_repo) inside a parent repo or standalone folder:
            # Copy cleanly without parent .git/.atropos so mutations never touch original repo!
            self._used_native_worktree = False
            ignore = shutil.ignore_patterns(
                ".git",
                ".atropos",
                ".atropos.kill",
                "__pycache__",
                ".pytest_cache",
                ".venv",
                "*.pyc",
                ".env",
                ".env.*",
                "APIs.txt",
                "Repos.txt",
            )
            shutil.copytree(self.target_repo, self.worktree_dir, ignore=ignore)
            for git_cmd in (
                ["init"],
                ["config", "user.name", "Atropos Sandbox"],
                ["config", "user.email", "atropos@localhost"],
                ["add", "-A"],
                ["commit", "--allow-empty", "-m", "baseline: untouched snapshot before Atropos run"],
            ):
                res = _run_git(git_cmd, cwd=self.worktree_dir)
                if res.returncode != 0:
                    raise SandboxError(f"Isolated git init failed ({git_cmd}): {res.stderr.strip()}")

        self._active = True
        return self.worktree_dir

    def get_diff(self) -> str:
        """Return unified diff including untracked files staged softly or tracked diffs."""
        if not self.worktree_dir.exists():
            return ""
        _run_git(["add", "-N", "."], cwd=self.worktree_dir)
        res = _run_git(["diff"], cwd=self.worktree_dir)
        return res.stdout or ""

    def snapshot_and_quarantine(self, reason: str) -> str | None:
        """Save dirty diff to `.atropos/quarantine/<run_id>.patch`, then destroy dirty worktree."""
        with self._lock:
            patch_file = self.quarantine_dir / f"{self.run_id}.patch"
            diff = self.get_diff()
            saved_path: str | None = None
            if diff.strip():
                header = f"# ATROPOS FORENSIC QUARANTINE PATCH\n# Reason: {reason}\n\n"
                patch_file.write_text(header + diff, encoding="utf-8")
                saved_path = str(patch_file)
        self.cleanup()
        return saved_path

    def commit_verified_patch(self, commit_message: str, export_patch_path: Path | None = None) -> tuple[str, str]:
        """Commit verified source + repro test inside isolated forge and optionally export unified diff."""
        if not self._active or not self.worktree_dir.exists():
            raise SandboxError("Cannot commit: sandbox worktree is not active.")
        _run_git(["add", "-A"], cwd=self.worktree_dir)
        commit_res = _run_git(
            [
                "-c",
                "user.name=Atropos Sandbox",
                "-c",
                "user.email=atropos@localhost",
                "commit",
                "-m",
                commit_message,
            ],
            cwd=self.worktree_dir,
        )
        if commit_res.returncode != 0:
            raise SandboxError(f"git commit in sandbox failed: {commit_res.stderr.strip()} {commit_res.stdout.strip()}")

        rev = _run_git(["rev-parse", "HEAD"], cwd=self.worktree_dir).stdout.strip()
        show_diff = _run_git(["show", "--format=", "HEAD"], cwd=self.worktree_dir).stdout
        if export_patch_path is not None:
            Path(export_patch_path).parent.mkdir(parents=True, exist_ok=True)
            Path(export_patch_path).write_text(show_diff, encoding="utf-8")
        return rev, show_diff

    def cleanup(self) -> None:
        """Remove ephemeral worktree cleanly while leaving target_repo untouched."""
        with self._lock:
            if not self.worktree_dir.exists():
                self._active = False
                return

            if self._used_native_worktree and (self.target_repo / ".git").exists():
                _run_git(["worktree", "remove", str(self.worktree_dir), "--force"], cwd=self.target_repo)
                _run_git(["worktree", "prune"], cwd=self.target_repo)
                _run_git(["branch", "-D", self.branch_name], cwd=self.target_repo)

            if self.worktree_dir.exists():
                # On Windows, git packs or just-killed OS process CWD handles may hold transient locks briefly.
                def _handle_readonly(func, path, exc_val):  # type: ignore[no-untyped-def]
                    try:
                        os.chmod(path, 0o700)
                        func(path)
                    except PermissionError:
                        raise

                def _remove_tree(target: Path) -> None:
                    if sys.version_info >= (3, 12):
                        shutil.rmtree(target, onexc=_handle_readonly)
                    else:
                        shutil.rmtree(target, onerror=lambda fn, p, ei: _handle_readonly(fn, p, ei[1]))

                for attempt in range(8):
                    if not self.worktree_dir.exists():
                        break
                    try:
                        _remove_tree(self.worktree_dir)
                        break
                    except PermissionError:
                        if attempt == 7:
                            shutil.rmtree(self.worktree_dir, ignore_errors=True)
                        else:
                            time.sleep(0.05 * (attempt + 1))

            self._active = False
