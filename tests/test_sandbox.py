"""Unit and KNOWN-BAD-RED tests for Brick 05 (Ephemeral Git Worktree Forge Sandbox)."""

from pathlib import Path
from atropos.sandbox import WorktreeSandbox


def test_pass_subdirectory_sandbox_preserves_target_and_saves_quarantine_patch(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    (repo / "src").mkdir(parents=True)
    target_file = repo / "src" / "app.py"
    target_file.write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")

    sb = WorktreeSandbox(target_repo=repo, run_id="run_sb_01", scratch_root=tmp_path / ".atropos")
    wt = sb.create()
    assert (wt / "src" / "app.py").exists()

    # Mutate file inside isolated forge only
    (wt / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    diff = sb.get_diff()
    assert "+    return a + b" in diff

    # Original file MUST remain 100% untouched
    assert "return a - b" in target_file.read_text(encoding="utf-8")

    # Quarantine snapshot & cleanup
    patch_path = sb.snapshot_and_quarantine("Simulated Kill Switch")
    assert patch_path is not None and Path(patch_path).exists()
    assert not wt.exists()
    assert "return a - b" in target_file.read_text(encoding="utf-8")


def test_pass_commit_verified_patch_exports_patch(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo2"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "calc.py").write_text("x = 1\n", encoding="utf-8")

    sb = WorktreeSandbox(target_repo=repo, run_id="run_sb_02", scratch_root=tmp_path / ".atropos")
    wt = sb.create()
    (wt / "src" / "calc.py").write_text("x = 2\n", encoding="utf-8")

    exported = tmp_path / "traces" / "verified.patch"
    rev, diff_txt = sb.commit_verified_patch("fix: update x", export_patch_path=exported)
    assert len(rev) == 40
    assert exported.exists()
    assert "+x = 2" in diff_txt
    sb.cleanup()
    assert not wt.exists()
