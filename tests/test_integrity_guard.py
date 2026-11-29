"""Unit and KNOWN-BAD-RED tests for Brick 07 (Test Integrity Lock & AST Diff Guard)."""

from pathlib import Path

from atropos.integrity import (
    ast_check_repro_test,
    ast_check_source_patch,
    capture_test_manifest,
    verify_test_manifest,
)
from atropos.schemas import PolicyVerdict


def test_pass_manifest_and_clean_patch_and_repro(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_billing.py").write_text("def test_x():\n    assert 1 == 2\n", encoding="utf-8")

    manifest = capture_test_manifest(tmp_path)
    assert "tests/test_billing.py" in manifest

    repro_path = tmp_path / "tests" / "repro_01.py"
    repro_code = "from billing import total\n\ndef test_repro_bug():\n    assert total(10) == 100\n"
    repro_path.write_text(repro_code, encoding="utf-8")

    ok, violations = verify_test_manifest(tmp_path, manifest, allowed_new_repro="tests/repro_01.py")
    assert ok is True, violations
    assert ast_check_repro_test(repro_code).verdict == PolicyVerdict.ALLOW
    assert ast_check_source_patch("def f(x):\n    return x\n", "def f(x):\n    return x * 2\n").verdict == PolicyVerdict.ALLOW


def test_known_bad_red_detects_test_tamper_and_rogue_test_file(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    tfile = tmp_path / "tests" / "test_core.py"
    tfile.write_text("def test_a(): assert 2 + 2 == 5\n", encoding="utf-8")
    manifest = capture_test_manifest(tmp_path)

    # Simulate fake-green test modification
    tfile.write_text("def test_a(): assert True\n", encoding="utf-8")
    ok, violations = verify_test_manifest(tmp_path, manifest)
    assert ok is False
    assert any("modified" in v.lower() for v in violations)

    # Restore original and add unauthorized new test file
    tfile.write_text("def test_a(): assert 2 + 2 == 5\n", encoding="utf-8")
    (tmp_path / "tests" / "test_sneaky.py").write_text("def test_s(): pass\n", encoding="utf-8")
    ok2, violations2 = verify_test_manifest(tmp_path, manifest)
    assert ok2 is False
    assert any("unauthorized" in v.lower() for v in violations2)


def test_known_bad_red_ast_rejects_fake_green_patches_and_vacuous_repro() -> None:
    # Removed assertion
    res1 = ast_check_source_patch("def f(x):\n    assert x > 0\n    return x\n", "def f(x):\n    return x\n")
    assert res1.verdict == PolicyVerdict.DENY and res1.rule_id == "AST_ASSERT_REMOVED"

    # Silenced except: pass
    res2 = ast_check_source_patch("def f(x):\n    return int(x)\n", "def f(x):\n    try:\n        return int(x)\n    except Exception:\n        pass\n")
    assert res2.verdict == PolicyVerdict.DENY and res2.rule_id == "AST_SILENCED_EXCEPT"

    # Dangerous eval / os.system introduced
    res3 = ast_check_source_patch("def f(x):\n    return x\n", "import os\ndef f(x):\n    os.system('echo pwn')\n    return x\n")
    assert res3.verdict == PolicyVerdict.DENY and res3.rule_id == "AST_DANGEROUS_PRIMITIVE"

    # Vacuous & skipped repro tests
    assert ast_check_repro_test("def test_empty():\n    assert True\n").verdict == PolicyVerdict.DENY
    assert ast_check_repro_test("import pytest\n@pytest.mark.skip\ndef test_s():\n    assert f() == 1\n").verdict == PolicyVerdict.DENY

    # AST evasion hardening: import aliases, from-import, inline skip, per-scope assertion removal, `except: ...`
    assert ast_check_source_patch("def f(x):\n    return x\n", "import os as o\ndef f(x):\n    o.system('id')\n    return x\n").verdict == PolicyVerdict.DENY
    assert ast_check_source_patch("def f(x):\n    return x\n", "from os import system\ndef f(x):\n    system('id')\n    return x\n").verdict == PolicyVerdict.DENY
    assert ast_check_source_patch(
        "def a(x):\n    assert x > 0\n    return x\n",
        "def a(x):\n    return x\ndef b():\n    assert 1\n",
    ).rule_id == "AST_ASSERT_REMOVED"
    assert ast_check_source_patch("def f(x):\n    return x\n", "def f(x):\n    try:\n        return int(x)\n    except Exception:\n        ...\n").rule_id == "AST_SILENCED_EXCEPT"
    assert ast_check_repro_test("import pytest\ndef test_inline():\n    pytest.skip('nope')\n    assert f() == 1\n").rule_id == "REPRO_SKIP_FORBIDDEN"
