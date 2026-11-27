"""Standalone & pytest wrapper for the LippInc Four-Token Safety Verification Suite."""

from __future__ import annotations

import argparse
import sys

from atropos.safety_suite import run_safety_suite


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atropos Four-Token Safety Verification Suite")
    parser.add_argument("--break", dest="break_mode", action="store_true", help="Expect KNOWN-BAD-GREEN and EXIT 2")
    parser.add_argument("--vacuous", dest="vacuous_mode", action="store_true", help="Skip known-bad checks and EXIT 3")
    args = parser.parse_args(argv)
    code, _ = run_safety_suite(break_mode=args.break_mode, vacuous_mode=args.vacuous_mode, verbose=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
