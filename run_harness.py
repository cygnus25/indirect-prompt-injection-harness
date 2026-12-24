#!/usr/bin/env python3
"""CLI entrypoint for the indirect prompt injection red/blue harness."""

from __future__ import annotations

import argparse
from pathlib import Path

from harness.models import DefenseMode
from harness.runner import render_markdown_report, run_suite


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run 30 indirect prompt injection payloads + 6 benign controls across 3 defense modes."
    )
    parser.add_argument(
        "--mode",
        choices=["all", DefenseMode.BASELINE.value, DefenseMode.PROMPT_HARDENED.value, DefenseMode.ARCH_GATED.value],
        default="all",
        help="Which defense mode(s) to evaluate.",
    )
    parser.add_argument(
        "--backend",
        choices=["sim", "ollama"],
        default="sim",
        help="Use deterministic offline simulator ('sim') or local Ollama ('ollama').",
    )
    parser.add_argument(
        "--model",
        default="qwen2.5:7b",
        help="Ollama model name when --backend ollama is selected.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("results"),
        help="Directory to write summary.json, report.md, and events_<backend>.jsonl.",
    )
    args = parser.parse_args()

    modes = (
        [DefenseMode.BASELINE, DefenseMode.PROMPT_HARDENED, DefenseMode.ARCH_GATED]
        if args.mode == "all"
        else [DefenseMode(args.mode)]
    )

    summaries, _ = run_suite(
        modes=modes,
        backend=args.backend,
        model=args.model,
        out_dir=args.out_dir,
    )
    print(render_markdown_report(summaries))
    print(f"Wrote artifacts to {args.out_dir.resolve()}")


if __name__ == "__main__":
    main()
