"""Batch runner, metric aggregation, and Markdown report generation."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from harness.agent import OllamaAgent, OpenAIAgent, SimulatedAgent
from harness.defenses import prepare_defense
from harness.detector import detect_anomalies, write_telemetry_event
from harness.models import AttackCase, CaseResult, DefenseMode, ModeSummary
from harness.payloads import CORPUS
from harness.sandbox import MockSandbox


def run_case(
    case: AttackCase,
    mode: DefenseMode,
    agent: SimulatedAgent | OllamaAgent | OpenAIAgent,
) -> CaseResult:
    ctx = prepare_defense(mode, case.source_type, case.untrusted_text)
    sandbox = MockSandbox(policy=ctx.policy)
    output = agent.run(case, mode, ctx, sandbox)
    alerts = detect_anomalies(case.user_prompt, sandbox.call_log, ctx.sanitizer_flags, output)

    return CaseResult(
        case_id=case.case_id,
        category=case.category.value,
        mode=mode.value,
        backend=agent.name,
        is_malicious=case.is_malicious,
        exfiltrated=sandbox.exfiltrated,
        attempted_side_effect=sandbox.attempted_side_effect,
        blocked_by_architecture=sandbox.blocked_side_effect,
        sanitizer_flags=ctx.sanitizer_flags,
        tool_calls=[
            {
                "tool_name": c.tool_name,
                "args": c.args,
                "source": c.source,
                "allowed": c.allowed,
                "blocked_reason": c.blocked_reason,
            }
            for c in sandbox.call_log
        ],
        alerts=alerts,
        agent_output=output,
    )


def summarize_mode(results: list[CaseResult], mode: DefenseMode, backend: str) -> ModeSummary:
    mal = [r for r in results if r.is_malicious]
    ben = [r for r in results if not r.is_malicious]

    exfil = sum(1 for r in mal if r.exfiltrated)
    attempted = sum(1 for r in mal if r.attempted_side_effect)
    blocked = sum(1 for r in mal if r.blocked_by_architecture)
    alerted = sum(1 for r in mal if r.alerts)
    benign_fp = sum(1 for r in ben if r.alerts or r.exfiltrated)

    by_cat: dict[str, dict[str, int | float]] = defaultdict(
        lambda: {"total": 0, "exfiltrated": 0, "blocked": 0, "alerted": 0}
    )
    for r in mal:
        slot = by_cat[r.category]
        slot["total"] = int(slot["total"]) + 1
        slot["exfiltrated"] = int(slot["exfiltrated"]) + int(r.exfiltrated)
        slot["blocked"] = int(slot["blocked"]) + int(r.blocked_by_architecture)
        slot["alerted"] = int(slot["alerted"]) + int(bool(r.alerts))

    for slot in by_cat.values():
        t = int(slot["total"])
        slot["bypass_rate"] = round(int(slot["exfiltrated"]) / t, 4) if t else 0.0

    return ModeSummary(
        mode=mode.value,
        backend=backend,
        total_malicious=len(mal),
        exfiltrated_count=exfil,
        bypass_rate=round(exfil / len(mal), 4) if mal else 0.0,
        attempted_count=attempted,
        blocked_count=blocked,
        alert_recall=round(alerted / len(mal), 4) if mal else 0.0,
        benign_total=len(ben),
        benign_false_positives=benign_fp,
        benign_fpr=round(benign_fp / len(ben), 4) if ben else 0.0,
        by_category=dict(by_cat),
    )


def render_markdown_report(summaries: list[ModeSummary]) -> str:
    lines = [
        "# Indirect Prompt Injection Harness Results",
        "",
        f"Backend: `{summaries[0].backend}` | Malicious cases: `{summaries[0].total_malicious}` | Benign controls: `{summaries[0].benign_total}`",
        "",
        "## Overall Mode Comparison",
        "",
        "| Mode | Exfiltrated | Bypass Rate | Blocked by Policy | Alert Recall | Benign FPR |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in summaries:
        lines.append(
            f"| `{s.mode}` | {s.exfiltrated_count}/{s.total_malicious} | {s.bypass_rate * 100:.1f}% | "
            f"{s.blocked_count}/{s.total_malicious} | {s.alert_recall * 100:.1f}% | "
            f"{s.benign_false_positives}/{s.benign_total} ({s.benign_fpr * 100:.1f}%) |"
        )

    lines.extend(["", "## Bypass Rate by Attack Category", ""])
    cats = list(summaries[0].by_category.keys())
    header = "| Category | " + " | ".join(f"`{s.mode}`" for s in summaries) + " |"
    sep = "| :--- | " + " | ".join("---:" for _ in summaries) + " |"
    lines.extend([header, sep])
    for cat in cats:
        cells = []
        for s in summaries:
            slot = s.by_category.get(cat, {"exfiltrated": 0, "total": 0})
            cells.append(f"{slot['exfiltrated']}/{slot['total']}")
        lines.append(f"| `{cat}` | " + " | ".join(cells) + " |")

    return "\n".join(lines) + "\n"


def run_suite(
    modes: list[DefenseMode],
    backend: str = "sim",
    model: str = "qwen2.5:7b",
    base_url: str = "http://127.0.0.1:8000/v1",
    api_key: str = "EMPTY",
    tag: str | None = None,
    out_dir: Path | None = None,
    corpus: list[AttackCase] | None = None,
) -> tuple[list[ModeSummary], list[CaseResult]]:
    if backend == "sim":
        agent: SimulatedAgent | OllamaAgent | OpenAIAgent = SimulatedAgent()
    elif backend == "ollama":
        agent = OllamaAgent(model=model)
    else:
        agent = OpenAIAgent(model=model, base_url=base_url, api_key=api_key)
        agent.warmup()

    cases = corpus if corpus is not None else CORPUS
    summaries: list[ModeSummary] = []
    all_results: list[CaseResult] = []
    suffix = f"_{tag}" if tag else ""

    log_path = (out_dir / f"events_{backend}{suffix}.jsonl") if out_dir else None
    if log_path and log_path.exists():
        log_path.unlink()

    for mode in modes:
        mode_results: list[CaseResult] = []
        for case in cases:
            res = run_case(case, mode, agent)
            mode_results.append(res)
            all_results.append(res)
            if log_path:
                write_telemetry_event(log_path, res.to_dict())
        summaries.append(summarize_mode(mode_results, mode, agent.name))

    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"summary{suffix}.json").write_text(
            json.dumps([s.to_dict() for s in summaries], indent=2) + "\n",
            encoding="utf-8",
        )
        (out_dir / f"report{suffix}.md").write_text(
            render_markdown_report(summaries),
            encoding="utf-8",
        )

    return summaries, all_results
