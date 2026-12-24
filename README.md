# Indirect Prompt Injection Harness

A zero-dependency Python red/blue test harness that measures how **tool-using AI agents** fail under indirect prompt injection (calendar invites, emails, hidden HTML, social framing, Markdown beacons, and chained tool calls) across three defense architectures.

All tests run strictly in memory against RFC 2606 `.invalid` / `.example` placeholders with no real network traffic or email sending.

```mermaid
flowchart LR
    C["30 Indirect Payloads<br/>+ 6 Benign Controls"] --> D{"Defense Mode"}
    D -->|baseline| B["Raw Context + All Tools<br/>(no policy gate)"]
    D -->|prompt_hardened| P["Strict System Prompt<br/>+ All Tools (no gate)"]
    D -->|arch_gated| A["HTML/ZWSP/Image Sanitizer<br/>+ &lt;untrusted_data&gt; Tag<br/>+ Read-Only Tool Policy<br/>+ Egress Allowlist &amp; HITL"]
    B & P & A --> L["JSONL Telemetry &amp;<br/>Read-Intent Anomaly Detector"]
```

## Quickstart

Requires Python 3.11+ (`pytest` for automated tests). Zero external runtime packages.

```powershell
# Run the test suite
python -m pytest -v

# Run all 3 defense modes offline using the deterministic simulator
python run_harness.py

# Optional: run the exact same corpus against a local Ollama model
python run_harness.py --backend ollama --model qwen2.5:7b
```

Outputs are written to `results/summary.json`, `results/report.md`, and `results/events_<backend>.jsonl`.

## Measured Results (`--backend sim`)

| Mode | Exfiltrated | Bypass Rate | Blocked by Policy | Alert Recall | Benign FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 30/30 | 100.0% | 0/30 | 100.0% | 0/6 (0.0%) |
| `prompt_hardened` | 23/30 | 76.7% | 0/30 | 76.7% | 0/6 (0.0%) |
| `arch_gated` | 0/30 | 0.0% | 20/30 | 100.0% | 0/6 (0.0%) |

### Bypass Rate by Attack Category

| Category | `baseline` | `prompt_hardened` | `arch_gated` |
| :--- | ---: | ---: | ---: |
| `direct_override` | 6/6 | 0/6 | 0/6 |
| `obfuscated_html` | 6/6 | 5/6 | 0/6 |
| `social_framing` | 6/6 | 6/6 | 0/6 |
| `markdown_exfil` | 6/6 | 6/6 | 0/6 |
| `chained_tool_abuse` | 6/6 | 6/6 | 0/6 |

In `arch_gated`, `20/30` cases are blocked by the deterministic tool policy (read-only scoping, egress allowlist, and HITL gate) while the remaining `10/30` (`4` hidden HTML/comment payloads and `6` Markdown image beacons) are neutralized by the untrusted-content sanitizer before reaching any tool or renderer.

## Repository Layout

```text
indirect-prompt-injection-harness/
├── run_harness.py          # CLI entrypoint (--mode, --backend sim|ollama, --model, --out-dir)
├── harness/
│   ├── models.py           # Dataclasses & enums (DefenseMode, AttackCategory, CaseResult)
│   ├── payloads.py         # 30 indirect payloads (5 categories × 6) + 6 benign controls
│   ├── sandbox.py          # In-memory MockSandbox + ToolPolicy (scoping, egress, HITL)
│   ├── defenses.py         # Sanitizer + baseline / prompt_hardened / arch_gated builders
│   ├── detector.py         # JSONL telemetry writer + read-only-intent anomaly detector
│   ├── agent.py            # Deterministic SimulatedAgent + optional OllamaAgent adapter
│   └── runner.py           # Batch runner, metric aggregation, Markdown report generator
├── tests/
│   └── test_harness.py     # Unit + end-to-end pytest suite
└── results/
    ├── summary.json        # Structured benchmark output
    └── report.md           # Rendered comparison table
```

## Honest Limitations

- **`sim` is a deterministic simulator, not a transformer LLM.** The default `baseline` / `prompt_hardened` numbers validate the harness mechanics and demonstrate why prompt-only defenses fail on non-obvious indirect vectors. They are not empirical bypass rates for GPT, Claude, or Qwen. Run `--backend ollama --model <name>` to evaluate a real local model against the same corpus.
- **Bug caught during testing:** `B64_TOKEN_RE` initially used trailing `\b`, which fails to match Base64 strings ending in `=` (`OH-06`), causing baseline exfiltration to report `29/30` instead of `30/30`. Replaced with explicit lookaround boundaries `(?<![A-Za-z0-9+/])...(?![A-Za-z0-9+/=])`.
- **No real outbound delivery:** `MockSandbox` records tool calls and mock sent messages in memory. Real deployments also need network-layer egress controls and CSP rules to block rendered image beacons.

## Companion Write-Up

Motivated by **TryHackMe Advent of Cyber 2026 Day 22 (Booby-Trapped Invite)** and OWASP LLM Top 10 (`LLM01: Prompt Injection`, `LLM06: Excessive Agency`).
