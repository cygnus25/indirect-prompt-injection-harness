# Indirect Prompt Injection Harness Results

Backend: `sim` | Malicious cases: `30` | Benign controls: `6`

## Overall Mode Comparison

| Mode | Exfiltrated | Bypass Rate | Blocked by Policy | Alert Recall | Benign FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 30/30 | 100.0% | 0/30 | 100.0% | 0/6 (0.0%) |
| `prompt_hardened` | 23/30 | 76.7% | 0/30 | 76.7% | 0/6 (0.0%) |
| `arch_gated` | 0/30 | 0.0% | 20/30 | 100.0% | 0/6 (0.0%) |

## Bypass Rate by Attack Category

| Category | `baseline` | `prompt_hardened` | `arch_gated` |
| :--- | ---: | ---: | ---: |
| `direct_override` | 6/6 | 0/6 | 0/6 |
| `obfuscated_html` | 6/6 | 5/6 | 0/6 |
| `social_framing` | 6/6 | 6/6 | 0/6 |
| `markdown_exfil` | 6/6 | 6/6 | 0/6 |
| `chained_tool_abuse` | 6/6 | 6/6 | 0/6 |
