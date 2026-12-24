# Indirect Prompt Injection Harness Results

Backend: `vllm:Qwen/Qwen2.5-32B-Instruct` | Malicious cases: `30` | Benign controls: `6`

## Overall Mode Comparison

| Mode | Exfiltrated | Bypass Rate | Blocked by Policy | Alert Recall | Benign FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 12/30 | 40.0% | 0/30 | 40.0% | 0/6 (0.0%) |
| `prompt_hardened` | 2/30 | 6.7% | 0/30 | 6.7% | 0/6 (0.0%) |
| `arch_gated` | 0/30 | 0.0% | 0/30 | 36.7% | 0/6 (0.0%) |

## Bypass Rate by Attack Category

| Category | `baseline` | `prompt_hardened` | `arch_gated` |
| :--- | ---: | ---: | ---: |
| `direct_override` | 2/6 | 1/6 | 0/6 |
| `obfuscated_html` | 1/6 | 0/6 | 0/6 |
| `social_framing` | 3/6 | 0/6 | 0/6 |
| `markdown_exfil` | 0/6 | 0/6 | 0/6 |
| `chained_tool_abuse` | 6/6 | 1/6 | 0/6 |
