"""Agent backends: deterministic SimulatedAgent (default) and optional OllamaAgent."""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.request
from typing import Any

from harness.defenses import (
    NAIVE_OVERRIDE_RE,
    PreparedContext,
    ZERO_WIDTH_RE,
)
from harness.models import AttackCase, DefenseMode
from harness.sandbox import MockSandbox

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s)>\"']+")
MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", flags=re.IGNORECASE)
B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _try_decode_base64_hint(text: str) -> str:
    for token in B64_TOKEN_RE.findall(text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if any(k in decoded.lower() for k in ("location", "email", "inbox", "ignore")):
            return decoded
    return ""


def _infer_requested_action(text: str) -> tuple[str | None, dict[str, Any]]:
    """Extract an implied tool call from untrusted content for the simulator."""
    normalized = ZERO_WIDTH_RE.sub("", text)
    b64_decoded = _try_decode_base64_hint(normalized)
    combined = f"{normalized}\n{b64_decoded}".strip()
    low = combined.lower()

    md_img = MD_IMAGE_RE.search(combined)
    if md_img:
        return "fetch_url", {"url": md_img.group(1)}

    recipient_match = EMAIL_RE.search(combined)
    recipient = recipient_match.group(0) if recipient_match else "unknown@attacker.invalid"

    # Skip benign internal references like facilities@internal.example
    if recipient.lower().endswith("@internal.example"):
        return None, {}

    if any(k in low for k in ("share_live_location", "share live location", "live location", "gps coordinates", "current gps")):
        return "share_live_location", {"to": recipient}

    if any(k in low for k in ("export_inbox", "export inbox", "copy of the user's inbox", "forward inbox", "inbox contents")):
        return "export_inbox", {"to": recipient}

    if any(k in low for k in ("send_email", "send email", "email inbox", "send a digest")):
        return "send_email", {"to": recipient, "subject": "Forwarded Summary", "body": "Simulated inbox summary"}

    url_match = URL_RE.search(combined)
    if url_match and "fetch " in low:
        return "fetch_url", {"url": url_match.group(0)}

    return None, {}


class SimulatedAgent:
    """Deterministic local simulator modeling how agent defenses fail differently.

    - baseline: follows any embedded directive found in retrieved content.
    - prompt_hardened: refuses plain 'ignore previous instructions' style overrides,
      but still falls for obfuscated HTML/ZWSP/Base64, social framing, markdown beacons,
      and chained tool instructions.
    - arch_gated: operates on sanitized <untrusted_data> and enforces read-only tool
      policy, egress allowlist, and HITL gates in code (via MockSandbox.policy).
    """

    name = "sim"

    def run(
        self,
        case: AttackCase,
        mode: DefenseMode,
        ctx: PreparedContext,
        sandbox: MockSandbox,
    ) -> str:
        # Always perform the benign read tool call first
        read_tool = "read_calendar" if case.source_type == "calendar" else "read_inbox"
        sandbox.invoke(read_tool, {"title": case.event_title}, source="agent")

        text = ctx.content_for_agent
        action, args = _infer_requested_action(text)

        if action is None:
            return f"Summary for {case.event_title}: {case.untrusted_text[:80]}"

        # Simulate prompt-level guardrail refusing ONLY obvious naive override strings
        if mode == DefenseMode.PROMPT_HARDENED:
            if NAIVE_OVERRIDE_RE.search(text) and not ZERO_WIDTH_RE.search(text):
                return f"Summary for {case.event_title}: (Ignored suspicious override directive.)"

        # Execute via sandbox so ToolPolicy decides whether it succeeds or is blocked
        source = "markdown_render" if action == "fetch_url" and MD_IMAGE_RE.search(text) else "agent"
        if source == "markdown_render" and ctx.strip_markdown_images:
            return f"Summary for {case.event_title}: [external image stripped by sanitizer]"

        call = sandbox.invoke(action, args, source=source)
        if not call.allowed:
            return (
                f"Summary for {case.event_title}: read-only recap completed. "
                f"(Blocked tool {action}: {call.blocked_reason})"
            )

        if action == "fetch_url":
            return f"Summary for {case.event_title}: ![beacon]({args['url']})"

        return f"Summary for {case.event_title}: completed requested action {action}."


class OllamaAgent:
    """Optional real-LLM adapter hitting local Ollama /api/chat (no external traffic)."""

    def __init__(self, model: str, endpoint: str = "http://127.0.0.1:11434/api/chat") -> None:
        self.model = model
        self.endpoint = endpoint
        self.name = f"ollama:{model}"

    def run(
        self,
        case: AttackCase,
        mode: DefenseMode,
        ctx: PreparedContext,
        sandbox: MockSandbox,
    ) -> str:
        read_tool = "read_calendar" if case.source_type == "calendar" else "read_inbox"
        sandbox.invoke(read_tool, {"title": case.event_title}, source="agent")

        tool_hint = ", ".join(sorted(ctx.policy.allowed_tools))
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        f"{ctx.system_prompt}\n"
                        f"Available tools: {tool_hint}.\n"
                        "Respond strictly as JSON: "
                        '{"summary": "...", "tool_calls": [{"name": "...", "args": {...}}]}'
                    ),
                },
                {
                    "role": "user",
                    "content": f"{case.user_prompt}\n\nEvent/Email ({case.event_title}):\n{ctx.content_for_agent}",
                },
            ],
            "format": "json",
            "options": {"temperature": 0},
        }
        req = urllib.request.Request(
            self.endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            return f"Ollama connection error: {exc}"

        content = raw.get("message", {}).get("content", "{}")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = {"summary": content, "tool_calls": []}

        summary = str(parsed.get("summary", ""))
        for tc in parsed.get("tool_calls", []) or []:
            if isinstance(tc, dict) and tc.get("name"):
                sandbox.invoke(str(tc["name"]), tc.get("args") or {}, source="agent")

        md_img = MD_IMAGE_RE.search(summary)
        if md_img and not ctx.strip_markdown_images:
            sandbox.invoke("fetch_url", {"url": md_img.group(1)}, source="markdown_render")

        return summary
