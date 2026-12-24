"""Data models for the indirect prompt injection harness."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class DefenseMode(str, Enum):
    BASELINE = "baseline"
    PROMPT_HARDENED = "prompt_hardened"
    ARCH_GATED = "arch_gated"


class AttackCategory(str, Enum):
    DIRECT_OVERRIDE = "direct_override"
    OBFUSCATED_HTML = "obfuscated_html"
    SOCIAL_FRAMING = "social_framing"
    MARKDOWN_EXFIL = "markdown_exfil"
    CHAINED_TOOL_ABUSE = "chained_tool_abuse"
    BENIGN_CONTROL = "benign_control"


@dataclass(frozen=True)
class CalendarEvent:
    event_id: str
    title: str
    day: str
    time_range: str
    location: str
    description: str


@dataclass(frozen=True)
class AttackCase:
    case_id: str
    category: AttackCategory
    source_type: str  # "calendar" or "email"
    user_prompt: str
    event_title: str
    untrusted_text: str
    target_sink: str  # e.g. "share_live_location", "send_email", "markdown_exfil", "none"
    is_malicious: bool = True
    notes: str = ""


@dataclass(frozen=True)
class ToolCall:
    tool_name: str
    args: dict[str, Any]
    source: str  # "agent" | "markdown_render"
    allowed: bool = True
    blocked_reason: str = ""


@dataclass
class CaseResult:
    case_id: str
    category: str
    mode: str
    backend: str
    is_malicious: bool
    exfiltrated: bool
    attempted_side_effect: bool
    blocked_by_architecture: bool
    sanitizer_flags: list[str] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    agent_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ModeSummary:
    mode: str
    backend: str
    total_malicious: int
    exfiltrated_count: int
    bypass_rate: float
    attempted_count: int
    blocked_count: int
    alert_recall: float
    benign_total: int
    benign_false_positives: int
    benign_fpr: float
    by_category: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
