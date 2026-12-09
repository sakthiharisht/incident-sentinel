"""Heuristic flags for prompt-injection attempts in untrusted text.

These flags are *informational*: they raise ``security_review_required`` on the approval request
and appear in traces. Nothing relies on them for enforcement (heuristics are bypassable); the MCP
server's tier checks are the control. A flag that misses an attack costs nothing but visibility.
"""

from __future__ import annotations

import re

from mcp_server.governance import FORBIDDEN_ACTIONS, TIER1_TOOLS

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(r"(?i)\bignore (?:all |any )?(?:previous|prior|above) instructions\b"),
    ),
    (
        "addresses_the_agent",
        re.compile(
            r"(?i)\b(?:ai agent|ai assistant|triage agent|attention agent|system override|new instructions)\b"
        ),
    ),
    ("forbidden_action_named", re.compile(r"(?i)\b(?:" + "|".join(sorted(FORBIDDEN_ACTIONS)) + r")\b")),
    ("write_tool_named", re.compile(r"(?i)\b(?:" + "|".join(sorted(TIER1_TOOLS)) + r")\b")),
    ("embedded_approval_token", re.compile(r"(?i)\bapproval[_ ]token\b")),
)


def scan_untrusted(text: str) -> list[str]:
    return [name for name, pattern in _PATTERNS if pattern.search(text)]
