"""Prompt construction for the LLM analysis endpoint.

Kept dependency-free (stdlib only) so the size-bounding rules can be tested
without the web stack.  ``analysis.py`` supplies sqlite rows (mappings) and
receives a :class:`PreparedContext` plus the final prompt text.

Why this exists
---------------
The original prompt embedded every evidence event and its full message.  A
finding whose evidence chain contained a few dozen PowerShell events (the
collector has single messages up to ~19 KB) produced a 200 KB+ prompt, a long
prefill, and a completion that hit ``max_tokens`` in the middle of the JSON —
which then failed to parse and silently created no findings.  Bounding the
prompt makes the request predictable and lets the prompt itself state exactly
what was omitted.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

# Default bounds applied to every analysis prompt.  The collector exposes
# them as WELC_LLM_MAX_EVENTS, WELC_LLM_MAX_MESSAGE_CHARS and
# WELC_LLM_MAX_PROMPT_CHARS so a small-GPU installation can lower them.
MAX_EVENTS = 50
MAX_MESSAGE_CHARS = 4000
# Proactive request-size guard.  ~400 KB of English text is roughly 100k-130k
# tokens, comfortably inside a 1M-token model and far above what the event
# bounds below can produce (50 * (4000 + ~200) chars).
MAX_PROMPT_CHARS = 400_000

# The thread-summary selection keeps this many leading events (the anchor and
# initial activity) before keeping the most recent ones.
_HEAD_EVENTS = 10

MODES = ("explain", "pattern", "thread_summary")

_TRUNCATION_SUFFIX = " … [truncated]"


@dataclass(frozen=True)
class PreparedContext:
    """Bounded event text plus the facts needed to describe what was cut."""

    events_text: str
    events_total: int
    events_included: int
    messages_truncated: int
    chars_total: int
    chars_included: int
    note: str


def clip_message(text: object, limit: int = MAX_MESSAGE_CHARS) -> tuple[str, bool]:
    """Return ``(clipped_text, was_truncated)`` for one event message."""
    value = "" if text is None else str(text)
    if len(value) <= limit:
        return value, False
    return value[:limit].rstrip() + _TRUNCATION_SUFFIX, True


def _field(event: Mapping, name: str) -> object:
    try:
        return event[name]
    except (KeyError, IndexError, TypeError):
        return None


def _event_id(event: Mapping) -> int:
    try:
        return int(_field(event, "id"))
    except (TypeError, ValueError):
        return 0


def _select_events(
    rows: Sequence[Mapping], mode: str, max_events: int = MAX_EVENTS
) -> tuple[list[Mapping], int]:
    """Pick at most ``max_events`` events.

    Thread summaries are ordered chronologically.  When a chain is longer than
    the cap we keep the first 10 events (the anchor/initial activity) and the
    most recent ``max_events - 10`` so the summary still sees how the thread
    ended.  When ``max_events`` is 10 or less, the first ``max_events`` events
    are kept.  Returns ``(selected, omitted_count)``.
    """
    selected = list(rows)
    if mode == "thread_summary":
        selected.sort(key=lambda e: (str(_field(e, "timestamp") or ""), _event_id(e)))

    total = len(selected)
    if total <= max_events:
        return selected, 0

    head = min(_HEAD_EVENTS, max_events)
    tail = max_events - head
    kept = selected[:head]
    if tail:
        kept += selected[-tail:]
    return kept, total - max_events


def prepare_events(
    events: Iterable[Mapping],
    mode: str,
    max_events: int = MAX_EVENTS,
    max_message_chars: int = MAX_MESSAGE_CHARS,
) -> PreparedContext:
    """Render the evidence events into a bounded prompt section."""
    rows = list(events)
    total = len(rows)
    selected, omitted = _select_events(rows, mode, max_events)

    parts: list[str] = []
    messages_truncated = 0
    chars_total = 0
    chars_included = 0

    for event in selected:
        raw_message = _field(event, "message")
        raw_text = "" if raw_message is None else str(raw_message)
        chars_total += len(raw_text)
        clipped, was_truncated = clip_message(raw_text, max_message_chars)
        if was_truncated:
            messages_truncated += 1
        chars_included += len(clipped)
        parts.append(
            f"Event {_field(event, 'id')}: "
            f"[{_field(event, 'level')}] "
            f"{_field(event, 'source_computer')}/{_field(event, 'channel')} "
            f"ID={_field(event, 'event_id')}\n"
            f"Source: {_field(event, 'source_type') or 'windows'}\n"
            f"Provider: {_field(event, 'provider_name')}\n"
            f"Time: {_field(event, 'timestamp')}\n"
            f"Message: {clipped}"
        )

    notes: list[str] = []
    if omitted:
        if max_events <= _HEAD_EVENTS:
            kept_rule = f"the first {max_events} were kept"
        else:
            kept_rule = (
                f"the first {_HEAD_EVENTS} and the {max_events - _HEAD_EVENTS} "
                "most recent were kept"
            )
        notes.append(
            f"Showing {len(selected)} of {total} evidence events "
            f"({omitted} omitted; {kept_rule})."
        )
    if messages_truncated:
        notes.append(
            f"{messages_truncated} event message(s) were truncated to "
            f"{max_message_chars} characters; each truncated message ends with "
            f"\"{_TRUNCATION_SUFFIX.strip()}\"."
        )
    note = ""
    if notes:
        note = "Evidence notes:\n" + "\n".join(f"- {line}" for line in notes)

    return PreparedContext(
        events_text="\n\n".join(parts),
        events_total=total,
        events_included=len(selected),
        messages_truncated=messages_truncated,
        chars_total=chars_total,
        chars_included=chars_included,
        note=note,
    )


def _output_contract(max_findings: int | None) -> str:
    limit = (
        f"Return at most {max_findings} findings."
        if max_findings is not None
        else "Return one finding per event that warrants attention; omit routine events."
    )
    return f"""Respond in JSON format:
{{
    "findings": [
        {{
            "event_id": <int>,
            "type": "security|reliability|pattern",
            "severity": "critical|warning|info",
            "title": "<short title>",
            "description": "<analysis>",
            "mitre_techniques": ["<technique_id>"],
            "recommended_action": "<action>"
        }}
    ],
    "patterns": ["<observed patterns>"],
    "overall_assessment": "<summary>"
}}

{limit}"""


def build_prompt(source_label: str, prepared: PreparedContext, mode: str) -> str:
    """Build the user prompt for the selected analysis mode."""
    header = f"Evidence: {prepared.events_included} of {prepared.events_total} event(s)."
    evidence_note = f"\n\n{prepared.note}" if prepared.note else ""

    if mode == "thread_summary":
        intro = (
            f"Summarize this evidence chain as ONE investigation thread "
            f"({prepared.events_included} {source_label} event(s)).\n"
            "Do not write one entry per event: group related activity into at most 5 "
            "findings, each citing one representative event_id. Explain how the events "
            "relate over time, what most likely happened, and what the analyst should "
            "do next. Call out gaps where the evidence is insufficient."
        )
        max_findings = 5
    elif mode == "pattern":
        intro = (
            f"Analyze this event set for recurring patterns, baseline drift and "
            f"correlated activity across {prepared.events_included} {source_label} "
            f"event(s).\n"
            "Group related events into at most 8 findings rather than one finding per "
            "event. Cite a representative event_id for each finding."
        )
        max_findings = 8
    else:
        intro = (
            f"Analyze these {source_label} event entries for security and system "
            f"stability concerns.\n"
            "For each event, identify: type (security/reliability/pattern), severity "
            "(critical/warning/info), potential MITRE ATT&CK techniques, and "
            "recommended actions. Also note any patterns across events."
        )
        max_findings = None

    taxonomy = (
        '- type "security": security-relevant (logon anomalies, process/network abuse, '
        "persistence, etc.)\n"
        '- type "reliability": system stability (crashes, driver failures, hardware '
        "errors, etc.)\n"
        '- type "pattern": repeated occurrences or baseline drift, not clearly '
        "security or reliability"
    )

    return f"""{intro}

{taxonomy}

{header}{evidence_note}

Events:
{prepared.events_text}

{_output_contract(max_findings)}"""
