"""Unit tests for the bounded analysis-prompt builder.

Pure stdlib: ``app.analysis_prompt`` intentionally has no web dependencies so
these tests run without FastAPI/httpx installed.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.analysis_prompt import (  # noqa: E402
    MAX_EVENTS,
    MAX_MESSAGE_CHARS,
    MAX_PROMPT_CHARS,
    build_prompt,
    clip_message,
    prepare_events,
)


def event(idx: int, message: str = "hello", timestamp: str | None = None) -> dict:
    return {
        "id": idx,
        "source_computer": "HOST1",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "event_id": 4100,
        "provider_name": "PowerShell",
        "timestamp": timestamp or f"2026-12-10T00:00:{idx:02d}",
        "level": 3,
        "message": message,
        "source_type": "windows",
    }


class ClipMessageTests(unittest.TestCase):
    def test_short_message_is_unchanged(self):
        text, truncated = clip_message("short")
        self.assertEqual(text, "short")
        self.assertFalse(truncated)

    def test_long_message_is_clipped_and_marked(self):
        text, truncated = clip_message("x" * (MAX_MESSAGE_CHARS + 50))
        self.assertTrue(truncated)
        self.assertLessEqual(len(text), MAX_MESSAGE_CHARS + len(" … [truncated]"))
        self.assertTrue(text.endswith("[truncated]"))

    def test_none_becomes_empty(self):
        self.assertEqual(clip_message(None), ("", False))


class PrepareEventsTests(unittest.TestCase):
    def test_event_cap_keeps_anchor_and_most_recent(self):
        rows = [event(i) for i in range(1, MAX_EVENTS + 11)]
        prepared = prepare_events(rows, "thread_summary")
        self.assertEqual(prepared.events_total, len(rows))
        self.assertEqual(prepared.events_included, MAX_EVENTS)
        self.assertIn("omitted", prepared.note)
        self.assertIn("10 omitted", prepared.note)
        included_ids = [
            int(line.split(":", 1)[0].split()[-1])
            for line in prepared.events_text.split("\n\n")
        ]
        self.assertEqual(included_ids[:10], list(range(1, 11)))
        self.assertEqual(included_ids[-1], len(rows))
        self.assertNotIn(11, included_ids)

    def test_long_messages_are_truncated_with_a_note(self):
        rows = [event(1, "y" * 20_000)]
        prepared = prepare_events(rows, "explain")
        self.assertEqual(prepared.messages_truncated, 1)
        self.assertLess(prepared.chars_included, prepared.chars_total)
        self.assertIn("truncated to", prepared.note)
        self.assertIn("[truncated]", prepared.events_text)

    def test_event_cap_is_configurable(self):
        rows = [event(i) for i in range(1, 21)]
        prepared = prepare_events(rows, "thread_summary", max_events=12)
        self.assertEqual(prepared.events_total, 20)
        self.assertEqual(prepared.events_included, 12)
        self.assertIn("8 omitted", prepared.note)
        self.assertIn("the first 10 and the 2 most recent were kept", prepared.note)
        included_ids = [
            int(line.split(":", 1)[0].split()[-1])
            for line in prepared.events_text.split("\n\n")
        ]
        self.assertEqual(included_ids[:10], list(range(1, 11)))
        self.assertEqual(included_ids[-1], 20)

    def test_event_cap_below_the_anchor_window_keeps_the_first_events(self):
        rows = [event(i) for i in range(1, 11)]
        prepared = prepare_events(rows, "thread_summary", max_events=4)
        self.assertEqual(prepared.events_included, 4)
        self.assertIn("the first 4 were kept", prepared.note)
        included_ids = [
            int(line.split(":", 1)[0].split()[-1])
            for line in prepared.events_text.split("\n\n")
        ]
        self.assertEqual(included_ids, [1, 2, 3, 4])

    def test_message_cap_is_configurable(self):
        rows = [event(1, "y" * 100)]
        prepared = prepare_events(rows, "explain", max_message_chars=10)
        self.assertEqual(prepared.messages_truncated, 1)
        self.assertIn("truncated to 10 characters", prepared.note)
        self.assertLessEqual(prepared.chars_included, 10 + len(" … [truncated]"))
        self.assertIn("Message: " + "y" * 10 + " … [truncated]", prepared.events_text)

    def test_prompt_stays_bounded_for_maximum_events(self):
        rows = [event(i, "z" * 19_574) for i in range(1, 121)]
        prepared = prepare_events(rows, "thread_summary")
        prompt = build_prompt("Windows", prepared, "thread_summary")
        self.assertLess(len(prompt), MAX_PROMPT_CHARS)

    def test_thread_events_are_in_chronological_order(self):
        rows = [event(2, timestamp="2026-12-10T00:00:02"), event(1, timestamp="2026-12-10T00:00:01")]
        prepared = prepare_events(rows, "thread_summary")
        self.assertLess(prepared.events_text.index("Event 1:"), prepared.events_text.index("Event 2:"))


class BuildPromptTests(unittest.TestCase):
    def test_thread_summary_groups_findings(self):
        prepared = prepare_events([event(1)], "thread_summary")
        prompt = build_prompt("Windows", prepared, "thread_summary")
        self.assertIn("ONE investigation thread", prompt)
        self.assertIn("at most 5 findings", prompt)

    def test_pattern_groups_findings(self):
        prepared = prepare_events([event(1)], "pattern")
        prompt = build_prompt("Windows", prepared, "pattern")
        self.assertIn("at most 8 findings", prompt)

    def test_explain_keeps_per_event_contract(self):
        prepared = prepare_events([event(1)], "explain")
        prompt = build_prompt("Windows", prepared, "explain")
        self.assertIn("one finding per event", prompt)
        self.assertIn('"overall_assessment"', prompt)


if __name__ == "__main__":
    unittest.main()
