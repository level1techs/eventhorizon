"""Rows without a grouping key get one from a background pass.

Rows from before schema 3, and rows an older build writes after a rollback,
have group_key NULL.  The pass visits only those (group_key IS NULL, in id
order), stores the same key ingest would have, and marks rows that are never
grouped with '' so a later start does not visit them again.  Until a row is
keyed the grouped view shows it on its own.
"""
import asyncio
import json
import unittest

from app import grouping
from tests.api_case import ApiCase, event
from tests.test_group_key import FIXTURE, load_bridge

COLUMNS = ", ".join(("id", "group_key") + grouping.KEY_COLUMNS)


class BackfillTest(ApiCase):
    def legacy(self, **columns):
        """A row as an older build stores it: no group_key."""
        return self.insert_event(**columns)

    def row(self, row_id):
        return self.rows(f"SELECT {COLUMNS} FROM events WHERE id = ?", (row_id,))[0]

    def backfill(self, **kwargs):
        kwargs.setdefault("pause", 0)
        return asyncio.run(grouping.backfill_group_keys(**kwargs))

    def test_legacy_rows_get_the_key_ingest_would_store(self):
        bridge = load_bridge()
        with FIXTURE.open(encoding="utf-8") as handle:
            flat = bridge.transform_event(json.loads(handle.readline()))
        bridge_row = self.legacy(host=flat["source_computer"], channel=flat["channel"],
                                 event_id=flat["event_id"], provider_name=flat["provider_name"],
                                 level=flat["level"], keywords=flat["keywords"],
                                 message=flat["message"], raw_json=json.dumps(flat),
                                 parsed_json="{}")
        plain = self.legacy(message="The service entered the running state.")
        empty = self.legacy(message="")
        unreadable = self.legacy(message="still keyed", raw_json="{oops", parsed_json="nope")

        self.assertEqual(self.backfill(chunk=1), 4)
        for row_id in (bridge_row, plain, empty, unreadable):
            with self.subTest(row=row_id):
                row = self.row(row_id)
                self.assertIsNotNone(row["group_key"])
                self.assertEqual(row["group_key"], grouping.group_key(row))
        self.assertEqual(self.row(empty)["group_key"], "")
        self.assertRegex(self.row(unreadable)["group_key"], "^[0-9a-f]{32}$")

    def test_keyed_rows_are_left_alone_and_later_rows_are_picked_up(self):
        ingested = self.ingest([event(message="stored by this build")])["ids"][0]
        key = self.row(ingested)["group_key"]
        legacy = self.legacy(message="stored by an older build")
        self.assertEqual(self.backfill(), 1)
        self.assertEqual(self.row(ingested)["group_key"], key)
        self.assertEqual(self.row(legacy)["group_key"],
                         grouping.group_key(self.row(legacy)))
        # Nothing left: the ineligible '' rows are not visited again either.
        self.legacy(message="")
        self.assertEqual(self.backfill(), 1)
        self.assertEqual(self.backfill(), 0)
        # A row an older build writes after a rollback is picked up next time.
        later = self.legacy(message="written after a rollback")
        self.assertEqual(self.backfill(), 1)
        self.assertIsNotNone(self.row(later)["group_key"])

    def test_same_content_from_ingest_and_backfill_groups_together(self):
        ingested = self.ingest([event(host="PC1", message="same content")])["ids"][0]
        stored = self.row(ingested)
        legacy = self.legacy(host="PC1", message="same content", raw_json=stored["raw_json"],
                             parsed_json=stored["parsed_json"], keywords=stored["keywords"],
                             user_sid=stored["user_sid"], provider_name=stored["provider_name"],
                             source_type=stored["source_type"])
        self.backfill()
        self.assertEqual(self.row(legacy)["group_key"], stored["group_key"])


if __name__ == "__main__":
    unittest.main()
