"""IOC soft delete: one test of a live indicator everywhere.

Deleting an indicator sets active = 0 and deleted_at together and keeps its
match history.  "Live" means active = 1 AND deleted_at IS NULL in the
matcher, the list, the duplicate check and PUT.  Adding the same value and
type again restores the row, so its match history and the 15-minute
throttle carry on.  An older build after a rollback sees a deleted
indicator as disabled (it reads only active); if it enables it again, the
next start restores it as live.
"""
import asyncio
import unittest

from app.database import init_db
from tests.api_case import ApiCase, event

IOCS = "/api/v1/iocs"


class SoftDeleteTest(ApiCase):
    def add(self, value, expected=201, **fields):
        response = self.client.post(IOCS, json={"value": value, **fields})
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def listed(self, **params):
        return self.client.get(IOCS, params=params).json()

    def matches(self):
        return self.client.get(f"{IOCS}/matches").json()["items"]

    def stored(self, ioc_id):
        return self.rows("SELECT * FROM iocs WHERE id = ?", (ioc_id,))[0]

    def test_a_deleted_indicator_stops_matching_and_keeps_its_history(self):
        ioc = self.add("evil.example")["id"]
        self.ingest([event(host="PC1", message="evil.example")])
        self.assertEqual(self.client.delete(f"{IOCS}/{ioc}").status_code, 200)
        row = self.stored(ioc)
        self.assertEqual(row["active"], 0)
        self.assertIsNotNone(row["deleted_at"])
        for params in ({}, {"active": 1}, {"active": 0}):
            self.assertEqual(self.listed(**params)["total"], 0)
        self.assertEqual([(m["ioc_id"], m["ioc_deleted"]) for m in self.matches()], [(ioc, True)])
        body = self.ingest([event(host="PC2", message="evil.example again")])
        self.assertEqual(body["ioc_findings"], 0)

    def test_a_deleted_indicator_is_gone_for_put_and_delete(self):
        ioc = self.add("evil.example")["id"]
        self.client.delete(f"{IOCS}/{ioc}")
        self.assertEqual(self.client.delete(f"{IOCS}/{ioc}").status_code, 404)
        response = self.client.put(f"{IOCS}/{ioc}", json={"active": True})
        self.assertEqual(response.status_code, 404)
        row = self.stored(ioc)
        self.assertEqual(row["active"], 0)
        self.assertIsNotNone(row["deleted_at"])

    def test_adding_a_deleted_value_again_restores_the_row(self):
        ioc = self.add("evil.example", description="old", severity="high")["id"]
        self.ingest([event(host="PC1", message="evil.example")])
        self.client.delete(f"{IOCS}/{ioc}")
        body = self.add("evil.example", description="back", severity="critical", source="feed")
        self.assertEqual(body, {"status": "ok", "id": ioc, "restored": True})
        row = self.stored(ioc)
        self.assertEqual((row["deleted_at"], row["active"], row["description"], row["severity"], row["source"]),
                         (None, 1, "back", "critical", "feed"))
        self.assertEqual(self.listed()["items"][0]["matches"], 1)
        self.assertEqual([m["ioc_deleted"] for m in self.matches()], [False])
        # The throttle carries on: the same host within 15 minutes raises nothing.
        self.assertEqual(self.ingest([event(host="PC1", message="evil.example")])["ioc_findings"], 0)
        self.assertEqual(self.ingest([event(host="PC2", message="evil.example")])["ioc_findings"], 1)

    def test_a_live_indicator_is_still_a_duplicate_even_when_disabled(self):
        self.add("evil.example", active=False)
        self.add("evil.example", expected=409)
        self.add("evil.example", expected=201, type="substring")

    def test_an_indicator_an_older_build_enabled_again_is_restored_at_startup(self):
        ioc = self.add("evil.example")["id"]
        self.client.delete(f"{IOCS}/{ioc}")
        # The older build's Enable button: PUT active, deleted_at untouched.
        self.execute("UPDATE iocs SET active = 1 WHERE id = ?", (ioc,))
        with self.assertLogs("app.database", "WARNING") as logs:
            asyncio.run(init_db())
        self.assertIn("evil.example", "\n".join(logs.output))
        row = self.stored(ioc)
        self.assertEqual((row["active"], row["deleted_at"]), (1, None))
        self.assertEqual([item["id"] for item in self.listed()["items"]], [ioc])
        self.assertEqual(self.ingest([event(message="evil.example")])["ioc_findings"], 1)
        with self.assertNoLogs("app.database", "WARNING"):
            asyncio.run(init_db())


if __name__ == "__main__":
    unittest.main()
