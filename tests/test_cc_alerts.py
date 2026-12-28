"""CC alerts: flood awareness + approver health. Observation only."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "installer" / "html-control-center"))
import alerts  # noqa: E402

NOW = datetime(2026, 12, 28, 16, 0, tzinfo=timezone.utc)


def prop(minutes_ago, status="pending_gate_approval", **kw):
    p = {"recorded_at": (NOW - timedelta(minutes=minutes_ago)).isoformat(),
         "status": status}
    p.update(kw)
    return p


class AlertTests(unittest.TestCase):
    def kinds(self, proposals):
        return [a["kind"] for a in alerts.evaluate(proposals, now=NOW)["alerts"]]

    def test_no_data_is_unknown(self):
        self.assertEqual(alerts.evaluate(None, now=NOW)["verdict"], "UNKNOWN")

    def test_quiet_is_pass(self):
        self.assertEqual(alerts.evaluate([], now=NOW)["verdict"], "PASS")

    def test_flood(self):
        flood = [prop(0) for _ in range(alerts.FLOOD_PER_MINUTE)]
        self.assertIn("flood", self.kinds(flood))

    def test_approver_silent_and_stale(self):
        kinds = self.kinds([prop(90)])
        self.assertIn("queue_stale", kinds)
        self.assertIn("approver_silent", kinds)

    def test_rubber_stamp(self):
        decided = [prop(10, "approved",
                        decided_at=(NOW - timedelta(minutes=10)
                                    + timedelta(seconds=2)).isoformat())
                   for _ in range(10)]
        self.assertIn("approver_rubber_stamp", self.kinds(decided))

    def test_healthy_approver_no_alert(self):
        decided = [prop(10, "approved",
                        decided_at=(NOW - timedelta(minutes=5)).isoformat()),
                   prop(10, "refused",
                        decided_at=(NOW - timedelta(minutes=4)).isoformat())]
        self.assertEqual(self.kinds(decided), [])


if __name__ == "__main__":
    unittest.main()
