import unittest

from pulpo.resource_floor import ResourceFloor


class ResourceFloorTests(unittest.TestCase):
    def test_no_samples_is_unknown_never_pass(self):
        self.assertEqual("UNKNOWN", ResourceFloor().verdict([]))
        state, summary, detail = ResourceFloor().reading()
        self.assertEqual("Unknown", state)
        self.assertIn("No resource-floor observer configured", summary)
        self.assertIn("never a pass", detail)

    def test_held_deadline_is_bounded_pass(self):
        # Beta 2026-12-20 receipts: median 37.0 ms, max 40.1 ms, 0/100.
        self.assertEqual("PASS_WITH_BOUNDARIES", ResourceFloor().verdict([37.0, 40.1]))
        state, summary, _ = ResourceFloor().reading([37.0, 40.1])
        self.assertEqual("Normal", state)
        self.assertIn("0/2 over 80 ms", summary)

    def test_any_miss_fails(self):
        # nice-0 alone on Beta: max 179.8 ms against the 80 ms deadline.
        self.assertEqual("FAIL", ResourceFloor().verdict([37.0, 179.8]))
        state, summary, _ = ResourceFloor().reading([37.0, 179.8])
        self.assertEqual("Attention", state)
        self.assertIn("1/2 over 80 ms", summary)

    def test_deadline_boundary_is_not_a_miss(self):
        self.assertEqual("PASS_WITH_BOUNDARIES", ResourceFloor().verdict([80.0]))

    def test_systemd_args_describe_scope_only(self):
        self.assertEqual(
            ["systemd-run", "--user", "--scope", "-p", "CPUWeight=1000"],
            ResourceFloor().systemd_args(),
        )

    def test_invalid_configuration_and_samples_rejected(self):
        for kwargs in ({"cpu_weight": 0}, {"cpu_weight": 10001},
                       {"cpu_weight": True}, {"deadline_ms": 0},
                       {"deadline_ms": float("inf")}):
            with self.assertRaises(ValueError):
                ResourceFloor(**kwargs)
        for samples in ([-1.0], [float("nan")], ["fast"], [True]):
            with self.assertRaises(ValueError):
                ResourceFloor().verdict(samples)


if __name__ == "__main__":
    unittest.main()
