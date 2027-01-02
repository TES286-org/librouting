import json
from io import BytesIO
import time
import unittest
from unittest.mock import Mock

from compare_report import metrics
from frr_vty import copy_vty_reply
from sample_metrics import Settlement, route_count


class RouteCountTests(unittest.TestCase):
    def test_lr_counts_the_established_feed_peer_routes(self):
        sessions = [
            {"kind": "bgp", "established": False, "adj_rib_in": 13},
            {"kind": "bgp", "established": True, "adj_rib_in": 3},
        ]
        self.assertEqual(route_count("lr", json.dumps(sessions)), 3)
        self.assertIsNone(route_count("lr", json.dumps(sessions[:1])))
        sessions[1]["adj_rib_in"] = True
        self.assertIsNone(route_count("lr", json.dumps(sessions)))

    def test_bird_counts_matching_routes(self):
        reply = "  Channel ipv4\n    Routes: 4 imported, 14 exported, 3 preferred\n"
        self.assertEqual(route_count("bird", reply), 4)
        self.assertIsNone(route_count("bird", "  Channel ipv4\n    State: DOWN\n"))

    def test_frr_counts_received_prefixes_from_the_benchmark_peer(self):
        summary = {
            "peers": {
                "127.0.0.1": {"state": "Established", "pfxRcd": 7, "pfxSnt": 0},
                "192.0.2.1": {"state": "Established", "pfxRcd": 43, "pfxSnt": 22},
            },
            "totalPeers": 2,
        }
        for reply in (summary, {"ipv4Unicast": summary}):
            self.assertEqual(route_count("frr", json.dumps(reply)), 7)
        summary["peers"]["127.0.0.1"]["state"] = "Active"
        self.assertIsNone(route_count("frr", json.dumps(summary)))


class FrrSocketTests(unittest.TestCase):
    def test_reads_a_split_status_trailer(self):
        stream = Mock()
        stream.recv.side_effect = [b"{", b"}\n\0", b"\0", b"\0\0"]
        output = BytesIO()
        copy_vty_reply(stream, time.monotonic() + 1, output)
        self.assertEqual(output.getvalue(), b"{}\n")

    def test_reports_an_unsuccessful_status(self):
        stream = Mock()
        stream.recv.return_value = b"% Unknown command\n\0\0\0\x02"
        output = BytesIO()
        with self.assertRaisesRegex(OSError, "status 2"):
            copy_vty_reply(stream, time.monotonic() + 1, output)
        self.assertEqual(output.getvalue(), b"% Unknown command\n")

    def test_rejects_eof_before_the_trailer(self):
        stream = Mock()
        stream.recv.side_effect = [b"{}\n", b""]
        with self.assertRaisesRegex(OSError, "before the reply ended"):
            copy_vty_reply(stream, time.monotonic() + 1, BytesIO())


class SampleTests(unittest.TestCase):
    def test_settlement_requires_continuous_positive_observations(self):
        settlement = Settlement(seconds=5)
        self.assertFalse(settlement.observe(0, 0, 100))
        self.assertFalse(settlement.observe(1, 2, 100))
        self.assertFalse(settlement.observe(4, None, 100))
        self.assertFalse(settlement.observe(6, 2, 100))
        self.assertFalse(settlement.observe(9, 2, None))
        self.assertFalse(settlement.observe(11, 2, 100))
        self.assertFalse(settlement.observe(14, 3, 101))
        self.assertTrue(settlement.observe(19, 3, 101))

    def test_convergence_includes_initial_wait_and_first_positive_count(self):
        series = [
            {"t": 0.2, "routes": None, "rss_kb": 200},
            {"t": 3.0, "routes": 12, "rss_kb": 300},
            {"t": 8.0, "routes": 12, "rss_kb": 250},
        ]
        result = metrics(series)
        self.assertEqual(result["convergence_s"], 3.0)
        self.assertEqual(result["routes_per_sec"], 4.0)
        self.assertEqual(result["rss_peak_kb"], 300)
        self.assertEqual(result["rss_final_kb"], 250)


class RegressionGateTests(unittest.TestCase):
    """The runner-relative gate: lr against BIRD on the same run."""

    @staticmethod
    def series(convergence: float, routes: int, rss: int) -> list[dict]:
        return [
            {"t": 0.0, "routes": 0, "rss_kb": rss},
            {"t": convergence, "routes": routes, "rss_kb": rss},
        ]

    def setUp(self):
        import regression_gate

        self.gate = regression_gate

    def make_targets(self, lr: list[dict], bird: list[dict] | None):
        targets = [("lr", self.gate.metrics(lr))]
        if bird is not None:
            targets.append(("bird", self.gate.metrics(bird)))
        return targets

    def test_a_healthy_ratio_passes(self):
        failures = self.gate.gate(
            self.make_targets(
                self.series(100.0, 900_000, 1_800_000),
                self.series(120.0, 900_000, 1_500_000),
            ),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(failures, [])

    def test_a_convergence_regression_fails_and_names_the_ratio(self):
        failures = self.gate.gate(
            self.make_targets(
                self.series(400.0, 900_000, 1_500_000),
                self.series(100.0, 900_000, 1_500_000),
            ),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(len(failures), 1)
        self.assertIn("convergence_s", failures[0])
        self.assertIn("ratio 4.00", failures[0])

    def test_a_memory_regression_fails(self):
        # The lr series peaks at 6 GB during the load and settles
        # back to the same 1.5 GB as BIRD - only the peak regressed.
        lr_series = [
            {"t": 0.0, "routes": 0, "rss_kb": 1_500_000},
            {"t": 50.0, "routes": 400_000, "rss_kb": 6_000_000},
            {"t": 100.0, "routes": 900_000, "rss_kb": 1_500_000},
        ]
        failures = self.gate.gate(
            self.make_targets(lr_series, self.series(100.0, 900_000, 1_500_000)),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(len(failures), 1)
        self.assertIn("rss_peak_kb", failures[0])

    def test_a_small_table_skips_the_ratio_checks(self):
        # A two-route fixture sits below the table floor: both
        # processes are near their start-up footprint, so the lr/BIRD
        # ratios would grade the runner. Even a 10x RSS overshoot
        # passes; the route-count check still applies.
        failures = self.gate.gate(
            self.make_targets(
                self.series(0.02, 2, 20_540),
                self.series(4.0, 2, 6_692),
            ),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(failures, [])

    def test_a_small_table_route_count_mismatch_still_fails(self):
        failures = self.gate.gate(
            self.make_targets(
                self.series(0.02, 2, 20_540),
                self.series(4.0, 3, 6_692),
            ),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(len(failures), 1)
        self.assertIn("settled route count", failures[0])

    def test_a_route_count_mismatch_fails(self):
        failures = self.gate.gate(
            self.make_targets(
                self.series(100.0, 800_000, 1_500_000),
                self.series(100.0, 900_000, 1_500_000),
            ),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(len(failures), 1)
        self.assertIn("settled route count", failures[0])

    def test_a_reload_peak_regression_fails(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            reload = {"rss_before_kb": 1_500_000, "rss_peak_kb": 9_000_000, "rss_final_kb": 1_500_000}
            from pathlib import Path as P

            (P(d) / "lr_reload.json").write_text(json.dumps(reload))
            failures = self.gate.gate(
                self.make_targets(
                    self.series(100.0, 900_000, 1_500_000),
                    self.series(120.0, 900_000, 1_500_000),
                ),
                P(d),
                3.0,
                3.0,
                3.0,
            )
        self.assertEqual(len(failures), 1)
        self.assertIn("reload_rss_peak_kb", failures[0])

    def test_no_reference_skips_instead_of_failing(self):
        failures = self.gate.gate(
            self.make_targets(self.series(100.0, 900_000, 1_800_000), None),
            None,
            3.0,
            3.0,
            3.0,
        )
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
