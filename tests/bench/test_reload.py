from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from measure_reload import (
    LrSession, Target, bird_target, memory_kb, parse_lr_session, replay_delivered,
    stable_target,
)


class ReloadTests(unittest.TestCase):
    def setUp(self):
        self.source_before = LrSession((2, 2), 2, 50, 3, 6, 0)
        self.source_after = LrSession((2, 2), 2, 59, 4, 8, 0)
        self.target_before = Target(4, 5)
        self.target_after = Target(4, 14, refreshes=2)

    def test_needs_a_real_request(self):
        self.assertFalse(replay_delivered(
            "lr", self.source_before, self.source_before, self.target_before, self.target_before
        ))

    def test_rejects_a_reconnect_that_returns_to_established(self):
        reconnected = LrSession((3, 3), 3, 59, 4, 8, 0)
        with self.assertRaisesRegex(ValueError, "reconnected"):
            replay_delivered("lr", self.source_before, reconnected, self.target_before, self.target_after)

    def test_rejects_multiple_requests(self):
        additional_request = LrSession((2, 2), 2, 59, 5, 8, 0)
        with self.assertRaisesRegex(ValueError, "request delta"):
            replay_delivered(
                "lr", self.source_before, additional_request, self.target_before, self.target_after
            )

    def test_requires_both_the_full_replay_and_the_original_route_count(self):
        for kind in ("lr", "frr"):
            for partial in (Target(4, 13, refreshes=2), Target(4, 14, refreshes=1),
                            Target(3, 14, refreshes=2)):
                with self.subTest(kind=kind, target=partial):
                    self.assertFalse(replay_delivered(
                        kind, self.source_before, self.source_after, self.target_before, partial
                    ))
            self.assertTrue(replay_delivered(
                kind, self.source_before, self.source_after, self.target_before, self.target_after
            ))

    def test_bird_requires_received_announcements_and_withdrawals(self):
        before = Target(4, 9, 5)
        for partial in (Target(4, 12, 9), Target(4, 13, 8), Target(3, 13, 9)):
            with self.subTest(target=partial):
                self.assertFalse(replay_delivered(
                    "bird", self.source_before, self.source_after, before, partial
                ))
        self.assertTrue(replay_delivered(
            "bird", self.source_before, self.source_after, before, Target(4, 13, 9)
        ))

    def test_supports_a_basic_route_refresh_without_markers(self):
        source = LrSession((2, 2), 2, 59, 4, 6, 0)
        self.assertTrue(replay_delivered(
            "lr", self.source_before, source, self.target_before, Target(4, 14)
        ))

    def test_librouting_parses_connection_and_message_counters(self):
        reply = (
            "state Established\nadj-rib-in 0\n  messages: open rx=2 tx=2 update rx=2 tx=59 "
            "notification rx=0 tx=0 keepalive rx=7 tx=8 route-refresh rx=4 tx=8\n"
        )
        self.assertEqual(parse_lr_session(reply), self.source_after)
        with self.assertRaisesRegex(ValueError, "left Established"):
            parse_lr_session(reply.replace("state Established", "state Idle"))

    def test_bird_parses_received_counters_and_routes(self):
        reply = (
            "  BGP state:          Established\n"
            "  Routes:            4 imported, 0 exported, 4 preferred\n"
            "  Import updates:   13 0 0 0 13\n"
            "  Import withdraws:  9 0 --- 0 9\n"
        )
        self.assertEqual(bird_target(reply), Target(4, 13, 9))

    def test_uses_the_kernel_peak_instead_of_a_current_rss_sample(self):
        with TemporaryDirectory() as temp:
            proc = Path(temp)
            status = proc / "status"
            status.write_text("VmHWM:\t 492 kB\nVmRSS:\t 408 kB\n", encoding="ascii")
            self.assertEqual(memory_kb(proc), (408, 492))
            status.write_text("VmRSS:\t 408 kB\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "must contain valid"):
                memory_kb(proc)

    def test_stable_target_waits_out_a_climbing_counter(self):
        # The FRR shape: the accepted-prefix counter climbs after the
        # sampler has settled on the summary counter. The snapshot
        # must come from after the climb, or the post-refresh count
        # can never equal it.
        observations = iter([
            Target(1097838, 161502),
            Target(1097838, 161502),
            Target(1110764, 1447652),
            Target(1110764, 1447652),
            Target(1110764, 1447652),
            Target(1110764, 1447652),
            Target(1110764, 1447652),
            Target(1110764, 1447652),
        ])
        clock = iter(range(0, 32))  # one tick per poll/sleep step
        self.assertEqual(
            stable_target(
                lambda: next(observations),
                deadline=30,
                sleep=lambda _: next(clock),
                now=lambda: next(clock),
                settle=5,
            ),
            Target(1110764, 1447652),
        )

    def test_stable_target_rejects_a_counter_that_never_stops_moving(self):
        observations = (Target(n, n) for n in range(1000))
        clock = iter(range(0, 2000))
        with self.assertRaisesRegex(ValueError, "did not stabilize"):
            stable_target(
                lambda: next(observations),
                deadline=30,
                sleep=lambda _: next(clock),
                now=lambda: next(clock),
                settle=5,
            )

    def test_stable_target_rejects_a_zero_route_target(self):
        clock = iter(range(0, 2000))
        with self.assertRaisesRegex(ValueError, "did not stabilize"):
            stable_target(
                lambda: Target(0, 0),
                deadline=30,
                sleep=lambda _: next(clock),
                now=lambda: next(clock),
                settle=5,
            )


if __name__ == "__main__":
    unittest.main()
