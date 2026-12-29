"""Offline regression tests. No subprocess or sockets are needed."""
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("loopback", Path(__file__).parents[1] / "check-loopback.py")
loopback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loopback)


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        quiet = patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)
        self.event = dict(event="loopback_complete", generation=2, upstream_bytes=65537,
                          downstream_bytes=65537, verified_bytes=65537, eof=True)

    def test_exact_report_only(self):
        self.assertEqual(loopback.validate_event(json.dumps(self.event)), self.event)
        for changes in (dict(generation=1), dict(upstream_bytes=65536), dict(downstream_bytes=0),
                        dict(verified_bytes=0), dict(eof=False), dict(eof=1), dict(generation=2.0),
                        dict(payload="secret")):
            with self.assertRaises(RuntimeError):
                loopback.validate_event(json.dumps({**self.event, **changes}))
        with self.assertRaises(ValueError):
            loopback.validate_event(json.dumps(self.event) * 2)

    def test_recovery_requires_fresh_policy_and_returned_capacity(self):
        report = dict(self.event, event="loopback_recovered", loss="simulated",
                      interrupted_bytes=16384, released_generation=2, generation=3, peak_flows=1, active_flows=0)
        self.assertEqual(loopback.validate_event(json.dumps(report), recovery=True), report)
        for changes in (dict(generation=2), dict(released_generation=3), dict(loss="observed"),
                        dict(interrupted_bytes=0), dict(interrupted_bytes=True), dict(interrupted_bytes=16385),
                        dict(peak_flows=2), dict(active_flows=1), dict(active_flows=False),
                        dict(verified_bytes=65536), dict(eof=False)):
            with self.assertRaises(RuntimeError):
                loopback.validate_event(json.dumps({**report, **changes}), recovery=True)
        with self.assertRaises(RuntimeError):
            loopback.validate_event(json.dumps(self.event), recovery=True)
        with self.assertRaises(RuntimeError):
            loopback.validate_event(json.dumps(report))

    def test_only_known_failures_are_reported(self):
        for value, expected in (("pathLost", "pathLost"), ("private", "unknown"), ([], "unknown")):
            raw = json.dumps(dict(event="loopback_failed", reason=value))
            self.assertEqual(loopback.failure_reason(raw), expected)
        self.assertEqual(loopback.failure_reason(b"unexpected stderr"), "unknown")

    @patch.object(loopback, "sha256", return_value="digest")
    @patch.object(loopback, "baseline")
    @patch.object(subprocess, "Popen")
    def test_hash_and_window_gate_launch(self, spawn, baseline, digest):
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            loopback.run("wrong")
        baseline.assert_not_called()
        baseline.return_value = {}
        with patch.object(loopback.time, "monotonic", side_effect=[0, 24]):
            with self.assertRaisesRegex(RuntimeError, "window"):
                loopback.run("digest")
        spawn.assert_not_called()

    @patch.object(loopback, "sha256", side_effect=["archive", "digest", "replaced"])
    @patch.object(loopback, "baseline", return_value={})
    @patch.object(subprocess, "Popen")
    def test_release_changed_during_baseline(self, spawn, baseline, digest):
        with self.assertRaisesRegex(RuntimeError, "Release changed"):
            loopback.run("digest")
        spawn.assert_not_called()

    @patch.object(loopback, "sha256", return_value="digest")
    @patch.object(loopback, "baseline", return_value={"route": b"same"})
    @patch.object(subprocess, "Popen")
    def test_timeout_reaps_once_and_rechecks_state(self, spawn, baseline, digest):
        child = spawn.return_value.__enter__.return_value
        child.communicate.side_effect = subprocess.TimeoutExpired("FlowLab", 10)
        with self.assertRaises(subprocess.TimeoutExpired):
            loopback.run("digest")
        spawn.assert_called_once()
        child.communicate.assert_called_once_with(timeout=10)
        child.kill.assert_called_once()
        child.wait.assert_called_once()
        self.assertEqual(baseline.call_count, 2)

    @patch.object(loopback, "sha256", return_value="digest")
    @patch.object(loopback, "baseline", side_effect=[{"dns": b"old"}, {"dns": b"new"}])
    @patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"", b""))
    @patch.object(subprocess, "Popen")
    def test_changed_state_overrides_valid_echo(self, spawn, sockets, baseline, digest):
        child = spawn.return_value.__enter__.return_value
        child.returncode = 0
        child.communicate.return_value = (json.dumps(self.event).encode(), b"")
        with self.assertRaisesRegex(RuntimeError, "L1 failed"):
            loopback.run("digest")
        spawn.assert_called_once()


if __name__ == "__main__":
    unittest.main()
