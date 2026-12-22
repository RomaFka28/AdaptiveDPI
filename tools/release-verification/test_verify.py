import argparse
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import verify


class VerificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.args = argparse.Namespace(
            candidate=root / "candidate.exe",
            publish_file=root / "staged.exe",
            checksums=root / "candidate.sha256",
            clean=root / "clean.json",
            upgrade=root / "upgrade.json",
            output=root / "output",
            commit="a" * 40,
            version="2.0.0",
            previous_version="1.0.0",
            previous_sha256="b" * 64,
        )
        self.args.candidate.write_bytes(b"synthetic release installer")
        self.args.publish_file.write_bytes(self.args.candidate.read_bytes())
        self.args.sha256 = verify.file_hash(self.args.candidate)
        self.args.checksums.write_bytes(f"{self.args.sha256}  {verify.SETUP_NAME}\n".encode())
        self.clean = self.fixture("Clean")
        self.upgrade = self.fixture("Upgrade")
        self.write_fixtures()

    def fixture(self, scenario):
        # Keep the required scenario policy independent of the verifier constants.
        if scenario == "Clean":
            phases = ("Baseline", "Installed", "Customized", "Rebooted", "SameVersion",
                      "Removed", "Reinstalled", "RemovedAgain", "Final")
            negatives = ("NEG-02", "NEG-12", "NEG-13", "NEG-15")
            previous = None
        else:
            phases = ("Baseline", "Installed", "Customized", "Upgraded", "Rebooted", "Removed", "Final")
            negatives = ("NEG-03", "NEG-13", "NEG-15")
            previous = {"version": self.args.previous_version, "sha256": self.args.previous_sha256}
        report = {
            "schemaVersion": 1, "scenario": scenario, "sourceCommit": self.args.commit, "status": "PASS",
            "runId": ("1" if scenario == "Clean" else "2") * 32,
            "startedUtc": "2026-01-01T10:00:00Z", "finishedUtc": "2026-01-01T10:03:00Z",
            "durationSeconds": 180, "rollback": "PASSED", "errors": [],
            "environment": {"provider": "Hyper-V PowerShell Direct", "windowsVersion": "10.0.26100",
                            "windowsBuild": 26100, "architecture": "AMD64"},
            "candidate": {"version": self.args.version, "sha256": self.args.sha256}, "previous": previous,
            "phases": [{"name": name, "status": "PASS", "durationSeconds": 10} for name in phases],
            "negatives": [{"id": name, "status": "PASS"} for name in negatives],
        }
        for phase in report["phases"]:
            if phase["name"] == "Rebooted":
                phase["evidence"] = {"bootBeforeUtc": "2026-01-01T09:00:00Z",
                                     "bootAfterUtc": "2026-01-01T10:01:00Z"}
            if phase["name"] == "Reinstalled":
                phase["evidence"] = {"bootBeforeUtc": "2026-01-01T10:01:00Z",
                                     "bootAfterUtc": "2026-01-01T10:01:30Z"}
            if phase["name"] == "Final":
                phase["evidence"] = {"bootBeforeUtc": "2026-01-01T10:01:30Z" if scenario == "Clean"
                                     else "2026-01-01T10:01:00Z",
                                     "bootAfterUtc": "2026-01-01T10:02:00Z"}
        return report

    def write_fixtures(self):
        verify.write_json(self.args.clean, self.clean)
        verify.write_json(self.args.upgrade, self.upgrade)

    def assert_rejection(self, reason):
        self.assertEqual(verify.run(self.args), 1)
        report = verify.read_report(self.args.output / "release-verification.json")
        self.assertEqual(report["status"], "FAIL")
        failures = [case.get("reason") for case in [report["identity"], *report["scenarios"]]]
        self.assertIn(reason, failures)

    def test_exact_identity_and_complete_evidence(self):
        self.clean["phases"][0]["evidence"] = {"rawLog": "DO NOT COPY THIS VALUE"}
        self.write_fixtures()
        self.assertEqual(verify.run(self.args), 0)
        result = verify.read_report(self.args.output / "release-verification.json")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["mode"], "observation")
        self.assertEqual(result["previousSha256"], self.args.previous_sha256)
        self.assertEqual(len(result["scenarios"]), 2)
        self.assertNotIn("DO NOT COPY THIS VALUE", json.dumps(result))
        self.assertEqual(len(ET.parse(self.args.output / "junit.xml").findall("testcase")), 3)
        self.assertEqual((self.args.output / "checksums.sha256").read_bytes(), self.args.checksums.read_bytes())

    def test_corrupted_json(self):
        self.args.clean.write_text('{"schemaVersion":1,', encoding="utf-8")
        self.assert_rejection("report-unreadable")

    def test_duplicate_json_status(self):
        report = self.args.clean.read_text(encoding="utf-8").replace('"status": "PASS"',
                                                                     '"Status": "FAIL", "status": "PASS"', 1)
        self.args.clean.write_text(report, encoding="utf-8")
        self.assert_rejection("duplicate-json-key")

    def test_report_missing(self):
        self.args.upgrade.unlink()
        self.assert_rejection("report-missing")

    def test_mandatory_phase_omitted(self):
        self.clean["phases"].pop(1)
        self.write_fixtures()
        self.assert_rejection("missing-duplicate-or-unexpected-phase")

    def test_mandatory_phase_nonpass_statuses(self):
        for status in ("FAIL", "ERROR", "SKIPPED", "BLOCKED", "NOT_RUN", "INVALID"):
            with self.subTest(status=status):
                self.args.output = self.args.output.parent / status
                self.clean["phases"][1]["status"] = status
                self.write_fixtures()
                self.assert_rejection("phase-Installed-not-passed")

    def test_mandatory_negative_skipped(self):
        self.upgrade["negatives"][0]["status"] = "SKIPPED"
        self.write_fixtures()
        self.assert_rejection("negative-not-passed")

    def test_no_actual_reboot(self):
        phase = next(phase for phase in self.clean["phases"] if phase["name"] == "Rebooted")
        phase["evidence"]["bootAfterUtc"] = phase["evidence"]["bootBeforeUtc"]
        self.write_fixtures()
        self.assert_rejection("Rebooted-reboot-not-observed")

    def test_final_reuses_earlier_reboot(self):
        self.clean["phases"][-1]["evidence"] = next(
            phase["evidence"] for phase in self.clean["phases"] if phase["name"] == "Rebooted"
        )
        self.write_fixtures()
        self.assert_rejection("Final-reboot-not-observed")

    def test_all_boot_timestamps_predate_current_run(self):
        for report in (self.clean, self.upgrade):
            for phase in report["phases"]:
                if "evidence" in phase:
                    for field in ("bootBeforeUtc", "bootAfterUtc"):
                        phase["evidence"][field] = phase["evidence"][field].replace("2026-", "2025-", 1)
        self.write_fixtures()
        self.assert_rejection("Rebooted-reboot-not-observed")

    def test_wrong_reported_version(self):
        self.clean["candidate"]["version"] = "9.0.0"
        self.write_fixtures()
        self.assert_rejection("reported-candidate-mismatch")

    def test_wrong_reported_previous_checksum(self):
        self.upgrade["previous"]["sha256"] = "c" * 64
        self.write_fixtures()
        self.assert_rejection("reported-previous-mismatch")

    def test_wrong_commit(self):
        self.clean["sourceCommit"] = "f" * 40
        self.write_fixtures()
        self.assert_rejection("commit-mismatch")

    def test_duplicate_run_ids(self):
        self.upgrade["runId"] = "11111111-1111-1111-1111-111111111111"
        self.write_fixtures()
        self.assert_rejection("duplicate-run-id")

    def test_modified_candidate(self):
        self.args.candidate.write_bytes(b"installer rebuilt after verification")
        self.assert_rejection("candidate-checksum-mismatch")

    def test_modified_checksum_manifest(self):
        self.args.checksums.write_text(f"{'0' * 64}  {verify.SETUP_NAME}\n", encoding="ascii")
        self.assert_rejection("checksum-manifest-mismatch")

    def test_modified_publication_file(self):
        self.args.publish_file.write_bytes(b"different installer")
        self.assert_rejection("publication-file-mismatch")

    def test_rollback_failed(self):
        self.clean["rollback"] = "FAILED"
        self.write_fixtures()
        self.assert_rejection("rollback-not-passed")


if __name__ == "__main__":
    unittest.main()
