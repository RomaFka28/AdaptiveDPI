"""Verify release evidence offline. The result carries no publishing authority."""

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path


PHASES = {
    "Clean": (
        "Baseline", "Installed", "Customized", "Rebooted", "SameVersion",
        "Removed", "Reinstalled", "RemovedAgain", "Final",
    ),
    "Upgrade": (
        "Baseline", "Installed", "Customized", "Upgraded", "Rebooted", "Removed", "Final",
    ),
}
NEGATIVES = {
    "Clean": {"NEG-02", "NEG-12", "NEG-13", "NEG-15"},
    "Upgrade": {"NEG-03", "NEG-13", "NEG-15"},
}
STATUSES = {"PASS", "FAIL", "ERROR", "SKIPPED", "BLOCKED", "NOT_RUN"}
SETUP_NAME = "AdaptiveDPI-Setup.exe"
VERSION = r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"
UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|\+00:00)"


class VerificationError(ValueError):
    """A stable error code safe for report and CI output."""


def require(condition, reason):
    if not condition:
        raise VerificationError(reason)


def unique_object(pairs):
    seen = set()
    for key, _ in pairs:
        require(key.casefold() not in seen, "duplicate-json-key")
        seen.add(key.casefold())
    return dict(pairs)


def reject_constant(_):
    raise VerificationError("invalid-json-number")


def read_report(path):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, "oversized-report")
    report = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                        parse_constant=reject_constant)
    require(isinstance(report, dict), "invalid-report")
    return report


def checked_text(value, pattern, reason):
    require(isinstance(value, str) and re.fullmatch(pattern, value), reason)
    return value


def parse_utc(value):
    return datetime.fromisoformat(checked_text(value, UTC, "invalid-utc").replace("Z", "+00:00"))


def checked_duration(value):
    require(type(value) in (float, int) and 0 <= value <= 7 * 86400, "invalid-duration")
    return value


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_identity(args):
    checked_text(args.commit, r"[a-f0-9]{40}", "invalid-expected-commit")
    checked_text(args.sha256, r"[a-f0-9]{64}", "invalid-expected-hash")
    checked_text(args.previous_sha256, r"[a-f0-9]{64}", "invalid-previous-hash")
    checked_text(args.version, VERSION, "invalid-expected-version")
    checked_text(args.previous_version, VERSION, "invalid-previous-version")
    require(tuple(map(int, args.previous_version.split("."))) < tuple(map(int, args.version.split("."))),
            "previous-version-must-be-older")
    require(args.previous_sha256 != args.sha256, "identical-candidate-and-previous")
    require(file_hash(args.candidate) == args.sha256, "candidate-checksum-mismatch")
    require(file_hash(args.publish_file) == args.sha256, "publication-file-mismatch")
    expected_line = f"{args.sha256}  {SETUP_NAME}"
    with args.checksums.open("rb") as stream:
        manifest = stream.read(1024)
    require(manifest in {f"{expected_line}\n".encode(), f"{expected_line}\r\n".encode()},
            "checksum-manifest-mismatch")
    return expected_line


def verify_scenario(report, scenario, args):
    require(type(report.get("schemaVersion")) is int and report["schemaVersion"] == 1,
            "unsupported-report-schema")
    require(report.get("scenario") == scenario, "scenario-mismatch")
    require(report.get("sourceCommit") == args.commit, "commit-mismatch")
    candidate = {"version": args.version, "sha256": args.sha256}
    previous = {"version": args.previous_version, "sha256": args.previous_sha256}
    require(report.get("candidate") == candidate, "reported-candidate-mismatch")
    require("previous" in report and report["previous"] == (previous if scenario == "Upgrade" else None),
            "reported-previous-mismatch")
    run_id = checked_text(
        report.get("runId"), r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})",
        "invalid-run-id",
    ).replace("-", "").lower()
    start = parse_utc(report.get("startedUtc"))
    end = parse_utc(report.get("finishedUtc"))
    require(end >= start, "invalid-scenario-time-range")
    duration = checked_duration(report.get("durationSeconds"))
    environment = report.get("environment")
    require(isinstance(environment, dict) and environment.get("provider") == "Hyper-V PowerShell Direct",
            "invalid-environment")
    safe_environment = {
        "provider": environment["provider"],
        "windowsVersion": checked_text(environment.get("windowsVersion"), r"[0-9.]{3,30}", "invalid-windows-version"),
        "windowsBuild": checked_text(str(environment.get("windowsBuild")), r"[0-9]{4,8}", "invalid-windows-build"),
        "architecture": checked_text(environment.get("architecture"), r"AMD64|X64|x64|64-bit", "unsupported-architecture"),
    }

    phases = report.get("phases")
    require(isinstance(phases, list) and all(isinstance(item, dict) for item in phases), "invalid-phases")
    phase_names = [phase.get("name") for phase in phases]
    require(tuple(phase_names) == PHASES[scenario], "missing-duplicate-or-unexpected-phase")
    safe_phases = []
    preceding_boot = None
    for phase in phases:
        name, status = phase["name"], phase.get("status")
        require(status == "PASS", f"phase-{name}-not-passed")
        result = {"name": name, "status": status, "durationSeconds": checked_duration(phase.get("durationSeconds"))}
        if name in {"Rebooted", "Reinstalled", "Final"}:
            evidence = phase.get("evidence")
            require(isinstance(evidence, dict), f"missing-{name}-boot-evidence")
            before = parse_utc(evidence.get("bootBeforeUtc"))
            after = parse_utc(evidence.get("bootAfterUtc"))
            require(before < after and start <= after <= end
                    and (preceding_boot is None or preceding_boot <= before),
                    f"{name}-reboot-not-observed")
            preceding_boot = after
            result["evidence"] = {"bootBeforeUtc": before.isoformat(), "bootAfterUtc": after.isoformat()}
        safe_phases.append(result)

    negatives = report.get("negatives")
    require(isinstance(negatives, list) and all(isinstance(item, dict) for item in negatives), "invalid-negatives")
    ids = [item.get("id") for item in negatives]
    require(all(isinstance(identifier, str) for identifier in ids)
            and len(ids) == len(NEGATIVES[scenario]) and set(ids) == NEGATIVES[scenario],
            "missing-duplicate-or-unexpected-negative")
    require(all(item.get("status") == "PASS" for item in negatives), "negative-not-passed")
    require(report.get("rollback") == "PASSED", "rollback-not-passed")
    require(report.get("status") == "PASS" and report.get("errors") == [], "scenario-not-passed")
    return {
        "scenario": scenario, "status": "PASS", "runId": run_id, "startedUtc": start.isoformat(),
        "finishedUtc": end.isoformat(), "durationSeconds": duration, "environment": safe_environment,
        "phases": safe_phases, "negatives": [{"id": name, "status": "PASS"} for name in sorted(ids)],
        "rollback": "PASSED",
    }


def check_scenario(path, scenario, args):
    try:
        report = read_report(path)
    except VerificationError as error:
        return {"scenario": scenario, "status": "ERROR", "reason": str(error)}
    except FileNotFoundError:
        return {"scenario": scenario, "status": "NOT_RUN", "reason": "report-missing"}
    except (ValueError, RecursionError, OSError):
        return {"scenario": scenario, "status": "ERROR", "reason": "report-unreadable"}
    try:
        return verify_scenario(report, scenario, args)
    except VerificationError as error:
        observed = report.get("status")
        status = observed if isinstance(observed, str) and observed in STATUSES - {"PASS"} else "FAIL"
        return {"scenario": scenario, "status": status, "reason": str(error)}
    except ValueError:
        return {"scenario": scenario, "status": "ERROR", "reason": "invalid-report-value"}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def write_reports(output, summary, checksum):
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / "release-verification.json", summary)
    write_json(output / "lifecycle-summary.json", summary["scenarios"])
    if checksum is not None:
        (output / "checksums.sha256").write_text(checksum + "\n", encoding="ascii", newline="\n")
    cases = summary["scenarios"] + [{"scenario": "Identity", **summary["identity"]}]
    suite = ET.Element("testsuite", name="release-verification", tests=str(len(cases)))
    for case in cases:
        node = ET.SubElement(suite, "testcase", name=case["scenario"], time=str(case.get("durationSeconds", 0)))
        if case["status"] != "PASS":
            ET.SubElement(node, "failure" if case["status"] == "FAIL" else "error",
                          message=case["status"]).text = case["reason"]
    suite.set("failures", str(len(suite.findall(".//failure"))))
    suite.set("errors", str(len(suite.findall(".//error"))))
    ET.ElementTree(suite).write(output / "junit.xml", encoding="utf-8", xml_declaration=True)
    lines = ["# Release verification", "",
             f"Status **{summary['status']}** · observation only · {summary['observedUtc']}", "",
             f"- Version `{summary['version']}` · previous `{summary['previousVersion']}`",
             f"- Commit `{summary['sourceCommit']}`",
             f"- Installer SHA-256 `{summary['candidateSha256']}`",
             ""]
    if summary["previousSha256"] is not None:
        lines.insert(-1, f"- Expected previous installer SHA-256 `{summary['previousSha256']}`")
    for case in cases:
        lines.append(f"- {case['scenario']} **{case['status']}** {case.get('reason', '')}".rstrip())
        if "environment" in case:
            environment = case["environment"]
            lines += [
                f"  - Run `{case['runId']}` · {case['startedUtc']} · {case['durationSeconds']} s",
                f"  - {environment['provider']} · Windows {environment['windowsVersion']} "
                f"(build {environment['windowsBuild']}) · {environment['architecture']}",
            ]
            for phase in case["phases"]:
                lines.append(f"  - {phase['name']} {phase['status']} ({phase['durationSeconds']} s)")
            for negative in case["negatives"]:
                lines.append(f"  - {negative['id']} {negative['status']}")
    lines.extend(["", "[Machine-readable report](release-verification.json) · "
                  "[Lifecycle details](lifecycle-summary.json) · [JUnit](junit.xml) · "
                  "[Verification log](verification.log)"])
    if checksum is not None:
        lines.append("[Installer checksum](checksums.sha256)")
    (output / "release-verification.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    log = [
        f"{summary['observedUtc']} {case['scenario']} {case['status']} {case.get('reason', '')}".rstrip()
        for case in cases
    ]
    (output / "verification.log").write_text("\n".join(log) + "\n", encoding="utf-8")


def run(args):
    checksum = None
    try:
        checksum = verify_identity(args)
        identity = {"status": "PASS"}
    except VerificationError as error:
        identity = {"status": "FAIL", "reason": str(error)}
    except OSError:
        identity = {"status": "ERROR", "reason": "identity-file-unreadable"}
    scenarios = [check_scenario(args.clean, "Clean", args),
                 check_scenario(args.upgrade, "Upgrade", args)]
    if all(case["status"] == "PASS" for case in scenarios):
        if scenarios[0]["runId"] == scenarios[1]["runId"]:
            scenarios[1] = {"scenario": "Upgrade", "status": "FAIL", "reason": "duplicate-run-id"}
    status = "PASS" if all(item["status"] == "PASS" for item in [identity, *scenarios]) else "FAIL"
    summary = {
        "schemaVersion": 1, "mode": "observation", "status": status,
        "observedUtc": datetime.now(timezone.utc).isoformat(),
        "sourceCommit": args.commit if re.fullmatch(r"[a-f0-9]{40}", args.commit) else None,
        "version": args.version if re.fullmatch(VERSION, args.version) else None,
        "previousVersion": args.previous_version if re.fullmatch(VERSION, args.previous_version) else None,
        "candidateSha256": args.sha256 if re.fullmatch(r"[a-f0-9]{64}", args.sha256) else None,
        "previousSha256": args.previous_sha256 if identity["status"] == "PASS" else None,
        "identity": identity, "scenarios": scenarios,
    }
    write_reports(args.output, summary, checksum)
    return 0 if status == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("commit", "sha256", "previous-sha256", "version", "previous-version"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("candidate", "publish-file", "checksums", "clean", "upgrade", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
