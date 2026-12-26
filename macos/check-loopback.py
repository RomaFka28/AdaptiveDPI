"""One bounded L1 run of the Release fixture built by test-integration.sh."""
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def baseline():
    snapshot = {}
    for key, command in {
        "interfaces": "/sbin/ifconfig -lu",
        "route": "/sbin/route -n get default",
        "proxy": "/usr/sbin/scutil --proxy",
        "dns": "/usr/sbin/scutil --dns",
        "extensions": "/usr/bin/systemextensionsctl list",
    }.items():
        data = subprocess.check_output(command.split(), timeout=4, stderr=subprocess.PIPE)
        if key == "route":
            data = b"\n".join(line for line in data.splitlines()
                              if b"gateway:" in line or b"interface:" in line)
        if not data:
            raise RuntimeError(key)
        snapshot[key] = hashlib.sha256(data).digest()
    return snapshot


def validate_event(output, recovery=False):
    event = json.loads(output)
    expected = dict(event="loopback_complete", generation=2, upstream_bytes=65537,
                    downstream_bytes=65537, verified_bytes=65537, eof=True)
    if recovery:
        interrupted = event.get("interrupted_bytes") if isinstance(event, dict) else None
        if type(interrupted) is not int or not 1 <= interrupted <= 16384:
            raise RuntimeError("expected path loss during the first write")
        expected.update(event="loopback_recovered", loss="simulated", released_generation=2,
                        interrupted_bytes=interrupted, generation=3, peak_flows=1, active_flows=0)
    if event != expected or any(type(event[k]) is not type(v) for k, v in expected.items()):
        raise RuntimeError("unexpected loopback report")
    return event


def failure_reason(errors):
    try:
        report = json.loads(errors)
    except ValueError:
        return "unknown"
    known = {"accounting", "read", "write", "response", "truncated", "port", "listen",
             "scope", "clientSend", "relayInit", "timeout", "setup", "connectTimeout",
             "idleTimeout", "pathLost", "connectionFailed", "cancelled"}
    if isinstance(report, dict) and report.get("event") == "loopback_failed":
        reason = report.get("reason")
        if isinstance(reason, str) and reason in known:
            endpoint = report.get("endpoint")
            code = report.get("errno")
            if endpoint in ("client", "inbound", "outbound", "echo"):
                reason += " " + endpoint
                if isinstance(code, str) and code.isascii() and code.isdigit() and len(code) <= 5:
                    reason += " errno=" + code
            return reason
    return "unknown"


def run(expected_hash, recovery=False):
    root = Path(__file__).resolve().parents[1]
    archive = sha256(root / "macos/.build/rust/libadpi_macos.a")
    binary = root / "target" / ("bridge-" + archive) / "out/Products/Release/FlowLab"
    if sha256(binary) != expected_hash:
        raise RuntimeError("Release SHA-256 mismatch")

    start = time.monotonic()
    print(stamp(), "sha256", expected_hash, flush=True)
    before = baseline()
    print("baseline collected", list(before), flush=True)
    if time.monotonic() - start > 23:
        raise RuntimeError("insufficient window")
    if sha256(binary) != expected_hash:
        raise RuntimeError("Release changed during baseline")
    try:
        mode = "--loopback-recovery" if recovery else "--loopback"
        with subprocess.Popen([str(binary), mode], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                output, errors = child.communicate(timeout=10)
            except BaseException:
                child.kill()
                child.wait()
                raise
        print(stamp(), "exit", child.returncode, flush=True)
        sockets = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(child.pid), "-iTCP"],
                                 capture_output=True, timeout=3)
        if sockets.returncode != 1 or sockets.stdout or sockets.stderr:
            raise RuntimeError("socket check failed")
        print("process reaped, no TCP sockets for PID")
    finally:
        after = baseline()
        elapsed = time.monotonic() - start
        changed = [key for key in before if before[key] != after[key]]
        print(stamp(), "changed", changed, "seconds", round(elapsed, 3), flush=True)
    if changed or elapsed >= 60:
        raise RuntimeError("L1 failed")
    if child.returncode or errors:
        raise RuntimeError("L1 failed: " + failure_reason(errors))
    event = validate_event(output, recovery)
    print(json.dumps(event, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 2 and not (len(sys.argv) == 3 and sys.argv[2] == "--recovery"):
        sys.exit("Usage: python3 macos/check-loopback.py RELEASE_SHA256 [--recovery]")
    try:
        run(sys.argv[1], recovery=len(sys.argv) == 3)
    except subprocess.TimeoutExpired:
        sys.exit("FAIL timeout")
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f"FAIL {error}")
