"""Exercise the local CLI as a subprocess with synthetic input only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(sys.argv.pop(1)).resolve()
HOST = "private.example.org"
RULES = """version=1
[[rules]]
pattern="*.example.org"
action="allow"
strategy_candidates=["tls_split"]
"""
USER = RULES.replace('action="allow"', 'action="exclude"').replace('["tls_split"]', '[]')


class DiagnosticsTests(unittest.TestCase):
    def invoke(self, *args, data="", valid=True):
        result = subprocess.run([str(CLI), *args], input=data.encode(), capture_output=True, timeout=5)
        self.assertNotIn(HOST.encode(), result.stdout + result.stderr)
        if valid:
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, b"")
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr)

    def test_read_only_scope(self):
        self.assertEqual(self.invoke("doctor"), dict(defaults="valid", signing="unchecked", network="untested"))
        self.assertEqual(self.invoke("status"), dict(provider="not_installed_by_this_tool",
                                                    ready=False, scope="offline"))
        self.invoke("doctor", "--activate", valid=False)

    def test_reasons_and_limits(self):
        self.assertEqual(self.invoke("diagnose", HOST, data=RULES),
                         dict(decision="direct", reason="unsupported"))
        self.assertEqual(self.invoke("diagnose", "bad host", data=RULES),
                         dict(decision="direct", reason="invalid"))
        self.invoke("diagnose", HOST, data="version=1" + " " * 2097152, valid=False)
        self.invoke("diagnose", HOST, data="version=2", valid=False)

    def test_files_are_read_only_and_missing_user_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            profile, base, user = [root / name for name in ("profile.toml", "base.toml", "user.toml")]
            profile.write_bytes(subprocess.check_output([str(CLI), "profile"], timeout=5))
            base.write_text(RULES)
            profile.chmod(0o600)
            base.chmod(0o600)
            args = ["diagnose-files", HOST, profile, base]
            self.assertEqual(self.invoke(*args), dict(decision="direct", reason="unsupported"))
            self.invoke(*args, user, valid=False)
            user.write_text(USER)
            user.chmod(0o600)
            alias = root / "linked.toml"
            alias.symlink_to(user)
            self.invoke(*args, alias, valid=False)
            files = [profile, base, user]
            original = [path.read_bytes() for path in files]
            self.assertEqual(self.invoke(*args, user), dict(decision="direct", reason="excluded"))
            self.assertEqual([path.read_bytes() for path in files], original)
            user.chmod(0o666)
            self.invoke(*args, user, valid=False)


if __name__ == "__main__":
    unittest.main()
