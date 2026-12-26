"""Run the built executable against isolated, synthetic inputs only."""

import concurrent.futures
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

EXE = Path(sys.argv.pop(1)).resolve()
FAIL = b"Dec 31 23:59:59 srv sshd: Failed password for root from 192.0.2.1 port 22 ssh2\n"
OK = b"Jan  1 00:00:00 srv sshd: Accepted password for root from 192.0.2.1 port 22 ssh2\n"
WEB = b'example.org - - [01/Jan/2025:00:00:00 +0000] "GET / HTTP/1.0" 200 0\n'


class Cli(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def call(self, *args, code=2, data=None, stdin=None):
        result = subprocess.run([EXE, *args], cwd=self.root, input=data, stdin=stdin,
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, code, (args, result.stderr, result.stdout[:200]))
        self.assertNotIn(b"\x1b", result.stdout + result.stderr)
        if code == 2:
            self.assertTrue(result.stderr)
            self.assertEqual(result.stdout, b"")
        else:
            self.assertEqual(result.stderr, b"")
        return result.stdout

    def report(self, name="report.json"):
        return json.loads((self.root / name).read_bytes())

    def test_help_demo(self):
        self.assertIn(b"--syslog-rollover", self.call("-h", code=0))
        out = self.call("--demo", "--json", "report.json", code=1)
        report = self.report()
        self.assertEqual([report[x] for x in ("lines", "sshd", "web", "hosts")], [40, 11, 29, 5])
        self.assertEqual([f["level"] for f in report["findings"]], ["CRITICAL", "HIGH", "HIGH", "HIGH", "MEDIUM"])
        self.assertIn(b"preceding failures: 5", out)
        self.assertNotIn(b"password%20FROM", out)

    def test_invalid_cli(self):
        for args in [[], ["--missing"], ["-x"], ["--demo", "-"], ["--demo", "--demo"],
                     ["-", "-"], ["--syslog-rollover", "-"], ["--ignore", "--demo"],
                     ["--ignore", "999.0.0.1", "-"], ["--json", "--demo"], ["--demo", "--json", "-"],
                     ["--demo", "--json", ""], ["--demo", "--json", "a", "--json", "b"],
                     ["--threshold", "5", "--threshold", "4", "-"], ["--threshold"], ["missing.log"]]:
            with self.subTest(args=args):
                self.call(*args, data=WEB)
        self.assertFalse(list(self.root.iterdir()))

    def test_numeric_boundaries(self):
        for opt in ("--threshold", "--window", "--max404", "--syslog-year"):
            limit = 9999 if opt == "--syslog-year" else 1000000
            for value in ("0", "-1", "+1", "", " 1", "1 ", "2x", "1.0", "9" * 60, str(limit + 1)):
                with self.subTest(option=opt, value=value):
                    self.call(opt, value, "-", data=WEB)
            for value in ("1", str(limit)):
                self.call(opt, value, "-", data=WEB, code=0)

    def test_read_and_rollover(self):
        first = self.root / "-first.log"
        first.write_bytes(FAIL * 5)
        self.call("--syslog-rollover", "--syslog-year", "2023", "--json", "report.json",
                  "--", first.name, "-", code=1, data=OK)
        self.assertEqual(self.report()["syslog_rollovers"], 1)
        self.assertEqual(self.report()["findings"][0]["level"], "CRITICAL")
        out = self.call("-", "--json", "fixed.json", code=1, data=FAIL * 5 + OK)
        self.assertIn(b"Year kept fixed", out)
        self.assertTrue(self.report("fixed.json")["fixed_year_boundary"])
        self.assertEqual(len(self.report("fixed.json")["findings"]), 1)
        self.call("--syslog-year", "9999", "--syslog-rollover", "-", "--json", "bad.json", data=FAIL + OK)
        self.call("--syslog-year", "2024", "--syslog-rollover", "-", "--json", "bad.json",
                  data=FAIL + FAIL.replace(b"23:59:59", b"23:59:58"))
        self.assertFalse((self.root / "bad.json").exists())

    def test_errors_have_no_partial_report(self):
        for data in (b"", b"\r\n", b"unrecognized", b"\0", WEB + b"z" * (2**20 + 1),
                     WEB + FAIL.replace(b"Failed", b"message repeated 10001 times: [ Failed")):
            self.call("-", "--json", "bad.json", data=data)
        self.call("-", "missing.log", "--json", "bad.json", data=WEB)
        self.call("-", "--json", "missing/out.json", data=WEB)
        self.assertFalse(list(self.root.iterdir()))

    def test_binary_stdin_ignore_and_unicode_paths(self):
        path = self.root / "вход.log"
        path.write_bytes(b"\xef\xbb\xbf" + WEB + b"\x1a\n" + FAIL * 5 + WEB.rstrip())
        args = ["--ignore", "EXAMPLE.ORG.", "--ignore", "192.0.2.1"]
        out = self.call(*args, path, "--json", "отчёт.json", code=0)
        report = self.report("отчёт.json")
        self.assertEqual([report[k] for k in ("web", "sshd", "unrecognized", "hosts")], [2, 5, 1, 0])
        self.assertEqual(out, self.call(*args, "-", data=path.read_bytes(), code=0))

    def test_no_clobber(self):
        source = self.root / "auth.log"
        source.write_bytes(FAIL * 5)
        alias = self.root / "other.log"
        os.link(source, alias)
        for path in ("./auth.log", alias, "."):
            self.call("auth.log", "--json", path)
        with source.open("rb") as redirected:
            self.call("-", "--json", "auth.log", stdin=redirected)
        if os.name == "nt":
            for name in ("NUL", "AUX.json", "auth.log:data", "trailing."):
                self.call("--demo", "--json", name)
        self.call("--demo", "--json", "report.json", code=1)
        saved = self.report()
        self.call("-", "--json", "report.json", data=WEB)
        self.assertEqual(saved, self.report())
        self.assertEqual(source.read_bytes(), FAIL * 5)
        self.assertFalse(list(self.root.glob(".logscan-*")))

    def test_symlinks(self):
        target = self.root / "new.log"
        link = self.root / "alias"
        try:
            link.symlink_to(target)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows did not grant permission to create symbolic links")
            raise
        self.call("--demo", "--json", link)
        self.assertFalse(target.exists())
        target.write_bytes(WEB)
        self.call("--demo", "--json", link)
        self.assertEqual(target.read_bytes(), WEB)

    def test_json_special_characters(self):
        data = FAIL.replace(b"root", b'one"two\\three') * 5
        self.call("-", "--json", "report.json", code=1, data=data)
        self.assertIn('one"two\\three', self.report()["findings"][0]["detail"])
        if os.name == "posix":
            self.assertEqual((self.root / "report.json").stat().st_mode & 0o077, 0)

    if os.name == "posix":
        def test_write_failure(self):
            import resource
            import signal

            def limit_output():
                signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE, (32, 32))

            proc = subprocess.run([EXE, "--demo", "--json", "partial.json"], cwd=self.root,
                                  preexec_fn=limit_output, capture_output=True, timeout=20)
            self.assertEqual(proc.returncode, 2)
            self.assertIn(b"JSON", proc.stderr)
            self.assertEqual(proc.stdout, b"")
            self.assertFalse(list(self.root.iterdir()))

    def test_concurrent_writers(self):
        def writer(_):
            return subprocess.run([EXE, "--demo", "--json", "report.json"], cwd=self.root,
                                  capture_output=True, timeout=20).returncode

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(writer, range(2))), [1, 2])
        self.assertEqual(self.report()["lines"], 40)
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_random_windows(self):
        rng = random.Random(90210)
        rows, expected = [], {}
        for i in range(1, 101):
            ip = "192.0.2." + str(i)
            events = [(rng.randrange(60), rng.choice("ab"), rng.choice([0, 1, 1, 2])) for _ in range(16)]
            for t, user, weight in events:
                action = "Failed" if weight else "Accepted"
                msg = f"{action} password for {user} from {ip} port 22 ssh2"
                if weight > 1:
                    msg = f"message repeated {weight} times: [ {msg}]"
                rows.append(f"Jan 01 00:00:{t:02} srv sshd: {msg}\n")
            burst = max(sum(n for t, _, n in events if end - 6 <= t <= end) for end, _, _ in events)
            critical = any(not w and sum(n for t, u, n in events if u == user and end - 6 <= t < end) >= 4
                           for end, user, w in events)
            if burst >= 4:
                expected[ip] = (burst, critical)
        rng.shuffle(rows)
        self.call("-", "--threshold", "4", "--window", "6", "--json", "report.json",
                  code=1, data="".join(rows).encode())
        items = self.report()["findings"]
        peaks = {x["ip"]: int(x["detail"].split("peak: ")[1].splitlines()[0])
                 for x in items if x["level"] == "HIGH"}
        critical = {x["ip"] for x in items if x["level"] == "CRITICAL"}
        self.assertEqual(peaks, {k: v[0] for k, v in expected.items()})
        self.assertEqual(critical, {k for k, v in expected.items() if v[1]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
