"""Cross-check the two public fixtures locally. No downloads or persistent reports."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    data = path.read_bytes()
    print(path.name, "SHA-256", hashlib.sha256(data).hexdigest())
    return data.decode("ascii").splitlines()


def run(exe, path, expected_exit):
    with tempfile.TemporaryDirectory() as directory:
        dest = Path(directory) / "report.json"
        proc = subprocess.run([exe, path, "--json", dest], capture_output=True, timeout=30)
        require(proc.returncode == expected_exit, f"{path.name} exited {proc.returncode}")
        require(not proc.stderr and b"\x1b" not in proc.stdout, "Unexpected diagnostic or ANSI output")
        report = json.loads(dest.read_bytes())
        require(b"\x1b" not in dest.read_bytes(), "ANSI in JSON")
        for label, key in [("Lines", "lines"), ("web", "web"), ("sshd", "sshd"),
                           ("unrecognized", "unrecognized"), ("Hosts", "hosts")]:
            value = re.search(rb"\b" + label.encode() + rb": (\d+)\b", proc.stdout)
            require(value and int(value[1]) == report[key], f"CLI/JSON mismatch for {label}")
        require(f"findings: {len(report['findings'])}\n" in proc.stdout.decode().replace("\r\n", "\n"),
                "Finding count differs between CLI and JSON")
        return report


def ssh(exe, path):
    lines = read(path)
    failures, accepted = defaultdict(list), []
    summaries = []
    for line in lines:
        header = re.fullmatch(r"Dec 10 (\d\d:\d\d:\d\d) LabSZ sshd\[\d+\]: (.+)", line)
        require(header, "Unexpected SSH header in fixture")
        h, m, s = map(int, header[1].split(":"))
        second = 3600 * h + 60 * m + s
        msg = header[2]
        repeat = re.fullmatch(r"message repeated (\d+) times: \[ (.*)\]", msg)
        if repeat:
            summaries.append(int(repeat[1]))
            msg = repeat[2]
        if not msg.startswith(("Failed ", "Accepted ")):
            continue
        login = re.fullmatch(r"(Failed|Accepted) \w+ for (?:invalid user )?(.+) from ([0-9.]+) port \d+ ssh2", msg)
        require(login, "Unexpected authentication record")
        action, user, ip = login.groups()
        if action == "Failed":
            failures[ip].extend([(second, user)] * (int(repeat[1]) if repeat else 1))
        else:
            accepted.append((ip, second, user))

    # Exhaustive enumeration is independent of the executable's sorted sliding window.
    expected = {}
    for ip, events in failures.items():
        peak = max(sum(start <= t <= start + 300 for t, _ in events) for start, _ in events)
        if peak >= 5:
            expected[ip] = (len(events), peak)
    for ip, end, name in accepted:
        prior = sum(u == name and end - 300 <= t < end for t, u in failures.get(ip, []))
        require(prior < 5, "Fixture unexpectedly has a correlated login")
    hosts = set(failures) | {x[0] for x in accepted}
    expanded = sum(map(len, failures.values()))
    require((len(lines), len(hosts), expanded, len(accepted), summaries, len(expected)) ==
            (2000, 25, 532, 1, [5, 5], 11), "Different OpenSSH fixture")
    report = run(exe, path, 1)
    require(report["sshd"] == report["lines"] == len(lines) and report["hosts"] == len(hosts) and
            report["web"] == report["unrecognized"] == 0 and report["ssh_failures"] == expanded,
            "SSH counters do not match")
    actual = {}
    for item in report["findings"]:
        require(item["level"] == "HIGH" and item["title"] == "SSH failure burst", "Unexpected SSH finding")
        values = re.search(r"Failures: (\d+) \| peak: (\d+)", item["detail"])
        require(values and item["ip"] not in actual, "Missing totals or duplicate IP")
        actual[item["ip"]] = tuple(map(int, values.groups()))
    require(actual == expected, "Per-IP failure totals or peaks differ")
    print("OpenSSH: 2000 records, 25 addresses, 532 failures, 1 acceptance, 11 matching bursts, exit 1")
    for ip, (count, peak) in sorted(expected.items()):
        print(f"  {ip:16} failures {count:3}  peak {peak:3}")


def nasa(exe, path):
    lines = read(path)
    hosts, statuses = set(), Counter()
    months = {"Aug": 8}
    for line in lines:
        fields = re.fullmatch(r'(\S+) - - \[(\d+)/(\w+)/(\d+):(\S+) ([-+]\d+)\] "([^"]+)" (\d+) (\d+|-)', line)
        require(fields, "Unexpected NASA fixture format")
        host, day, month, year, time, zone, _, status, _ = fields.groups()
        datetime.strptime(f"{year}-{months[month]}-{day} {time} {zone}", "%Y-%m-%d %H:%M:%S %z")
        hosts.add(host)
        statuses[int(status)] += 1
    require(len(lines) == 100 and len(hosts) == 19 and statuses == {200: 83, 302: 1, 304: 16},
            "Different NASA fixture")
    report = run(exe, path, 0)
    require(report["web"] == report["lines"] == len(lines) and report["hosts"] == len(hosts) and
            report["sshd"] == report["unrecognized"] == report["ssh_failures"] == 0 and
            report["findings"] == [], "NASA counters or findings differ")
    print("NASA: 100 records, 19 hosts, 83 HTTP 200, 1 HTTP 302, 16 HTTP 304, 0 findings, exit 0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("openssh", type=Path)
    parser.add_argument("nasa", type=Path)
    args = parser.parse_args()
    ssh(args.executable.resolve(), args.openssh)
    nasa(args.executable.resolve(), args.nasa)
