"""Score logscan executables on pinned, labeled inputs. No network without --download."""

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def prepare(directory, download):
    with Path(__file__).with_name("datasets.csv").open(encoding="ascii") as f:
        manifest = list(csv.DictReader(f))
    if download:
        directory.mkdir(parents=True, exist_ok=True)
    for entry in manifest:
        name, url = entry["name"], entry["url"]
        check(Path(name).name == name and url.startswith("https://raw.githubusercontent.com/"),
              "Unexpected dataset location")
        path = directory / name
        missing = not path.exists()
        if missing and download:
            with urllib.request.urlopen(url, timeout=90) as response:
                data = response.read(48 * 1024 * 1024)
        else:
            data = path.read_bytes()
        check(hashlib.sha256(data).hexdigest() == entry["sha256"], "Checksum mismatch for " + name)
        if missing:
            with path.open("xb") as out:
                out.write(data)


def lines(path):
    return path.read_bytes().splitlines()


def labels(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def aligned(records, rows, column):
    check(len(records) == len(rows), "Label count mismatch")
    for i, row in enumerate(rows, 1):
        check(int(row[column]) == i, f"Missing or misaligned label on row {i}")
    return zip(records, rows)


def run(exe, records):
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        proc = subprocess.run([exe, "--json", report, "-"], input=b"\n".join(records) + b"\n",
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=90)
        check(proc.returncode in (0, 1), f"Scan error {proc.returncode}: {proc.stderr[:200]!r}")
        result = json.loads(report.read_bytes())
    check(bool(result["findings"]) == bool(proc.returncode), "Exit code disagrees with JSON")
    check(result["lines"] == sum(bool(line) for line in records), "Line counter mismatch")
    return {item["ip"] for item in result["findings"]}, result["unrecognized"]


def counts(truth, predicted):
    check(set(predicted) <= truth.keys(), "Unmapped prediction")
    positive = {key for key, label in truth.items() if label}
    return (len(predicted & positive), len(predicted - positive), len(positive - predicted),
            len(truth.keys() - (predicted | positive)))


def percentage(n, d):
    return f"{100 * n / d:.2f}" if d else "n/a"


def score(name, truth, predictions, skipped=0):
    tp, fp, fn, tn = counts(truth, predictions)
    return [name, len(truth), tp, fp, fn, tn, percentage(tp, tp + fp), percentage(tp, tp + fn),
            percentage(2 * tp, 2 * tp + fp + fn), skipped]


def source(record):
    match = re.search(rb" sshd(?:\[\d+\])?: (?:Failed|Accepted) .+ from ([0-9a-fA-F:.]+)(?: |$)", record)
    return str(ipaddress.ip_address(match[1].decode())) if match else None


def ssh(exe, directory, name):
    records = lines(directory / (name + ".log"))
    if name == "scenarios":
        meta = json.loads((directory / "scenarios.json").read_bytes())
        check(all(row["label"] in ("benign", "attacker") for row in meta.values()), "Unknown SSH label")
        truth = {ip: row["label"] == "attacker" for ip, row in meta.items()}
        check({ip for ip in map(source, records) if ip} == truth.keys(), "Unexpected scenario sources")
    elif name == "extra":
        attacks = set(json.loads((directory / "extra.json").read_bytes())["attackers"])
        truth = {ip: ip in attacks for ip in map(source, records) if ip}
        check(attacks <= truth.keys(), "Missing SSH attacker")
    elif name == "warden":
        meta = json.loads((directory / "warden.json").read_bytes())
        attacks = {s["src_ip"] for s in meta["scenarios"] if s["source"] == "ssh" and s["malicious"]}
        truth = {ip: ip in attacks for ip in map(source, records) if ip}
        check(attacks <= truth.keys(), "Missing labeled SSH source")
    else:
        rows = labels(directory / (name + ".csv"))
        truth = {}
        for record, row in aligned(records, rows, "line_no"):
            ip = source(record)
            check(row["is_attack"] in ("0", "1"), "Non-binary label")
            if ip:
                truth[ip] = truth.get(ip, False) or row["is_attack"] == "1"
            else:
                check(b" sudo:" in record, "Unexpected non-authentication line")
    found, skipped = run(exe, records)
    return score(name + "/source", truth, found, skipped)


def lab(exe, directory):
    # The lab schedule only documents attack intervals. Outside it the labels are incomplete.
    events = []
    for record in lines(directory / "lab.log"):
        ip = source(record)
        if ip and record.startswith(b"Jul 19 "):
            events.append(("2026-07-19T" + record[7:15].decode(), ip, record))
    hits = tested = 0
    for label in labels(directory / "lab.csv"):
        if label["attack_type"] != "ssh_brute_force":
            continue
        selected = [line for when, ip, line in events if ip == label["src_ip"] and
                    label["start_time"] <= when <= label["end_time"]]
        check(selected, "Empty SSH interval")
        found, skipped = run(exe, selected)
        check(not skipped, "Unparsed authentication in a lab interval")
        hits += label["src_ip"] in found
        tested += 1
    check(tested == 7, "Unexpected interval count")
    return ["lab/interval", tested, hits, "n/a", tested - hits, "n/a", "n/a",
            percentage(hits, tested), "n/a", 0]


def combined(method, target, status=b"200", headers=b"", timestamp=b"2000-01-01T00:00:00Z"):
    return (b' - - [' + timestamp + b'] "' + method + b" " + target +
            b' HTTP/1.1" ' + status + b" 0" + headers)


def request_scores(exe, name, requests, breakdown=False):
    # Only the client field changes. Isolation prevents a match on one row flagging its neighbours.
    truth, records, tags = {}, [], {}
    for i, (tail, label) in enumerate(requests):
        key = f"r{i}.invalid"
        records.append(key.encode() + tail)
        truth[key] = bool(label)
        tags[key] = label or "normal"
    found, skipped = run(exe, records)
    if breakdown:
        detected = Counter(tags[key] for key in found)
        print(name, "flagged / total", sorted((tag, detected[tag], size)
                                             for tag, size in Counter(tags.values()).items()))
    return score(name + "/request", truth, found, skipped)


def multi(directory):
    data = lines(directory / "multi.log")
    rows = labels(directory / "multi.csv")
    tags = {int(row["line_no"]): row["labels"] for row in rows}
    check(len(tags) == len(rows) and all(1 <= i <= len(data) for i in tags), "Invalid sparse labels")
    omitted = Counter()
    for i, line in enumerate(data, 1):
        if line.startswith(b"{"):
            obj = json.loads(line)
            if "uri" not in obj:
                omitted["invalid"] += 1
                continue
            raw = obj["src_ip"].encode()
            tail = combined(obj["method"].encode(), obj["uri"].encode(), str(obj["status"]).encode(),
                            b' "-" "' + obj["user_agent"].encode() + b'"', obj["timestamp"].encode())
        elif re.match(rb"^\S+ - - \[\d\d/", line):
            raw = line.split(b" ", 1)[0]
            tail = line[len(raw):]
        elif b" src=" in line and b" proto=TCP " in line:
            omitted["firewall"] += 1
            continue
        else:
            match = re.fullmatch(rb'\S+ \S+ ([A-Z]+) (\S+) (\d{3}) \d+ (".*")', line)
            if not match:
                omitted["invalid"] += 1
                continue
            timestamp, raw, _ = line.split(b" ", 2)
            tail = combined(match[1], match[2], match[3], b" " + match[4], timestamp)
        yield raw, tail, tags.get(i)
    check(omitted == {"firewall": 22, "invalid": 4}, f"Unexpected exclusions: {omitted}")


def access(directory):
    records = lines(directory / "access.log")
    rows = labels(directory / "access.csv")
    check(sum(row["label"] == "malformed" for row in rows) == 3, "Unexpected malformed count")
    for record, row in aligned(records, rows, "line"):
        if row["label"] != "malformed":
            raw, tail = record.split(b" ", 1)
            yield raw, b" " + tail, None if row["label"] == "normal" else row["label"]


def web(exe, name, rows, breakdown):
    requests, truth, records = [], {}, []
    for raw, tail, label in rows:
        ip = str(ipaddress.ip_address(raw.decode()))
        truth[ip] = truth.get(ip, False) or bool(label)
        requests.append((tail, label))
        records.append(raw + tail)
    yield request_scores(exe, name, requests, breakdown)
    found, skipped = run(exe, records)
    yield score(name + "/source", truth, found, skipped)


def csic(directory, get_only):
    for name, expected in [("normal", 36000), ("anomalous", 25065)]:
        records = [r for r in lines(directory / (name + ".txt")) if r.endswith(b" HTTP/1.1")]
        check(len(records) == expected, "Unexpected CSIC request count")
        for record in records:
            method, target, _ = record.split(b" ")
            if not get_only or method == b"GET":
                yield combined(method, target), "anomalous" if name == "anomalous" else None


def ecml(directory, replica=False):
    name = "replica.txt" if replica else "ecml.txt"
    records = (directory / name).read_bytes().split(b"Start - Id: ")[1:]
    seen = set()
    for record in records:
        key, label, line, _ = record.split(b"\n", 3)
        check(key.isdigit() and key not in seen and label.startswith(b"class: "), "Bad ECML label")
        seen.add(key)
        method, remainder = line.split(b" ", 1)
        target, version = remainder.rsplit(b" ", 1)
        check(version in (b"HTTP/1.0", b"HTTP/1.1") and target, "Bad ECML request line")
        # Escape delimiters for the single quoted request field. Headers and bodies stay out.
        target = target.replace(b" ", b"%20").replace(b'"', b"%22").replace(b"\t", b"%09")
        tag = label[7:].decode("ascii")
        yield combined(method, target), None if tag == "Valid" else tag
    check(len(seen) == (24504 if replica else 25612), "Unexpected ECML record count")


def replica_requests(directory):
    # Match only what the CLI will see, without labels, request IDs, headers or bodies.
    def identity(tail):
        return tail.split(b'"', 2)[1].rsplit(b" ", 1)[0]

    used = {identity(tail) for tail, _ in ecml(directory)}
    used.update(identity(tail) for tail, _ in csic(directory, False))
    for source_rows in (multi(directory), access(directory)):
        used.update(identity(tail) for _, tail, _ in source_rows)
    for tail, label in ecml(directory, replica=True):
        if identity(tail) not in used:
            yield tail, label


def evaluate(exe, directory, split, breakdown=False):
    if split in ("development", "all"):
        yield ssh(exe, directory, "standard")
        yield from web(exe, "multi", multi(directory), breakdown)
    if split in ("control", "all"):
        for name in ("evasive", "warden"):
            yield ssh(exe, directory, name)
        yield lab(exe, directory)
        yield from web(exe, "access", access(directory), breakdown)
        for name, only_get in [("csic", False), ("csic-get", True)]:
            yield request_scores(exe, name, csic(directory, only_get))
    if split in ("external", "all"):
        for name in ("scenarios", "extra"):
            yield ssh(exe, directory, name)
        yield request_scores(exe, "ecml", ecml(directory), breakdown)
    if split in ("replica", "all"):
        yield request_scores(exe, "ecml-unseen", replica_requests(directory), breakdown)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--data", type=Path, default=Path("work/corpora"))
    parser.add_argument("--download", action="store_true", help="Fetch missing pinned files and verify SHA-256")
    parser.add_argument("--split", choices=("development", "control", "external", "replica", "all"), default="all")
    parser.add_argument("--breakdown", action="store_true", help="Print request count by label combination")
    args = parser.parse_args()
    prepare(args.data, args.download)
    print("set/unit n TP FP FN TN precision% recall% F1% unrecognized_lines")
    for result in evaluate(args.exe.resolve(), args.data, args.split, args.breakdown):
        print(*result)


if __name__ == "__main__":
    main()
