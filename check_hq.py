"""Executable acceptance tests for the redacted HQ fixture. Offline, first-packet only."""

import csv
import io
import json
import subprocess
import sys
from pathlib import Path

from flows import FlowModel

ROOT = Path(__file__).resolve().parent
U, A, ADM, SRV, BACKUP, SQL, FILE, AD1, AD2 = (
    "10.10.10.105",
    "10.10.10.10",
    "10.10.10.19",
    "10.10.20.16",
    "10.10.20.40",
    "10.10.20.20",
    "10.10.20.30",
    "10.10.20.10",
    "10.10.20.11",
)
WEB, MAIL, APP = "172.16.50.10", "172.16.50.20", "172.16.50.30"
G, INTERNET, BRANCH, PARTNER = "10.10.30.150", "198.51.100.4", "10.80.0.33", "198.51.100.67"
WAN, VPWEB, VPMAIL = "203.0.113.2", "203.0.113.20", "203.0.113.21"
DNS1, DNS2 = "1.1.1.1", "8.8.8.8"
SITE = "ASA_S2S_1"


def scenarios():
    cases = []

    def add(
        ingress,
        src,
        dest,
        port,
        line,
        verdict="accept",
        proto="tcp",
        nat=None,
        snat=None,
        mapped=None,
        day="monday",
        time="10:00",
        tunnel=True,
        dns=None,
    ):
        query = {
            "ingress": ingress,
            "source": src,
            "target": dest,
            "proto": proto,
            "port": port,
            "day": day,
            "time": time,
            "tunnel": tunnel,
            "dns": dns,
        }
        ip, real_port = mapped or (dest, port if proto != "icmp" else 0)
        expect = {
            "line": line,
            "action": verdict,
            "nat": nat,
            "translated": (snat or src) if verdict == "accept" else "",
            "destination": ip,
            "port": real_port,
        }
        cases.append((query, expect))

    for target in (AD1, AD2):
        for port in (53, 88, 135, 389, 445, 636, 3268, 3269, 49152, 65535):
            add("vlan10", U, target, port, 228)
        for port in (53, 88, 123, 389):
            add("vlan10", U, target, port, 229, proto="udp")
        add("vlan10", U, target, 49151, 246, "deny")
    for ip in (A, ADM):
        for target in (SQL, FILE, APP, MAIL, WEB, AD1, BACKUP):
            for port in (22, 3389, 5985, 5986):
                add("vlan10", ip, target, port, 232)
    for ip in ("10.10.10.9", "10.10.10.20"):
        add("vlan10", ip, FILE, 22, 246, "deny")
    for day, time, ok in (
        ("monday", "07:59", False),
        ("tuesday", "08:00", True),
        ("friday", "17:59", True),
        ("friday", "18:00", False),
        ("saturday", "10:00", False),
    ):
        add("vlan10", U, SQL, 1433, 235 if ok else 246, "accept" if ok else "deny", day=day, time=time)
    for day, time, port, ok in (
        ("saturday", "21:59", 10000, False),
        ("saturday", "22:00", 10000, True),
        ("sunday", "23:58", 10100, True),
        ("sunday", "23:59", 10100, False),
        ("monday", "22:30", 10000, False),
        ("sunday", "22:45", 10101, False),
    ):
        add(
            "vlan20", BACKUP, U, port, 260 if ok else 267, "accept" if ok else "deny", day=day, time=time
        )
    add("vlan10", U, FILE, 445, 236)
    add("vlan10", U, FILE, 21, 246, "deny")
    for port in (8080, 8443, 9000, 9010):
        add("vlan10", U, APP, port, 237)
    for port in (443, 8999, 9011):
        add("vlan10", U, APP, port, 246, "deny")
    add("vlan10", U, PARTNER, 443, 241, nat=298, snat="203.0.113.100-203.0.113.110")
    add("vlan10", U, PARTNER, 80, 247, nat=298, snat="203.0.113.100-203.0.113.110")
    add("vlan10", U, INTERNET, 443, 247, nat=310, snat=WAN)
    add("vlan10", U, INTERNET, 0, 248, proto="icmp", nat=310, snat=WAN)
    add("vlan10", U, INTERNET, 22, 253, "deny")
    for interface, src, first, nat in (
        ("vlan10", U, 244, 310),
        ("vlan20", SRV, 263, 313),
        ("vlan30", G, 273, 318),
        ("port3", APP, 281, 316),
    ):
        for dns in (DNS1, DNS2):
            for proto in ("udp", "tcp"):
                add(interface, src, dns, 53, first + (proto == "tcp"), proto=proto, nat=nat, snat=WAN)
    add("vlan20", SRV, INTERNET, 443, 265, nat=313, snat=WAN, dns={"updates.example.com": [INTERNET]})
    add("vlan20", SRV, INTERNET, 443, 268, nat=313, snat=WAN, dns={"updates.example.com": []})
    add("vlan20", SRV, INTERNET, 443, None, "unknown")
    add("vlan20", SRV, AD2, 88, None, "unknown")
    for target in (U, AD1, APP):
        add("vlan30", G, target, 443, 272, "deny")
    add("vlan30", G, INTERNET, 443, 275, nat=318, snat=WAN)
    add("vlan30", G, INTERNET, 53, 276, "deny", proto="udp")
    add("vlan30", G, INTERNET, 22, 276, "deny")
    add("port3", APP, SQL, 1433, 279)
    add("port3", WEB, SQL, 1433, 280, "deny")
    add("port3", MAIL, INTERNET, 25, 283, nat=304, snat=VPMAIL)
    add("port3", WEB, INTERNET, 443, 284, nat=301, snat=VPWEB)
    add("port3", WEB, INTERNET, 25, 285, "deny")
    for port in (80, 443):
        add("wan1", INTERNET, VPWEB, port, 288, mapped=(WEB, port))
    add("wan1", INTERNET, VPMAIL, 25, 289, mapped=(MAIL, 25))
    add("wan1", INTERNET, VPMAIL, 587, 291, "deny", mapped=(MAIL, 587))
    add("wan1", INTERNET, VPWEB, 3389, 291, "deny", mapped=(WEB, 3389))
    add("wan1", INTERNET, WAN, 8443, 290, mapped=(APP, 443))
    add("wan1", INTERNET, WAN, 8443, None, "local", proto="udp")
    for src, port, ace, nat in ((U, "vlan10", 240, 295), (SQL, "vlan20", 266, 296)):
        add(port, src, BRANCH, 443, ace, nat=nat)
        add(SITE, BRANCH, src, 443, 354, nat=nat)
        add(port, src, BRANCH, 443, None, "deny", tunnel=False)
    for interface, src in (("vlan30", G), ("port3", WEB)):
        add(interface, src, BRANCH, 443, None, "deny")
    add(SITE, BRANCH, G, 443, None, "deny")
    add("mgmt", "192.168.99.30", FILE, 445, None, "deny")
    add("vlan10", U, "192.168.99.20", 443, None, "deny")
    return cases


def evaluate(files):
    model = FlowModel(files)
    head = [
        "case",
        "result",
        "ingress",
        "source",
        "destination",
        "protocol",
        "port",
        "day",
        "time",
        "tunnel",
        "dns_fixture",
        "expected",
        "modeled",
        "expected_line",
        "actual_line",
        "egress",
        "post_dnat",
        "port_after",
        "source_after",
        "snat_line",
        "reason",
    ]
    buf = io.StringIO(newline="")
    out = csv.writer(buf)
    out.writerow(head)
    failures = []
    cases = scenarios()
    for n, (q, expected) in enumerate(cases, 1):
        r = model.simulate(**q)
        errors = {k: (v, r[k]) for k, v in expected.items() if v != r[k]}
        if errors:
            failures.append((n, q, errors))
        if not q["tunnel"] and r["output"] != "blackhole":
            failures.append((n, q, "Missing fallback route"))
        out.writerow(
            [
                n,
                "FAIL" if errors else "PASS",
                q["ingress"],
                q["source"],
                q["target"],
                q["proto"],
                q["port"],
                q["day"],
                q["time"],
                q["tunnel"],
                json.dumps(q["dns"]) if q["dns"] is not None else "",
                expected["action"],
                r["action"],
                expected["line"],
                r["line"],
                r["output"],
                r["destination"],
                r["port"],
                r["translated"],
                r["nat"],
                r["reason"],
            ]
        )
    if failures:
        raise ValueError(f"{len(failures)} failed: {failures[:5]}")
    return buf.getvalue()


if __name__ == "__main__":
    folder = ROOT / "check-HQ"
    i = 1
    while folder.exists():
        i += 1
        folder = ROOT / f"check-HQ-{i}"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "asa2forti.py"),
            str(ROOT / "hq/asa.cfg"),
            "--map-file",
            str(ROOT / "hq/ports.json"),
            "--non-interactive",
            "-o",
            str(folder),
        ],
        check=False,
    )
    if result.returncode != 2:
        raise ValueError("Expected a review-required result")
    evidence = evaluate({p.name: p.read_text(encoding="utf-8") for p in folder.iterdir()})
    (folder / "flows-hq.csv").write_bytes(evidence.encode("utf-8-sig"))
    print(
        f"{len(scenarios())} checks passed, including expected local and indeterminate outcomes. Offline only."
    )
    print("See", folder / "flows-hq.csv")
