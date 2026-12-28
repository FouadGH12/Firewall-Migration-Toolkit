"""Repeat this particular redacted ASA 9.18 lab. No connections or deployment.
Checks CLI structure and intended policy logic, without a FortiOS parser.
Python 3.10+. Run from any directory with python check_lab.py.
"""

import csv
import json
import shlex
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
WAN, LAN, DMZ = "wan1", "port2", "port3"
PUBLIC, WEB, MAIL = "203.0.113.2", "203.0.113.10", "203.0.113.20"
WEB_IP, MAIL_IP = "172.16.10.10", "172.16.10.20"
CLIENT, ADMIN, FILES = "192.168.1.123", "192.168.1.10", "192.168.1.50"
OTHER, INTERNET = "172.16.10.55", "198.51.100.7"
DNS1, DNS2 = "8.8.8.8", "1.1.1.1"

# Expected decisions are hand-written from the supplied ASA rules, not the JSON report.
# ingress, source, pre-DNAT destination, service, ASA line, action, post-DNAT address, source if forwarded.
CASES = [
    (WAN, INTERNET, WEB, "tcp/80", 88, "accept", WEB_IP, INTERNET),
    (WAN, INTERNET, WEB, "tcp/443", 88, "accept", WEB_IP, INTERNET),
    (WAN, INTERNET, WEB, "tcp/22", 90, "deny", WEB_IP, "-"),
    (WAN, INTERNET, WEB, "tcp/25", 90, "deny", WEB_IP, "-"),
    (WAN, INTERNET, WEB, "udp/443", 90, "deny", WEB_IP, "-"),
    (WAN, INTERNET, MAIL, "tcp/25", 89, "accept", MAIL_IP, INTERNET),
    (WAN, INTERNET, MAIL, "tcp/587", 90, "deny", MAIL_IP, "-"),
    (WAN, INTERNET, MAIL, "tcp/993", 90, "deny", MAIL_IP, "-"),
    (WAN, INTERNET, MAIL, "tcp/443", 90, "deny", MAIL_IP, "-"),
    (WAN, INTERNET, MAIL, "tcp/22", 90, "deny", MAIL_IP, "-"),
    (WAN, INTERNET, FILES, "tcp/443", 90, "deny", FILES, "-"),
    (LAN, CLIENT, INTERNET, "tcp/80", 79, "accept", INTERNET, PUBLIC),
    (LAN, CLIENT, INTERNET, "tcp/443", 79, "accept", INTERNET, PUBLIC),
    (LAN, CLIENT, INTERNET, "tcp/22", 85, "deny", INTERNET, "-"),
    (LAN, CLIENT, DNS1, "udp/53", 80, "accept", DNS1, PUBLIC),
    (LAN, CLIENT, DNS2, "tcp/53", 81, "accept", DNS2, PUBLIC),
    (LAN, CLIENT, INTERNET, "udp/53", 85, "deny", INTERNET, "-"),
    (LAN, CLIENT, INTERNET, "icmp", 84, "accept", INTERNET, PUBLIC),
    (LAN, CLIENT, WEB_IP, "tcp/443", 79, "accept", WEB_IP, CLIENT),
    (LAN, CLIENT, WEB_IP, "icmp", 84, "accept", WEB_IP, CLIENT),
    (LAN, ADMIN, WEB_IP, "tcp/22", 82, "accept", WEB_IP, ADMIN),
    (LAN, ADMIN, MAIL_IP, "tcp/3389", 82, "accept", MAIL_IP, ADMIN),
    (LAN, ADMIN, OTHER, "tcp/3389", 85, "deny", OTHER, "-"),
    (LAN, CLIENT, WEB_IP, "tcp/22", 85, "deny", WEB_IP, "-"),
    (LAN, CLIENT, MAIL_IP, "tcp/3389", 85, "deny", MAIL_IP, "-"),
    (LAN, CLIENT, MAIL_IP, "tcp/25", 83, "accept", MAIL_IP, CLIENT),
    (LAN, CLIENT, MAIL_IP, "tcp/587", 83, "accept", MAIL_IP, CLIENT),
    (LAN, CLIENT, MAIL_IP, "tcp/993", 83, "accept", MAIL_IP, CLIENT),
    (LAN, CLIENT, WEB_IP, "tcp/993", 85, "deny", WEB_IP, "-"),
    (DMZ, WEB_IP, FILES, "tcp/443", 93, "deny", FILES, "-"),
    (DMZ, MAIL_IP, CLIENT, "tcp/25", 93, "deny", CLIENT, "-"),
    (DMZ, WEB_IP, DNS1, "udp/53", 94, "accept", DNS1, WEB),
    (DMZ, MAIL_IP, DNS2, "tcp/53", 95, "accept", DNS2, MAIL),
    (DMZ, OTHER, INTERNET, "udp/53", 98, "deny", INTERNET, "-"),
    (DMZ, OTHER, INTERNET, "tcp/443", 96, "accept", INTERNET, PUBLIC),
    (DMZ, WEB_IP, INTERNET, "tcp/443", 96, "accept", INTERNET, WEB),
    (DMZ, MAIL_IP, INTERNET, "tcp/25", 97, "accept", INTERNET, MAIL),
    (DMZ, WEB_IP, INTERNET, "tcp/25", 98, "deny", INTERNET, "-"),
    (DMZ, MAIL_IP, INTERNET, "tcp/80", 98, "deny", INTERNET, "-"),
    (DMZ, OTHER, INTERNET, "icmp", 98, "deny", INTERNET, "-"),
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_cli(out):
    """Read the generated CLI directly. Keep duplicate edit 0 entries in order."""
    result = {}
    for path in sorted(out.glob("*.cli")):
        stack = []
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            command, *args = shlex.split(line)
            where = f"{path.name}:{n}"
            if command == "config":
                dest = stack[-1][1] if stack else result
                key = " ".join(args)
                require(key not in dest, where)
                dest[key] = {"rows": []}
                stack.append(("config", dest[key]))
            elif command == "edit":
                require(stack[-1][0] == "config", where)
                row = {"key": args[0]}
                stack[-1][1]["rows"].append(row)
                stack.append(("edit", row))
            elif command == "set":
                require(args[0] not in stack[-1][1], where)
                stack[-1][1][args[0]] = " ".join(args[1:])
            elif command in ("next", "end"):
                require(stack.pop()[0] == ("edit" if command == "next" else "config"), where)
            else:
                raise ValueError(where)
        require(not stack, "Block not closed in " + path.name)
    return result


def fields(row, expected):
    for key, value in expected.items():
        require(row.get(key) == value, f"{key}: expected {value}, got {row.get(key)}")


def inspect(out):
    raw = parse_cli(out)
    tables = {k: v["rows"] for k, v in raw.items()}

    def named(key):
        records = tables[key]
        data = {row["key"]: row for row in records}
        require(len(data) == len(records), "duplicate object: " + key)
        return data

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    require(report["mode"] == "DRAFT" and report["review_required"], "missing partial status")
    review = {i["line"] for i in report["issues"] if i["level"] == "review"}
    require(
        review == {0, 107, 110, 123, 124, 126, 129, 132, 138, 141, 148, 149, 150, 151, 153},
        "Review list",
    )
    require(len(report["omitted_copies"]) == 10, "Expected ten removed permit copies")
    fields(
        raw["system global"], {"admin-ssh-v1": "disable", "admintimeout": "10", "udp-idle-timer": "120"}
    )
    fields(raw["system session-ttl"]["port"]["rows"][0], {"protocol": "6", "timeout": "3600"})
    fields(
        raw["log syslogd setting"],
        {"interface": LAN, "server": FILES, "port": "514", "mode": "udp", "status": "disable"},
    )
    fields(raw["log syslogd filter"], {"severity": "warning"})
    fields(raw["log memory filter"], {"severity": "information"})
    local = tables["firewall local-in-policy"]
    require(len(local) == 4, "Local access")
    for i, service in enumerate(("SSH", "HTTPS")):
        fields(
            local[i * 2],
            {
                "intf": LAN,
                "service": service,
                "srcaddr": "ASA_N_ADMIN_PC",
                "action": "accept",
                "status": "disable",
            },
        )
        fields(
            local[i * 2 + 1],
            {"intf": "any", "service": service, "srcaddr": "all", "action": "deny", "status": "disable"},
        )
    for path in out.glob("*"):
        body = path.read_text(encoding="utf-8")
        require("REDACTED" not in body and "LabUserOmitted" not in body, "credential copied")
    interfaces = named("system interface")
    addresses = named("firewall address")
    groups = named("firewall addrgrp")
    services = named("firewall service custom")
    svcgroups = named("firewall service group")
    policies = tables["firewall policy"]
    pools = named("firewall ippool")
    vips = tables["firewall vip"]
    snats = tables["firewall central-snat-map"]
    routes = tables["router static"]
    require(len(interfaces) == 3 and len(addresses) == 8 and len(groups) == 2, "address/interface count")
    require(len(services) == 10 and len(svcgroups) == 3, "service count")
    require(len(vips) == 2 and len(snats) == 4 and len(pools) == 2, "NAT count")
    require(len(routes) == 1 and len(policies) == 22, "policy/route count")
    networks = {}
    for label, address in [(WAN, PUBLIC), (LAN, "192.168.1.1"), (DMZ, "172.16.10.1")]:
        fields(interfaces[label], {"mode": "static", "ip": address + " 255.255.255.0", "status": "up"})
        networks[label] = IPv4Interface(interfaces[label]["ip"].replace(" ", "/")).network
    fields(
        routes[0], {"device": WAN, "gateway": "203.0.113.1", "distance": "1", "dst": "0.0.0.0 0.0.0.0"}
    )
    fields(raw["system global"], {"hostname": "ASA-FW"})
    fields(raw["system dns"], {"domain": "lab.local"})
    (dhcp,) = tables["system dhcp server"]
    fields(
        dhcp,
        {
            "interface": LAN,
            "default-gateway": "192.168.1.1",
            "netmask": "255.255.255.0",
            "lease-time": "86400",
            "dns-service": "specify",
            "dns-server1": DNS1,
            "dns-server2": DNS2,
        },
    )
    (pool,) = dhcp["ip-range"]["rows"]
    fields(pool, {"start-ip": "192.168.1.100", "end-ip": "192.168.1.200"})
    require(
        all(row["status"] == "disable" for row in policies + vips + snats + routes + [dhcp]),
        "Unexpected active entry",
    )
    require(all(row["arp-reply"] == "disable" for row in [*vips, *pools.values()]), "ARP changed")
    for src in (WAN, LAN, DMZ):
        for dst in networks:
            if dst == src:
                continue
            rows = [p for p in policies if p["srcintf"] == src and p["dstintf"] == dst]
            wanted = {
                (WAN, LAN): [90],
                (WAN, DMZ): [88, 89, 90],
                (LAN, WAN): [79, 80, 81, 84, 85],
                (LAN, DMZ): [79, 82, 83, 84, 85],
                (DMZ, WAN): [93, 94, 95, 96, 97, 98],
                (DMZ, LAN): [93, 98],
            }
            require(
                [p["comments"] for p in rows] == [f"ASA line {n}" for n in wanted[src, dst]], "ACE order"
            )
            for row in rows:
                require(row["schedule"] == "always", "schedule")
                if row["action"] == "deny":
                    fields(row, {"logtraffic": "all", "match-vip": "enable"})
    require(
        [n["comments"] for n in snats] == [f"ASA line {n}" for n in (107, 110, 104, 101)], "NAT order"
    )
    for vip in vips:
        fields(vip, {"extintf": WAN, "srcintf-filter": WAN})
    for row in pools.values():
        fields(row, {"type": "one-to-one", "endip": row["startip"]})

    def contains(name, address):
        if name == "all":
            return True
        if name in groups:
            return any(contains(v, address) for v in groups[name]["member"].split())
        return IPv4Address(address) in IPv4Network(addresses[name]["subnet"].replace(" ", "/"))

    def matches(name, spec):
        if name == "ALL":
            return True
        if name in svcgroups:
            return any(matches(v, spec) for v in svcgroups[name]["member"].split())
        row = services[name]
        proto, _, port = spec.partition("/")
        if proto == "icmp":
            return row["protocol"] == "ICMP"
        return row.get(proto + "-portrange") == port

    def model(incoming, source, dest, spec):
        # Model hypothetical active entries only. No live network calls or session simulation.
        for vip in vips:
            if vip["extintf"] == incoming and vip["extip"] == dest:
                dest = vip["mappedip"]
                break
        outgoing = next((k for k, v in networks.items() if IPv4Address(dest) in v), routes[0]["device"])
        for p in policies:
            if (
                p["srcintf"] == incoming
                and p["dstintf"] == outgoing
                and contains(p["srcaddr"], source)
                and contains(p["dstaddr"], dest)
                and matches(p["service"], spec)
            ):
                break
        else:
            raise ValueError("Missing explicit rule")
        final = "-" if p["action"] == "deny" else source
        if p["action"] == "accept":
            for rule in snats:
                if (
                    rule["srcintf"] == incoming
                    and rule["dstintf"] == outgoing
                    and contains(rule["orig-addr"], source)
                    and contains(rule["dst-addr"], dest)
                ):
                    if rule["nat"] == "enable":
                        final = (
                            pools[rule["nat-ippool"]]["startip"]
                            if "nat-ippool" in rule
                            else interfaces[outgoing]["ip"].split()[0]
                        )
                    break
        return (int(p["comments"].split()[-1]), p["action"], dest, final), outgoing, p["name"]

    results = []
    for ingress, src, dest, spec, *expected in CASES:
        actual, egress, rule = model(ingress, src, dest, spec)
        ok = tuple(expected) == actual
        results.append(
            ["PASS" if ok else "FAIL", ingress, src, dest, spec, egress, *expected, *actual, rule]
        )
    with (out / "flows.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "offline_check",
                "in",
                "src",
                "dst",
                "service",
                "out",
                "asa_line",
                "expected",
                "expected_dst",
                "expected_src",
                "cli_line_ref",
                "model",
                "modeled_dst",
                "modeled_src",
                "policy",
            ]
        )
        writer.writerows(results)
    require(all(r[0] == "PASS" for r in results), "Mismatch. See flows.csv")
    print(
        f"PASS: {len(results)} intended flows, {len({c[4] for c in CASES})} ASA rules, 22 draft policies."
    )
    print("PASS: IPs, route, DHCP, VIP and SNAT order, disabled status, review report.")
    print("PARTIAL: 15 review entries including two static NATs. See report.txt.")
    print("Offline logic only. No FortiGate CLI execution, live traffic or changes to a firewall.")


def main():
    require(sys.version_info >= (3, 10), "Python 3.10+ required.")
    cmd = [
        sys.executable,
        str(ROOT / "asa2forti.py"),
        str(ROOT / "lab/asa.cfg"),
        "--map-file",
        str(ROOT / "lab/ports.json"),
        "--non-interactive",
    ]
    i = 1
    while (ROOT / f"run-{i}").exists():
        i += 1
    folder = ROOT / f"run-{i}"
    rc = subprocess.run([*cmd, "-o", str(folder)], check=False).returncode
    require(rc == 2 and (folder / "report.json").exists(), "Expected review-required result (code 2)")
    inspect(folder)
    with TemporaryDirectory(dir=ROOT) as temp:
        for option in ("--active", "--strict"):
            sub = Path(temp) / option[2:]
            rc = subprocess.run(
                [*cmd, option, "-o", str(sub)], stdout=subprocess.DEVNULL, check=False
            ).returncode
            require(
                rc == 2 and (sub / "report.json").exists() and not list(sub.glob("*.cli")),
                f"Unexpected {option} output",
            )
    print("PASS: --active and --strict both withheld all CLI files.")
    print("Test files:", folder)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, IndexError, OSError) as error:
        print("FAILED:", error)
        sys.exit(1)
