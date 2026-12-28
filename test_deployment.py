"""Cross-topology and negative tests for V4."""

import csv
import io
import json
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from asa2forti import Migration, Unsupported
from check_hq import evaluate
from flows import FlowModel
from preflight import verify

ROOT = Path(__file__).parent
HQ = (ROOT / "hq/asa.cfg").read_text(encoding="utf-8")
MAP = json.loads((ROOT / "hq/ports.json").read_text())
PORTS = {"users": "edge-A", "carrier": "sfp2"}
SIMPLE = """ASA Version 9.16(2)
interface GigabitEthernet2/0
 nameif users
 security-level 100
 ip address 10.33.4.254 255.255.255.0
interface GigabitEthernet2/1
 nameif carrier
 security-level 0
 ip address 192.0.2.10 255.255.255.248
object network PC
 host 10.33.4.8
 nat (users,carrier) static 192.0.2.11
object network USERS
 subnet 10.33.4.0 255.255.255.0
 nat (users,carrier) dynamic interface
access-list TRUST extended deny tcp any any eq 25
access-list TRUST extended permit ip any any
access-list WAN extended permit tcp any object PC eq https
access-list WAN extended permit ip any any inactive
access-list WAN extended deny ip any any
access-group TRUST in interface users
access-group WAN in interface carrier
route carrier 0.0.0.0 0.0.0.0 192.0.2.9 3
"""


def make(source=SIMPLE, mapping=PORTS, **opts):
    return Migration(source, mapping, **{"mode": "deploy", **opts}).convert()


def report(files):
    return json.loads(files["report.json"])


class Deployment(unittest.TestCase):
    def test_generic_arp_matrix(self):
        for public, tail, suffix, state in (
            ("192.0.2.11", "", "", "enable"),
            ("192.0.2.11", " no-proxy-arp", "", "disable"),
            ("192.0.2.11", "", "sysopt noproxyarp carrier\n", "disable"),
            ("203.0.113.18", "", "", "disable"),
        ):
            with self.subTest(public=public, tail=tail, suffix=suffix):
                f = make(SIMPLE.replace("192.0.2.11", public + tail) + suffix).bundle()
                self.assertEqual(report(f)["mode"], "DEPLOY")
                self.assertIn("set central-nat enable", f["central-nat.cli"])
                self.assertEqual([r["export"] for r in report(f)["proxy_arp"]], [state, state])
                m = FlowModel(f)
                self.assertEqual(m.simulate("sfp2", "203.0.113.55", public)["destination"], "10.33.4.8")
                self.assertEqual(m.simulate("edge-A", "10.33.4.8", "203.0.113.8")["translated"], public)

    def test_nat_source_inactive(self):
        source = SIMPLE.replace("static 192.0.2.11", "static 192.0.2.11 inactive")
        for mode in ("stage", "deploy"):
            files = make(source, mode=mode).bundle()
            m = FlowModel(files)
            self.assertEqual(m.tab["firewall vip"][0]["status"], "disable")
            self.assertEqual(m.tab["firewall central-snat-map"][0]["status"], "disable")
            self.assertEqual(
                m.simulate("edge-A", "10.33.4.8", "198.51.100.9")["translated"], "192.0.2.10"
            )
            self.assertEqual(m.simulate("sfp2", "198.51.100.9", "192.0.2.11")["vip"], "")
            self.assertEqual({r["export"] for r in m.report["proxy_arp"]}, {"disable"})

    def test_no_nat_no_mode_switch(self):
        f = make("\n".join(l for l in SIMPLE.splitlines() if not l.startswith(" nat "))).bundle()
        self.assertNotIn("central-nat.cli", f)
        self.assertIn("fortigate.cli", f)
        self.assertFalse(report(f)["central_nat_required"])

    def test_interleaved_acl_order(self):
        f = make().bundle()
        m = FlowModel(f)
        self.assertEqual(m.simulate("edge-A", "10.33.4.8", "198.51.100.5", port=25)["action"], "deny")
        self.assertEqual(m.simulate("edge-A", "10.33.4.8", "198.51.100.5", port=26)["action"], "accept")
        self.assertEqual(m.simulate("sfp2", "198.51.100.9", "192.0.2.11", port=25)["action"], "deny")

    def test_acl_audit_even_when_blocked(self):
        src = (
            SIMPLE.replace("any eq 25", "any eq 25 established")
            + "access-list ORPHAN extended deny ip any any\n"
        )
        files = make(src).bundle()
        self.assertEqual(report(files)["mode"], "REPORT_ONLY")
        self.assertFalse(any(name.endswith(".cli") for name in files))
        lines = list(csv.DictReader(io.StringIO(files["acl-audit.csv"])))
        self.assertEqual(len(lines), src.count("access-list "))
        self.assertEqual({r["outcome"] for r in lines if r["acl"] in ("ORPHAN", "TRUST")}, {"skipped"})
        self.assertTrue(all(r["reason"] for r in lines))

    def test_deployment_rejects_unsafe_paths(self):
        for src in (
            SIMPLE.replace("192.0.2.9 3", "192.0.2.90 3"),
            SIMPLE.replace("192.0.2.11", "192.0.2.9"),
            SIMPLE.replace("192.0.2.11", "192.0.2.15"),
            SIMPLE + "router ospf 10\n",
            SIMPLE.replace("dynamic interface", "dynamic unsupported-field unsupported-option"),
            SIMPLE.replace("in interface carrier", "out interface carrier"),
        ):
            f = make(src).bundle()
            self.assertNotIn("fortigate.cli", f)
            self.assertTrue(report(f)["deployment_blocks"] or report(f)["release_gate"] == "BLOCKED")

    def test_rejected_tampered_export(self):
        m = make()
        text = m.render()
        with patch.object(
            m,
            "render",
            side_effect=lambda interfaces=False, tunnel=False: (
                text.replace("set action deny", "set action accept") if not interfaces else ""
            ),
        ):
            files = m.bundle()
        self.assertEqual(report(files)["release_gate"], "BLOCKED")
        self.assertNotIn("fortigate.cli", files)

    def test_candidate_mutations(self):
        m = make(HQ, MAP)
        for key, old, new in (
            ("central-nat.cli", "enable", "disable"),
            ("fortigate.cli", "set mappedport 443", "set mappedport 444"),
            ("fortigate.cli", "set blackhole enable", "set blackhole disable"),
            ("fortigate.cli", "set gateway", "set gateways"),
            ("interfaces.cli", "set vlanid 10", "set vlanid 4096"),
            ("vpn.cli.template", "set dhgrp 14", "set dhgrp 20"),
            ("vpn.cli.template", "10.80.0.0", "10.82.0.0"),
            ("vpn-after-tunnel.cli", "set nat disable", "set nat enable"),
            ("vpn-after-tunnel.cli", "set status enable", "set status disable"),
        ):
            with self.subTest(file=key, field=old):
                f = m.candidate()
                self.assertIn(old, f[key])
                f[key] = f[key].replace(old, new, 1)
                self.assertEqual(verify(m, f)[-1]["status"], "FAIL")

    def test_management_opt_in(self):
        f = make(HQ, MAP, management_access=True, dedicated_management=True).bundle()
        self.assertIn("set dedicated-to management", f["interfaces.cli"])
        order = report(f)["order"]
        self.assertLess(order.index("management.cli"), order.index("management-access.cli"))
        self.assertIn("set allowaccess https ssh", f["management-access.cli"])
        self.assertNotIn("wan1", f["management-access.cli"])
        self.assertNotIn("set status disable", f["management.cli"])
        self.assertNotIn("set status disable", f["system.cli"])
        self.assertNotIn("set status disable", f["logging.cli"])
        with self.assertRaises(Unsupported):
            make(interfaces=False, management_access=True)

    def test_no_management_without_opt_in(self):
        f = make(HQ, MAP).bundle()
        self.assertNotIn("management-access.cli", f)
        self.assertNotIn("set status enable", f["management.cli"])
        self.assertNotIn("set dedicated-to management", f["interfaces.cli"])
        self.assertNotIn("set allowaccess", f["interfaces.cli"])

    def test_trunk_and_optional_interfaces(self):
        f = make(HQ, MAP).bundle()
        self.assertIn('edit "port2"', f["interfaces.cli"])
        self.assertNotIn("port2", FlowModel(f).ips)
        no = make(HQ, MAP, interfaces=False).bundle()
        self.assertNotIn("interfaces.cli", no)
        self.assertEqual(evaluate(f), evaluate(no))

    def test_vpn_with_external_key(self):
        key = "TestOnly_Unique_177204"
        f = make(HQ, MAP, psk=key).bundle()
        self.assertEqual([k for k, v in f.items() if key in v], ["vpn.cli"])
        self.assertNotIn("vpn.cli.template", f)
        self.assertIn("set status up", f["vpn.cli"])
        m = FlowModel(f)
        self.assertEqual(len(m.tab["vpn ipsec phase2-interface"]), 2)
        self.assertTrue(all(x["status"] == "enable" for x in m.tab["router static"]))
        self.assertEqual(
            Counter(x["status"] for x in m.tab["firewall policy"]), {"enable": 73, "disable": 1}
        )
        self.assertEqual(
            len(
                [
                    x
                    for x in m.tab["firewall central-snat-map"]
                    if x["nat"] == "disable" and x["status"] == "enable"
                ]
            ),
            4,
        )
        self.assertEqual(
            len([r for r in m.report["planned_policies"] if r["role"] == "vpn-guard" and r["enabled"]]),
            2,
        )
        self.assertEqual(evaluate(f), evaluate(make(HQ, MAP, mode="stage").bundle()))

    def test_no_secret_import(self):
        f = make(HQ.replace("REDACTED", "only_in_source_055"), MAP).bundle()
        self.assertTrue(report(f)["requires_local_psk"])
        self.assertEqual(report(f)["release_gate"], "NEEDS_PSK")
        self.assertNotIn("vpn.cli", f)
        self.assertNotIn("only_in_source_055", str(f))
        self.assertIn("{{LOCAL_PSK}}", f["vpn.cli.template"])
        for val in ("", "REDACTED", "abc\nend", 'contains"quote'):
            with self.assertRaises(Unsupported):
                make(HQ, MAP, psk=val)

    def test_alternate_peer_and_proposal(self):
        alt = (
            HQ.replace("198.51.100.10", "192.0.2.98")
            .replace("10.80.0.0", "10.91.0.0")
            .replace("aes-256", "aes-128")
            .replace("10.10.10.", "10.52.10.")
        )
        src = "\n".join(l for l in alt.splitlines() if "set pfs" not in l)
        f = make(
            src, {**MAP, "outside": "pp1", "inside": "staff", "servers": "dc2"}, psk="SecretTestData_222"
        ).bundle()
        self.assertIn('set interface "pp1"', f["vpn.cli"])
        self.assertIn("set remote-gw 192.0.2.98", f["vpn.cli"])
        self.assertIn("set pfs disable", f["vpn.cli"])
        self.assertIn("set proposal aes128-sha256", f["vpn.cli"])
        self.assertIn("set src-subnet 10.52.10.0", f["vpn.cli"])
        m = FlowModel(f)
        self.assertEqual(m.simulate("staff", "10.52.10.55", "10.91.1.8")["output"], m.vpn)
        self.assertEqual(
            m.simulate("staff", "10.52.10.55", "10.91.1.8", tunnel=False)["output"], "blackhole"
        )
        m.routes = [r for r in m.routes if r[2] != "blackhole"]
        self.assertEqual(m.simulate("staff", "10.52.10.55", "10.91.1.8", tunnel=False)["action"], "deny")

    def test_service_report(self):
        f = make(
            SIMPLE
            + "ntp server 192.0.2.1 prefer\ndhcpd option 99 text test\ninspect sip\ntimeout xlate 0:13:43\n"
        ).bundle()
        table = report(f)["services_audit"]
        self.assertEqual(
            {r["service"] for r in table if r["status"] == "review"},
            {"DHCP", "NTP", "Timeouts", "Inspection"},
        )
        self.assertEqual(len({r["service"] for r in table}), 7)


if __name__ == "__main__":
    unittest.main()
