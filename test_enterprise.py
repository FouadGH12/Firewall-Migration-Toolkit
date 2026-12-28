"""Regression checks on a redacted ASA 9.18 headquarters configuration."""

import csv
import io
import json
import unittest
from collections import Counter
from pathlib import Path

from asa2forti import Migration, Unsupported
from check_hq import APP, BRANCH, INTERNET, SITE, SRV, WAN, U, evaluate, scenarios
from flows import FlowModel

root = Path(__file__).resolve().parent
config = (root / "hq/asa.cfg").read_text(encoding="utf-8")
ports = json.loads((root / "hq/ports.json").read_text(encoding="utf-8"))


def convert(source=config, mapping=ports, strict=False, **opts):
    return Migration(source, mapping.copy(), **opts).convert().bundle(strict=strict)


class Enterprise(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = convert()
        cls.model = FlowModel(cls.files)
        cls.tables = cls.model.tab
        cls.report = cls.model.report

    def test_first_packet_matrix(self):
        rows = list(csv.DictReader(io.StringIO(evaluate(self.files))))
        self.assertEqual(len(rows), len(scenarios()))
        self.assertEqual(
            Counter(r["modeled"] for r in rows), {"accept": 127, "deny": 32, "local": 1, "unknown": 2}
        )
        self.assertEqual({r["result"] for r in rows}, {"PASS"})

    def test_staging(self):
        self.assertEqual(self.report["release_gate"], "REVIEW")
        self.assertEqual(self.report["mode"], "DRAFT")
        for section in (
            "firewall policy",
            "firewall central-snat-map",
            "firewall vip",
            "firewall local-in-policy",
            "system dhcp server",
            "router static",
        ):
            with self.subTest(section=section):
                self.assertEqual({entry["status"] for entry in self.tables[section]}, {"disable"})
        for scenario in (convert(strict=True), convert(active=True)):
            self.assertFalse(any(key.endswith(".cli") for key in scenario))
            self.assertEqual(json.loads(scenario["report.json"])["mode"], "REPORT_ONLY")

    def test_unmapped_port_or_reused_port(self):
        incomplete = ports.copy()
        del incomplete["servers"]
        self.assertFalse(any(k.endswith(".cli") for k in convert(mapping=incomplete)))
        with self.assertRaises(Unsupported):
            convert(mapping={**ports, "guest": "VLAN20"})

    def test_trunk(self):
        self.assertEqual(
            {
                (r["key"], r["interface"], r["vlanid"])
                for r in self.tables["system interface"]
                if r.get("type") == "vlan"
            },
            {("vlan" + x, "port2", x) for x in ("10", "20", "30")},
        )
        broken = convert(config.replace(" vlan 30", " vlan 20"))
        self.assertEqual(json.loads(broken["report.json"])["release_gate"], "BLOCKED")
        self.assertNotIn("fortigate.cli", broken)

    def test_management_not_transit(self):
        for section in ("firewall policy", "firewall central-snat-map"):
            for row in self.tables[section]:
                self.assertNotIn("mgmt", (row["srcintf"], row["dstintf"]))
        self.assertNotIn("allowaccess", self.files["interfaces.cli"])
        self.assertEqual(
            [(r["intf"], r["service"], r["action"]) for r in self.tables["firewall local-in-policy"]],
            [
                ("mgmt", "SSH", "accept"),
                ("vlan10", "SSH", "accept"),
                ("any", "SSH", "deny"),
                ("mgmt", "HTTPS", "accept"),
                ("any", "HTTPS", "deny"),
            ],
        )
        self.assertEqual(self.model.raw["log syslogd setting"]["interface"], "mgmt")
        self.assertEqual(self.model.raw["system ntp"]["ntpserver"]["rows"][0]["interface"], "mgmt")

    def test_dhcp_dns_timers(self):
        scopes = {
            d["interface"]: (
                d["dns-server1"],
                d["dns-server2"],
                d["lease-time"],
                d["ip-range"]["rows"][0]["end-ip"],
            )
            for d in self.tables["system dhcp server"]
        }
        self.assertEqual(
            scopes,
            {
                "vlan10": ("10.10.20.10", "10.10.20.11", "3600", "10.10.10.200"),
                "vlan30": ("1.1.1.1", "8.8.8.8", "3600", "10.10.30.250"),
            },
        )
        self.assertEqual(self.model.raw["system dns"]["interface"], "wan1")
        self.assertEqual(self.model.raw["system global"]["tcp-halfclose-timer"], "600")
        self.assertEqual(self.model.raw["system global"]["udp-idle-timer"], "120")
        self.assertEqual(self.model.raw["system session-ttl"]["port"]["rows"][0]["timeout"], "3600")

    def test_reduced_rules_and_source_inactive(self):
        self.assertEqual(self.report["same_interface_lines"], [256, 257])
        self.assertEqual(
            Counter(r["action"] for r in self.tables["firewall policy"]), {"deny": 38, "accept": 36}
        )
        self.assertEqual(
            [r["comments"] for r in self.tables["firewall policy"] if "inactive" in r["comments"]],
            ["ASA line 251 inactive"],
        )
        self.assertEqual(self.model.simulate("vlan20", SRV, INTERNET, port=22)["line"], 269)

    def test_app_source_port_translation(self):
        flow = self.model.simulate("port3", APP, INTERNET, sport=443)
        self.assertEqual((flow["line"], flow["nat"], flow["translated"]), (284, 307, WAN + ":8443"))
        flow = self.model.simulate("port3", APP, INTERNET, sport=444)
        self.assertEqual((flow["line"], flow["nat"], flow["translated"]), (284, 316, WAN))

    def test_vpn_selectors(self):
        rows = list(csv.DictReader(io.StringIO(self.files["selectors.csv"])))
        self.assertEqual(
            [(r["Local"], r["Remote"], r["NAT exemption"]) for r in rows],
            [("10.10.10.0/24", "10.80.0.0/16", "295"), ("10.10.20.0/24", "10.80.0.0/16", "296")],
        )
        self.assertNotIn(SITE, self.files["fortigate.cli"])
        self.assertEqual(self.files["vpn-after-tunnel.cli"].count("set nat disable"), 4)
        self.assertEqual(self.files["vpn-review.txt"].count("set phase1name"), 2)

    def test_vpn_guard_if_blackhole_withdrawn(self):
        m = FlowModel(self.files)
        m.routes = [r for r in m.routes if r[2] != "blackhole"]
        for ingress, host in (("vlan10", U), ("vlan20", SRV)):
            f = m.simulate(ingress, host, BRANCH, tunnel=False)
            self.assertEqual(
                (f["output"], f["action"], f["line"], f["nat"]), ("wan1", "deny", 293, None)
            )

    def test_no_implicit_inbound_vpn(self):
        m = FlowModel(convert(config.replace("sysopt connection permit-vpn", "")))
        self.assertEqual(m.simulate(SITE, BRANCH, U)["action"], "deny")
        self.assertEqual(m.simulate("vlan10", U, BRANCH)["output"], SITE)

    def test_ambiguous_profile_or_conflicting_route(self):
        for src in (
            config.replace("set peer 198.51.100.10", "set peer 198.51.100.22"),
            config.replace(
                "crypto ikev2 enable outside",
                "crypto ikev2 enable outside\ncrypto map OTHER interface outside",
            ),
            config.replace(
                "crypto ikev2 policy 10",
                "route outside 10.80.0.0 255.255.0.0 203.0.113.1 1\ncrypto ikev2 policy 10",
            ),
            config.replace("GRP_INTERNAL_NETS object NET_BRANCH", "MISSING_GROUP object NET_BRANCH"),
        ):
            out = convert(src)
            self.assertFalse(any(k.endswith(".cli") for k in out))
            self.assertEqual(json.loads(out["report.json"])["release_gate"], "BLOCKED")

    def test_require_explicit_exemption_and_no_prior_denial(self):
        for src in (
            "\n".join(
                l for l in config.splitlines() if not l.startswith("nat (inside,outside) source static")
            ),
            config.replace(
                "access-list INSIDE_IN remark Allow VPN",
                "access-list INSIDE_IN extended deny ip any any\naccess-list INSIDE_IN remark Allow VPN",
            ),
        ):
            out = convert(src)
            self.assertNotIn("fortigate.cli", out)
            self.assertNotIn("vpn-after-tunnel.cli", out)

    def test_credentials_do_not_change_output(self):
        changed = config.replace("REDACTED", "TestReplacement_101")
        self.assertNotEqual(changed, config)
        self.assertTrue(convert(changed) == self.files, "A credential influenced the generated files")

    def test_model_reacts_to_changed_cli(self):
        files = self.files.copy()
        files["fortigate.cli"] = files["fortigate.cli"].replace(
            "set mappedport 443", "set mappedport 447"
        )
        with self.assertRaises(ValueError):
            evaluate(files)

    def test_optimization_preserves_matrix(self):
        self.assertEqual(evaluate(convert(optimize=False)), evaluate(self.files))

    def test_custom_mapping(self):
        mapping = {
            "GigabitEthernet0/1": "trunk-port",
            "inside": "lan_corp",
            "guest": "wifi",
            "servers": "IT-server",
            "dmz": "DMZ-50",
            "management": "port7",
            "outside": "port8",
        }
        model = FlowModel(convert(mapping=mapping))
        names = {value: mapping[k] for k, value in ports.items()}
        for q, expected in scenarios():
            result = model.simulate(**{**q, "ingress": names.get(q["ingress"], q["ingress"])})
            self.assertEqual({key: result[key] for key in expected}, expected)
        self.assertEqual(model.report["vpn"]["wan"], "port8")
        self.assertEqual(model.mgmt, {"port7"})

    def test_explicit_no_sysopt(self):
        flag = "sysopt connection permit-vpn"
        model = FlowModel(convert(config.replace(flag, "no " + flag)))
        self.assertEqual(model.simulate(SITE, BRANCH, SRV)["action"], "deny")
        conflict = convert(config.replace(flag, flag + "\nno " + flag))
        self.assertNotIn("fortigate.cli", conflict)

    def test_policy_index_points_to_real_file(self):
        index = list(csv.DictReader(io.StringIO(self.files["policies.csv"])))
        self.assertEqual(len(index), len(self.tables["firewall policy"]))
        for item in index:
            self.assertIn('set name "' + item["Policy"] + '"', self.files[item["File"]])
            self.assertIn(item["Role"], {"vpn-guard", "vpn-forward", "vpn-return", "transit"})
