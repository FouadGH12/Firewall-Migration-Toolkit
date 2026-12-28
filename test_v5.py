"""Regression and real-world ASA compatibility tests for ASA2Forti 5.0."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import app
from asa2forti import Migration, redact_config
from flows import FlowModel

HERE = Path(__file__).resolve().parent
BASE = """ASA Version 9.18(4)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.20.0.1 255.255.255.0
 no shutdown
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
"""
PORTS = {"outside": "wan1", "inside": "port2"}


def build(extra="", mapping=PORTS, **opts):
    return Migration(BASE + extra, mapping, **opts).convert()


class TestsV5(unittest.TestCase):
    def test_indented_comments_inside_blocks(self):
        cfg = """ASA Version 9.18(4)
interface GigabitEthernet0/0
 ! uplink ISP comment
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ! LAN side comment
 nameif inside
 security-level 100
 ip address 10.20.0.1 255.255.255.0
object network WEB
 ! web server comment
 host 198.51.100.10
object-group network SERVERS
 ! server group comment
 network-object object WEB
access-list IN extended permit tcp any object-group SERVERS eq https
access-group IN in interface inside
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
"""
        m = Migration(cfg, PORTS).convert()
        self.assertFalse(m.blocked, m.issues)
        self.assertIn("outside", m.interfaces)
        self.assertIn("inside", m.interfaces)
        self.assertIn('edit "ASA_N_WEB"', m.render())
        self.assertIn('edit "ASA_G_SERVERS"', m.render())

    def test_overnight_and_case_insensitive_schedules(self):
        extra = """
time-range NIGHT
 periodic Weekdays 22:00 to 06:00
time-range WINDOW
 absolute start 08:00 1 January 2027 end 18:00 31 Dec 2027
access-list IN extended permit ip any any time-range NIGHT
access-list IN extended permit ip any any time-range WINDOW
access-group IN in interface inside
"""
        m = build(extra)
        self.assertFalse(m.fatal)
        cli = m.render()
        self.assertIn("set start 22:00", cli)
        self.assertIn("set end 23:59", cli)
        self.assertIn("set start 00:00", cli)
        self.assertIn("set end 06:00", cli)
        # Friday night spills onto Saturday morning
        self.assertIn("tuesday wednesday thursday friday saturday", cli)
        self.assertIn("set start 08:00 2027/01/01", cli)
        self.assertIn("set end 18:00 2027/12/31", cli)
        # Verify simulator respects split overnight window
        files = m.bundle()
        sim = FlowModel(files)
        self.assertEqual(sim.simulate("port2", "10.20.0.5", "198.51.100.1", day="friday", time="23:00")["action"], "accept")
        self.assertEqual(sim.simulate("port2", "10.20.0.5", "198.51.100.1", day="saturday", time="02:00")["action"], "accept")
        # Saturday 23:00 misses NIGHT and hits the absolute WINDOW schedule -> indeterminate offline
        self.assertEqual(sim.simulate("port2", "10.20.0.5", "198.51.100.1", day="saturday", time="23:00")["action"], "unknown")

    def test_mixed_remark_and_numbered_acl(self):
        extra = """
access-list IN remark Header comment
access-list IN line 20 extended permit ip any any
access-list IN remark Mid comment
access-list IN line 10 extended deny tcp any any eq 23
access-group IN in interface inside
"""
        m = build(extra)
        self.assertFalse(m.invalid_acls)
        self.assertEqual([p["action"] for p in m.trace], ["deny", "accept"])

    def test_expanded_ports_and_case_insensitivity(self):
        extra = """
access-list IN extended permit TCP any any eq SQLNET
access-list IN extended permit tcp any any eq h323
access-list IN extended permit tcp any any eq rtsp
access-list IN extended permit tcp any any eq citrix-ica
access-list IN extended permit tcp any any eq mysql
access-list IN extended permit tcp any any eq postgresql
access-list IN extended permit tcp any any eq vnc
access-list IN extended permit udp any any eq nfs
access-list IN extended permit sctp any any eq 3868
access-group IN in interface inside
"""
        m = build(extra)
        self.assertFalse(m.blocked, m.issues)
        cli = m.render()
        for p in ("1521", "1720", "554", "1494", "3306", "5432", "5900", "2049", "3868"):
            self.assertIn(p, cli)

    def test_network_object_range_in_group(self):
        extra = """
object-group network RANGE_GRP
 network-object range 10.20.0.50 10.20.0.60
access-list IN extended permit ip object-group RANGE_GRP any
access-group IN in interface inside
"""
        m = build(extra)
        self.assertFalse(m.blocked, m.issues)
        self.assertIn("set start-ip 10.20.0.50", m.render())
        self.assertIn("set end-ip 10.20.0.60", m.render())

    def test_standard_acl_classified_without_blocking(self):
        extra = """
access-list SNMP_RO standard permit 10.20.0.0 255.255.255.0
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra)
        self.assertFalse(m.blocked, m.issues)
        files = m.bundle()
        self.assertIn(",SNMP_RO,standard,", files["acl-audit.csv"])

    def test_mixed_numbered_and_unnumbered_manual_nat(self):
        extra = """
object network LAN
 subnet 10.20.0.0 255.255.255.0
object network REMOTE
 subnet 198.51.100.0 255.255.255.0
nat (inside,outside) 1 source static LAN LAN destination static REMOTE REMOTE
nat (inside,outside) source dynamic any interface no-proxy-arp route-lookup
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy")
        self.assertFalse(m.stop_reasons, m.stop_reasons)
        snats = m.entries["firewall central-snat-map"]
        # Numbered rule 1 (bidirectional exemption = 2 entries) comes before unnumbered PAT
        self.assertEqual(len(snats), 3)
        self.assertIn("nat disable", snats[0][1])
        self.assertIn("nat enable", snats[2][1])

    def test_duplicate_manual_nat_position_still_blocked(self):
        extra = """
nat (inside,outside) 1 source dynamic any interface
nat (inside,outside) 1 source dynamic any interface
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy")
        self.assertTrue(any("dupliquées" in r["reason"] for r in m.stop_reasons))

    def test_subnet_nat_pool_extracts_usable_range(self):
        extra = """
object network PUB_SUB
 subnet 203.0.113.128 255.255.255.248
object network LAN
 subnet 10.20.0.0 255.255.255.0
 nat (inside,outside) dynamic PUB_SUB
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra)
        self.assertFalse(m.fatal)
        cli = m.render()
        self.assertIn("set startip 203.0.113.129", cli)
        self.assertIn("set endip 203.0.113.134", cli)

    def test_standalone_dns_and_more_than_two_servers(self):
        extra = """
name-server 1.1.1.1
name-server 8.8.8.8
name-server 9.9.9.9
clock timezone UTC 0
enable password SuperSecretEnablePass encrypted
sysopt connection tcpmss 1380
snmp-server community PublicSecretCommunity
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra)
        files = m.bundle()
        self.assertIn("set primary 1.1.1.1", files["system.cli"])
        self.assertIn("set secondary 8.8.8.8", files["system.cli"])
        self.assertNotIn("SuperSecretEnablePass", str(files))
        self.assertNotIn("PublicSecretCommunity", str(files))
        self.assertIn("tcpmss 1380", files["report.txt"])

    def test_ikev1_multi_peer_vpn_review_without_secrets(self):
        extra = """
object network REMOTE1
 subnet 10.50.0.0 255.255.0.0
object network REMOTE2
 subnet 10.60.0.0 255.255.0.0
object network LAN
 subnet 10.20.0.0 255.255.255.0
access-list VPN1 extended permit ip object LAN object REMOTE1
access-list VPN2 extended permit ip object LAN object REMOTE2
crypto ikev1 policy 10
 encryption aes-256
 hash sha
 group 14
 lifetime 86400
crypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha-hmac
crypto map CMAP 10 match address VPN1
crypto map CMAP 10 set peer 198.51.100.10
crypto map CMAP 10 set ikev1 transform-set TS1
crypto map CMAP 10 set pfs group14
crypto map CMAP 10 set security-association lifetime seconds 3600
crypto map CMAP 20 match address VPN2
crypto map CMAP 20 set peer 198.51.100.20
crypto map CMAP 20 set ikev1 transform-set TS1
crypto map CMAP interface outside
tunnel-group 198.51.100.10 type ipsec-l2l
tunnel-group 198.51.100.10 ipsec-attributes
 ikev1 pre-shared-key SecretKeyOne999
tunnel-group 198.51.100.20 type ipsec-l2l
tunnel-group 198.51.100.20 ipsec-attributes
 ikev1 pre-shared-key SecretKeyTwo888
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra)
        files = m.bundle()
        review = files["vpn-review.txt"]
        self.assertIn("IKEv1", review)
        self.assertIn("TS1", review)
        self.assertIn("198.51.100.10", review)
        self.assertIn("198.51.100.20", review)
        self.assertIn("set ike-version 1", review)
        self.assertIn("set pfs enable", review)
        self.assertNotIn("SecretKeyOne999", str(files))
        self.assertNotIn("SecretKeyTwo888", str(files))

    def test_redact_config(self):
        raw = """enable password MyEnableSecret
enable secret MyHashedSecret
username admin password MyAdminPass privilege 15
snmp-server community MySnmpComm
 key MyKeyVal
 ikev2 remote-authentication pre-shared-key MyRemotePSK
 ikev2 local-authentication pre-shared-key MyLocalPSK
"""
        out = redact_config(raw)
        for secret in (
            "MyEnableSecret",
            "MyHashedSecret",
            "MyAdminPass",
            "MySnmpComm",
            "MyKeyVal",
            "MyRemotePSK",
            "MyLocalPSK",
        ):
            self.assertNotIn(secret, out)
        self.assertIn("REDACTED", out)

    def test_suggest_mapping_and_cli_auto_map(self):
        hq = (HERE / "hq/asa.cfg").read_text(encoding="utf-8")
        m = Migration(hq)
        suggested = m.suggest_mapping()
        self.assertEqual(len({v.lower() for v in suggested.values()}), len(suggested))
        self.assertEqual(suggested["outside"], "wan1")
        self.assertEqual(suggested["management"], "mgmt")
        self.assertEqual(suggested["inside"], "vlan10")
        self.assertEqual(suggested["servers"], "vlan20")
        self.assertEqual(suggested["guest"], "vlan30")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            rc = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "asa2forti.py"),
                    str(HERE / "hq/asa.cfg"),
                    "--auto-map",
                    "--non-interactive",
                    "-o",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn(rc.returncode, (0, 2))
            self.assertTrue((out_dir / "fortigate.cli").exists())
            self.assertTrue((out_dir / "CHECKLIST.md").exists())
            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["version"], "5.0.0")
            self.assertIn("coverage", report)
            self.assertGreater(report["coverage"]["handled_pct"], 80)

    def test_cli_redact_and_app_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "in.cfg"
            dst = Path(tmp) / "out.cfg"
            src.write_text("enable password Hidden123\nusername bob password Secret456\n", encoding="utf-8")
            rc = subprocess.run(
                [sys.executable, str(HERE / "asa2forti.py"), str(src), "--redact", "-o", str(dst)],
                check=False,
            )
            self.assertEqual(rc.returncode, 0)
            sanitized = dst.read_text(encoding="utf-8")
            self.assertNotIn("Hidden123", sanitized)
            self.assertNotIn("Secret456", sanitized)
        # app.py inventory returns suggested map; redact returns sanitized text
        hq = (HERE / "hq/asa.cfg").read_text(encoding="utf-8")
        inv = app.process({"source": hq, "inventory": True})
        self.assertIn("suggested", inv)
        self.assertEqual(inv["suggested"]["outside"], "wan1")
        red = app.process({"source": "enable password ABC\n", "redact": True})
        self.assertNotIn("ABC", red["source"])

    def test_no_sysopt_noproxyarp_re_enables_arp(self):
        extra = """
object network SRV
 host 10.20.0.10
 nat (inside,outside) static 203.0.113.50
sysopt noproxyarp outside
no sysopt noproxyarp outside
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy")
        f = m.bundle()
        self.assertEqual([r["export"] for r in json.loads(f["report.json"])["proxy_arp"]], ["enable", "enable"])

    def test_static_pat_with_explicit_interface_ip(self):
        extra = """
object network SRV
 host 10.20.0.10
 nat (inside,outside) static 203.0.113.2 service tcp 443 8443
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy")
        f = m.bundle()
        self.assertIn("fortigate.cli", f)
        self.assertNotIn("config firewall ippool", f["fortigate.cli"])
        self.assertEqual([r["reason"] for r in json.loads(f["report.json"])["proxy_arp"]], ["interface address"])

    def test_dhcp_disabled_scope_preserved_and_long_domain(self):
        extra = """
dhcpd address 10.20.0.100-10.20.0.150 inside
dhcpd domain branch-office.enterprise-network.example.org interface inside
dhcpd auto_config outside
no dhcpd enable inside
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy")
        f = m.bundle()
        self.assertIn('set domain "branch-office.enterprise-network.example.org"', f["system.cli"])
        self.assertIn("config system dhcp server", f["system.cli"])
        self.assertIn("set status disable", f["system.cli"])

    def test_ssh_hardening_does_not_wipe_local_in_and_telnet_warns(self):
        extra = """
ssh 10.20.0.10 255.255.255.255 inside
ssh key-exchange group dh-group14-sha256
ssh scopy enable
http server enable
http redirect inside 80
http 10.20.0.10 255.255.255.255 inside
telnet 10.20.0.10 255.255.255.255 inside
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy", management_access=True)
        f = m.bundle()
        self.assertIn('set srcaddr "ASA_IP_10.20.0.10_32"', f["management.cli"])
        self.assertIn("set allowaccess https ssh", f["management-access.cli"])
        self.assertTrue(any("Telnet" in i["reason"] for i in m.issues))

    def test_syslog_tcp_facility_inspections_and_timeouts(self):
        extra = """
logging enable
logging facility 23
logging buffered informational
logging trap warnings
logging host inside 10.20.0.50 tcp/1514
logging buffer-size 16384
timeout conn 0:00:00
timeout embryonic 0:00:30
class-map inspection_default
 match default-inspection-traffic
policy-map global_policy
 class inspection_default
  inspect h323
  inspect rtsp
  inspect sqlnet
service-policy global_policy global
access-list IN extended permit ip any any
access-group IN in interface inside
"""
        m = build(extra, mode="deploy")
        f = m.bundle()
        log_cli = f["logging.cli"]
        self.assertIn("set mode reliable", log_cli)
        self.assertIn("set port 1514", log_cli)
        self.assertIn("set facility local7", log_cli)
        self.assertIn("set status enable", log_cli)
        self.assertTrue(any("300..604800" in i["reason"] for i in m.issues))
        self.assertTrue(any("embryonic" in i["reason"] for i in m.issues))
        self.assertTrue(any("H.323" in i["reason"] for i in m.issues))
        self.assertTrue(any("RTSP" in i["reason"] for i in m.issues))
        self.assertTrue(any("SQL*Net" in i["reason"] for i in m.issues))

    def test_central_nat_absent_without_nat_and_ordered_with_nat(self):
        no_nat = build("access-list IN extended permit ip any any\naccess-group IN in interface inside\n")
        f1 = no_nat.bundle()
        self.assertNotIn("central-nat.cli", f1)
        self.assertFalse(json.loads(f1["report.json"])["central_nat_required"])
        with_nat = build(
            "nat (inside,outside) source dynamic any interface\naccess-list IN extended permit ip any any\naccess-group IN in interface inside\n",
            mode="deploy",
        )
        f2 = with_nat.bundle()
        order = json.loads(f2["report.json"])["order"]
        self.assertLess(order.index("central-nat.cli"), order.index("fortigate.cli"))
        self.assertTrue(json.loads(f2["report.json"])["central_nat_required"])
        # Verify optional interfaces=False omits interfaces.cli cleanly
        no_if = build(
            "nat (inside,outside) source dynamic any interface\naccess-list IN extended permit ip any any\naccess-group IN in interface inside\n",
            mode="deploy",
            interfaces=False,
        )
        self.assertNotIn("interfaces.cli", no_if.bundle())


if __name__ == "__main__":
    unittest.main()
