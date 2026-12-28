"""Offline behavioral tests. Run python3 -m unittest -v in this folder."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from asa2forti import Migration, Unsupported, fill_ports, main

HERE = Path(__file__).resolve().parent
EXAMPLE = (HERE / "examples/asa.cfg").read_text(encoding="utf-8")
BASE = EXAMPLE.split("object network LAN")[0]
PORTS = {"inside": "port2", "outside": "wan1"}


def convert(body="", **options):
    return Migration(BASE + body, PORTS, **options).convert()


def acl(*rows, definitions="", **options):
    return convert(
        definitions
        + "".join(f"access-list EDGE extended {row}\n" for row in rows)
        + "access-group EDGE in interface inside\n",
        **options,
    )


class MigrationTests(unittest.TestCase):
    def test_example(self):
        m = Migration(EXAMPLE, PORTS).convert()
        self.assertFalse(m.blocked, m.issues)
        files = m.bundle()
        self.assertEqual(len(m.trace), 5)
        self.assertEqual(
            [p["action"] for p in m.trace if p["in"] == "port2"], ["deny", "accept", "accept", "accept"]
        )
        self.assertNotIn("set status enable", files["fortigate.cli"])
        self.assertIn('set orig-addr "ASA_N_LAN"', files["fortigate.cli"])
        self.assertIn('set device "wan1"', files["fortigate.cli"])
        self.assertIn("set gateway 203.0.113.1", files["fortigate.cli"])
        self.assertNotIn("config system interface", files["fortigate.cli"])
        self.assertIn("set ip 10.42.0.1 255.255.255.0", files["interfaces.cli"])
        report = json.loads(files["report.json"])
        expected = [i for i, x in enumerate(EXAMPLE.splitlines(), 1) if x and x[0] not in ":!"]
        self.assertEqual([x["line"] for x in report["lines"]], expected)
        self.assertNotIn("unhandled", report["line_counts"])

    def test_active_preserves_inactive(self):
        m = Migration(EXAMPLE, PORTS, active=True).convert()
        self.assertEqual(sum(p["enabled"] for p in m.trace), 4)
        self.assertEqual(m.bundle()["fortigate.cli"].count("set status disable"), 1)

    def test_bad_deny_blocks_export(self):
        for active in (False, True):
            m = acl("deny tcp any any eq 443 established", "permit ip any any", active=active)
            self.assertTrue(m.blocked)
            self.assertNotIn("fortigate.cli", m.bundle(strict=True))
            self.assertEqual("fortigate.cli" in m.bundle(), not active)
            self.assertFalse(any("interfaces.cli" in k for k in m.bundle(strict=True)))

    def test_unsupported_rules_not_broadened(self):
        for bad in (
            "tcp any any eq notaport",
            "udp any any eq 65536",
            "ip any6 any6",
            "ip object DOES_NOT_EXIST any",
            "ip any any time-range MISSING",
            "ip any any log unknown",
            "ip any",
            "icmp any any badtype",
            "ip 10.1.2.0 0.0.0.255 any",
            "tcp any any lt 1",
        ):
            with self.subTest(bad=bad):
                m = acl("permit " + bad)
                self.assertTrue(m.blocked)
                self.assertEqual(m.trace, [])

    def test_service_ranges_and_source(self):
        m = acl(
            "permit tcp host 10.42.0.8 range 1024 2048 any eq https",
            "permit udp any any neq domain",
            "permit tcp any gt 1023 any lt 100",
        )
        self.assertFalse(m.blocked, m.issues)
        self.assertIn("set tcp-portrange 443:1024-2048", m.render())
        self.assertIn("set udp-portrange 1-52 54-65535", m.render())
        self.assertIn("set tcp-portrange 1-99:1024-65535", m.render())

    def test_typed_service_groups(self):
        m = acl(
            "permit tcp any object-group SRC any object-group DST",
            definitions="""
object-group service SRC tcp
 port-object range 1024 2048
object-group service DST tcp
 port-object eq ssh
 port-object eq www
""",
        )
        self.assertFalse(m.blocked, m.issues)
        self.assertIn("set tcp-portrange 22:1024-2048 80:1024-2048", m.render())

    def test_protocol_icmp_and_nested_service(self):
        m = acl(
            "permit object-group MIX any any",
            "permit icmp any any object-group PINGS",
            "permit object-group TUNNELS any any",
            definitions="""
object service DNS
 service udp destination eq domain
object-group service MIX
 service-object object DNS
 group-object HTTP
object-group service HTTP
 service-object tcp destination eq www
object-group icmp-type PINGS
 icmp-object echo
 icmp-object echo-reply
object-group protocol TUNNELS
 protocol-object gre
 protocol-object esp
""",
        )
        self.assertFalse(m.blocked, m.issues)
        self.assertIn("set protocol-number 47", m.render())
        self.assertIn("set protocol-number 50", m.render())
        self.assertIn("set icmptype 0", m.render())
        self.assertIn('set member "ASA_S_udp_53" "ASA_S_tcp_80"', m.render())

    def test_nested_network_and_alias(self):
        m = acl(
            "permit ip object-group OUTER object DOMAIN",
            definitions="""
name 10.42.0.123 user1
object-group network OUTER
 group-object INNER
 network-object host user1
object-group network INNER
 network-object object RANGE
 network-object 192.0.2.0 255.255.255.0
object network RANGE
 range 10.42.0.10 10.42.0.19
object network DOMAIN
 fqdn v4 www.example.com
""",
        )
        self.assertFalse(m.blocked, m.issues)
        self.assertLess(m.render().index('edit "ASA_G_INNER"'), m.render().index('edit "ASA_G_OUTER"'))
        self.assertIn("set start-ip 10.42.0.10", m.render())
        self.assertIn('set fqdn "www.example.com"', m.render())
        self.assertIn("set subnet 10.42.0.123 255.255.255.255", m.render())

    def test_cycles_and_incomplete_groups(self):
        for child in (
            "group-object A",
            "group-object UNKNOWN",
            "network-object object MISSING",
            "network-object host invalid",
        ):
            m = acl(
                "permit ip object-group A any",
                definitions=f"""
object-group network A
 network-object host 10.1.1.1
 {child}
""",
            )
            self.assertTrue(m.blocked)
            self.assertFalse(m.trace)
            self.assertNotIn('edit "ASA_G_A"', m.render())

    def test_time_ranges_and_order(self):
        m = acl(
            "deny ip any any time-range WORK",
            "permit ip any any time-range MONTH",
            definitions="""
time-range WORK
 periodic weekdays 8:00 to 17:00
 periodic saturday 10:00 to 12:00
time-range MONTH
 absolute start 00:00 1 January 2027 end 23:59 31 January 2027
""",
        )
        self.assertFalse(m.blocked, m.issues)
        self.assertEqual([p["action"] for p in m.trace], ["deny", "deny", "accept"])
        self.assertIn("set start 08:00", m.render())
        self.assertIn("set end 23:59 2027/01/31", m.render())

    def test_global_after_interface_acl(self):
        m = convert("""access-list LOCAL extended deny tcp any any eq 22
access-list GLOBAL extended permit ip any any
access-group LOCAL in interface inside
access-group GLOBAL global
""")
        self.assertFalse(m.blocked, m.issues)
        self.assertEqual([p["action"] for p in m.trace if p["in"] == "port2"], ["deny", "accept"])

    def test_sequence(self):
        m = convert("""access-list X line 30 extended permit ip any any
access-list X line 10 extended deny ip host 10.42.0.7 any
access-group X in interface inside
""")
        self.assertEqual([p["action"] for p in m.trace], ["deny", "accept"])

    def test_implicit_opt_in(self):
        self.assertFalse(convert().trace)
        self.assertTrue(convert().blocked)
        m = convert(implicit=True)
        self.assertFalse(m.blocked)
        self.assertEqual([(p["in"], p["out"]) for p in m.trace], [("port2", "wan1")])

    def test_same_security(self):
        src = BASE.replace("security-level 100", "security-level 0")
        rule = "access-list X extended permit ip any any\naccess-group X in interface inside\n"
        self.assertFalse(Migration(src + rule, PORTS).convert().trace)
        self.assertTrue(
            Migration(src + rule + "same-security-traffic permit inter-interface\n", PORTS)
            .convert()
            .trace
        )

    def test_outbound_and_unbound(self):
        m = convert("""access-list OUT extended deny ip any any
access-list IN extended permit ip any any
access-group IN in interface inside
access-group OUT out interface outside
""")
        self.assertTrue(m.blocked)
        self.assertFalse(m.trace)

    def test_vlan(self):
        src = EXAMPLE.replace(
            "interface GigabitEthernet0/1\n", "interface GigabitEthernet0/1.42\n vlan 42\n"
        )
        mapping = dict(PORTS, inside="vlan42")
        mapping["GigabitEthernet0/1"] = "port3"
        m = Migration(src, mapping).convert()
        self.assertFalse(m.blocked, m.issues)
        self.assertIn('set interface "port3"', m.render(True))
        self.assertIn("set vlanid 42", m.render(True))

    def test_invalid_mapping(self):
        for bad in ("any", "all", "a" * 16, 'port1"\nend', "WAN1"):
            with self.subTest(bad=bad), self.assertRaises(Unsupported):
                Migration(EXAMPLE, dict(PORTS, inside=bad)).convert()
        m = Migration(EXAMPLE, {"inside": "port2"}).convert()
        self.assertTrue(m.blocked)
        self.assertFalse(m.trace)
        self.assertNotIn('intf "any"', m.render())

    def test_nat_precedence(self):
        m = convert(
            """object network LARGE
 subnet 10.42.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network SMALL
 host 10.42.0.12
 nat (inside,outside) dynamic interface
object network REMOTE
 subnet 192.0.2.0 255.255.255.0
nat (inside,outside) source static LARGE LARGE destination static REMOTE REMOTE no-proxy-arp route-lookup
nat (inside,outside) after-auto source dynamic any interface
""",
            implicit=True,
        )
        self.assertFalse(m.blocked, m.issues)
        rules = [v for _, v in m.entries["firewall central-snat-map"]]
        self.assertEqual(len(rules), 5)
        self.assertIn("nat disable", rules[0])
        self.assertIn('orig-addr "ASA_N_REMOTE"', rules[1])
        self.assertIn('orig-addr "ASA_N_SMALL"', rules[2])
        self.assertIn('orig-addr "ASA_N_LARGE"', rules[3])
        self.assertIn('orig-addr "all"', rules[4])

    def test_vip_static_pat(self):
        m = convert(
            """object network SERVER
 host 10.42.0.50
 nat (inside,outside) static 203.0.113.50 service tcp 8443 https
""",
            implicit=True,
        )
        self.assertTrue(m.blocked)
        self.assertIn("set extport 443", m.render())
        self.assertIn("set mappedport 8443", m.render())
        self.assertIn("set orig-port 8443", m.render())
        self.assertIn("set nat-port 443", m.render())
        self.assertIn("set arp-reply disable", m.render())

    def test_no_legacy_nat(self):
        m = Migration(EXAMPLE.replace("9.16(4)", "8.2(5)"), PORTS).convert()
        self.assertTrue(m.fatal)
        self.assertNotIn("fortigate.cli", m.bundle())

    def test_no_raw_secrets(self):
        m = convert("""username person password DontStoreThis encrypted
enable password DontStoreThis encrypted
tunnel-group 192.0.2.1 ipsec-attributes
 ikev1 pre-shared-key DontStoreThis
""")
        self.assertTrue(m.blocked)
        self.assertNotIn("DontStoreThis", str(m.bundle()))

    def test_long_and_colliding_names(self):
        names = ["X/Y", "X_Y", "x_y", "Network" * 12]
        m = convert("".join(f"object network {k}\n host 10.0.0.{i}\n" for i, k in enumerate(names, 1)))
        self.assertEqual(len({n.lower() for n in m.addrs.values()}), len(names))
        self.assertTrue(all(len(n) <= 35 for n in m.addrs.values()))

    def test_dhcp_client_and_mtu(self):
        cfg = EXAMPLE.replace("ip address 203.0.113.2 255.255.255.0", "ip address dhcp setroute")
        m = Migration(cfg + "mtu outside 1492\n", PORTS).convert()
        self.assertFalse(m.blocked, m.issues)
        file = m.bundle()["interfaces.cli"]
        self.assertIn("set mode dhcp", file)
        self.assertIn("set defaultgw enable", file)
        self.assertIn("set mtu 1492", file)

    def test_system_uses_separate_file(self):
        m = convert(
            """
dns server-group DefaultDNS
 name-server 192.0.2.53 192.0.2.54
 domain-name example.org
ntp server 192.0.2.3 source outside
ntp server 192.0.2.4
dhcpd dns 192.0.2.53
dhcpd lease 900
dhcpd address 10.42.0.5-10.42.0.30 inside
dhcpd enable inside
""",
            implicit=True,
            active=True,
        )
        self.assertFalse(m.blocked, m.issues)
        file = m.bundle()["system.cli"]
        self.assertIn("set status disable", file)
        self.assertIn("set primary 192.0.2.53", file)
        self.assertIn("set secondary 192.0.2.54", file)
        self.assertIn("set start-ip 10.42.0.5", file)
        self.assertIn("set lease-time 900", file)
        self.assertIn('set server "192.0.2.4"', file)
        self.assertNotIn("config system", m.render())

    def test_dhcp_conflicts_fail(self):
        for pool in ("10.42.0.1-10.42.0.4", "10.42.0.2-10.42.0.255", "10.42.1.7-10.42.1.14"):
            m = convert(f"dhcpd address {pool} inside\ndhcpd enable inside\n", implicit=True)
            self.assertTrue(m.blocked)
            self.assertNotIn("config system dhcp server", m.render_system())

    def test_mixed_port_group_keeps_protocol(self):
        m = acl(
            "permit tcp any any object-group DNS",
            definitions="""
object-group service DNS tcp-udp
 port-object eq domain
""",
        )
        self.assertFalse(m.blocked, m.issues)
        self.assertEqual(m.trace[0]["service"], "ASA_S_tcp_53")

    def test_pool_types(self):
        for keyword, kind in (("pat-pool ", "overload"), ("", "one-to-one")):
            m = convert(
                f"""
object network BLOCK
 range 203.0.113.10 203.0.113.20
object network USERS
 subnet 10.42.0.0 255.255.255.0
 nat (inside,outside) dynamic {keyword}BLOCK
""",
                implicit=True,
            )
            self.assertTrue(m.blocked)
            self.assertIn("set type " + kind, m.render())
            self.assertIn("set endip 203.0.113.20", m.render())
            self.assertIn('set nat-ippool "ASA_POOL_', m.render())

    def test_multi_context_and_empty(self):
        for cfg in ("", "not a config", "context red\n" + EXAMPLE, "firewall transparent\n" + EXAMPLE):
            m = Migration(cfg, PORTS).convert()
            self.assertTrue(m.fatal)
            self.assertFalse(any(file.endswith(".cli") for file in m.bundle()))

    def test_three_ports_and_interfaces(self):
        cfg = (
            EXAMPLE
            + """interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 ip address 172.19.0.1 255.255.255.0
access-list DMZ extended permit tcp any any eq 443
access-group DMZ in interface dmz
"""
        )
        m = Migration(cfg, dict(PORTS, dmz="port3")).convert()
        self.assertFalse(m.blocked, m.issues)
        self.assertEqual(len(m.trace), 11)
        self.assertEqual(len(m.omitted), 1)
        self.assertEqual(m.omitted[0]["out"], "port3")
        plain = Migration(cfg, dict(PORTS, dmz="port3"), optimize=False).convert()
        self.assertEqual(len(plain.trace), 12)
        self.assertTrue(
            all(p["service"] == "ASA_S_udp_53" for p in plain.trace if p["line"] == m.omitted[0]["line"])
        )
        self.assertTrue(all(p["in"] != p["out"] for p in m.trace))
        self.assertEqual(len(m.entries["firewall central-snat-map"]), 1)

    def test_cli_structure(self):
        m = Migration(EXAMPLE, PORTS).convert()
        for file, data in m.bundle().items():
            if not file.endswith(".cli"):
                continue
            stack = []
            for line in data.splitlines():
                first = line.strip().split()[0]
                if first in ("config", "edit"):
                    stack.append(first)
                elif first == "next":
                    self.assertEqual(stack.pop(), "edit")
                elif first == "end":
                    self.assertEqual(stack.pop(), "config")
                else:
                    self.assertEqual(first, "set")
            self.assertFalse(stack)

    def test_interactive(self):
        m = Migration(EXAMPLE)
        with (
            patch("builtins.input", side_effect=["wan1", "wan1", "port2"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            fill_ports(m)
        self.assertEqual(m.mapping, PORTS)

    def test_cli_output_and_no_overwrite(self):
        with (
            tempfile.TemporaryDirectory() as path,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            out = Path(path) / "out"
            args = [str(HERE / "examples/asa.cfg"), "-o", str(out), "--non-interactive"]
            self.assertEqual(main(args + ["--strict"]), 2)
            self.assertFalse((out / "fortigate.cli").exists())
            self.assertEqual(main(args), 1)
            args[2] = str(Path(path) / "new")
            self.assertEqual(
                main(
                    args
                    + ["--map-file", str(out / "ports.json"), "-m", "inside=port2", "-m", "outside=wan1"]
                ),
                0,
            )
            self.assertTrue((Path(args[2]) / "fortigate.cli").exists())


if __name__ == "__main__":
    unittest.main()
