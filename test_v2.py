"""Version 2 contract tests for real CLI output and the local workbench."""

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

import app
from asa2forti import Migration, Unsupported
from check_lab import inspect

ROOT = Path(__file__).resolve().parent
LAB = (ROOT / "lab/asa.cfg").read_text(encoding="utf-8")
MAP = json.loads((ROOT / "lab/ports.json").read_text())
BASIC = (ROOT / "examples/asa.cfg").read_text(encoding="utf-8")
BMAP = json.loads((ROOT / "examples/ports.json").read_text())


def full(source=LAB, **kw):
    return Migration(source, MAP, **kw).convert()


class TestsV2(unittest.TestCase):
    def test_reference_flows(self):
        files = full().bundle()
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in files.items():
                (Path(tmp) / name).write_bytes(data.encode())
            inspect(Path(tmp))

    def test_route_plan(self):
        plain = full(optimize=False)
        optimized = full()
        self.assertEqual((len(plain.trace), len(optimized.trace)), (32, 22))
        for key in ("src", "dst", "in", "out", "line", "service"):
            self.assertEqual(
                [p[key] for p in plain.trace if p["action"] == "deny"],
                [p[key] for p in optimized.trace if p["action"] == "deny"],
            )
        self.assertEqual({p["line"] for p in optimized.trace}, {p["line"] for p in plain.trace})
        self.assertTrue(any(v["line"] == 96 and "93" in v["reason"] for v in optimized.omitted))

    def test_more_specific_route(self):
        m = full(LAB + "route dmz 8.8.8.8 255.255.255.255 172.16.10.2 1\n")
        self.assertTrue(any(p["line"] == 80 and p["out"] == "port3" for p in m.trace))
        self.assertTrue(any(p["line"] == 80 and p["out"] == "wan1" for p in m.trace))

    def test_dynamic_routing_keeps_copies(self):
        m = full(LAB + "router ospf 100\n")
        self.assertFalse(m.plan.enabled)
        self.assertEqual(len(m.trace), 32)
        self.assertTrue(m.blocked)

    def test_ambiguous_gateway(self):
        m = full(LAB.replace("203.0.113.1 1", "10.0.0.1 1"))
        self.assertFalse(m.plan.enabled)
        self.assertTrue(any("Passerelle" in i["reason"] for i in m.issues))

    def test_invalid_ace_quarantines_direction(self):
        m = full(LAB.replace("extended deny ip object NET_DMZ", "extended deny ip object UNKNOWN"))
        self.assertFalse(any(v["in"] == "port3" for v in m.trace))
        self.assertTrue(any(v["in"] == "wan1" for v in m.trace))
        self.assertNotIn("fortigate.cli", m.bundle(strict=True))

    def test_vlan_and_network_conflict(self):
        m = full(LAB.replace("172.16.10.1 255.255.255.0", "192.168.1.99 255.255.255.0"))
        self.assertTrue(m.fatal)
        self.assertFalse(any(x.endswith(".cli") for x in m.bundle()))

    def test_vip_conflict(self):
        m = full(LAB.replace("static 203.0.113.20", "static 203.0.113.10"))
        self.assertTrue(m.fatal)
        self.assertNotIn("fortigate.cli", m.bundle())

    def test_nat_shadow(self):
        m = full(LAB + "nat (inside,outside) source dynamic any interface\n")
        self.assertTrue(any("masqué" in item["reason"] for item in m.issues))

    def test_scope(self):
        m = full()
        files = m.bundle()
        self.assertFalse(
            any("allowaccess" in data or "LabUserOmitted" in data for data in files.values())
        )
        self.assertTrue(
            all("set status enable" not in data for key, data in files.items() if key.endswith(".cli"))
        )
        self.assertEqual(len(m.inspections), 4)
        self.assertEqual(files["management.cli"].count("set action deny"), 2)
        self.assertEqual(files["management.cli"].count("ASA_N_ADMIN_PC"), 2)

    def test_unrestricted_admin(self):
        m = full(LAB.replace("ssh 192.168.1.10 255.255.255.255 inside", "ssh 0.0.0.0 0.0.0.0 inside"))
        self.assertFalse(any(v["service"] == "SSH" for v in m.local_rules))
        self.assertTrue(m.blocked)

    def test_secrets_and_vpn(self):
        m = full(
            LAB
            + """
access-list VPN extended permit ip object NET_LAN object NET_DMZ
crypto map BRANCH 10 match address VPN
crypto map BRANCH 10 set peer 198.51.100.1
crypto map BRANCH 10 set ikev2 ipsec-proposal TEST
crypto map BRANCH interface outside
tunnel-group 198.51.100.1 type ipsec-l2l
tunnel-group 198.51.100.1 ipsec-attributes
 ikev2 remote-authentication pre-shared-key neverPublish123
webvpn
 enable outside
"""
        )
        bundle = m.bundle()
        text = bundle["vpn-review.txt"]
        self.assertIn("198.51.100.1", text)
        self.assertIn("src-subnet 192.168.1.0 255.255.255.0", text)
        self.assertIn("dst-subnet 172.16.10.0 255.255.255.0", text)
        self.assertNotIn("neverPublish123", str(bundle))
        self.assertNotIn("vpn.cli", bundle)
        self.assertTrue(m.blocked)

    def test_hashes(self):
        f = full().bundle()
        for r in f["SHA256SUMS.txt"].splitlines():
            value, key = r.split("  ")
            self.assertEqual(hashlib.sha256(f[key].encode()).hexdigest(), value)

    def test_no_active_export_without_version(self):
        m = Migration(BASIC.replace("ASA Version 9.16(4)", ""), BMAP, active=True).convert()
        self.assertNotIn("fortigate.cli", m.bundle())

    def test_archive_matches_cli(self):
        f = full().bundle()
        zipped = app.process({"source": LAB, "ports": MAP, "archive": True})
        with ZipFile(io.BytesIO(zipped)) as z:
            self.assertEqual(len(z.namelist()), len(f))
            for k, data in f.items():
                self.assertEqual(z.read("migration/" + k), data.encode())

    def test_empty_and_invalid_upload(self):
        for payload in (
            None,
            {},
            {"source": " "},
            {"source": "abc\0def"},
            {"source": LAB, "ports": {"missing": "wan1"}},
        ):
            with self.assertRaises(Unsupported):
                app.process(payload)

    def test_unsupported_file(self):
        f = app.process({"source": "not a Cisco file"})["files"]
        self.assertFalse(any(k.endswith(".cli") for k in f))
        self.assertTrue(json.loads(f["report.json"])["review_required"])

    def test_bad_port_twice(self):
        with self.assertRaises(Unsupported):
            app.process({"source": LAB, "ports": {**MAP, "dmz": "WAN1"}})


if __name__ == "__main__":
    unittest.main()
