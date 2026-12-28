# Firewall Migration Tool

Bidirectional Cisco ASA ↔ FortiGate configuration converter, formerly ASA2Forti. It works offline, needs Python 3.10+ and nothing else, and never contacts a firewall.

## Start

| Use | Command |
|---|---|
| Interface on Windows | double-click `START_WINDOWS.cmd` |
| Interface on Linux or macOS | `./start.sh` |
| Interface, portable file | `python Firewall-Migration-Tool.pyz` |
| Command line, ASA to FortiGate | `python -m a2f asa.cfg --map-file ports.json --mode staging -o out` |
| Command line, FortiGate to ASA | `python -m a2f fortigate.conf --auto-map --mode staging -o out` |
| V5 command line, unchanged | `python asa2forti.py asa.cfg --map-file ports.json -o out` |

The vendor is detected from the file. Give a FortiGate configuration as `show full-configuration` when possible: `show` omits default values.

## What it does

1. Converts the source, in either direction, for the versions and models you choose.
2. Writes one full configuration file in import order, and the same commands as separate files.
3. Reads the final file again from its text and gives each check a status: PASS, WARNING, ERROR, MANUAL REVIEW, NOT TESTED or UNSUPPORTED.
4. Sends the same test packets through a model of the source and a model of the generated file, and compares decisions, NAT and exit interface.
5. Withholds the commands of a deployment that would open, translate or route traffic differently in a critical way.
6. Writes reports in HTML, PDF, Excel, CSV, JSON and text, in French or English, without passwords or keys.

## Try it

`samples/` holds configurations for both vendors, without credentials. `converted/` holds their results.

| Sample | Shows |
|---|---|
| `samples/asa-reference` | 7 interfaces, 3 VLANs, 18 ACL entries, PAT, static NAT, guest isolation, management-only |
| `samples/multisite` | Several IPsec tunnels, DHCP, NTP, Syslog |
| `samples/fortigate-policy-nat` | Policy NAT, VIPs, pools, VLANs, security profiles that the ASA cannot apply |
| `samples/fortigate-central-nat` | Central SNAT, IKEv1, IKEv2 and a tunnel interface |
| `samples/fortigate-multi-vdom` | VDOM selection |

## Documents

- [Installation](docs/INSTALL.md)
- [User manual](docs/USER-MANUAL.md), [Manuel utilisateur](docs/MANUEL-UTILISATEUR.md)
- [Support and limits](docs/SUPPORT.md): read it before a real migration
- [Test results](docs/TEST-RESULTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Audit of V5](docs/AUDIT-V5.md)
- [Changelog](CHANGELOG.md)

**Nothing here was tested on a FortiGate or an ASA.** An offline comparison is a sample, not a proof. Import into an isolated lab unit first.
