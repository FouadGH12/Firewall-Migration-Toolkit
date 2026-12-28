# Changelog

## 6.0.0 Firewall Migration Tool

### Added
- FortiGate to Cisco ASA conversion: interfaces, VLANs, objects, services, schedules, policies, VIPs, pools, policy NAT and Central SNAT, IPsec with crypto maps or tunnel interfaces, routes, DHCP, DNS, NTP, Syslog, management
- FortiOS parser for nested `config`, `edit`, `set`, `unset`, `append`, with VDOM selection
- Vendor detection, direction selector and swap, ASA version and model, manual security levels
- "Export Full Configuration": one file in import order as .conf, .txt or .cli, copy to clipboard, also in the ZIP
- Checks of the final file with six statuses, and conflicts with an existing target configuration
- Staging: commands that touch a running unit go to `prerequisites/`, to review before use
- Tunnel interfaces (VTI) from ASA to FortiGate, previously a draft that blocked deployment
- Comparison in both directions, side-by-side view, syntax highlighting, search
- Two new test suites: FortiGate to ASA, and round trips both ways

### Changed
- New name. The interface was rewritten
- Export files renumbered: physical and VLAN interfaces are separate, `13-ipsec-phase1`, `15-vpn-protection`, `16-central-snat`, `17-firewall-policies`, `18-dhcp-dns-ntp-syslog`
- The equivalence engine reads the final text, not the internal model
- An ACL bound only to a shut interface no longer blocks deployment
- A VPN selector that the source ACL never permits no longer blocks deployment. The refusal is kept and reported

### Fixed
- A VPN key typed by the user could appear in `migration-report.json`
- Schedules crossing midnight from a day-by-day `periodic` range

### Kept
- V5 command line, Python API and file formats. The 104 V4 and V5 tests pass unmodified

## 5.0.0 Enterprise Edition (build 5.0.0-ee1)

### Added
- Equivalence engine with an independent ASA model, five result classes, coverage and release gate
- Audit, staging and deployment modes. 20 ordered export files with a documented import order
- FortiOS 7.2, 7.4 and 7.6 targets, FortiGate models, VDOM option, Central NAT or policy NAT
- Multi-tunnel IPsec: IKEv1, IKEv2, backup peers, several proposals, GCM, DPD, NAT-T, weak algorithm report
- Outbound ACL composition, intra-interface traffic, protocol groups with ports
- NAT with `any`, ranges, destination translation, service objects, hairpin, shared pools
- Port-channel, Redundant, Loopback. Drafts for VTI, OSPF, BGP, IPv6, SNMP and AAA
- Null0 and SLA-tracked routes, DHCP options, reservations and relay, up to four syslog servers
- Rule audit, source diagnostics, line-to-entry traceability, readiness criteria
- Reports in HTML, PDF, Excel, CSV, JSON and text, in French and English
- New interface: 13 views, simulator on both sides, comparison, dark mode, progress
- Enterprise command line, options file, structured logs

### Fixed
- See `docs/AUDIT-V5.md`: 4 security defects and 9 conversion defects

### Changed
- One 4,129-line file split into modules under `a2f/`
- V5 command line: deployments go through the equivalence gate. Results also include `set vdom`, `allow-traffic-redirect` and default deny logging
- `ui.html` moved to `a2f/ui.html` and rewritten. The old local HTTP endpoints are replaced by `/api/`
- `results/` replaced by `converted/`

### Kept
- All 104 V4 and V5 tests, unmodified. V5 command line, Python API, file formats and portable use
