"""Starts the local interface. process() keeps the V5 programmatic contract."""

import io
import sys
import zipfile

from a2f.core import check, interface_name
from a2f.forti_sim import FlowModel
from a2f.migration import Migration
from a2f.redaction import redact_config
from a2f.server import LocalServer, asset, main  # noqa: F401


def process(payload):
    check(isinstance(payload, dict), "Requête invalide")
    source = payload.get("source")
    ports = payload.get("ports", {})
    check(isinstance(source, str) and source.strip(), "Sélectionnez un fichier de configuration ASA.")
    check(isinstance(ports, dict) and all(isinstance(v, str) for v in ports.values()), "Ports invalides")
    if payload.get("redact"):
        return {"source": redact_config(source.lstrip("\ufeff"))}
    conversion = Migration(
        source.lstrip("\ufeff"),
        ports,
        mode="deploy" if payload.get("deploy") is True else "stage",
        interfaces=payload.get("interfaces") is not False,
        dedicated_management=payload.get("dedicated") is True,
        management_access=payload.get("management") is True,
        implicit=payload.get("implicit") is True,
        optimize=payload.get("optimize") is not False,
    )
    if payload.get("inventory"):
        items = []
        for key in conversion.inventory():
            iface = conversion.interfaces.get(key)
            items.append(
                {
                    "name": key,
                    "role": "Gestion"
                    if key in conversion.management_only
                    else ("VLAN " + str(iface.vlan) if iface and iface.vlan else "Parent" if not iface else "Physique"),
                    "device": iface.hw if iface else "Référence ou parent",
                    "ip": iface.addr if iface and iface.addr else ("DHCP" if iface and iface.dhcp else "—"),
                    "level": iface.level if iface else None,
                    "down": bool(iface and iface.down),
                }
            )
        return {
            "ports": items,
            "suggested": conversion.suggest_mapping(),
            "lines": conversion.count,
            "acls": sum("extended" in line.t for rows in conversion.acls.values() for line in rows),
            "nat": len(conversion.auto_nat) + len(conversion.manual_nat),
            "objects": len(conversion.defs),
        }
    check(all(key in conversion.inventory() for key in ports), "Port ASA absent de l'inventaire")
    for port in ports.values():
        if port:
            interface_name(port)
    files = conversion.convert().bundle(strict=payload.get("strict") is True)
    if "flow" in payload:
        flow = payload["flow"]
        check(
            isinstance(flow, dict)
            and set(flow) <= {"ingress", "source", "target", "proto", "port", "sport", "day", "time", "tunnel"},
            "Simulation invalide",
        )
        return FlowModel(files).simulate(**flow)
    if payload.get("archive"):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                z.writestr("migration/" + name, data.encode("utf-8"))
        return buffer.getvalue()
    return {"files": files}


if __name__ == "__main__":
    sys.exit(main())
