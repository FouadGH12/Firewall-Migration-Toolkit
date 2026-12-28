"""Builds Firewall-Migration-Tool.pyz, a single file that runs with Python 3.10+."""

import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KEEP = ("a2f", "hq", "lab", "samples", "examples")
FILES = ("__main__.py", "app.py", "asa2forti.py", "flows.py", "preflight.py")


def wanted(path: Path) -> bool:
    return path.name in FILES if len(path.parts) == 1 else path.parts[0] in KEEP and "__pycache__" not in path.parts


if __name__ == "__main__":
    target = ROOT / "Firewall-Migration-Tool.pyz"
    target.unlink(missing_ok=True)
    zipapp.create_archive(ROOT, target, interpreter="/usr/bin/env python3", filter=wanted, compressed=True)
    print(target, target.stat().st_size)
