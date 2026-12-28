#!/usr/bin/env python3
"""ASA2Forti V5 Enterprise Edition. V5 import path and command line kept for compatibility."""

import sys

from a2f.cli import fill_ports, main, read_mapping, write_bundle  # noqa: F401
from a2f.core import *  # noqa: F403
from a2f.core import DAYS, VERSION, Unsupported, check, ident, interface_name, ipv4, number  # noqa: F401
from a2f.migration import Migration  # noqa: F401
from a2f.model import Definition, Interface, Line, Rule  # noqa: F401
from a2f.redaction import redact_config  # noqa: F401
from a2f.routing import RoutePlan  # noqa: F401

if __name__ == "__main__":
    sys.exit(main())
