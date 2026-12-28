"""Portable entry point: interface by default, "convert" for the V5 command line, "enterprise" for the new one."""

import sys

COMMANDS = {"convert": "a2f.cli", "enterprise": "a2f.cli_enterprise"}

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in COMMANDS:
        from importlib import import_module

        sys.exit(import_module(COMMANDS[sys.argv[1]]).main(sys.argv[2:]))
    from a2f.server import main

    sys.exit(main())
