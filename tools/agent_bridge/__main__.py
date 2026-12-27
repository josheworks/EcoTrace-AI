"""Module runner for `python -m tools.agent_bridge`."""

import sys

from tools.agent_bridge.worker import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
