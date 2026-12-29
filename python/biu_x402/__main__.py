"""``python -m biu_x402`` entry point for the biu-x402 CLI."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
