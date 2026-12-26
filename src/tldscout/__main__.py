"""Entry point for ``python -m tldscout``."""

from __future__ import annotations

import sys

from tldscout.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
