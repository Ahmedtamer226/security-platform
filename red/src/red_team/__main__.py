"""``python -m red_team``: run the Red attack campaign. See :mod:`red_team.cli`."""

from __future__ import annotations

import sys

from red_team.cli import main

if __name__ == "__main__":
    sys.exit(main())
