#!/usr/bin/env python3
"""PyInstaller entry point for KerbReaper.

The package's own ``__main__.py`` uses a relative import (``from .cli
import main``), which works for ``python -m kerbreaper`` but fails when
PyInstaller freezes it as a top-level script (no parent package). This
thin launcher uses an absolute import instead, so the frozen binary
works. It is also runnable directly: ``python entry.py --help``.
"""

import sys

from kerbreaper.cli import main

if __name__ == "__main__":
    sys.exit(main())
