"""Allow ``python -m kerbreaper``."""

try:
    from .cli import main
except ImportError:  # frozen by PyInstaller (no parent package) — see entry.py
    from kerbreaper.cli import main

if __name__ == "__main__":
    import sys

    sys.exit(main())
