"""PyInstaller entry point for the zero-install auditmcp binary."""

from auditmcp.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
