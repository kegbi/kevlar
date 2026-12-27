"""Entry point for `python -m kevlar_mcp`."""
from __future__ import annotations

from .server import serve_stdio


def main() -> None:
    serve_stdio()


if __name__ == "__main__":
    main()
