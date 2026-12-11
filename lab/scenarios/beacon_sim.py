#!/usr/bin/env python3
"""Run the bounded L2 connection workload against the dedicated lab receiver."""

if __package__:
    from .tcp_scenario import run
else:
    from tcp_scenario import run


def main(argv: list[str] | None = None) -> int:
    return run("L2", argv)


if __name__ == "__main__":
    raise SystemExit(main())
