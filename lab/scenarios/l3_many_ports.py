#!/usr/bin/env python3
"""Run the bounded L3 workload against the dedicated lab receiver ports."""

if __package__:
    from .tcp_scenario import run
else:
    from tcp_scenario import run


def main(argv: list[str] | None = None) -> int:
    return run("L3", argv)


if __name__ == "__main__":
    raise SystemExit(main())
