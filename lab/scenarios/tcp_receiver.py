"""Fixed TCP receiver for lab scenarios L2 and L3 (runs on windows-vm-01).

It listens on 192.168.20.10, ports 9000 and 9100-9129, and accepts connections
only from 192.168.10.10. It reads and discards a few bytes, sends nothing and
writes no files. No option can change an address or a port. Standard library
only; Python 3.11+.

    python tcp_receiver.py --seconds 600
"""

import argparse
import asyncio
import socket
import sys
import time
from dataclasses import dataclass, field

# Fixed lab values. The CLI cannot change them; tests patch them to loopback.
BIND_ADDRESS = "192.168.20.10"
ALLOWED_SOURCE = "192.168.10.10"
PORTS = (9000, *range(9100, 9130))

MAX_BYTES = 1024  # read and discard at most this many bytes per connection
READ_TIMEOUT = 2.0  # seconds, total per connection
MAX_TOTAL = 500  # accepted connections over the whole run, all ports
MAX_ACTIVE = 16  # accepted connections open at the same time
MAX_RUN_SECONDS = 3600


class BindError(Exception):
    def __init__(self, port: int, cause: OSError) -> None:
        super().__init__(f"cannot bind {BIND_ADDRESS}:{port}: {cause}")
        self.port = port


@dataclass
class PortCounts:
    accepted: int = 0
    rejected_source: int = 0
    dropped_cap: int = 0
    # Internal detail for tests; not part of the final per-port report.
    hit_byte_limit: int = 0
    timed_out: int = 0


@dataclass
class Stats:
    ports: dict[int, PortCounts] = field(default_factory=dict)
    total_accepted: int = 0
    active: int = 0


def listen_socket(port: int) -> socket.socket:
    """Bind one listening socket, or raise BindError naming the port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":
            # Nobody else may bind this port while we hold it (SO_REUSEADDR on
            # Windows would allow the opposite).
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((BIND_ADDRESS, port))
        sock.listen(16)
        sock.setblocking(False)
    except OSError as exc:
        sock.close()
        raise BindError(port, exc) from exc
    return sock


def make_handler(port: int, stats: Stats, writers: set[asyncio.StreamWriter]):
    counts = stats.ports[port]

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        if not peer or peer[0] != ALLOWED_SOURCE:
            counts.rejected_source += 1
            writer.close()  # at once: nothing read, nothing sent
            return
        if stats.total_accepted >= MAX_TOTAL or stats.active >= MAX_ACTIVE:
            counts.dropped_cap += 1
            writer.close()
            return
        counts.accepted += 1
        stats.total_accepted += 1
        stats.active += 1
        writers.add(writer)
        try:
            remaining = MAX_BYTES
            try:
                async with asyncio.timeout(READ_TIMEOUT):
                    while remaining > 0:
                        chunk = await reader.read(remaining)
                        if not chunk:
                            break
                        remaining -= len(chunk)  # discarded
            except TimeoutError:
                counts.timed_out += 1
            if remaining == 0:
                counts.hit_byte_limit += 1
        except (ConnectionError, OSError):
            pass  # the peer went away; nothing to do
        finally:
            stats.active -= 1
            writers.discard(writer)
            writer.close()

    return handle


def print_summary(stats: Stats, reason: str, elapsed: float) -> None:
    print(f"summary: stopped by {reason} after {elapsed:.1f}s", flush=True)
    print(f"{'port':>6} {'accepted':>9} {'rejected_source':>16} {'dropped_cap':>12}")
    for port, c in stats.ports.items():
        print(f"{port:>6} {c.accepted:>9} {c.rejected_source:>16} {c.dropped_cap:>12}")
    totals = stats.ports.values()
    print(
        f"{'total':>6} {sum(c.accepted for c in totals):>9} "
        f"{sum(c.rejected_source for c in totals):>16} "
        f"{sum(c.dropped_cap for c in totals):>12}",
        flush=True,
    )


async def serve(
    seconds: float, stats: Stats | None = None, ready: asyncio.Event | None = None
) -> Stats:
    """Listen on every port for `seconds`, then print the per-port summary.

    All ports are bound first; if any fails, everything is closed and BindError
    is raised, so the receiver never runs with only some ports.
    """
    stats = stats if stats is not None else Stats()
    stats.ports = {port: PortCounts() for port in PORTS}
    socks: list[socket.socket] = []
    servers: list[asyncio.Server] = []
    writers: set[asyncio.StreamWriter] = set()
    started = time.monotonic()
    reason = "run time"
    try:
        for port in PORTS:
            socks.append(listen_socket(port))
        for port, sock in zip(PORTS, socks, strict=True):
            servers.append(
                await asyncio.start_server(
                    make_handler(port, stats, writers), sock=sock
                )
            )
        print(
            f"ready: listening on {BIND_ADDRESS}, {len(PORTS)} ports, "
            f"accepting only {ALLOWED_SOURCE}, for {seconds:g}s",
            flush=True,
        )
        if ready is not None:
            ready.set()
        deadline = started + seconds
        # Short sleeps keep the loop responsive to Ctrl+C on Windows.
        while (left := deadline - time.monotonic()) > 0:
            await asyncio.sleep(min(0.2, left))
    except asyncio.CancelledError:
        reason = "interrupt"
        raise
    finally:
        for server in servers:
            server.close()
        for sock in socks:  # sockets not yet handed to a server
            sock.close()
        for writer in list(writers):
            writer.close()
        if servers:  # the ready line was reached: report what happened
            print_summary(stats, reason, time.monotonic() - started)
    return stats


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            f"NEXUS L2/L3 fixed lab receiver on {BIND_ADDRESS} "
            f"(accepts only {ALLOWED_SOURCE})"
        )
    )
    parser.add_argument(
        "--seconds",
        required=True,
        type=int,
        help=f"run time in seconds, 1 to {MAX_RUN_SECONDS}",
    )
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= MAX_RUN_SECONDS:
        parser.error(f"--seconds must be between 1 and {MAX_RUN_SECONDS}")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        asyncio.run(serve(args.seconds))
    except BindError as exc:
        print(f"error: {exc}; closed all ports, exiting", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130  # the summary was printed by serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
