"""Loopback-only tests for the L2/L3 receiver. Constants are patched to temporary ports."""

import asyncio
import socket
import time

import pytest

from lab.scenarios import tcp_receiver as rx


def free_ports(count: int) -> tuple[int, ...]:
    socks = [socket.socket() for _ in range(count)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return tuple(s.getsockname()[1] for s in socks)
    finally:
        for s in socks:
            s.close()


@pytest.fixture
def lab(monkeypatch):
    ports = free_ports(3)
    monkeypatch.setattr(rx, "BIND_ADDRESS", "127.0.0.1")
    monkeypatch.setattr(rx, "ALLOWED_SOURCE", "127.0.0.1")
    monkeypatch.setattr(rx, "PORTS", ports)
    monkeypatch.setattr(rx, "READ_TIMEOUT", 0.3)
    return ports


async def start(seconds: float):
    stats = rx.Stats()
    ready = asyncio.Event()
    task = asyncio.create_task(rx.serve(seconds, stats, ready))
    await asyncio.wait_for(ready.wait(), 5)
    return task, stats


async def client(port: int, data: bytes = b"", wait: float = 0.0) -> bytes:
    """Connect, send data, wait, and return everything the server sent until EOF."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        if data:
            writer.write(data)
            await writer.drain()
        return await asyncio.wait_for(reader.read(), wait or 2)
    except (ConnectionError, TimeoutError):
        return b""
    finally:
        writer.close()


def test_fixed_lab_constants():
    assert rx.BIND_ADDRESS == "192.168.20.10"
    assert rx.ALLOWED_SOURCE == "192.168.10.10"
    assert rx.PORTS == (9000, *range(9100, 9130))
    assert len(rx.PORTS) == 31
    assert rx.MAX_RUN_SECONDS == 3600


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--seconds", "0"],
        ["--seconds", "3601"],
        ["--seconds", "5", "--port", "1"],
        ["--seconds", "5", "--bind", "127.0.0.1"],
        ["--seconds", "5", "--source", "x"],
    ],
)
def test_cli_requires_bounded_time_and_has_no_address_or_port_option(argv):
    with pytest.raises(SystemExit) as exc:
        rx.parse_args(argv)
    assert exc.value.code == 2


def test_accepts_allowed_source_sends_nothing(lab, capsys):
    async def scenario():
        task, stats = await start(1.0)
        reply = await client(lab[0], b"hello")
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return reply, stats

    reply, stats = asyncio.run(scenario())
    assert reply == b""
    assert stats.ports[lab[0]].accepted == 1
    assert stats.ports[lab[0]].rejected_source == 0
    assert capsys.readouterr().out.startswith("ready:")


def test_rejects_other_source_at_once(lab, monkeypatch):
    monkeypatch.setattr(
        rx, "ALLOWED_SOURCE", "127.0.0.2"
    )  # clients come from 127.0.0.1

    async def scenario():
        task, stats = await start(1.0)
        t0 = time.monotonic()
        reply = await client(lab[1], b"x" * 10)
        elapsed = time.monotonic() - t0
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return reply, elapsed, stats

    reply, elapsed, stats = asyncio.run(scenario())
    assert reply == b""
    assert elapsed < rx.READ_TIMEOUT  # closed immediately, not by the read timeout
    c = stats.ports[lab[1]]
    assert (c.accepted, c.rejected_source, c.dropped_cap) == (0, 1, 0)


def test_byte_limit_closes_connection(lab, monkeypatch):
    monkeypatch.setattr(rx, "MAX_BYTES", 16)

    async def scenario():
        task, stats = await start(1.0)
        t0 = time.monotonic()
        await client(lab[0], b"a" * 4096)
        elapsed = time.monotonic() - t0
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return elapsed, stats

    elapsed, stats = asyncio.run(scenario())
    c = stats.ports[lab[0]]
    assert c.accepted == 1 and c.hit_byte_limit == 1 and c.timed_out == 0
    assert elapsed < rx.READ_TIMEOUT


def test_idle_connection_times_out(lab):
    async def scenario():
        task, stats = await start(2.0)
        t0 = time.monotonic()
        await client(
            lab[2], b"", wait=2
        )  # sends nothing, waits for the server to close
        elapsed = time.monotonic() - t0
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return elapsed, stats

    elapsed, stats = asyncio.run(scenario())
    c = stats.ports[lab[2]]
    assert c.accepted == 1 and c.timed_out == 1 and c.hit_byte_limit == 0
    assert rx.READ_TIMEOUT * 0.9 <= elapsed < rx.READ_TIMEOUT + 1.0


def test_total_cap_drops_and_counts(lab, monkeypatch):
    monkeypatch.setattr(rx, "MAX_TOTAL", 2)

    async def scenario():
        task, stats = await start(2.0)
        for _ in range(4):
            await client(lab[0], b"x")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return stats

    c = asyncio.run(scenario()).ports[lab[0]]
    assert (c.accepted, c.dropped_cap, c.rejected_source) == (2, 2, 0)


def test_simultaneous_cap_drops_and_counts(lab, monkeypatch):
    monkeypatch.setattr(rx, "MAX_ACTIVE", 1)
    monkeypatch.setattr(rx, "READ_TIMEOUT", 1.0)

    async def scenario():
        task, stats = await start(3.0)
        _, holder = await asyncio.open_connection(
            "127.0.0.1", lab[0]
        )  # idle, stays open
        await asyncio.sleep(0.2)
        await client(lab[1], b"x")  # second simultaneous connection (other port)
        holder.close()
        await asyncio.sleep(0.2)
        await client(lab[1], b"x")  # slot is free again
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return stats

    stats = asyncio.run(scenario())
    assert stats.ports[lab[0]].accepted == 1
    assert stats.ports[lab[1]].dropped_cap == 1
    assert stats.ports[lab[1]].accepted == 1
    assert stats.active == 0


def test_busy_port_closes_everything_and_exits_nonzero(lab, capsys):
    busy = socket.socket()
    busy.bind(("127.0.0.1", lab[1]))
    busy.listen(1)
    try:
        assert rx.main(["--seconds", "5"]) == 1
    finally:
        busy.close()
    out = capsys.readouterr()
    assert "ready" not in out.out
    assert str(lab[1]) in out.err
    for port in (lab[0], lab[2]):  # the ports bound before the failure were released
        probe = socket.socket()
        probe.bind(("127.0.0.1", port))
        probe.close()


def test_run_time_ends_and_final_counts_are_printed(lab, capsys):
    async def scenario():
        stats = rx.Stats()
        ready = asyncio.Event()
        task = asyncio.create_task(rx.serve(1.5, stats, ready))
        await ready.wait()
        await client(lab[0], b"x")
        await client(lab[0], b"y")
        await client(lab[2], b"z")
        t0 = time.monotonic()
        await task  # ends by itself
        return time.monotonic() - t0

    assert asyncio.run(scenario()) < 2.5
    out = capsys.readouterr().out
    assert "stopped by run time" in out
    rows = {
        int(p[0]): p[1:]
        for p in (l.split() for l in out.splitlines())
        if p and p[0].isdigit()
    }
    assert rows[lab[0]] == ["2", "0", "0"]
    assert rows[lab[1]] == ["0", "0", "0"]
    assert rows[lab[2]] == ["1", "0", "0"]
    assert "total" in out and "rejected_source" in out and "dropped_cap" in out


def test_interrupt_prints_final_counts(lab, capsys):
    async def scenario():
        task, _ = await start(30)
        await client(lab[1], b"x")
        task.cancel()  # what Ctrl+C does to the main task
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    out = capsys.readouterr().out
    assert "stopped by interrupt" in out
    assert str(lab[1]) in out


def test_main_returns_zero_and_releases_ports(lab, capsys):
    assert rx.main(["--seconds", "1"]) == 0
    assert "stopped by run time" in capsys.readouterr().out
    probe = socket.socket()
    probe.bind(("127.0.0.1", lab[0]))
    probe.close()
