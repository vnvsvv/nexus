"""Read one isolated, short IPv4/TCP L1 exchange without NFStream or gateway data."""

from bisect import bisect_left
from datetime import UTC, datetime, timedelta
from pathlib import Path


def pcap_row(path: str) -> dict:
    try:
        from scapy.error import Scapy_Exception
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.utils import PcapReader
    except ImportError as exc:
        raise ValueError("install the ml[lab] extra to read a capture") from exc

    if not Path(path).is_file():
        raise ValueError("expected a saved pcap file")
    # One entry per direction, client first. Never seed counters from the API.
    sizes = [0, 0]
    counts = [0, 0]
    flags = [0, 0]
    first = [None, None]
    last = [None, None]
    bins = [0] * 5
    low, high = 65536, 0
    client = server = None
    previous = None
    try:
        with PcapReader(path) as packets:
            for frame in packets:
                if not isinstance(frame, Ether) or not isinstance(frame.payload, IP):
                    raise ValueError("expected a filtered Ethernet IPv4 capture")
                ip = frame.payload
                if ip.frag or ip.flags.MF or not isinstance(ip.payload, TCP):
                    raise ValueError("expected unfragmented TCP")
                tcp = ip.payload
                n = ip.len
                if n < 4 * (ip.ihl + tcp.dataofs) or len(ip.original) < n:
                    raise ValueError("truncated or invalid IP packet")
                src = (ip.src, tcp.sport)
                dst = (ip.dst, tcp.dport)
                mask = int(tcp.flags) & 255
                ms = int(frame.time * 1000)
                if client is None:
                    if not mask & 2 or mask & 16:
                        raise ValueError("capture must start with the client SYN")
                    client, server = src, dst
                elif mask & 2 and not mask & 16:
                    raise ValueError("ambiguous capture: repeated client SYN")
                if (src, dst) == (client, server):
                    d = 0
                elif (src, dst) == (server, client):
                    d = 1
                else:
                    raise ValueError("ambiguous capture: multiple TCP tuples")
                if previous is not None:
                    if ms < previous:
                        raise ValueError("out-of-order capture timestamps")
                    if ms - previous >= 15000 or ms - first[0] >= 60000:
                        raise ValueError(
                            "flow reaches a gateway timeout; use one short exchange"
                        )
                previous = ms
                if first[d] is None:
                    if d == 1 and mask & 18 != 18:
                        raise ValueError("missing server SYN-ACK")
                    first[d] = ms
                last[d] = ms
                counts[d] += 1
                sizes[d] += n
                flags[d] |= mask
                low, high = min(low, n), max(high, n)
                index = bisect_left((128, 256, 512, 1024, 1514), n)
                if index < len(bins):
                    bins[index] += 1
    except Scapy_Exception as exc:
        raise ValueError("unreadable pcap") from exc

    if not counts[1] or not ((flags[0] | flags[1]) & 4 or flags[0] & flags[1] & 1):
        raise ValueError("need both directions and a TCP close (two FINs or RST)")
    start = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=first[0])
    return {
        "FIRST_SEEN_UTC": start.isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        ),
        "IPV4_SRC_ADDR": client[0],
        "L4_SRC_PORT": client[1],
        "IPV4_DST_ADDR": server[0],
        "L4_DST_PORT": server[1],
        "PROTOCOL": 6,
        "IN_BYTES": sizes[0],
        "OUT_BYTES": sizes[1],
        "IN_PKTS": counts[0],
        "OUT_PKTS": counts[1],
        "FLOW_DURATION_MILLISECONDS": previous - first[0],
        "DURATION_IN": last[0] - first[0],
        "DURATION_OUT": last[1] - first[1],
        "TCP_FLAGS": flags[0] | flags[1],
        "CLIENT_TCP_FLAGS": flags[0],
        "SERVER_TCP_FLAGS": flags[1],
        "SHORTEST_FLOW_PKT": low,
        "LONGEST_FLOW_PKT": high,
        "NUM_PKTS_UP_TO_128_BYTES": bins[0],
        "NUM_PKTS_128_TO_256_BYTES": bins[1],
        "NUM_PKTS_256_TO_512_BYTES": bins[2],
        "NUM_PKTS_512_TO_1024_BYTES": bins[3],
        "NUM_PKTS_1024_TO_1514_BYTES": bins[4],
    }
