"""NFStream flow capture, ML scoring and flow <-> connection linking.

Roadmap: R6. One NFStreamer per internal interface, nf-lite-1 features via nexus_ml,
interface dedupe (duplicate_of), reverse direction and network_alerts (section 5.4-5.5).
Runs as its own process (nexus-flows.service). Depends on Bashar's nexus_ml.

Step V2 (this file so far): the packet-size plugin and NFStreamer settings from
contracts/flow-features.md, and flow -> NfLite1. The capture loop, flow linking, scoring and
network alerts are TODO (later R6 steps).
"""

from __future__ import annotations

from typing import Any

from nexus_ml.features import FEATURE_ORDER, from_nflow
from nfstream import NFPlugin, NFStreamer

from nexus_contracts import NfLite1

# contracts/flow-features.md, "NFStreamer settings on the gateway". accounting_mode=1 counts
# IP sizes, which is what the dataset's byte and packet-size columns use.
STREAMER_SETTINGS: dict[str, Any] = {
    "statistical_analysis": True,
    "splt_analysis": 0,
    "n_dissections": 20,
    "idle_timeout": 15,
    "active_timeout": 60,
    "accounting_mode": 1,
}


class PacketSizeBins(NFPlugin):
    """Counts packets per IP-size bin to reproduce NUM_PKTS_* dataset columns.

    Copied from contracts/flow-features.md. A packet above 1514 bytes (for example a coalesced
    segment when the capture NIC has GRO/LRO on) falls into no bin.
    """

    BINS = (
        (0, 128, "b128"),
        (128, 256, "b256"),
        (256, 512, "b512"),
        (512, 1024, "b1024"),
        (1024, 1514, "b1514"),
    )

    def on_init(self, packet, flow):
        for _, _, name in self.BINS:
            setattr(flow.udps, name, 0)
        self.on_update(packet, flow)

    def on_update(self, packet, flow):
        size = packet.ip_size
        for low, high, name in self.BINS:
            if low < size <= high:
                setattr(flow.udps, name, getattr(flow.udps, name) + 1)
                break


def make_streamer(source: str) -> NFStreamer:
    """An NFStreamer with the contract settings, on an interface name or a pcap path."""
    return NFStreamer(source=source, udps=PacketSizeBins(), **STREAMER_SETTINGS)


def flow_features(flow: Any) -> NfLite1:
    """nf-lite-1 features of one expired NFStream flow (raises ValueError if invalid)."""
    return NfLite1(**dict(zip(FEATURE_ORDER, from_nflow(flow), strict=True)))
