"""Datamodellen voor netwerk-pakketten."""
from dataclasses import dataclass

@dataclass
class Packet:
    """Representeert één netwerkpakket uit de dataset."""

    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    protocol: str
    coloring_rule: str
    has_retransmission: bool

    @staticmethod
    def from_layers(layers: dict) -> "Packet":
        """Maak een Packet aan vanuit een pakket-lagen dict.

        Args:
            layers: Dict met frame/ip/tcp lagen van één pakket.

        Returns:
            Ingevuld Packet object.
        """
        ip = layers.get("ip", {})
        tcp = layers.get("tcp", {})
        frame = layers.get("frame", {})

        analysis = tcp.get("tcp.analysis", {})
        flags = {}
        if isinstance(analysis, dict):
            flags = analysis.get("tcp.analysis.flags", {})

        expert = flags.get("_ws.expert", {}) if isinstance(flags, dict) else {}
        has_retrans = isinstance(flags, dict) and (
            "tcp.analysis.retransmission" in flags
            or (isinstance(expert, dict) and "tcp.analysis.retransmission" in expert)
        )

        return Packet(
            src_ip=ip.get("ip.src", ""),
            dst_ip=ip.get("ip.dst", ""),
            src_port=tcp.get("tcp.srcport", ""),
            dst_port=tcp.get("tcp.dstport", ""),
            protocol=frame.get("frame.protocols", ""),
            coloring_rule=frame.get("frame.coloring_rule.name", ""),
            has_retransmission=has_retrans,
        )
