"""Analyse klasse voor netwerk-traffic dataset."""
from collections import Counter
from smp_analyzer.models import Packet


class PacketAnalyzer:
    """Analyseert netwerkpakketten op verdacht gedrag en statistieken."""

    SUSPICIOUS_RULES = {"Bad TCP", "TCP RST", "TCP SYN/FIN"}

    def __init__(self, packets: list[Packet]):
        """Initialiseer met een lijst van Packet objecten.

        Args:
            packets: Lijst van Packet objecten.
        """
        self.packets = packets

    def suspicious_hosts(self) -> dict:
        """Geeft top-10 hosts met de meeste verdachte pakketten.

        Returns:
            Dict van {ip: aantal} gesorteerd van hoog naar laag.
        """
        counter = Counter()
        for pkt in self.packets:
            if pkt.coloring_rule in self.SUSPICIOUS_RULES:
                counter[pkt.src_ip] += 1
        return dict(counter.most_common(10))

    def retransmissions_per_host(self) -> dict:
        """Telt TCP retransmissions per bron-IP.

        Returns:
            Dict van {ip: aantal} gesorteerd van hoog naar laag.
        """
        counter = Counter()
        for pkt in self.packets:
            if pkt.has_retransmission:
                counter[pkt.src_ip] += 1
        return dict(counter.most_common(10))

    def port_scan_detection(self) -> dict:
        """Detecteert mogelijke port scans per bron-IP.

        Returns:
            Dict van {ip: aantal_unieke_poorten} gesorteerd van hoog naar laag.
        """
        host_ports: dict[str, set] = {}
        for pkt in self.packets:
            if pkt.src_ip and pkt.dst_port:
                host_ports.setdefault(pkt.src_ip, set()).add(pkt.dst_port)
        sorted_hosts = sorted(host_ports.items(), key=lambda x: -len(x[1]))
        return {ip: len(ports) for ip, ports in sorted_hosts[:10]}

