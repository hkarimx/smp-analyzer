"""Tests voor de PacketAnalyzer klasse."""
from smp_analyzer.analyzer import PacketAnalyzer
from smp_analyzer.models import Packet


def make_packet(coloring_rule="HTTP", src_ip="192.168.0.1",
                dst_port="80", has_retransmission=False):
    """Helperfunctie om snel een Packet aan te maken."""
    return Packet(
        src_ip=src_ip, dst_ip="192.168.0.34",
        src_port="12345", dst_port=dst_port,
        protocol="tcp", coloring_rule=coloring_rule,
        has_retransmission=has_retransmission,
    )


# ── suspicious_hosts ──────────────────────────────────────────────────────────

def test_suspicious_hosts_returns_dict():
    result = PacketAnalyzer([make_packet("Bad TCP")]).suspicious_hosts()
    assert isinstance(result, dict)


def test_suspicious_hosts_counts_bad_tcp():
    packets = [make_packet("Bad TCP"), make_packet("Bad TCP")]
    result = PacketAnalyzer(packets).suspicious_hosts()
    assert result["192.168.0.1"] == 2


def test_suspicious_hosts_excludes_http():
    result = PacketAnalyzer([make_packet("HTTP")]).suspicious_hosts()
    assert "192.168.0.1" not in result


def test_suspicious_hosts_empty():
    assert PacketAnalyzer([]).suspicious_hosts() == {}


# ── retransmissions_per_host ──────────────────────────────────────────────────

def test_retransmissions_returns_dict():
    result = PacketAnalyzer([make_packet()]).retransmissions_per_host()
    assert isinstance(result, dict)


def test_retransmissions_counts_correctly():
    packets = [make_packet(has_retransmission=True)]
    result = PacketAnalyzer(packets).retransmissions_per_host()
    assert result["192.168.0.1"] == 1


def test_retransmissions_excludes_normal():
    result = PacketAnalyzer([make_packet()]).retransmissions_per_host()
    assert "192.168.0.1" not in result


def test_retransmissions_empty():
    assert PacketAnalyzer([]).retransmissions_per_host() == {}


# ── port_scan_detection ───────────────────────────────────────────────────────

def test_port_scan_returns_dict():
    result = PacketAnalyzer([make_packet()]).port_scan_detection()
    assert isinstance(result, dict)


def test_port_scan_counts_unique_ports():
    packets = [make_packet(dst_port=str(p)) for p in range(1, 11)]
    result = PacketAnalyzer(packets).port_scan_detection()
    assert result["192.168.0.1"] == 10


def test_port_scan_empty():
    assert PacketAnalyzer([]).port_scan_detection() == {}


