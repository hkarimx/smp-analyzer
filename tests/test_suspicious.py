"""Tests specifiek voor verdachte host detectie."""
from smp_analyzer.analyzer import PacketAnalyzer
from smp_analyzer.models import Packet


def make_packet(rule, ip):
    return Packet(src_ip=ip, dst_ip="x", src_port="1",
                  dst_port="80", protocol="tcp",
                  coloring_rule=rule, has_retransmission=False)


def test_tcp_rst_is_suspicious():
    result = PacketAnalyzer([make_packet("TCP RST", "1.1.1.1")]).suspicious_hosts()
    assert "1.1.1.1" in result


def test_tcp_synfin_is_suspicious():
    result = PacketAnalyzer([make_packet("TCP SYN/FIN", "1.1.1.2")]).suspicious_hosts()
    assert "1.1.1.2" in result


def test_http_is_not_suspicious():
    result = PacketAnalyzer([make_packet("HTTP", "1.1.1.3")]).suspicious_hosts()
    assert "1.1.1.3" not in result


def test_top_10_limit():
    packets = [make_packet("Bad TCP", f"10.0.0.{i}") for i in range(20)]
    result = PacketAnalyzer(packets).suspicious_hosts()
    assert len(result) <= 10
