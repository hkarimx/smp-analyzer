"""Tests voor de loader module."""
import json
import os
import pytest
from smp_analyzer.loader import load_packets
from smp_analyzer.models import Packet

TEST_FILE = os.path.join(os.path.dirname(__file__), "tmp_test_data.json")

TEST_DATA = [
    {
        "_source": {
            "layers": {
                "frame": {
                    "frame.protocols": "tcp",
                    "frame.coloring_rule.name": "HTTP"
                },
                "ip": {"ip.src": "10.0.0.1", "ip.dst": "10.0.0.2"},
                "tcp": {"tcp.srcport": "12345", "tcp.dstport": "80"}
            }
        }
    }
]


@pytest.fixture(autouse=True)
def setup_and_teardown():
    """Maak testbestand aan voor elke test en verwijder het daarna."""
    with open(TEST_FILE, "w") as f:
        json.dump(TEST_DATA, f)
    yield
    if os.path.exists(TEST_FILE):
        os.remove(TEST_FILE)


def test_load_packets_returns_list():
    result = load_packets(TEST_FILE)
    assert isinstance(result, list)


def test_load_packets_returns_packet_objects():
    result = load_packets(TEST_FILE)
    assert isinstance(result[0], Packet)


def test_load_packets_correct_src_ip():
    result = load_packets(TEST_FILE)
    assert result[0].src_ip == "10.0.0.1"


def test_load_packets_file_not_found():
    with pytest.raises(FileNotFoundError):
        load_packets("bestaat_niet.json")


def test_packet_from_layers_with_nested_retransmission():
    layers = {
        "frame": {
            "frame.protocols": "eth:ethertype:ip:tcp",
            "frame.coloring_rule.name": "Bad TCP"
        },
        "ip": {"ip.src": "192.168.0.1", "ip.dst": "192.168.0.34"},
        "tcp": {
            "tcp.srcport": "12345",
            "tcp.dstport": "80",
            "tcp.analysis": {
                "tcp.analysis.flags": {
                    "_ws.expert": {
                        "tcp.analysis.retransmission": "",
                        "_ws.expert.message": "This frame is a (suspected) retransmission"
                    }
                }
            }
        }
    }
    packet = Packet.from_layers(layers)
    assert packet.has_retransmission is True


def test_packet_from_layers_with_direct_retransmission():
    layers = {
        "frame": {
            "frame.protocols": "eth:ethertype:ip:tcp",
            "frame.coloring_rule.name": "Bad TCP"
        },
        "ip": {"ip.src": "192.168.0.1", "ip.dst": "192.168.0.34"},
        "tcp": {
            "tcp.srcport": "12345",
            "tcp.dstport": "80",
            "tcp.analysis": {
                "tcp.analysis.flags": {
                    "tcp.analysis.retransmission": ""
                }
            }
        }
    }
    packet = Packet.from_layers(layers)
    assert packet.has_retransmission is True

