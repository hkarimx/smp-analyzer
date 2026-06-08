"""Tests voor de command line interface."""
from smp_analyzer.cli import build_parser


def test_build_parser_has_dataset_argument():
    parser = build_parser()
    args = parser.parse_args(["mock_dataset.json"])
    assert args.dataset == "mock_dataset.json"
    assert args.suspicious_hosts is False
    assert args.retransmissions is False
    assert args.port_scan is False
    assert args.all is False


def test_build_parser_options():
    parser = build_parser()
    args = parser.parse_args([
        "mock_dataset.json",
        "--suspicious-hosts",
        "--retransmissions",
        "--port-scan",
        "--all"
    ])
    assert args.dataset == "mock_dataset.json"
    assert args.suspicious_hosts is True
    assert args.retransmissions is True
    assert args.port_scan is True
    assert args.all is True

