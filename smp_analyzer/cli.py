"""Command line interface voor de SMP netwerk analyzer."""
import argparse
from smp_analyzer.loader import load_packets
from smp_analyzer.analyzer import PacketAnalyzer
from smp_analyzer import report


def build_parser() -> argparse.ArgumentParser:
    """Maak de argument parser aan met alle opties.

    Returns:
        Geconfigureerde ArgumentParser.
    """
    parser = argparse.ArgumentParser(
        description="Analyseer netwerk-traffic dataset op verdacht gedrag."
    )
    parser.add_argument(
        "dataset",
        help="Pad naar het JSON-databestand (bijv. dataset.json)"
    )
    parser.add_argument(
        "--suspicious-hosts",
        action="store_true",
        help="Toon top-10 hosts met de meeste verdachte pakketten"
    )
    parser.add_argument(
        "--retransmissions",
        action="store_true",
        help="Toon TCP retransmissions per host"
    )
    parser.add_argument(
        "--port-scan",
        action="store_true",
        help="Detecteer mogelijke port scans per host"
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Voer alle analyses uit"
    )
    return parser


def main():
    """Start de CLI en voer de gevraagde analyses uit."""
    parser = build_parser()
    args = parser.parse_args()
    packets = load_packets(args.dataset)
    analyzer = PacketAnalyzer(packets)
    run_all = args.all

    no_args = not any([args.suspicious_hosts, args.retransmissions,
                       args.port_scan, args.all])
    if no_args:
        print("Geen analyse geselecteerd. Gebruik --help voor opties.")
        parser.print_help()
        return

    if args.suspicious_hosts or run_all:
        report.print_header("Verdachte hosts (Bad TCP / RST / SYN-FIN)")
        report.print_results(analyzer.suspicious_hosts(), "verdachte pakketten")

    if args.retransmissions or run_all:
        report.print_header("TCP retransmissions per host")
        report.print_results(analyzer.retransmissions_per_host(), "retransmissions")

    if args.port_scan or run_all:
        report.print_header("Port scan detectie (unieke poorten per host)")
        report.print_results(analyzer.port_scan_detection(), "unieke poorten")

    unique_hosts = len({pkt.src_ip for pkt in packets})
    report.print_summary(len(packets), unique_hosts)
