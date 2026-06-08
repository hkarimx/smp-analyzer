"""Module voor het formatteren en printen van analyse-resultaten."""


def print_header(title: str) -> None:
    """Print een gestyled sectie-header.

    Args:
        title: Titel van de sectie.
    """
    print(f"\n{'=' * 50}")
    print(f"  {title}")
    print(f"{'=' * 50}")


def print_results(results: dict, label: str) -> None:
    """Print een dict van resultaten als overzichtelijke tabel.

    Args:
        results: Dict van {ip: waarde}.
        label: Eenheidslabel achter de waarde (bijv. 'pakketten').
    """
    if not results:
        print("  Geen resultaten gevonden.")
        return
    for ip, count in results.items():
        print(f"  {ip:<20} {count} {label}")


def print_summary(total_packets: int, total_hosts: int) -> None:
    """Print een samenvattingsregel onderaan het rapport.

    Args:
        total_packets: Totaal aantal geanalyseerde pakketten.
        total_hosts: Totaal aantal unieke hosts.
    """
    print(f"\n{'-' * 50}")
    print(f"  Totaal geanalyseerd: {total_packets} pakketten")
    print(f"  Unieke hosts:        {total_hosts}")
    print(f"{'-' * 50}")
