"""Module voor het inlezen en parsen van de netwerk-dataset."""
import json
from smp_analyzer.models import Packet


def load_packets(path: str) -> list[Packet]:
    """Laad JSON dataset en geef een lijst van Packet objecten terug.

    Args:
        path: Pad naar het JSON-databestand.

    Returns:
        Lijst van Packet objecten.
    """
    with open(path, "r") as f:
        data = json.load(f)
    return [Packet.from_layers(pkt["_source"]["layers"]) for pkt in data]
