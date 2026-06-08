# SMP Analyzer

Een command line tool voor het analyseren van netwerk-traffic datasets
op verdacht gedrag en beveiligingsincidenten.

Gebouwd als eindopdracht voor Systems & Middleware Programming (HBO-ICT,
Hogeschool van Amsterdam).

---

## Analysevragen & Specificaties

### Vraag 1 — Welke hosts sturen de meeste verdachte pakketten?

**Probleemstelling:** In de dataset zitten pakketten die door Wireshark
gemarkeerd zijn als verdacht. Door deze per bron-IP te tellen kunnen we
de meest verdachte hosts identificeren.

**Gebruikte velden:** `frame.coloring_rule.name`

**Verdacht = een van de volgende regels:**
- `Bad TCP` — TCP-fouten zoals duplicate ACKs
- `TCP RST` — geforceerde verbindingsreset
- `TCP SYN/FIN` — ongeldige vlagcombinatie, typisch bij aanvallen

**Specificaties:**
- Het programma telt verdachte pakketten per bron-IP
- Alleen pakketten met een verdachte coloring rule worden meegeteld
- Normale pakketten (`HTTP`, `TCP`) worden niet meegeteld
- Output toont top-10 hosts gesorteerd van hoog naar laag

---

### Vraag 2 — Hoeveel TCP retransmissions verstuurt elke host?

**Probleemstelling:** TCP retransmissions ontstaan wanneer pakketten
verloren gaan. Een hoog aantal bij één host kan wijzen op een aanval
(bijv. SYN flood) of een slechte verbinding.

**Gebruikte velden:** `tcp.analysis.flags.tcp.analysis.retransmission`

**Specificaties:**
- Het programma detecteert pakketten met een retransmission flag
- Retransmissions worden geteld per bron-IP
- Pakketten zonder retransmission flag worden niet meegeteld
- Output toont top-10 hosts gesorteerd van hoog naar laag

---

### Vraag 3 — Welke hosts voeren mogelijk een port scan uit?

**Probleemstelling:** Een host die veel unieke destination-poorten
benadert voert mogelijk een port scan uit. Dit is een veelgebruikte
techniek om open diensten op een server te ontdekken voor een aanval.

**Gebruikte velden:** `ip.src`, `tcp.dstport`

**Specificaties:**
- Het programma telt unieke destination-poorten per bron-IP
- Hoe meer unieke poorten, hoe verdachter de host
- Output toont top-10 hosts gesorteerd van hoog naar laag

---

## Installatie

```bash
pip install -r requirements.txt
```

---

## Gebruik

### Via module (aanbevolen)

```bash
python -m smp_analyzer <dataset> [opties]
```

### Via script in de root

```bash
python smp-analyzer.py <dataset> [opties]
```

### Opties

| Optie               | Beschrijving                                    |
|---------------------|-------------------------------------------------|
| `--suspicious-hosts` | Vraag 1: hosts met meeste verdachte pakketten  |
| `--retransmissions` | Vraag 2: TCP retransmissions per host           |
| `--port-scan`       | Vraag 3: mogelijke port scans per host          |
| `--all`             | Voert alle drie de analyses uit                 |
| `--help`            | Toont het help menu                             |

### Voorbeelden

```bash
# Alle analyses uitvoeren
python smp-analyzer.py dataset.json --all

# Alleen verdachte hosts
python smp-analyzer.py dataset.json --suspicious-hosts

# Alleen TCP retransmissions
python smp-analyzer.py dataset.json --retransmissions

# Alleen port scan detectie
python smp-analyzer.py dataset.json --port-scan

# Combineren
python smp-analyzer.py dataset.json --suspicious-hosts --port-scan

# Help menu
python smp-analyzer.py --help
```

---

## Projectstructuur

```
smp-analyzer/
├── smp_analyzer/           # Hoofd package
│   ├── __init__.py         # Package definitie (markeert map als package)
│   ├── __main__.py         # Startpunt via python -m smp_analyzer
│   ├── models.py           # Packet dataclass (datamodel)
│   ├── loader.py           # JSON dataset inlezen en parsen
│   ├── analyzer.py         # Analyse logica (PacketAnalyzer class)
│   ├── cli.py              # Command line interface (argparse)
│   └── report.py           # Output formattering en rapportage
├── tests/
│   ├── test_analyzer.py    # Tests voor alle 3 analyses (positief + negatief)
│   ├── test_loader.py      # Tests voor dataset loader en Packet.from_layers
│   ├── test_cli.py         # Tests voor de argument parser
│   └── test_suspicious.py  # Extra tests voor verdachte host detectie
├── conftest.py             # Pytest pad configuratie (sys.path fix)
├── smp-analyzer.py         # Startpunt vanuit de root (wrapper)
├── requirements.txt        # Benodigde packages (pytest)
└── readme.md               # Documentatie
```

---

## Tests uitvoeren

```bash
pytest tests/ -v
```

Verwachte output: **23 passed**

De testsuite dekt 4 modules met zowel positieve als negatieve tests:

| Testbestand          | Wat getest wordt                                 | Aantal |
|----------------------|--------------------------------------------------|--------|
| `test_analyzer.py`   | `suspicious_hosts`, `retransmissions`, `port_scan` | 11     |
| `test_loader.py`     | JSON laden, `Packet.from_layers`, foutafhandeling  | 6      |
| `test_cli.py`        | Argument parser opties en standaardwaarden         | 2      |
| `test_suspicious.py` | Verdachte regels, normale traffic, top-10 limiet   | 4      |

