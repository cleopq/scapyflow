# scapy-flow

A small terminal-based network traffic monitor built with Scapy and Rich. It captures packets from the active interface, displays a live traffic table, and reports protocol distribution, top talkers, and the busiest source-to-destination flows.

## Requirements

- Python 3.12+
- Administrator/root privileges for packet capture
- [uv](https://docs.astral.sh/uv/) (recommended)

## Run

```bash
uv sync
uv run python main.py
```

Enter the capture duration in minutes when prompted. The tool automatically selects Scapy's working network interface.

## Output

- Live packet stream: protocol, addresses, ports, and packet size
- Protocol percentage breakdown
- Top sender and receiver by transferred bytes
- Five busiest source-to-destination flows

> Only capture traffic on networks and systems you are authorized to monitor.
