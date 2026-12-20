# Network Intrusion Detection System

A Python-based, rule-driven educational intrusion detection system (IDS). It passively analyzes network packet metadata and reports suspicious patterns to the console and a JSON Lines log.

**Status:** Starter prototype. The sample traffic is synthetic. No production deployment, real-user adoption, or detection accuracy is claimed.

## Features

- Sliding-window detection of possible TCP port scans, TCP SYN bursts, and ICMP bursts
- Independent tracking of source/destination pairs and configurable alert cooldowns
- Offline CSV replay without external dependencies
- Optional PCAP analysis and passive live network capture with Scapy
- Structured alert logging, sample data, and automated tests

## Quick start

Python 3.10 or later is required.

Run the built-in offline demonstration:

```bash
python ids.py csv examples/sample_traffic.csv
```

The sample contains only fictional packet metadata. The command does not transmit packets. Expect three alerts. Alerts are appended to `alerts.jsonl`; remove the log before another demonstration if you want a fresh file.

Run unit tests:

```bash
python -m unittest discover -s tests -v
```

## Optional capture modes

Install Scapy:

```bash
python -m pip install -r requirements.txt
```

Analyze an existing authorized capture:

```bash
python ids.py pcap capture.pcap
```

Capture passively for 60 seconds, on a network and interface you have permission to monitor:

```bash
python ids.py live --seconds 60
```

Use `--interface INTERFACE_NAME` after `live` to specify an interface. Live capture may require OS-specific packet-capture support (such as Npcap on Windows) and appropriate privileges. Only the packet metadata is used; the application does not transmit traffic or store raw packets. Never publish private captures, IPs, credentials, or alert logs.

## Architecture

```text
CSV replay / capture file / live network
                 |
          Packet metadata
                 |
            Rule engine
                 |
      Console + JSONL alert log
```

The default rolling window is 10 seconds. A rule alerts on at least 10 distinct TCP SYN destination ports, 30 initial TCP SYN packets, or 25 ICMP packets for a single source/destination pair. Counts for SYN and ICMP are capped at the threshold to limit per-flow queue memory. The default cooldown is 30 seconds per rule and flow.

Example custom configuration:

```bash
python ids.py --window 15 --port-threshold 12 --output logs/alerts.jsonl csv examples/sample_traffic.csv
```

Global options go before the input mode. Run `python ids.py --help` for available settings.

## Limitations

This is a threshold-based prototype. It can produce false positives and miss attacks; alerts indicate potential anomalies, not confirmed intrusions. It does not reconstruct TCP connections, inspect payloads, identify malware, block traffic, or detect distributed attacks across flows. It sees only traffic available to its interface. State can grow with the number of active flows and is not suitable for unbounded production traffic. Capture timestamps that go backwards are skipped. Scapy capture modes require separate testing on the target platform. Live capture should be used only on a network you own or are explicitly authorized to monitor.
