"""Educational network intrusion detection system (passive, IPv4/IPv6)."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from math import isfinite
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class PacketEvent:
    timestamp: float
    source: str
    destination: str
    protocol: str
    destination_port: int | None = None
    tcp_flags: str = ""

    @classmethod
    def from_row(cls, row: dict[str, str]) -> "PacketEvent":
        port = row.get("destination_port", "").strip()
        return cls(
            timestamp=float(row["timestamp"]),
            source=str(ipaddress.ip_address(row["source"])),
            destination=str(ipaddress.ip_address(row["destination"])),
            protocol=row["protocol"].upper(),
            destination_port=int(port) if port else None,
            tcp_flags=row.get("tcp_flags", "").upper(),
        )

    def __post_init__(self) -> None:
        if not isfinite(self.timestamp) or self.timestamp < 0:
            raise ValueError("Invalid timestamp")
        ipaddress.ip_address(self.source)
        ipaddress.ip_address(self.destination)
        if self.destination_port is not None and not 0 <= self.destination_port <= 65535:
            raise ValueError("Invalid destination port")


@dataclass(frozen=True)
class Config:
    window: float = 10.0
    port_threshold: int = 10
    syn_threshold: int = 30
    icmp_threshold: int = 25
    cooldown: float = 30.0

    def __post_init__(self) -> None:
        if (
            not isfinite(self.window)
            or not isfinite(self.cooldown)
            or self.window <= 0
            or self.cooldown < 0
            or min(self.port_threshold, self.syn_threshold, self.icmp_threshold) < 1
        ):
            raise ValueError("Thresholds and window must be positive; cooldown must be nonnegative")


@dataclass(frozen=True)
class Alert:
    timestamp: str
    rule: str
    severity: str
    source: str
    destination: str
    observed_count: int
    window_seconds: float
    message: str


@dataclass
class Flow:
    ports: dict[int, float] = field(default_factory=dict)
    syn: deque[float] = field(default_factory=deque)
    icmp: deque[float] = field(default_factory=deque)
    last_alert: dict[str, float] = field(default_factory=dict)
    last_seen: float = 0.0


class Detector:
    """Track attempts per source/destination pair in a sliding time window."""

    def __init__(self, config: Config = Config()) -> None:
        self.config = config
        self.flows: dict[tuple[str, str], Flow] = {}
        self.last_time = -1.0
        self.last_sweep = -1.0
        self.events_seen = 0
        self.alerts_emitted = 0

    def process(self, event: PacketEvent) -> list[Alert]:
        now = event.timestamp
        if now < self.last_time:
            raise ValueError("Events must be processed in timestamp order")
        self.last_time = now
        self.events_seen += 1
        cfg = self.config

        # Periodically remove inactive flow state. No payload data is retained.
        if self.last_sweep < 0 or now - self.last_sweep >= cfg.window:
            retention = max(cfg.window, cfg.cooldown)
            self.flows = {
                key: state for key, state in self.flows.items()
                if now - state.last_seen <= retention
            }
            self.last_sweep = now

        flow = self.flows.setdefault((event.source, event.destination), Flow())
        flow.last_seen = now
        cutoff = now - cfg.window
        flow.ports = {port: seen for port, seen in flow.ports.items() if seen >= cutoff}
        for queue in (flow.syn, flow.icmp):
            while queue and queue[0] < cutoff:
                queue.popleft()

        alerts: list[Alert] = []

        def check(rule: str, count: int, threshold: int, severity: str, message: str) -> None:
            if count < threshold:
                return
            previous = flow.last_alert.get(rule, float("-inf"))
            if now - previous < cfg.cooldown:
                return
            flow.last_alert[rule] = now
            alerts.append(Alert(
                timestamp=datetime.fromtimestamp(now, timezone.utc).isoformat(),
                rule=rule,
                severity=severity,
                source=event.source,
                destination=event.destination,
                observed_count=count,
                window_seconds=cfg.window,
                message=message,
            ))

        # Initial TCP SYN attempts only, not SYN-ACK replies.
        if event.protocol == "TCP" and "S" in event.tcp_flags and "A" not in event.tcp_flags:
            if event.destination_port is not None:
                flow.ports[event.destination_port] = now
            flow.syn.append(now)
            # Keep enough recent observations to meet the threshold without an
            # unbounded per-flow packet queue. Alert counts are threshold-capped.
            while len(flow.syn) > cfg.syn_threshold:
                flow.syn.popleft()
            check("possible_port_scan", len(flow.ports), cfg.port_threshold, "medium",
                  "Many distinct TCP destination ports contacted in a short window.")
            check("possible_syn_burst", len(flow.syn), cfg.syn_threshold, "high",
                  "Many initial TCP SYN packets observed; investigate connection activity.")

        if event.protocol in {"ICMP", "ICMPV6"}:
            flow.icmp.append(now)
            while len(flow.icmp) > cfg.icmp_threshold:
                flow.icmp.popleft()
            check("possible_icmp_burst", len(flow.icmp), cfg.icmp_threshold, "medium",
                  "Many ICMP packets observed; investigate network activity.")

        self.alerts_emitted += len(alerts)
        return alerts


def read_csv(path: Path) -> Iterable[PacketEvent]:
    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        required = {"timestamp", "source", "destination", "protocol", "destination_port", "tcp_flags"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("CSV must contain: " + ", ".join(sorted(required)))
        for row in reader:
            try:
                yield PacketEvent.from_row(row)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ValueError(f"CSV line {reader.line_num}: {exc}") from exc


def packet_to_event(packet) -> PacketEvent | None:
    """Convert a Scapy packet to metadata; ignore non-IP packets."""
    from scapy.all import IP, IPv6, TCP, UDP, ICMP

    if IP in packet:
        ip = packet[IP]
        icmp = ICMP in packet
    elif IPv6 in packet:
        ip = packet[IPv6]
        # IPv6 header can be followed by extension headers; look through layers.
        layer = ip.payload
        icmp = False
        while layer and layer.__class__.__name__ != "NoPayload":
            if layer.__class__.__name__.startswith("ICMPv6"):
                icmp = True
                break
            layer = layer.payload
    else:
        return None

    protocol = "OTHER"
    port = None
    flags = ""
    # Inspect the first IP payload and any IPv6 extension headers rather
    # than classifying quoted TCP/UDP headers inside ICMP error messages.
    layer = ip.payload
    while layer.__class__.__name__.startswith("IPv6ExtHdr"):
        layer = layer.payload
    if isinstance(layer, TCP):
        protocol, port, flags = "TCP", int(layer.dport), str(layer.flags)
    elif isinstance(layer, UDP):
        protocol, port = "UDP", int(layer.dport)
    elif icmp:
        protocol = "ICMP" if IP in packet else "ICMPV6"
    return PacketEvent(float(packet.time), str(ip.src), str(ip.dst), protocol, port, flags)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=Path("alerts.jsonl"), help="Append-only JSON Lines log")
    p.add_argument("--window", type=float, default=10.0)
    p.add_argument("--port-threshold", type=int, default=10)
    p.add_argument("--syn-threshold", type=int, default=30)
    p.add_argument("--icmp-threshold", type=int, default=25)
    p.add_argument("--cooldown", type=float, default=30.0)
    commands = p.add_subparsers(dest="mode", required=True)
    replay = commands.add_parser("csv", help="Analyze timestamp-sorted CSV packet metadata")
    replay.add_argument("file", type=Path)
    pcap = commands.add_parser("pcap", help="Analyze a local capture file with Scapy")
    pcap.add_argument("file", type=Path)
    live = commands.add_parser("live", help="Passively monitor an authorized network interface")
    live.add_argument("--interface", help="Network interface name; defaults to Scapy's default")
    live.add_argument("--seconds", type=int, default=60, help="Capture duration (positive seconds)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        detector = Detector(Config(args.window, args.port_threshold, args.syn_threshold,
                                   args.icmp_threshold, args.cooldown))
        if args.mode == "live" and args.seconds < 1:
            raise ValueError("Capture duration must be positive")
        if args.mode in {"pcap", "live"}:
            try:
                from scapy.all import PcapReader, sniff
            except ImportError as exc:
                raise ValueError("Install the optional dependency first: python -m pip install -r requirements.txt") from exc

        if args.mode in {"csv", "pcap"} and args.output.resolve() == args.file.resolve():
            raise ValueError("Alert output must not overwrite the input capture")

        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("a", encoding="utf-8") as output:
            def consume(event: PacketEvent | None) -> None:
                if event is None:
                    return
                # Some capture files contain out-of-order timestamps. Skip them
                # rather than corrupting sliding-window calculations.
                if event.timestamp < detector.last_time:
                    print("Skipped out-of-order event", file=sys.stderr)
                    return
                for alert in detector.process(event):
                    line = json.dumps(asdict(alert), ensure_ascii=False)
                    output.write(line + "\n")
                    output.flush()
                    print(f"[{alert.severity.upper()}] {alert.rule}: "
                          f"{alert.source} -> {alert.destination} ({alert.observed_count})")

            if args.mode == "csv":
                for event in read_csv(args.file):
                    consume(event)
            elif args.mode == "pcap":
                with PcapReader(str(args.file)) as packets:
                    for packet in packets:
                        consume(packet_to_event(packet))
            else:
                print("Passive capture started. Press Ctrl+C to stop.")
                try:
                    sniff(iface=args.interface, timeout=args.seconds, store=False,
                          prn=lambda packet: consume(packet_to_event(packet)))
                except KeyboardInterrupt:
                    pass
        print(f"Processed {detector.events_seen} IP events; emitted {detector.alerts_emitted} alerts.")
        print(f"Alert log: {args.output}")
        return 0
    except (ValueError, OSError, OverflowError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
