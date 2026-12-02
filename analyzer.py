import argparse
import math
import re
import sys
import time
from collections import Counter, defaultdict
from scapy.all import AsyncSniffer, DNS, DNSQR, IP, Raw, TCP, UDP, rdpcap

# Common ports associated with unencrypted authentication protocols
CLEARTEXT_PORTS = {21, 23, 80, 110, 143}

# Pairs of regex patterns and replacement templates to mask secrets in payloads
CRED_PATTERNS = (
    (re.compile(r"(authorization:\s*basic\s+)\S+", re.IGNORECASE), r"\1********"),
    (
        re.compile(r"((?:^|[\r\n])\s*(?:user|pass)\s+)\S+", re.IGNORECASE | re.MULTILINE),
        r"\1********",
    ),
    (re.compile(r"(password|passwd|pwd)=([^&\s\r\n]+)", re.IGNORECASE), r"\1=********"),
)


# Read packets offline from a .pcap capture file without live capture drivers
def load_packets(path):
    return rdpcap(path)


def protocol_counts(packets):
    counts = Counter()
    for pkt in packets:
        if pkt.haslayer(DNS):
            counts["DNS"] += 1
        elif pkt.haslayer(TCP):
            counts["TCP"] += 1
        elif pkt.haslayer(UDP):
            counts["UDP"] += 1
        else:
            counts["Other"] += 1
    return counts


def top_talkers(packets, limit=5):
    src_counts = Counter()
    dst_counts = Counter()
    for pkt in packets:
        if pkt.haslayer(IP):
            src_counts[pkt[IP].src] += 1
            dst_counts[pkt[IP].dst] += 1
    return src_counts.most_common(limit), dst_counts.most_common(limit)


def detect_plaintext_creds(packets):
    findings = []

    for pkt in packets:
        if pkt.haslayer(Raw) and pkt.haslayer(IP) and pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            # Restrict inspection to standard cleartext service ports to reduce noise
            if sport not in CLEARTEXT_PORTS and dport not in CLEARTEXT_PORTS:
                continue

            payload = bytes(pkt[Raw].load).decode("utf-8", errors="ignore")
            matched = False
            masked_payload = payload

            for pattern, replacement in CRED_PATTERNS:
                if pattern.search(masked_payload):
                    matched = True
                    # Replace only the secret value while keeping the field or command label
                    masked_payload = pattern.sub(replacement, masked_payload)

            if matched:
                src = pkt[IP].src
                dst = pkt[IP].dst
                preview = " ".join(masked_payload.strip().splitlines())[:120]
                findings.append((src, dst, preview))

    return findings


def detect_port_scans(packets, port_threshold=15):
    # Track unique destination ports per (source IP, target IP) pair
    ports_by_pair = defaultdict(set)

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            # Match SYN packets without ACK to focus on connection initiation probes
            if (flags & 0x02) and not (flags & 0x10):
                pair = (pkt[IP].src, pkt[IP].dst)
                ports_by_pair[pair].add(pkt[TCP].dport)

    alerts = []
    for (src, dst), ports in ports_by_pair.items():
        if len(ports) > port_threshold:
            alerts.append((src, dst, len(ports), sorted(ports)[:10]))

    return alerts


def _shannon_entropy(text):
    if not text:
        return 0.0
    freq = Counter(text)
    length = len(text)
    # Compute base-2 Shannon entropy across character frequencies
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def detect_dns_tunneling(packets, label_length_threshold=30, entropy_threshold=3.5):
    suspicious = []
    seen = set()

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            if not qname:
                continue

            # Inspect the leftmost subdomain label where encoded payloads commonly sit
            first_label = qname.split(".")[0]
            entropy = _shannon_entropy(first_label)

            if len(first_label) >= label_length_threshold and entropy >= entropy_threshold:
                key = (pkt[IP].src, pkt[IP].dst, qname)
                if key not in seen:
                    seen.add(key)
                    suspicious.append((pkt[IP].src, pkt[IP].dst, qname, round(entropy, 2)))

    return suspicious


# Print a complete summary and detection report for any packet collection
def analyze(packets):
    print(f"Total packets: {len(packets)}")

    print("\nProtocols:")
    for proto, count in protocol_counts(packets).most_common():
        print(f"  {proto}: {count}")

    top_src, top_dst = top_talkers(packets)
    print("\nTop Source IPs:")
    for ip, count in top_src:
        print(f"  {ip}: {count}")

    print("\nTop Destination IPs:")
    for ip, count in top_dst:
        print(f"  {ip}: {count}")

    creds = detect_plaintext_creds(packets)
    print("\nPotential Plaintext Credentials:")
    if not creds:
        print("  None detected")
    else:
        for src, dst, preview in creds:
            print(f"  {src} -> {dst}: {preview}")

    scans = detect_port_scans(packets)
    print("\nPotential Port Scans:")
    if not scans:
        print("  None detected")
    else:
        for src, dst, unique_count, sample_ports in scans:
            print(f"  {src} -> {dst} contacted {unique_count} distinct ports (sample: {sample_ports})")

    dns_alerts = detect_dns_tunneling(packets)
    print("\nPotential DNS Tunneling / High-Entropy Queries:")
    if not dns_alerts:
        print("  None detected")
    else:
        for src, dst, qname, entropy in dns_alerts:
            print(f"  {src} -> {dst}: {qname} (entropy: {entropy})")


# Capture live traffic in repeating time windows until interrupted with Ctrl+C
def live_mode(iface=None, window=30):
    print(f"Capturing in {window}s windows. Press Ctrl+C to stop.")
    sniffer = None
    try:
        while True:
            sniffer = AsyncSniffer(iface=iface)
            sniffer.start()
            time.sleep(window)
            packets = sniffer.stop()
            print(f"\n=== Window complete: {len(packets)} packets ===")
            analyze(packets)
            sniffer = None
    except KeyboardInterrupt:
        print("\nStopping...")
        if sniffer is not None and sniffer.running:
            packets = sniffer.stop()
            print(f"Final partial window: {len(packets)} packets")
            analyze(packets)
        print("Stopped.")


def parse_args():
    parser = argparse.ArgumentParser(description="Offline and live PCAP traffic & security analyzer")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--pcap", help="Path to an offline .pcap/.cap capture file")
    mode_group.add_argument("--live", action="store_true", help="Capture and analyze live network traffic")
    parser.add_argument("--iface", default=None, help="Network interface name for live capture (optional)")
    parser.add_argument("--window", type=int, default=30, help="Capture window length in seconds for --live (default: 30)")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.pcap:
        packets = load_packets(args.pcap)
        analyze(packets)
    elif args.live:
        live_mode(iface=args.iface, window=args.window)


if __name__ == "__main__":
    main()