# Packet Analyzer

A small Python tool that inspects network traffic from a saved .pcap file or live from your own network interface, and flags a few common suspicious patterns. Built with Scapy as a small project for computer networking and network security.

## What it does

- **Traffic summary**: Counts packets by protocol and lists top source/destination IPs.
- **Plaintext credentials**: Looks for login patterns (Authorization: Basic, USER/PASS, password=) on cleartext ports (21, 23, 80, 110, 143). Secrets are masked in the output.
- **Port scan detection**: Flags a source sending SYN-only packets to many distinct ports on one target.
- **DNS tunneling / high-entropy queries**: Flags long, random-looking subdomain labels using Shannon entropy.

## Install

```bash
git clone https://github.com/AdrijanV10/packet-analyzer.git
cd packet-analyzer
python -m venv venv
# Windows: venv\Scripts\activate    Mac/Linux: source venv/bin/activate
pip install -r requirements.txt
```

## Usage

Analyze a saved capture:

```bash
python analyzer.py --pcap samples/test.pcap
```

Capture live in repeating windows (Ctrl+C to stop):

```bash
python analyzer.py --live --window 30
```