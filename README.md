# CodeAlpha Basic Network Sniffer

## Overview
A Python-based network packet sniffer developed as part of the CodeAlpha Cyber Security Internship.

The application captures network packets and analyzes their basic information using the Scapy library.

## Features
- Captures ARP packets.
- Identifies TCP, UDP, DNS, ICMP, and ARP protocols.
- Extracts source and destination IP addresses where available.
- Displays source and destination port numbers where applicable.
- Detects DNS queries.
- Saves captured packet details to a CSV file.
- Displays packet statistics by protocol.

## Technologies Used
- Python
- Scapy
- Npcap
- CSV

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
├── sniffer.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation

1. Clone the repository:

```bash
git clone https://github.com/priyashi2001/CodeAlpha_BasicNetworkSniffer.git
```

2. Navigate into the project directory:

```bash
cd CodeAlpha_BasicNetworkSniffer
```

3. Create a virtual environment:

```bash
python -m venv .venv
```

4. Install dependencies:

```bash
pip install -r requirements.txt
```

5. Install Npcap on Windows from https://npcap.com/.

## Execution

Run the program with administrator privileges:

```bash
python sniffer.py
```

The application captures up to 50 packets and displays their details and protocol statistics.

Captured packet metadata is saved in `packets.csv`.

## Learning Outcomes

- Understanding network packet structure.
- Learning the fundamentals of TCP, UDP and ICMP.
- Understanding IP addressing and port numbers.
- Learning DNS packet analysis.
- Practical experience with Python-based network monitoring.

## Security and Privacy

This project is intended for educational purposes and authorized network monitoring only.

It focuses on packet metadata rather than collecting or displaying sensitive application payload contents.

## Internship

Developed as part of the CodeAlpha Cyber Security Internship.
