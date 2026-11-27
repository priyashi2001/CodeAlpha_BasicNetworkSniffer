
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, ARP
import csv
from collections import Counter
from datetime import datetime

packet_count = 0
protocol_count = Counter()
writer = None


def packet_callback(packet):
    global packet_count

    packet_count += 1

    src_ip = "N/A"
    dst_ip = "N/A"
    protocol = "Other"
    src_port = "N/A"
    dst_port = "N/A"
    dns_query = "N/A"

    # Extract IP addresses
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

    # Identify ARP packets
    if ARP in packet:
        protocol = "ARP"

    elif DNS in packet:
        protocol = "DNS"

        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport

        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        if DNSQR in packet:
            query = packet[DNSQR].qname
            dns_query = query.decode("utf-8", errors="replace")

    # Identify other TCP packets
    elif TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    # Identify other UDP packets
    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    # Identify ICMP packets
    elif ICMP in packet:
        protocol = "ICMP"

    protocol_count[protocol] += 1

    print("\n========== PACKET DETAILS ==========")
    print("Source IP       :", src_ip)
    print("Destination IP  :", dst_ip)
    print("Protocol        :", protocol)
    print("Source Port     :", src_port)
    print("Destination Port:", dst_port)

    if protocol == "DNS":
        print("DNS Query       :", dns_query)

    print("====================================")

    # Save packet details to CSV
    writer.writerow([
        datetime.now().isoformat(timespec="seconds"),
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dns_query
    ])


def main():

    global writer

    try:
        with open("packets.csv", "w", newline="", encoding="utf-8") as csv_file:

            writer = csv.writer(csv_file)

            writer.writerow([
                "Timestamp",
                "Source IP",
                "Destination IP",
                "Protocol",
                "Source Port",
                "Destination Port",
                "DNS Query"
            ])

            print("Starting Advanced Network Sniffer...")
            print("Capturing 50 packets.")
            print("Press CTRL + C to stop early.")

            sniff(
                prn=packet_callback,
                count=50,
                store=False
            )

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    except PermissionError:
        print("\nPermission denied. Run the terminal as Administrator.")

    except Exception as error:
        print("\nAn error occurred:", error)

    finally:
        print("\n========== PACKET STATISTICS ==========")
        print("Total packets captured:", packet_count)

        for protocol, count in protocol_count.items():
            print(protocol, ":", count)

        print("======================================")
        print("Packet information saved to packets.csv")


if __name__ == "__main__":
    main()
