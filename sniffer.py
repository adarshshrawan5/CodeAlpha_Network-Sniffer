
import os
import csv
import time
from datetime import datetime
from collections import Counter

from scapy.all import (
    sniff,
    get_if_list,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    ARP,
    Raw,
    wrpcap
)

# ==========================================
# BASIC NETWORK SNIFFER
# ==========================================

CAPTURE_DIR = "captures"
LOG_DIR = "logs"

os.makedirs(CAPTURE_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

CSV_FILE = os.path.join(
    LOG_DIR, f"packets_{timestamp}.csv"
)

PCAP_FILE = os.path.join(
    CAPTURE_DIR, f"capture_{timestamp}.pcap"
)

# Packet storage and statistics
captured_packets = []
protocol_count = Counter()

packet_number = 0


# ==========================================
# DISPLAY AVAILABLE INTERFACES
# ==========================================

def show_interfaces():

    interfaces = get_if_list()

    print("\nAVAILABLE NETWORK INTERFACES")
    print("=" * 55)

    for index, interface in enumerate(interfaces):
        print(f"{index}. {interface}")

    return interfaces


# ==========================================
# IDENTIFY PROTOCOL
# ==========================================

def identify_protocol(packet):

    if ARP in packet:
        return "ARP"

    if DNS in packet:
        return "DNS"

    if TCP in packet:
        return "TCP"

    if UDP in packet:
        return "UDP"

    if ICMP in packet:
        return "ICMP"

    if IP in packet:
        return "IPv4"

    if IPv6 in packet:
        return "IPv6"

    return "OTHER"


# ==========================================
# EXTRACT PACKET INFORMATION
# ==========================================

def analyze_packet(packet):

    protocol = identify_protocol(packet)

    source_ip = "N/A"
    destination_ip = "N/A"

    source_port = "N/A"
    destination_port = "N/A"

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    elif ARP in packet:
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst

    if TCP in packet:
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    packet_size = len(packet)

    packet_time = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%Y-%m-%d %H:%M:%S")

    # Show only a small, printable payload preview.
    # Never dump complete application payloads.
    payload_preview = ""

    if Raw in packet:
        raw_bytes = bytes(packet[Raw].load[:48])

        payload_preview = raw_bytes.hex(" ")

    return {
        "timestamp": packet_time,
        "protocol": protocol,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": packet_size,
        "payload_preview_hex": payload_preview
    }


# ==========================================
# SAVE PACKET DETAILS TO CSV
# ==========================================

def save_to_csv(packet_data):

    file_exists = os.path.exists(CSV_FILE)

    with open(
        CSV_FILE,
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=packet_data.keys()
        )

        if not file_exists:
            writer.writeheader()

        writer.writerow(packet_data)


# ==========================================
# PACKET CALLBACK
# ==========================================

def process_packet(packet):

    global packet_number

    packet_number += 1

    packet_data = analyze_packet(packet)

    captured_packets.append(packet)

    protocol_count[packet_data["protocol"]] += 1

    print("\n" + "=" * 70)

    print(f"PACKET NUMBER: {packet_number}")

    print(f"TIME: {packet_data['timestamp']}")

    print(f"PROTOCOL: {packet_data['protocol']}")

    print(f"SOURCE IP: {packet_data['source_ip']}")

    print(
        f"DESTINATION IP: "
        f"{packet_data['destination_ip']}"
    )

    print(f"SOURCE PORT: {packet_data['source_port']}")

    print(
        f"DESTINATION PORT: "
        f"{packet_data['destination_port']}"
    )

    print(f"PACKET SIZE: {packet_data['packet_size']} bytes")

    if packet_data["payload_preview_hex"]:
        print(
            "PAYLOAD PREVIEW (HEX):",
            packet_data["payload_preview_hex"]
        )

    print("=" * 70)

    save_to_csv(packet_data)


# ==========================================
# DISPLAY STATISTICS
# ==========================================

def show_statistics():

    print("\nNETWORK TRAFFIC STATISTICS")
    print("=" * 40)

    print(f"Total Packets: {packet_number}")

    for protocol, count in protocol_count.items():
        print(f"{protocol}: {count}")

    print("=" * 40)


# ==========================================
# MAIN FUNCTION
# ==========================================

def main():

    print("\n")
    print("*" * 55)
    print("       PYTHON NETWORK PACKET SNIFFER")
    print("*" * 55)

    interfaces = show_interfaces()

    try:
        choice = int(input("\nSelect interface number: "))

        if choice < 0 or choice >= len(interfaces):
            print("Invalid interface selection.")
            return

        selected_interface = interfaces[choice]

    except ValueError:
        print("Please enter a valid number.")
        return

    print("\nSelected Interface:", selected_interface)

    print("\nCAPTURE OPTIONS")
    print("1. Capture all IP traffic")
    print("2. Capture TCP traffic")
    print("3. Capture UDP traffic")
    print("4. Capture ICMP traffic")
    print("5. Capture DNS traffic")

    filters = {
        "1": "ip or ip6",
        "2": "tcp",
        "3": "udp",
        "4": "icmp or icmp6",
        "5": "udp port 53 or tcp port 53"
    }

    filter_choice = input("\nChoose filter (1-5): ").strip()

    if filter_choice not in filters:
        print("Invalid filter.")
        return

    selected_filter = filters[filter_choice]

    print("\nStarting packet capture...")
    print("Press CTRL + C to stop capturing.")

    try:

        sniff(
            iface=selected_interface,
            filter=selected_filter,
            prn=process_packet,
            store=False
        )

    except KeyboardInterrupt:

        print("\n\nPacket capturing stopped.")

    except Exception as error:

        print("\nCapture error:", error)

    finally:

        # Save captured packets to PCAP.
        if captured_packets:

            wrpcap(PCAP_FILE, captured_packets)

            print("\nPCAP saved:", PCAP_FILE)

        print("CSV report:", CSV_FILE)

        show_statistics()


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    main()
