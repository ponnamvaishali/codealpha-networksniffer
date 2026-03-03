from scapy.all import *

tcp_count = 0
udp_count = 0
icmp_count = 0
total_count = 0

def analyze_packet(packet):
    global tcp_count, udp_count, icmp_count, total_count
    total_count += 1

    if packet.haslayer(TCP):
        tcp_count += 1
    elif packet.haslayer(UDP):
        udp_count += 1
    elif packet.haslayer(ICMP):
        icmp_count += 1

    print("\nPacket Captured")
    print("Total Packets:", total_count)
    print("TCP:", tcp_count)
    print("UDP:", udp_count)
    print("ICMP:", icmp_count)
    print("-" * 40)

sniff(prn=analyze_packet, store=False)