from scapy.all import sniff, TCP, IP

def packet_callback(packet):
    if packet.haslayer(TCP) and packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        
        print(f"{ip_src}:{sport} -> {ip_dst}:{dport}")

sniff(filter="tcp", prn=packet_callback, store=0)
