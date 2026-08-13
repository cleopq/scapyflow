from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP
from packetInfo import packet_info

def extract_info(packet):  
    protocol="unspecified"
    source=None
    destination=None
    src_port=None
    dst_port=None        
    bytes
         
    #checking from layer 3       
    if packet.haslayer(IP):
        protocol = "IP"
        source = packet[IP].src
        destination = packet[IP].dst

    elif packet.haslayer(IPv6):
        protocol = "IPv6"
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    elif packet.haslayer(ARP):
        protocol = "ARP"
        source = packet[ARP].psrc            
        destination = packet[ARP].pdst       

    #checking from layer 4
    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    elif packet.haslayer(ICMP):
        protocol = "ICMP"   

    return packet_info(
        protocol=protocol,
        source=source,
        destination=destination,
        src_port=src_port,             
        dst_port=dst_port,
        bytes=len(packet)
    )

def display_info(packet):
    parsed_info = extract_info(packet)
    print(parsed_info)

def capt_pkts(interface):                   #capturing the packet with sniff()
    sniff(iface=interface, prn=display_info, count=10)       #iface is specific keyword name that scapy requires







