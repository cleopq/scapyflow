from scapy.all import get_working_if, sniff, IP, IPv6, TCP, UDP, ICMP, ARP
from packetInfo import PacketInfo


"""initialize the packet info when no packet is captured yet; to avoid NameError when modifying a variable that has not been assigned a value yet"""
def extract_info(packet):               
    protocol="unknown"
    source=None
    destination=None
    src_port=None
    dst_port=None        
    bytes=len(packet)

    """check what protocol is in a packet; starting from inner layer with common protocol"""        
    if packet.haslayer(IP):            #checking from layer 3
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
 
    if packet.haslayer(TCP):                #checking from layer 4; will override layer 3 protocol if presents
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    elif packet.haslayer(ICMP):
        protocol = "ICMP"   

    """organize extracted information from extract_info"""
    return PacketInfo(
        protocol=protocol,
        source=source,
        destination=destination,
        src_port=src_port,             
        dst_port=dst_port,
        bytes=len(packet)
    )

def disp_info(packet):                  #pass the extracted packet info and actually display it 
    info = extract_info(packet)
    print(info)

def capt_pkts(interface=None):
    if not interface:                           #if interface is unspecified, auto-detect and use the active one
        interface = get_working_if()    

    print(f"\nSniffing packet(s) on interface: {interface}\n")              
    return sniff(iface=interface, prn=disp_info, timeout=5, count=20)     #iface is specific keyword name that scapy requires







