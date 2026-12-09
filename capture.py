from scapy.all import get_working_if, sniff, IP, IPv6, TCP, UDP, ICMP, ARP
from packetInfo import PacketInfo
from rich.live import Live
from rich.table import Table
from collections import deque

MAX_ROWS = 20

def extract_info(packet):   
    """check what protocol is in a packet; starting from inner layer with common protocols"""             
    protocol="unknown"   #initialize the packet info when no packet is captured yet; to avoid NameError when modifying a variable that has not been assigned a value yet 
    source=None
    destination=None
    src_port=None
    dst_port=None        
    size_bytes=len(packet)
      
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
        protocol = "ICMP"             #ICMP packet does not have a port number

    elif packet.haslayer(IPv6) and packet[IPv6].nh == 58:
        protocol = "ICMPv6"
 
    return PacketInfo(              #organize extracted information from extract_info
        protocol=protocol,
        source=source,
        destination=destination,
        src_port=src_port,             
        dst_port=dst_port,
        size_bytes=len(packet)
    )

def table_for_live():                  #create a table to show live packet captured 
    table = Table(title="[bold bright_red]Live Traffic Stream[/bold bright_red]", style="cyan1", title_justify="center", header_style="dodger_blue2", border_style="medium_turquoise")
    fields = ["Protocol", "Source IP", "Destination IP", "Src port", "Dst port", "Length"]
    
    for field in fields:
        table.add_column(field, no_wrap=True)

    return table                       #return table with empty row

def update_packet(latest_rows, packet, live, stats, top_talkers, flow_monitor):            
    packet_info = extract_info(packet)
   
    latest_rows.append((packet_info.protocol, packet_info.source, packet_info.destination, str(packet_info.src_port), str(packet_info.dst_port), str(packet_info.size_bytes)))         # update the renderable internally

    table = table_for_live()

    for row in reversed(latest_rows):
        table.add_row(*row)

    live.update(table)

    stats.record_packet(packet_info)        #all trackers use the exact same extracted packet_info
    top_talkers.add_bytes(packet_info)
    flow_monitor.add_bytes(packet_info)


def capt_pkts_live(stats, top_talkers, flow_monitor, interface=None):
    if not interface:                           #if interface is unspecified, auto-detect and use the active one
        interface = get_working_if()   
        
    while True:
        try:
            sniff_duration = int(input("How long (in min) would you like to sniff the interface?: "))            

            if sniff_duration <= 0: 
                raise ValueError      
                 
            duration = sniff_duration * 60

            break
      
        except ValueError:
                print("Come on, positive integer only \U000023F0") 

    latest_rows = deque(maxlen=MAX_ROWS)        #initiate the table that display live update

    print(f"\nSniffing packet(s) on interface: {interface}\n") 

    with Live(table_for_live(), vertical_overflow="crop", refresh_per_second=6) as live:           #updates the table on screen 6 times a second
        sniff(iface=interface, prn=lambda packet: update_packet(latest_rows, packet, live, stats, top_talkers, flow_monitor), timeout=duration, store=False)         #not to keep packets in RAM 

        







