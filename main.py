from capture import capt_pkts, extract_info
from statistics import ProtocolStats

                    

def main():

    interface = None 
    stats = ProtocolStats()                 

    packets = capt_pkts(interface)

    for packet in packets:
        packet_info = extract_info(packet)
        stats.record_packet(packet_info)

    stats.disp_stats()
    
if __name__ == "__main__":
    main()
