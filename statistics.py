from collections import Counter           #Counter stores data as key-values pairs
from packetInfo import PacketInfo      #gets the packet info and counts it


class ProtocolStats:
    def __init__(self):
        self.counts = Counter()                      #initialize an empty counter
        
    def record_packet(self, packet_info: PacketInfo):
        self.counts[packet_info.protocol] += 1       #getting each packet's protocol
    
    def prot_percentage(self):                     
        """counting percentage of each protocol"""
        total = sum(self.counts.values())           #values() is needed so sum isn't summing the keys
        if total == 0:
            return {}                               #prevent ZeroDivisionError 

        return {protocol: (count / total * 100) for protocol, count in self.counts.items()}
                    
    def disp_stats(self):
        """present the percentage share of each protocol calculated in prot_percentage"""
        percentages = self.prot_percentage()
        for protocol, percentage in percentages.items():
            print("Protocol: {protocol.upper()} -> {percentage:.2f}%")


      


        

