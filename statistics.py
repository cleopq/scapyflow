from collections import Counter           #Counter stores data as key-values pairs
from packetInfo import PacketInfo      #gets the packet info and counts it
from rich.table import Table
from rich.console import Console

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
        formatted_data = []
        percentages = self.prot_percentage()

        for proto, percent in percentages.items():
            formatted_data.append([proto, f"{percent:.2f}%"])
        
        disp_stats_table = Table(title="[bold bright_red]Proportion of protocols:[/bold bright_red]", title_justify="left")
        disp_stats_table.add_column("Protocol", style="blue")
        disp_stats_table.add_column("Percentage shared", style="blue_violet")

        for data in formatted_data:
            disp_stats_table.add_row(*map(str, data))

        console = Console()
        console.print()
        console.print(disp_stats_table)


        

