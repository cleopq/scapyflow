from packetInfo import PacketInfo
from collections import defaultdict
from collections import Counter
from rich.table import Table 
from rich.console import Console


class TrafficEval:                   
    """this class allows the determination of which IP transferred the most bytes"""
    def __init__(self):           
        self.bytes_per_src_ip = defaultdict(int)        #using defaultdict to prevent KeyError; default value to <0> if key doesnt't exist yet. 
        self.bytes_per_dst_ip = defaultdict(int)   

    def add_bytes(self, packet: PacketInfo):               #add all the bytes sent per IP
        self.bytes_per_src_ip[packet.source] += packet.size_bytes
        self.bytes_per_dst_ip[packet.destination] += packet.size_bytes 
        
    def top_chatter(self):       #find the IP that sends the largest volume of data
        if not self.bytes_per_dst_ip:
            return None
        top_talker = max(self.bytes_per_src_ip.items(), key=lambda v: v[1])      #iterates through the key-value pairs and return them as pairs; the decider is the value
        top_listener = max(self.bytes_per_dst_ip.items(), key=lambda v: v[1])
        
        return top_talker, top_listener

    def show_top_chatter(self, top_chatter):                #display top-chatter in a table
        if top_chatter is None:
            Console().print("\nNo traffic captured.")
            return 
        
        talker, listener = top_chatter
        formatted_data = [("Top talker", talker[0], talker[1]), ("Top listener", listener[0], listener[1])]     #unpack the tuple in a list

        top_chatter_table = Table(title="[bold deep_pink3]Top Talker and Top Listener:[/bold deep_pink3]", title_justify="left")
        top_chatter_table.add_column("Top_", style="green1")
        top_chatter_table.add_column("IP", style="bright_yellow")
        top_chatter_table.add_column("Total transmit, bytes", style="blue1")

        for data in formatted_data:
            top_chatter_table.add_row(*map(str, data))              #convert every item in data to string; rich accepts string only

        console = Console()
        console.print()
        console.print(top_chatter_table)


class FlowMonitor:               
    def __init__(self):
        self.bytes_per_flow = defaultdict(int)   #a fail-safe dict that will record src-dst traffic 

    def add_bytes(self, packet: PacketInfo):
        self.bytes_per_flow[(packet.source, packet.destination)] += packet.size_bytes     #key is a tuple of src, dst

    def get_busy_flows(self, n=5):
        return Counter(self.bytes_per_flow).most_common(n)      #return a list of tuple  [((src, dst):bytes)....]
                        
    def show_busy_flows(self, busy_flows):
        formatted_data = []                                             

        for (source, destination), value in busy_flows:
            formatted_data.append([f"{source}  -->  {destination}", value])       #to keep as "source -> destination, value"

        busy_flows_table = Table(title="[magenta3]Busiest Network Connections (Src -> Dst):[/magenta3]", title_justify="left", row_styles=["", "dim"], show_lines=True)                      #create a Table with rich.table
        busy_flows_table.add_column("Source -> Destination", style="cyan")
        busy_flows_table.add_column("Bytes sent", style="bright_magenta")

        for data in formatted_data:                                         
            busy_flows_table.add_row(*map(str, data))             #convert every item in data to string; rich accepts string only

        console = Console()
        console.print()
        console.print(busy_flows_table)

       
      
        
    

        






    

        





        

        
        


