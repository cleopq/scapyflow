from capture import capt_pkts_live
from statistics import ProtocolStats
from toptalker import TrafficEval, FlowMonitor

def main():
    stats = ProtocolStats()                 
    top_talkers = TrafficEval()
    flow_monitor = FlowMonitor()

    capt_pkts_live(stats, top_talkers, flow_monitor)

    stats.disp_stats()

    top_ = top_talkers.top_chatter()
    top_talkers.show_top_chatter(top_)

    busy_flows = flow_monitor.get_busy_flows()
    flow_monitor.show_busy_flows(busy_flows) 


if __name__ == "__main__":
    main()
