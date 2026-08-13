from dataclasses import dataclass 


@dataclass
class packet_info:
    protocol: str
    source: str | None
    destination: str | None
    src_port: int | None              #ICMP packet does not has a port number
    dst_port: int | None
    bytes: int 