from dataclasses import dataclass 


@dataclass
class PacketInfo:
    protocol: str
    source: str | None
    destination: str | None
    src_port: int | None              
    dst_port: int | None
    size_bytes: int 