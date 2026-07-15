"""
Packet Handler Module
Handles packet parsing and inspection using Scapy
"""

import ipaddress
from typing import Dict, Any, Optional, List
from scapy.all import IP, TCP, UDP, ICMP, Raw


class PacketInfo:
    """Stores parsed packet information"""
    
    def __init__(self):
        self.src_ip: Optional[str] = None
        self.dst_ip: Optional[str] = None
        self.src_port: Optional[int] = None
        self.dst_port: Optional[int] = None
        self.protocol: Optional[str] = None
        self.tcp_flags: Optional[str] = None
        self.icmp_type: Optional[int] = None
        self.packet_size: int = 0
        self.direction: str = "unknown"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "tcp_flags": self.tcp_flags,
            "icmp_type": self.icmp_type,
            "packet_size": self.packet_size,
            "direction": self.direction
        }
    
    def __str__(self) -> str:
        return (f"{self.direction.upper()}: {self.src_ip}:{self.src_port} -> "
                f"{self.dst_ip}:{self.dst_port} [{self.protocol}]")


class PacketHandler:
    """Handles packet parsing and inspection"""
    
    # Common TCP flags mapping
    TCP_FLAGS = {
        0x01: "FIN",
        0x02: "SYN",
        0x04: "RST",
        0x08: "PSH",
        0x10: "ACK",
        0x20: "URG"
    }
    
    def parse_packet(self, packet) -> Optional[PacketInfo]:
        """
        Parse a raw packet and extract relevant information
        
        Args:
            packet: Raw packet from netfilterqueue
            
        Returns:
            PacketInfo object with parsed packet data
        """
        try:
            info = PacketInfo()
            
            # Extract IP layer
            if packet.haslayer(IP):
                ip_layer = packet[IP]
                info.src_ip = ip_layer.src
                info.dst_ip = ip_layer.dst
                info.packet_size = len(packet)
                
                # Determine protocol
                if packet.haslayer(TCP):
                    info.protocol = "TCP"
                    tcp_layer = packet[TCP]
                    info.src_port = tcp_layer.sport
                    info.dst_port = tcp_layer.dport
                    info.tcp_flags = self._parse_tcp_flags(tcp_layer.flags)
                elif packet.haslayer(UDP):
                    info.protocol = "UDP"
                    udp_layer = packet[UDP]
                    info.src_port = udp_layer.sport
                    info.dst_port = udp_layer.dport
                elif packet.haslayer(ICMP):
                    info.protocol = "ICMP"
                    icmp_layer = packet[ICMP]
                    info.icmp_type = icmp_layer.type
                
                return info
            else:
                return None
                
        except Exception as e:
            return None
    
    def _parse_tcp_flags(self, flags) -> str:
        """Parse TCP flags to string representation"""
        flag_list = []
        for flag_val, flag_name in self.TCP_FLAGS.items():
            if flags & flag_val:
                flag_list.append(flag_name)
        return ",".join(flag_list) if flag_list else "NONE"
    
    def get_packet_summary(self, info: PacketInfo) -> str:
        """Get a human-readable summary of the packet"""
        if not info:
            return "Invalid packet"
        
        summary = f"{info.direction}: {info.src_ip}"
        if info.src_port:
            summary += f":{info.src_port}"
        summary += f" -> {info.dst_ip}"
        if info.dst_port:
            summary += f":{info.dst_port}"
        summary += f" [{info.protocol}]"
        
        if info.tcp_flags:
            summary += f" Flags: {info.tcp_flags}"
        
        return summary
    
    def is_rate_limited(self, info: PacketInfo, 
                       rate_tracker: Dict[str, List[float]], 
                       rate_limit: int, 
                       time_window: float) -> bool:
        """
        Check if packet should be rate limited
        
        Args:
            info: Packet information
            rate_tracker: Dictionary tracking packet rates
            rate_limit: Maximum packets allowed in time window
            time_window: Time window in seconds
            
        Returns:
            True if packet should be blocked due to rate limiting
        """
        import time
        
        # Create a key for tracking
        key = f"{info.src_ip}:{info.dst_ip}:{info.dst_port}"
        
        current_time = time.time()
        
        # Initialize tracking list if needed
        if key not in rate_tracker:
            rate_tracker[key] = []
        
        # Remove old entries outside time window
        rate_tracker[key] = [
            timestamp for timestamp in rate_tracker[key]
            if current_time - timestamp < time_window
        ]
        
        # Check if rate limit exceeded
        if len(rate_tracker[key]) >= rate_limit:
            return True
        
        # Add current timestamp
        rate_tracker[key].append(current_time)
        
        return False
