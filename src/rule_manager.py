"""
Rule Manager Module
Handles firewall rule loading, validation, and matching
"""

import json
import ipaddress
from typing import Dict, List, Any, Optional
from pathlib import Path


class FirewallRule:
    """Represents a single firewall rule"""
    
    def __init__(self, rule_data: Dict[str, Any]):
        self.id: int = rule_data.get("id", 0)
        self.name: str = rule_data.get("name", "Unnamed Rule")
        self.action: str = rule_data.get("action", "drop")  # accept, drop
        self.direction: str = rule_data.get("direction", "both")  # inbound, outbound, both
        self.enabled: bool = rule_data.get("enabled", True)
        
        # Network matching
        self.src_ip: Optional[str] = rule_data.get("src_ip")
        self.dst_ip: Optional[str] = rule_data.get("dst_ip")
        self.src_port: Optional[str] = rule_data.get("src_port")
        self.dst_port: Optional[str] = rule_data.get("dst_port")
        
        # Protocol matching
        self.protocol: Optional[str] = rule_data.get("protocol")  # TCP, UDP, ICMP
        
        # TCP flags
        self.tcp_flags: Optional[str] = rule_data.get("tcp_flags")
        
        # Rate limiting
        self.rate_limit: Optional[str] = rule_data.get("rate_limit")
        
        # Parse rate limit if present
        self._parse_rate_limit()
    
    def _parse_rate_limit(self):
        """Parse rate limit string (e.g., '10/second')"""
        self.rate_value = 0
        self.rate_window = 1.0
        
        if self.rate_limit:
            try:
                parts = self.rate_limit.split("/")
                self.rate_value = int(parts[0])
                
                window_str = parts[1].lower()
                if window_str.startswith("second"):
                    self.rate_window = 1.0
                elif window_str.startswith("minute"):
                    self.rate_window = 60.0
                elif window_str.startswith("hour"):
                    self.rate_window = 3600.0
                else:
                    self.rate_window = 1.0
            except (ValueError, IndexError):
                self.rate_value = 0
                self.rate_window = 1.0
    
    def parse_port_range(self, port_str: Optional[str]) -> List[int]:
        """Parse port string to list of ports"""
        if not port_str:
            return []
        
        ports = []
        for part in port_str.split(","):
            part = part.strip()
            if "-" in part:
                start, end = map(int, part.split("-"))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return ports
    
    def matches(self, packet_info) -> bool:
        """
        Check if packet matches this rule
        
        Args:
            packet_info: PacketInfo object
            
        Returns:
            True if packet matches this rule
        """
        if not self.enabled:
            return False
        
        # Check direction
        if self.direction != "both":
            if self.direction != packet_info.direction:
                return False
        
        # Check source IP
        if self.src_ip:
            if not self._match_ip(packet_info.src_ip, self.src_ip):
                return False
        
        # Check destination IP
        if self.dst_ip:
            if not self._match_ip(packet_info.dst_ip, self.dst_ip):
                return False
        
        # Check source port
        if self.src_port:
            ports = self.parse_port_range(self.src_port)
            if packet_info.src_port not in ports:
                return False
        
        # Check destination port
        if self.dst_port:
            ports = self.parse_port_range(self.dst_port)
            if packet_info.dst_port not in ports:
                return False
        
        # Check protocol
        if self.protocol:
            if self.protocol.upper() != packet_info.protocol:
                return False
        
        # Check TCP flags
        if self.tcp_flags:
            if packet_info.protocol != "TCP":
                return False
            if packet_info.tcp_flags:
                for flag in self.tcp_flags.split(","):
                    if flag.strip() not in packet_info.tcp_flags:
                        return False
        
        return True
    
    def _match_ip(self, packet_ip: str, rule_ip: str) -> bool:
        """Check if IP matches rule (supports CIDR notation)"""
        if not packet_ip or not rule_ip:
            return False
        
        try:
            if "/" in rule_ip:
                # CIDR notation
                network = ipaddress.ip_network(rule_ip, strict=False)
                return ipaddress.ip_address(packet_ip) in network
            else:
                # Exact match or wildcard
                if rule_ip == "*":
                    return True
                return packet_ip == rule_ip
        except ValueError:
            return False


class RuleManager:
    """Manages firewall rules"""
    
    def __init__(self, rules_file: str = "config/rules.json"):
        self.rules_file = rules_file
        self.rules: List[FirewallRule] = []
        self.default_action: str = "accept"
        self.log_blocked: bool = True
        self.log_accepted: bool = False
        self.load_rules()
    
    def load_rules(self) -> bool:
        """Load rules from JSON file"""
        try:
            with open(self.rules_file, 'r') as f:
                data = json.load(f)
            
            self.default_action = data.get("default_action", "accept")
            self.log_blocked = data.get("log_blocked", True)
            self.log_accepted = data.get("log_accepted", False)
            
            self.rules = []
            for rule_data in data.get("rules", []):
                rule = FirewallRule(rule_data)
                self.rules.append(rule)
            
            return True
        except FileNotFoundError:
            print(f"Rules file not found: {self.rules_file}")
            return False
        except json.JSONDecodeError as e:
            print(f"Error parsing rules file: {e}")
            return False
    
    def save_rules(self) -> bool:
        """Save rules to JSON file"""
        try:
            rules_data = []
            for rule in self.rules:
                rule_dict = {
                    "id": rule.id,
                    "name": rule.name,
                    "action": rule.action,
                    "direction": rule.direction,
                    "enabled": rule.enabled
                }
                if rule.src_ip:
                    rule_dict["src_ip"] = rule.src_ip
                if rule.dst_ip:
                    rule_dict["dst_ip"] = rule.dst_ip
                if rule.src_port:
                    rule_dict["src_port"] = rule.src_port
                if rule.dst_port:
                    rule_dict["dst_port"] = rule.dst_port
                if rule.protocol:
                    rule_dict["protocol"] = rule.protocol
                if rule.tcp_flags:
                    rule_dict["tcp_flags"] = rule.tcp_flags
                if rule.rate_limit:
                    rule_dict["rate_limit"] = rule.rate_limit
                
                rules_data.append(rule_dict)
            
            data = {
                "rules": rules_data,
                "default_action": self.default_action,
                "log_blocked": self.log_blocked,
                "log_accepted": self.log_accepted
            }
            
            with open(self.rules_file, 'w') as f:
                json.dump(data, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Error saving rules: {e}")
            return False
    
    def match_rule(self, packet_info) -> Optional[FirewallRule]:
        """
        Find first matching rule for a packet
        
        Args:
            packet_info: PacketInfo object
            
        Returns:
            Matching FirewallRule or None
        """
        for rule in self.rules:
            if rule.matches(packet_info):
                return rule
        return None
    
    def add_rule(self, rule_data: Dict[str, Any]) -> bool:
        """Add a new rule"""
        try:
            # Generate new ID
            max_id = max([r.id for r in self.rules], default=0)
            rule_data["id"] = max_id + 1
            
            new_rule = FirewallRule(rule_data)
            self.rules.append(new_rule)
            return self.save_rules()
        except Exception as e:
            print(f"Error adding rule: {e}")
            return False
    
    def remove_rule(self, rule_id: int) -> bool:
        """Remove a rule by ID"""
        try:
            self.rules = [r for r in self.rules if r.id != rule_id]
            return self.save_rules()
        except Exception as e:
            print(f"Error removing rule: {e}")
            return False
    
    def toggle_rule(self, rule_id: int) -> bool:
        """Toggle rule enabled/disabled"""
        for rule in self.rules:
            if rule.id == rule_id:
                rule.enabled = not rule.enabled
                return self.save_rules()
        return False
    
    def list_rules(self) -> List[Dict[str, Any]]:
        """Get all rules as list of dictionaries"""
        return [
            {
                "id": rule.id,
                "name": rule.name,
                "action": rule.action,
                "direction": rule.direction,
                "enabled": rule.enabled,
                "src_ip": rule.src_ip,
                "dst_ip": rule.dst_ip,
                "src_port": rule.src_port,
                "dst_port": rule.dst_port,
                "protocol": rule.protocol,
                "tcp_flags": rule.tcp_flags,
                "rate_limit": rule.rate_limit
            }
            for rule in self.rules
        ]
