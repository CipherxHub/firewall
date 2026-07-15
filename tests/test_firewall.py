"""
Test Suite for Personal Firewall
"""

import pytest
import json
import os
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.packet_handler import PacketHandler, PacketInfo
from src.rule_manager import RuleManager, FirewallRule
from src.logger import FirewallLogger


class TestPacketHandler:
    """Test packet handler functionality"""
    
    def setup_method(self):
        self.handler = PacketHandler()
    
    def test_parse_tcp_flags(self):
        """Test TCP flag parsing"""
        # Test SYN flag
        assert self.handler._parse_tcp_flags(0x02) == "SYN"
        # Test ACK flag
        assert self.handler._parse_tcp_flags(0x10) == "ACK"
        # Test SYN-ACK
        assert self.handler._parse_tcp_flags(0x12) == "SYN,ACK"
        # Test FIN
        assert self.handler._parse_tcp_flags(0x01) == "FIN"
        # Test RST
        assert self.handler._parse_tcp_flags(0x04) == "RST"
    
    def test_packet_info_creation(self):
        """Test PacketInfo object creation"""
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.dst_ip = "10.0.0.1"
        info.src_port = 12345
        info.dst_port = 80
        info.protocol = "TCP"
        info.direction = "inbound"
        
        assert info.src_ip == "192.168.1.1"
        assert info.dst_ip == "10.0.0.1"
        assert info.src_port == 12345
        assert info.dst_port == 80
        assert info.protocol == "TCP"
    
    def test_packet_info_to_dict(self):
        """Test PacketInfo to_dict conversion"""
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.dst_ip = "10.0.0.1"
        info.protocol = "TCP"
        
        result = info.to_dict()
        
        assert isinstance(result, dict)
        assert result["src_ip"] == "192.168.1.1"
        assert result["dst_ip"] == "10.0.0.1"
        assert result["protocol"] == "TCP"
    
    def test_get_packet_summary(self):
        """Test packet summary generation"""
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.dst_ip = "10.0.0.1"
        info.src_port = 12345
        info.dst_port = 80
        info.protocol = "TCP"
        info.direction = "inbound"
        
        summary = self.handler.get_packet_summary(info)
        
        assert "192.168.1.1" in summary
        assert "10.0.0.1" in summary
        assert "12345" in summary
        assert "80" in summary
        assert "TCP" in summary
    
    def test_get_packet_summary_invalid(self):
        """Test packet summary for invalid packet"""
        summary = self.handler.get_packet_summary(None)
        assert summary == "Invalid packet"


class TestRuleManager:
    """Test rule manager functionality"""
    
    def setup_method(self):
        self.rules_file = "config/rules.json"
        self.manager = RuleManager(self.rules_file)
    
    def test_load_rules(self):
        """Test rule loading"""
        assert len(self.manager.rules) > 0
        assert self.manager.default_action in ["accept", "drop"]
    
    def test_rule_matching(self):
        """Test rule matching"""
        info = PacketInfo()
        info.src_ip = "192.168.1.100"
        info.protocol = "TCP"
        info.direction = "inbound"
        
        matching_rule = self.manager.match_rule(info)
        
        # Should match the first rule (block malicious IP)
        if matching_rule:
            assert matching_rule.name == "Block malicious IP"
            assert matching_rule.action == "drop"
    
    def test_add_rule(self):
        """Test adding a new rule"""
        initial_count = len(self.manager.rules)
        
        new_rule = {
            "name": "Test Rule",
            "action": "accept",
            "direction": "both",
            "enabled": True
        }
        
        result = self.manager.add_rule(new_rule)
        
        assert result is True
        assert len(self.manager.rules) == initial_count + 1
        
        # Clean up
        last_rule_id = self.manager.rules[-1].id
        self.manager.remove_rule(last_rule_id)
    
    def test_remove_rule(self):
        """Test removing a rule"""
        # Add a temporary rule
        temp_rule = {
            "name": "Temporary Rule",
            "action": "drop",
            "direction": "both",
            "enabled": True
        }
        self.manager.add_rule(temp_rule)
        
        initial_count = len(self.manager.rules)
        last_rule_id = self.manager.rules[-1].id
        
        result = self.manager.remove_rule(last_rule_id)
        
        assert result is True
        assert len(self.manager.rules) == initial_count - 1
    
    def test_toggle_rule(self):
        """Test toggling rule enabled/disabled"""
        # Add a temporary rule
        temp_rule = {
            "name": "Toggle Test Rule",
            "action": "drop",
            "direction": "both",
            "enabled": True
        }
        self.manager.add_rule(temp_rule)
        last_rule_id = self.manager.rules[-1].id
        
        # Toggle it
        result = self.manager.toggle_rule(last_rule_id)
        assert result is True
        
        # Find the rule and verify it's disabled
        for rule in self.manager.rules:
            if rule.id == last_rule_id:
                assert rule.enabled is False
                break
        
        # Clean up
        self.manager.remove_rule(last_rule_id)
    
    def test_list_rules(self):
        """Test listing rules"""
        rules_list = self.manager.list_rules()
        
        assert isinstance(rules_list, list)
        assert len(rules_list) > 0
        
        for rule in rules_list:
            assert "id" in rule
            assert "name" in rule
            assert "action" in rule


class TestFirewallRule:
    """Test individual firewall rule"""
    
    def test_rule_creation(self):
        """Test rule creation from dictionary"""
        rule_data = {
            "id": 1,
            "name": "Test Rule",
            "action": "drop",
            "direction": "both",
            "src_ip": "192.168.1.0/24",
            "dst_port": "80,443",
            "protocol": "TCP",
            "enabled": True
        }
        
        rule = FirewallRule(rule_data)
        
        assert rule.id == 1
        assert rule.name == "Test Rule"
        assert rule.action == "drop"
        assert rule.src_ip == "192.168.1.0/24"
        assert rule.dst_port == "80,443"
        assert rule.protocol == "TCP"
        assert rule.enabled is True
    
    def test_port_range_parsing(self):
        """Test port range parsing"""
        rule = FirewallRule({"id": 1, "name": "Test"})
        
        # Test single port
        ports = rule.parse_port_range("80")
        assert ports == [80]
        
        # Test multiple ports
        ports = rule.parse_port_range("80,443,8080")
        assert ports == [80, 443, 8080]
        
        # Test port range
        ports = rule.parse_port_range("80-100")
        assert ports == list(range(80, 101))
        
        # Test mixed
        ports = rule.parse_port_range("80,100-102,443")
        assert ports == [80, 100, 101, 102, 443]
    
    def test_ip_matching(self):
        """Test IP address matching"""
        rule = FirewallRule({"id": 1, "name": "Test"})
        
        # Exact match
        assert rule._match_ip("192.168.1.1", "192.168.1.1") is True
        assert rule._match_ip("192.168.1.1", "192.168.1.2") is False
        
        # CIDR notation
        assert rule._match_ip("192.168.1.5", "192.168.1.0/24") is True
        assert rule._match_ip("192.168.2.5", "192.168.1.0/24") is False
        
        # Wildcard
        assert rule._match_ip("192.168.1.1", "*") is True
    
    def test_rule_matching(self):
        """Test rule matching with packet info"""
        rule = FirewallRule({
            "id": 1,
            "name": "Block HTTP",
            "action": "drop",
            "direction": "both",
            "dst_port": "80",
            "protocol": "TCP",
            "enabled": True
        })
        
        # Create matching packet info
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.dst_ip = "10.0.0.1"
        info.dst_port = 80
        info.protocol = "TCP"
        info.direction = "inbound"
        
        assert rule.matches(info) is True
        
        # Non-matching port
        info.dst_port = 443
        assert rule.matches(info) is False
        
        # Non-matching protocol
        info.dst_port = 80
        info.protocol = "UDP"
        assert rule.matches(info) is False


class TestLogger:
    """Test logger functionality"""
    
    def setup_method(self):
        self.logger = FirewallLogger(
            log_file="logs/test_firewall.log",
            max_size=1,
            backup_count=1
        )
    
    def test_logger_initialization(self):
        """Test logger initialization"""
        assert self.logger.logger is not None
        assert self.logger.stats["packets_processed"] == 0
    
    def test_log_packet(self):
        """Test packet logging"""
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.dst_ip = "10.0.0.1"
        info.src_port = 12345
        info.dst_port = 80
        info.protocol = "TCP"
        info.direction = "inbound"
        info.packet_size = 64
        
        self.logger.log_packet(info, "accepted", "Test Rule")
        
        assert self.logger.stats["packets_processed"] == 1
        assert self.logger.stats["packets_accepted"] == 1
    
    def test_statistics(self):
        """Test statistics tracking"""
        self.logger.start_stats()
        
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.dst_ip = "10.0.0.1"
        info.protocol = "TCP"
        info.packet_size = 100
        
        # Log multiple packets
        for _ in range(5):
            self.logger.log_packet(info, "accepted")
        
        stats = self.logger.get_stats()
        
        assert stats["packets_processed"] == 5
        assert stats["packets_accepted"] == 5
        assert stats["bytes_processed"] == 500


class TestIntegration:
    """Integration tests"""
    
    def test_end_to_end_rule_matching(self):
        """Test complete rule matching flow"""
        # Load rules
        manager = RuleManager("config/rules.json")
        
        # Create packet info
        info = PacketInfo()
        info.src_ip = "192.168.1.100"
        info.dst_ip = "10.0.0.1"
        info.protocol = "TCP"
        info.direction = "inbound"
        
        # Match rule
        matching_rule = manager.match_rule(info)
        
        # Should find a matching rule
        assert matching_rule is not None
        assert matching_rule.action in ["accept", "drop"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
