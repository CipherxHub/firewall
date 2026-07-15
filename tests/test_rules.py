"""
Additional Rule Tests
"""

import pytest
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.rule_manager import FirewallRule, RuleManager


class TestRuleEdgeCases:
    """Test edge cases for rules"""
    
    def test_empty_rule(self):
        """Test empty rule creation"""
        rule = FirewallRule({})
        
        assert rule.id == 0
        assert rule.name == "Unnamed Rule"
        assert rule.action == "drop"
        assert rule.enabled is True
    
    def test_rate_limit_parsing(self):
        """Test rate limit string parsing"""
        rule = FirewallRule({"id": 1, "name": "Test"})
        
        # Test per second
        rule.rate_limit = "10/second"
        rule._parse_rate_limit()
        assert rule.rate_value == 10
        assert rule.rate_window == 1.0
        
        # Test per minute
        rule.rate_limit = "100/minute"
        rule._parse_rate_limit()
        assert rule.rate_value == 100
        assert rule.rate_window == 60.0
        
        # Test per hour
        rule.rate_limit = "1000/hour"
        rule._parse_rate_limit()
        assert rule.rate_value == 1000
        assert rule.rate_window == 3600.0
    
    def test_disabled_rule(self):
        """Test disabled rule doesn't match"""
        rule = FirewallRule({
            "id": 1,
            "name": "Disabled Rule",
            "action": "drop",
            "enabled": False
        })
        
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.protocol = "TCP"
        
        assert rule.matches(info) is False
    
    def test_direction_matching(self):
        """Test direction matching"""
        # Inbound rule
        rule = FirewallRule({
            "id": 1,
            "name": "Inbound Rule",
            "action": "drop",
            "direction": "inbound",
            "enabled": True
        })
        
        info = PacketInfo()
        info.src_ip = "192.168.1.1"
        info.protocol = "TCP"
        
        # Test inbound
        info.direction = "inbound"
        assert rule.matches(info) is True
        
        # Test outbound
        info.direction = "outbound"
        assert rule.matches(info) is False
    
    def test_cidr_notation(self):
        """Test CIDR notation matching"""
        rule = FirewallRule({
            "id": 1,
            "name": "Block Subnet",
            "action": "drop",
            "src_ip": "10.0.0.0/8",
            "enabled": True
        })
        
        info = PacketInfo()
        info.protocol = "TCP"
        info.direction = "inbound"
        
        # IPs in range
        info.src_ip = "10.1.2.3"
        assert rule.matches(info) is True
        
        info.src_ip = "10.255.255.255"
        assert rule.matches(info) is True
        
        # IP out of range
        info.src_ip = "11.0.0.1"
        assert rule.matches(info) is False
    
    def test_multiple_port_matching(self):
        """Test multiple port matching"""
        rule = FirewallRule({
            "id": 1,
            "name": "Block Multiple Ports",
            "action": "drop",
            "dst_port": "80,443,8080",
            "enabled": True
        })
        
        info = PacketInfo()
        info.protocol = "TCP"
        info.direction = "inbound"
        info.src_ip = "192.168.1.1"
        
        # Test each port
        info.dst_port = 80
        assert rule.matches(info) is True
        
        info.dst_port = 443
        assert rule.matches(info) is True
        
        info.dst_port = 8080
        assert rule.matches(info) is True
        
        info.dst_port = 22
        assert rule.matches(info) is False


class TestRulePersistence:
    """Test rule persistence (save/load)"""
    
    def test_save_and_load(self, tmp_path):
        """Test saving and loading rules"""
        # Create a temporary rules file
        rules_file = tmp_path / "test_rules.json"
        rules_file.write_text(json.dumps({
            "rules": [
                {
                    "id": 1,
                    "name": "Test Rule",
                    "action": "drop",
                    "direction": "both",
                    "enabled": True
                }
            ],
            "default_action": "accept"
        }))
        
        # Load rules
        manager = RuleManager(str(rules_file))
        assert len(manager.rules) == 1
        assert manager.rules[0].name == "Test Rule"
        
        # Add a rule
        manager.add_rule({
            "name": "New Rule",
            "action": "accept",
            "direction": "inbound"
        })
        
        # Reload and verify
        manager2 = RuleManager(str(rules_file))
        assert len(manager2.rules) == 2


# Import PacketInfo for tests
from src.packet_handler import PacketInfo


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
