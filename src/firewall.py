"""
Firewall Core Module
Main firewall logic using NetfilterQueue
"""

import os
import sys
import signal
from typing import Optional, Dict, Any
from netfilterqueue import NetfilterQueue
from .packet_handler import PacketHandler, PacketInfo
from .rule_manager import RuleManager
from .logger import FirewallLogger


class Firewall:
    """Main firewall class"""
    
    def __init__(self, config_file: str = "config/firewall.conf",
                 rules_file: str = "config/rules.json"):
        self.config_file = config_file
        self.rules_file = rules_file
        
        # Load configuration
        self.config = self._load_config()
        
        # Initialize components
        self.packet_handler = PacketHandler()
        self.rule_manager = RuleManager(rules_file)
        self.logger = FirewallLogger(
            log_file=self.config.get("log_file", "logs/firewall.log"),
            max_size=self.config.get("max_log_size", 10),
            backup_count=self.config.get("log_backup_count", 5)
        )
        
        # NFQueue
        self.nfqueue = NetfilterQueue()
        self.queue_num = self.config.get("queue_num", 1)
        
        # Rate tracking
        self.rate_tracker: Dict[str, list] = {}
        
        # Running state
        self.running = False
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from file"""
        config = {
            "default_action": "accept",
            "log_blocked": True,
            "log_accepted": False,
            "queue_num": 1,
            "log_file": "logs/firewall.log",
            "max_log_size": 10,
            "log_backup_count": 5
        }
        
        try:
            with open(self.config_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if '=' in line and not line.startswith('#') and not line.startswith('['):
                        key, value = line.split('=', 1)
                        key = key.strip()
                        value = value.strip()
                        
                        # Parse boolean values
                        if value.lower() == 'true':
                            value = True
                        elif value.lower() == 'false':
                            value = False
                        elif value.isdigit():
                            value = int(value)
                        
                        config[key] = value
        except FileNotFoundError:
            pass
        
        return config
    
    def _setup_iptables(self):
        """Setup iptables rules to queue packets"""
        # Flush existing rules
        os.system("iptables -F")
        os.system("iptables -F -t nat")
        
        # Queue INPUT packets
        os.system(f"iptables -I INPUT -j NFQUEUE --queue-num {self.queue_num}")
        
        # Queue OUTPUT packets
        os.system(f"iptables -I OUTPUT -j NFQUEUE --queue-num {self.queue_num}")
        
        self.logger.log_info(f"iptables rules configured for queue {self.queue_num}")
    
    def _cleanup_iptables(self):
        """Cleanup iptables rules"""
        os.system("iptables -F")
        os.system("iptables -F -t nat")
        os.system(f"iptables -D INPUT -j NFQUEUE --queue-num {self.queue_num}")
        os.system(f"iptables -D OUTPUT -j NFQUEUE --queue-num {self.queue_num}")
        
        self.logger.log_info("iptables rules cleaned up")
    
    def _process_packet(self, packet):
        """
        Process a packet from NFQueue
        
        Args:
            packet: Raw packet from NFQueue
        """
        # Parse packet
        packet_info = self.packet_handler.parse_packet(packet)
        
        if packet_info is None:
            # Unknown packet type, apply default action
            if self.config.get("default_action") == "drop":
                packet.drop()
                self.stats["packets_blocked"] += 1
            else:
                packet.accept()
                self.stats["packets_accepted"] += 1
            return
        
        # Update statistics
        self.stats["packets_processed"] += 1
        self.stats["bytes_processed"] += packet_info.packet_size
        
        # Determine direction
        # This is a simplified heuristic - in production, you'd check interface
        packet_info.direction = "inbound"  # Default, can be improved
        
        # Find matching rule
        matching_rule = self.rule_manager.match_rule(packet_info)
        
        if matching_rule:
            # Apply rate limiting if configured
            if matching_rule.rate_value > 0:
                if self.packet_handler.is_rate_limited(
                    packet_info,
                    self.rate_tracker,
                    matching_rule.rate_value,
                    matching_rule.rate_window
                ):
                    # Rate limited, drop packet
                    packet.drop()
                    self.stats["packets_blocked"] += 1
                    self.logger.log_packet(packet_info, "blocked", "Rate Limit")
                    return
            
            # Apply rule action
            if matching_rule.action == "accept":
                packet.accept()
                self.stats["packets_accepted"] += 1
                if self.config.get("log_accepted"):
                    self.logger.log_packet(packet_info, "accepted", matching_rule.name)
            else:
                packet.drop()
                self.stats["packets_blocked"] += 1
                self.logger.log_packet(packet_info, "blocked", matching_rule.name)
        else:
            # No matching rule, apply default action
            if self.config.get("default_action") == "drop":
                packet.drop()
                self.stats["packets_blocked"] += 1
                if self.config.get("log_blocked"):
                    self.logger.log_packet(packet_info, "blocked", "Default Policy")
            else:
                packet.accept()
                self.stats["packets_accepted"] += 1
    
    def start(self):
        """Start the firewall"""
        self.logger.log_info("Starting Personal Firewall...")
        
        # Setup iptables
        self._setup_iptables()
        
        # Initialize statistics
        self.stats = {
            "packets_processed": 0,
            "packets_accepted": 0,
            "packets_blocked": 0,
            "bytes_processed": 0
        }
        
        self.logger.start_stats()
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        self.running = True
        
        try:
            # Bind to queue
            self.nfqueue.bind(self.queue_num, self._process_packet)
            
            self.logger.log_info(f"Firewall running on queue {self.queue_num}")
            self.logger.log_info("Press Ctrl+C to stop")
            
            # Run the queue
            self.nfqueue.run()
            
        except Exception as e:
            self.logger.log_error(f"Error running firewall: {e}")
            self.stop()
    
    def stop(self):
        """Stop the firewall"""
        self.logger.log_info("Stopping firewall...")
        
        self.running = False
        
        try:
            self.nfqueue.unbind()
        except Exception:
            pass
        
        # Cleanup iptables
        self._cleanup_iptables()
        
        # Save final statistics
        self.logger.save_stats()
        
        self.logger.log_info("Firewall stopped")
        self.logger.log_info(f"Final stats: {self.stats}")
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.stop()
        sys.exit(0)
    
    def get_status(self) -> Dict[str, Any]:
        """Get firewall status"""
        return {
            "running": self.running,
            "queue_num": self.queue_num,
            "default_action": self.config.get("default_action"),
            "stats": self.stats,
            "rules_count": len(self.rule_manager.rules),
            "uptime": self.logger._calculate_uptime() if self.logger.stats["start_time"] else "Not started"
        }
