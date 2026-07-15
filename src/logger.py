"""
Logger Module
Handles logging and statistics for the firewall
"""

import logging
import json
import time
from logging.handlers import RotatingFileHandler
from typing import Dict, Any, Optional
from pathlib import Path
from datetime import datetime


class FirewallLogger:
    """Handles logging and statistics"""
    
    def __init__(self, log_file: str = "logs/firewall.log", 
                 max_size: int = 10, 
                 backup_count: int = 5):
        self.log_file = log_file
        self.max_size = max_size * 1024 * 1024  # Convert to bytes
        self.backup_count = backup_count
        
        # Statistics
        self.stats = {
            "packets_processed": 0,
            "packets_accepted": 0,
            "packets_blocked": 0,
            "bytes_processed": 0,
            "start_time": None,
            "last_update": None
        }
        
        # Setup logger
        self._setup_logger()
    
    def _setup_logger(self):
        """Setup the logger with rotation"""
        # Create logs directory if it doesn't exist
        log_dir = Path(self.log_file).parent
        log_dir.mkdir(parents=True, exist_ok=True)
        
        # Create logger
        self.logger = logging.getLogger("firewall")
        self.logger.setLevel(logging.INFO)
        
        # Clear existing handlers
        self.logger.handlers.clear()
        
        # Create rotating file handler
        handler = RotatingFileHandler(
            self.log_file,
            maxBytes=self.max_size,
            backupCount=self.backup_count
        )
        
        # Create formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        handler.setFormatter(formatter)
        
        self.logger.addHandler(handler)
        
        # Also add console handler for immediate feedback
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)
    
    def log_packet(self, packet_info, action: str, rule_name: Optional[str] = None):
        """
        Log a packet action
        
        Args:
            packet_info: PacketInfo object
            action: "accepted" or "blocked"
            rule_name: Name of the rule that matched
        """
        if packet_info is None:
            return
        
        # Update statistics
        self.stats["packets_processed"] += 1
        if action == "accepted":
            self.stats["packets_accepted"] += 1
        else:
            self.stats["packets_blocked"] += 1
        
        self.stats["bytes_processed"] += packet_info.packet_size
        self.stats["last_update"] = datetime.now().isoformat()
        
        # Create log message
        log_msg = (
            f"{packet_info.direction.upper()}: "
            f"{packet_info.src_ip}:{packet_info.src_port} -> "
            f"{packet_info.dst_ip}:{packet_info.dst_port} "
            f"[{packet_info.protocol}] "
            f"Action: {action.upper()}"
        )
        
        if rule_name:
            log_msg += f" Rule: {rule_name}"
        
        if packet_info.tcp_flags:
            log_msg += f" Flags: {packet_info.tcp_flags}"
        
        log_msg += f" Size: {packet_info.packet_size}B"
        
        # Log based on action
        if action == "blocked":
            self.logger.warning(log_msg)
        else:
            self.logger.info(log_msg)
    
    def start_stats(self):
        """Start statistics tracking"""
        self.stats["start_time"] = datetime.now().isoformat()
        self.stats["last_update"] = datetime.now().isoformat()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get current statistics"""
        return {
            **self.stats,
            "uptime": self._calculate_uptime()
        }
    
    def _calculate_uptime(self) -> str:
        """Calculate uptime as human-readable string"""
        if not self.stats["start_time"]:
            return "Not started"
        
        start = datetime.fromisoformat(self.stats["start_time"])
        uptime = datetime.now() - start
        
        hours, remainder = divmod(int(uptime.total_seconds()), 3600)
        minutes, seconds = divmod(remainder, 60)
        
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    
    def save_stats(self, stats_file: str = "logs/stats.json"):
        """Save statistics to file"""
        try:
            stats_dir = Path(stats_file).parent
            stats_dir.mkdir(parents=True, exist_ok=True)
            
            with open(stats_file, 'w') as f:
                json.dump(self.stats, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error saving statistics: {e}")
    
    def log_info(self, message: str):
        """Log an info message"""
        self.logger.info(message)
    
    def log_warning(self, message: str):
        """Log a warning message"""
        self.logger.warning(message)
    
    def log_error(self, message: str):
        """Log an error message"""
        self.logger.error(message)
    
    def log_debug(self, message: str):
        """Log a debug message"""
        self.logger.debug(message)
