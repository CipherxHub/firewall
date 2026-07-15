# Personal Firewall

A Python-based personal firewall for Linux systems that monitors and filters incoming/outgoing network traffic.

## Features

- **Inbound/Outbound Filtering**: Control traffic in both directions
- **Rule-based Filtering**: Configure rules based on IP, port, protocol
- **Real-time Monitoring**: Track packets as they flow through the firewall
- **Logging**: Comprehensive logging of blocked and accepted packets
- **Rate Limiting**: Protection against flood attacks
- **CLI Interface**: Easy-to-use command-line interface

## Requirements

- Linux operating system
- Python 3.6+
- Root privileges (for packet capture)
- iptables

## Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/personal-firewall.git
cd personal-firewall
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Install the package:
```bash
sudo pip install -e .
```

## Usage

### Starting the Firewall

```bash
sudo python main.py start
```

Or using the installed command:

```bash
sudo firewall start
```

### Stopping the Firewall

```bash
sudo python main.py stop
```

### Checking Status

```bash
python main.py status
```

### Managing Rules

List all rules:
```bash
python main.py rules list
```

Add a new rule:
```bash
python main.py rules add --name "Block Malicious IP" --action drop --src-ip "192.168.1.100"
```

Remove a rule:
```bash
python main.py rules remove 1
```

Toggle a rule:
```bash
python main.py rules toggle 1
```

### Viewing Logs

```bash
python main.py logs
```

### Viewing Statistics

```bash
python main.py stats
```

## Configuration

### Rules Configuration

Rules are stored in `config/rules.json`. Example:

```json
{
  "rules": [
    {
      "id": 1,
      "name": "Block malicious IP",
      "action": "drop",
      "direction": "both",
      "src_ip": "192.168.1.100",
      "enabled": true
    }
  ],
  "default_action": "accept",
  "log_blocked": true,
  "log_accepted": false
}
```

### Rule Options

- **action**: `accept` or `drop`
- **direction**: `inbound`, `outbound`, or `both`
- **src_ip**: Source IP (supports CIDR notation like `192.168.1.0/24`)
- **dst_ip**: Destination IP
- **src_port**: Source port(s) (e.g., `80` or `80,443` or `1-1024`)
- **dst_port**: Destination port(s)
- **protocol**: `TCP`, `UDP`, or `ICMP`
- **tcp_flags**: TCP flags to match (e.g., `SYN`, `ACK`)
- **rate_limit**: Rate limit (e.g., `10/second`)

## Project Structure

```
personal-firewall/
├── src/
│   ├── __init__.py
│   ├── main.py              # Entry point
│   ├── firewall.py          # Core firewall logic
│   ├── packet_handler.py    # Packet processing & inspection
│   ├── rule_manager.py      # Rule loading & management
│   ├── logger.py            # Logging & statistics
│   └── cli.py               # Command-line interface
├── config/
│   ├── rules.json           # Default firewall rules
│   └── firewall.conf        # Configuration file
├── logs/
│   └── firewall.log         # Log file output
├── tests/
│   ├── test_firewall.py
│   └── test_rules.py
├── requirements.txt
├── setup.py
└── README.md
```

## How It Works

1. **Packet Capture**: Uses NetfilterQueue to intercept packets via iptables
2. **Packet Parsing**: Uses Scapy to parse packet headers (IP, TCP, UDP, ICMP)
3. **Rule Matching**: Compares packets against configured rules
4. **Action**: Accepts or drops packets based on matching rules
5. **Logging**: Records all actions for audit and debugging

## Security Considerations

- Run the firewall with root privileges
- Always clean up iptables rules when stopping
- Monitor logs regularly for suspicious activity
- Use rate limiting to prevent flood attacks

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This firewall is for educational and personal use. For production environments, consider using established firewall solutions like iptables directly or other hardened firewall applications.
