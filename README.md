# Personal Firewall

**A learning project: a rule-based packet filter for Linux, written in Python with NetfilterQueue and Scapy.**

![Python](https://img.shields.io/badge/python-3-blue)
![Linux](https://img.shields.io/badge/platform-Linux-FCC624)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

It shows how a firewall is put together: match a packet against ordered rules, apply a rate limit, accept or drop it, and log what happened.

> [!IMPORTANT]
> **Not ready to protect a real machine.** The rule engine works and is tested, but live filtering doesn't yet: see [known issues](#known-issues). Try it in a virtual machine.

## What's inside

| Part | What it does |
|---|---|
| [`rule_manager.py`](src/rule_manager.py) | Matches by address or range, port, protocol, TCP flags and direction |
| [`packet_handler.py`](src/packet_handler.py) | Reads TCP, UDP and ICMP details and tracks rate limits |
| [`firewall.py`](src/firewall.py) | Connects the rules to the Linux packet queue |
| [`logger.py`](src/logger.py) | Rotating logs and statistics |
| [`cli.py`](src/cli.py) | The commands below |

## Set up

Needs Linux, Python 3, `iptables` and the NetfilterQueue development files.

```bash
sudo apt install python3-dev libnetfilter-queue-dev iptables
git clone https://github.com/CipherxHub/firewall.git
cd firewall
pip install -r requirements.txt
```

## Work with rules

```bash
python main.py rules list
python main.py rules add --name "Block Telnet" --action drop --protocol TCP --dst-port 23
python main.py rules add --name "Limit ping" --action accept --protocol ICMP --rate-limit 10/second
python main.py rules toggle 2
python main.py rules remove 2
```

Rules live in [`config/rules.json`](config/rules.json) and settings in [`config/firewall.conf`](config/firewall.conf). Anything that matches no rule gets `default_action`, which is `accept`.

## Run the tests

```bash
python -m pytest tests
```

They cover the rules and configuration without touching your network. They edit `config/rules.json`, so run `git checkout config/rules.json` afterwards.

## Known issues

- **Rules don't apply to live traffic yet.** Packets from the queue aren't decoded before parsing, so each one gets the default action.
- **`start` and `stop` clear all existing `iptables` rules**, including ones this tool didn't add.
- **`status` stops with an error**, because statistics only exist while the firewall runs.
- Every packet is treated as inbound.

## License

[MIT](LICENSE)
