"""
CLI Module
Command-line interface for the firewall
"""

import click
import json
import sys
from pathlib import Path
from colorama import init, Fore, Style
from .firewall import Firewall
from .rule_manager import RuleManager
from .logger import FirewallLogger

# Initialize colorama
init()


def print_colored(text, color):
    """Print colored text"""
    click.echo(f"{color}{text}{Style.RESET_ALL}")


def print_header(text):
    """Print a header"""
    click.echo("\n" + "=" * 60)
    print_colored(text, Fore.CYAN + Style.BRIGHT)
    click.echo("=" * 60)


@click.group()
@click.option('--config', '-c', default='config/firewall.conf', help='Config file path')
@click.option('--rules', '-r', default='config/rules.json', help='Rules file path')
@click.pass_context
def cli(ctx, config, rules):
    """Personal Firewall - Network Security Tool"""
    ctx.ensure_object(dict)
    ctx.obj['config'] = config
    ctx.obj['rules'] = rules


@cli.command()
@click.pass_context
def start(ctx):
    """Start the firewall"""
    print_header("Starting Personal Firewall")
    
    # Check if running as root
    import os
    if os.geteuid() != 0:
        print_colored("Error: This command must be run as root (sudo)", Fore.RED)
        sys.exit(1)
    
    firewall = Firewall(
        config_file=ctx.obj['config'],
        rules_file=ctx.obj['rules']
    )
    
    firewall.start()


@cli.command()
@click.pass_context
def stop(ctx):
    """Stop the firewall"""
    print_header("Stopping Firewall")
    
    firewall = Firewall(
        config_file=ctx.obj['config'],
        rules_file=ctx.obj['rules']
    )
    
    firewall.stop()
    print_colored("Firewall stopped successfully", Fore.GREEN)


@cli.command()
@click.pass_context
def status(ctx):
    """Show firewall status"""
    print_header("Firewall Status")
    
    firewall = Firewall(
        config_file=ctx.obj['config'],
        rules_file=ctx.obj['rules']
    )
    
    status_info = firewall.get_status()
    
    click.echo(f"Status: {'Running' if status_info['running'] else 'Stopped'}")
    click.echo(f"Queue Number: {status_info['queue_num']}")
    click.echo(f"Default Action: {status_info['default_action']}")
    click.echo(f"Active Rules: {status_info['rules_count']}")
    click.echo(f"Uptime: {status_info['uptime']}")
    
    if status_info['stats']:
        click.echo("\nStatistics:")
        click.echo(f"  Packets Processed: {status_info['stats']['packets_processed']}")
        click.echo(f"  Packets Accepted: {status_info['stats']['packets_accepted']}")
        click.echo(f"  Packets Blocked: {status_info['stats']['packets_blocked']}")
        click.echo(f"  Bytes Processed: {status_info['stats']['bytes_processed']}")


@cli.group()
def rules():
    """Manage firewall rules"""
    pass


@rules.command('list')
@click.pass_context
def list_rules(ctx):
    """List all rules"""
    print_header("Firewall Rules")
    
    rule_manager = RuleManager(ctx.obj['rules'])
    rule_list = rule_manager.list_rules()
    
    if not rule_list:
        click.echo("No rules configured")
        return
    
    # Print table header
    click.echo(f"{'ID':<5} {'Name':<25} {'Action':<8} {'Direction':<10} {'Enabled':<8} {'Protocol':<8}")
    click.echo("-" * 70)
    
    for rule in rule_list:
        enabled = "Yes" if rule['enabled'] else "No"
        click.echo(
            f"{rule['id']:<5} {rule['name'][:24]:<25} {rule['action']:<8} "
            f"{rule['direction']:<10} {enabled:<8} {rule.get('protocol', 'Any') or 'Any':<8}"
        )


@rules.command('add')
@click.option('--name', '-n', required=True, help='Rule name')
@click.option('--action', '-a', type=click.Choice(['accept', 'drop']), required=True, help='Action')
@click.option('--direction', '-d', type=click.Choice(['inbound', 'outbound', 'both']), default='both', help='Direction')
@click.option('--src-ip', help='Source IP (supports CIDR)')
@click.option('--dst-ip', help='Destination IP (supports CIDR)')
@click.option('--src-port', help='Source port(s)')
@click.option('--dst-port', help='Destination port(s)')
@click.option('--protocol', '-p', type=click.Choice(['TCP', 'UDP', 'ICMP']), help='Protocol')
@click.option('--tcp-flags', help='TCP flags (SYN,ACK,etc)')
@click.option('--rate-limit', help='Rate limit (e.g., 10/second)')
@click.pass_context
def add_rule(ctx, name, action, direction, src_ip, dst_ip, src_port, dst_port, protocol, tcp_flags, rate_limit):
    """Add a new rule"""
    print_header("Adding Rule")
    
    rule_manager = RuleManager(ctx.obj['rules'])
    
    rule_data = {
        "name": name,
        "action": action,
        "direction": direction,
        "enabled": True
    }
    
    if src_ip:
        rule_data["src_ip"] = src_ip
    if dst_ip:
        rule_data["dst_ip"] = dst_ip
    if src_port:
        rule_data["src_port"] = src_port
    if dst_port:
        rule_data["dst_port"] = dst_port
    if protocol:
        rule_data["protocol"] = protocol
    if tcp_flags:
        rule_data["tcp_flags"] = tcp_flags
    if rate_limit:
        rule_data["rate_limit"] = rate_limit
    
    if rule_manager.add_rule(rule_data):
        print_colored(f"Rule '{name}' added successfully", Fore.GREEN)
    else:
        print_colored("Failed to add rule", Fore.RED)


@rules.command('remove')
@click.argument('rule_id', type=int)
@click.pass_context
def remove_rule(ctx, rule_id):
    """Remove a rule by ID"""
    print_header("Removing Rule")
    
    rule_manager = RuleManager(ctx.obj['rules'])
    
    if rule_manager.remove_rule(rule_id):
        print_colored(f"Rule {rule_id} removed successfully", Fore.GREEN)
    else:
        print_colored(f"Failed to remove rule {rule_id}", Fore.RED)


@rules.command('toggle')
@click.argument('rule_id', type=int)
@click.pass_context
def toggle_rule(ctx, rule_id):
    """Toggle a rule enabled/disabled"""
    print_header("Toggling Rule")
    
    rule_manager = RuleManager(ctx.obj['rules'])
    
    if rule_manager.toggle_rule(rule_id):
        print_colored(f"Rule {rule_id} toggled successfully", Fore.GREEN)
    else:
        print_colored(f"Failed to toggle rule {rule_id}", Fore.RED)


@cli.command()
@click.option('--lines', '-n', default=20, help='Number of log lines to show')
@click.pass_context
def logs(ctx):
    """View firewall logs"""
    print_header("Firewall Logs")
    
    log_file = Path("logs/firewall.log")
    
    if not log_file.exists():
        click.echo("No log file found")
        return
    
    # Read last N lines
    with open(log_file, 'r') as f:
        all_lines = f.readlines()
        last_lines = all_lines[-lines:]
    
    for line in last_lines:
        click.echo(line.strip())


@cli.command()
@click.pass_context
def stats(ctx):
    """Show statistics"""
    print_header("Firewall Statistics")
    
    stats_file = Path("logs/stats.json")
    
    if not stats_file.exists():
        click.echo("No statistics available yet")
        return
    
    with open(stats_file, 'r') as f:
        stats_data = json.load(f)
    
    click.echo(f"Packets Processed: {stats_data.get('packets_processed', 0)}")
    click.echo(f"Packets Accepted: {stats_data.get('packets_accepted', 0)}")
    click.echo(f"Packets Blocked: {stats_data.get('packets_blocked', 0)}")
    click.echo(f"Bytes Processed: {stats_data.get('bytes_processed', 0)}")
    click.echo(f"Start Time: {stats_data.get('start_time', 'N/A')}")


def main():
    """Entry point for CLI"""
    cli(obj={})


if __name__ == '__main__':
    main()
