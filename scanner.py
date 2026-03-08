#!/usr/bin/env python3
"""
Network Vulnerability Scanner
Python 3.13 compatible version for Windows
"""

import subprocess
import ipaddress
import yaml
import argparse
from datetime import datetime
from typing import Dict, List
import json
import logging
import os
import sys

class NetworkScanner:
    def __init__(self, config_path='config.yaml'):
        """Initialize the network scanner with configuration"""
        self.config = self.load_config(config_path)
        self.setup_logging()
        self.scan_results = {}
        
    def load_config(self, config_path):
        """Load scanner configuration from YAML file"""
        try:
            with open(config_path, 'r') as f:
                return yaml.safe_load(f)
        except FileNotFoundError:
            # Default config if file doesn't exist
            return {
                'default_ports': '1-1000',
                'scan_timeout': 300,
                'reports': {
                    'output_dir': './reports'
                }
            }
    
    def setup_logging(self):
        """Configure logging for the scanner"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            filename='scanner.log'
        )
        self.logger = logging.getLogger(__name__)
    
    def validate_ip_range(self, ip_range: str) -> bool:
        """Validate if the provided IP range is valid"""
        try:
            if '/' in ip_range:  # CIDR notation
                ipaddress.ip_network(ip_range, strict=False)
            else:  # Single IP or range with hyphen
                if '-' in ip_range:
                    start, end = ip_range.split('-')
                    ipaddress.ip_address(start.strip())
                    ipaddress.ip_address(end.strip())
                else:
                    ipaddress.ip_address(ip_range)
            return True
        except ValueError as e:
            self.logger.error(f"Invalid IP range: {e}")
            return False
    
    def scan_network(self, targets: str, ports: str = None, 
                     scan_type: str = 'basic') -> Dict:
        """
        Perform network scan using Nmap command line
        """
        if not self.validate_ip_range(targets):
            return {"error": "Invalid IP range"}
        
        # Check if nmap is installed
        try:
            # Try both possible nmap locations
            nmap_paths = [
                'nmap',
                r'C:\Program Files (x86)\Nmap\nmap.exe',
                r'C:\Program Files\Nmap\nmap.exe'
            ]
            
            nmap_cmd = None
            for path in nmap_paths:
                try:
                    subprocess.run([path, '--version'], capture_output=True, check=True)
                    nmap_cmd = path
                    break
                except (subprocess.CalledProcessError, FileNotFoundError):
                    continue
            
            if nmap_cmd is None:
                return {"error": "Nmap is not installed. Please install nmap first."}
                
        except Exception as e:
            return {"error": f"Nmap check failed: {str(e)}"}
        
        # Define scan arguments based on type
        scan_args = {
            'basic': ['-sS', '-sV'],  # SYN scan, version detection
            'stealth': ['-sS', '-T2'],  # Stealth SYN scan, slow timing
            'vuln': ['-sV', '--script', 'vuln'],  # Version detection + vulnerability scripts
            'full': ['-sS', '-sV', '-sC', '-O', '--script', 'vuln']  # Comprehensive scan
        }
        
        ports = ports or self.config.get('default_ports', '1-1000')
        
        try:
            self.logger.info(f"Starting {scan_type} scan on {targets} for ports {ports}")
            print(f"[*] Scanning {targets}... This may take a few minutes.")
            
            # Build nmap command as a list of arguments
            cmd = [nmap_cmd] + scan_args[scan_type] + ['-p', ports, targets]
            
            print(f"[*] Running command: {' '.join(cmd)}")  # Debug output
            
            # Run nmap
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode != 0:
                return {"error": f"Nmap scan failed: {result.stderr}"}
            
            # Parse the output
            self.scan_results = self.parse_nmap_output(result.stdout)
            
            return self.scan_results
            
        except subprocess.TimeoutExpired:
            return {"error": "Scan timed out"}
        except Exception as e:
            self.logger.error(f"Scan failed: {e}")
            return {"error": str(e)}
    
    def parse_nmap_output(self, nmap_output: str) -> Dict:
        """Parse nmap text output"""
        results = {
            'scan_time': datetime.now().isoformat(),
            'hosts': {}
        }
        
        lines = nmap_output.split('\n')
        current_host = None
        
        for line in lines:
            # Look for host information
            if 'Nmap scan report for' in line:
                # Extract IP
                parts = line.split()
                if '(' in line and ')' in line:
                    # Format: Nmap scan report for hostname (IP)
                    current_host = parts[-1].strip('()')
                else:
                    # Format: Nmap scan report for IP
                    current_host = parts[-1]
                
                if current_host not in results['hosts']:
                    results['hosts'][current_host] = {
                        'status': 'up',
                        'ports': []
                    }
            
            # Look for open ports
            elif '/tcp' in line and 'open' in line and current_host:
                parts = line.split()
                if len(parts) >= 3:
                    port_proto = parts[0].split('/')
                    if len(port_proto) == 2:
                        port = port_proto[0]
                        protocol = port_proto[1]
                        state = parts[1]
                        service = parts[2] if len(parts) > 2 else 'unknown'
                        
                        if state == 'open':
                            results['hosts'][current_host]['ports'].append({
                                'port': port,
                                'protocol': protocol,
                                'state': state,
                                'service': service
                            })
        
        return results
    
    def generate_report(self, format: str = 'console') -> str:
        """Generate a report from scan results"""
        if format == 'json':
            return json.dumps(self.scan_results, indent=2)
        elif format == 'console':
            return self.generate_console_report()
        else:
            return self.generate_console_report()
    
    def generate_console_report(self) -> str:
        """Generate a console-friendly report"""
        if not self.scan_results:
            return "No scan results available."
        
        report = []
        report.append("=" * 60)
        report.append("NETWORK VULNERABILITY SCAN REPORT")
        report.append(f"Scan Time: {self.scan_results.get('scan_time', 'Unknown')}")
        report.append("=" * 60)
        report.append("")
        
        for host, info in self.scan_results.get('hosts', {}).items():
            report.append(f"Host: {host}")
            report.append(f"  Status: {info.get('status', 'unknown')}")
            report.append("  Open Ports:")
            
            if info.get('ports'):
                for port in info['ports']:
                    report.append(f"    {port['port']}/{port['protocol']}: {port['service']}")
            else:
                report.append("    No open ports found")
            
            report.append("")
        
        report.append("=" * 60)
        
        # Add summary - FIXED: use self.scan_results instead of results
        total_hosts = len(self.scan_results.get('hosts', {}))
        total_ports = sum(len(h.get('ports', [])) for h in self.scan_results.get('hosts', {}).values())
        report.append(f"\n📊 Summary: {total_hosts} hosts scanned, {total_ports} open ports found")
        
        return "\n".join(report)

def main():
    parser = argparse.ArgumentParser(
        description='Network Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        'targets',
        help='Target IP range (e.g., 192.168.1.0/24, 10.0.0.1-50, 192.168.1.100)'
    )
    
    parser.add_argument(
        '-p', '--ports',
        default='1-1000',
        help='Port range to scan (e.g., 1-1000, 80,443)'
    )
    
    parser.add_argument(
        '-t', '--type',
        choices=['basic', 'stealth', 'vuln', 'full'],
        default='basic',
        help='Scan type (default: basic)'
    )
    
    parser.add_argument(
        '-f', '--format',
        choices=['console', 'json'],
        default='console',
        help='Output format (default: console)'
    )
    
    args = parser.parse_args()
    
    # Initialize scanner
    scanner = NetworkScanner()
    
    print(f"\n🔍 Network Vulnerability Scanner")
    print(f"📋 Target: {args.targets}")
    print(f"🔌 Ports: {args.ports}")
    print(f"⚙️  Scan Type: {args.type}")
    print()
    
    # Perform scan
    results = scanner.scan_network(
        targets=args.targets,
        ports=args.ports,
        scan_type=args.type
    )
    
    if 'error' in results:
        print(f"❌ Error: {results['error']}")
        return
    
    # Generate and display report
    report = scanner.generate_report(format=args.format)
    print(report)

if __name__ == '__main__':
    main()