import json
import csv
from datetime import datetime
from typing import Dict
import html

class ReportGenerator:
    def __init__(self, scan_results: Dict):
        self.results = scan_results
    
    def to_json(self, filename: str) -> str:
        """Export results as JSON"""
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2)
        return filename
    
    def to_html(self, filename: str) -> str:
        """Generate an HTML report with tables and formatting"""
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Network Vulnerability Scan Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #333; }}
                h2 {{ color: #666; }}
                table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #4CAF50; color: white; }}
                tr:nth-child(even) {{ background-color: #f2f2f2; }}
                .critical {{ color: red; font-weight: bold; }}
                .high {{ color: orange; font-weight: bold; }}
                .medium {{ color: yellow; }}
                .low {{ color: green; }}
            </style>
        </head>
        <body>
            <h1>Network Vulnerability Scan Report</h1>
            <p>Scan Time: {self.results.get('scan_time', 'Unknown')}</p>
        """
        
        for host, info in self.results.get('hosts', {}).items():
            html_content += f"""
            <h2>Host: {host}</h2>
            <p>Hostname: {info.get('hostname')}</p>
            <p>Status: {info.get('status')}</p>
            <p>OS: {info.get('os')}</p>
            
            <h3>Open Ports & Vulnerabilities</h3>
            <table>
                <tr>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>Service</th>
                    <th>Version</th>
                    <th>Vulnerabilities</th>
                </tr>
            """
            
            for port in info.get('ports', []):
                vuln_html = ''
                for vuln in port.get('vulnerabilities', []):
                    severity_class = vuln.get('severity', '').lower()
                    vuln_html += f'<div class="{severity_class}">{vuln.get("cve")}: {vuln.get("description")}</div>'
                
                html_content += f"""
                <tr>
                    <td>{port.get('port')}</td>
                    <td>{port.get('protocol')}</td>
                    <td>{port.get('service')}</td>
                    <td>{port.get('version')}</td>
                    <td>{vuln_html or 'No known vulnerabilities'}</td>
                </tr>
                """
            
            html_content += "</table>"
        
        html_content += """
        </body>
        </html>
        """
        
        with open(filename, 'w') as f:
            f.write(html_content)
        
        return filename
    
    def to_csv(self, filename: str) -> str:
        """Export results as CSV"""
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Host', 'Port', 'Protocol', 'Service', 'Version', 'Vulnerabilities'])
            
            for host, info in self.results.get('hosts', {}).items():
                for port in info.get('ports', []):
                    vulns = ', '.join([v.get('cve') for v in port.get('vulnerabilities', [])])
                    writer.writerow([
                        host,
                        port.get('port'),
                        port.get('protocol'),
                        port.get('service'),
                        port.get('version'),
                        vulns
                    ])
        
        return filename
    
    def to_text(self, filename: str) -> str:
        """Generate a plain text report"""
        with open(filename, 'w') as f:
            f.write(f"NETWORK VULNERABILITY SCAN REPORT\n")
            f.write(f"Scan Time: {self.results.get('scan_time')}\n")
            f.write("="*50 + "\n\n")
            
            for host, info in self.results.get('hosts', {}).items():
                f.write(f"Host: {host}\n")
                f.write(f"  Hostname: {info.get('hostname')}\n")
                f.write(f"  Status: {info.get('status')}\n")
                f.write(f"  OS: {info.get('os')}\n")
                f.write("  Open Ports:\n")
                
                for port in info.get('ports', []):
                    f.write(f"    {port.get('port')}/{port.get('protocol')}: {port.get('service')} {port.get('version')}\n")
                    for vuln in port.get('vulnerabilities', []):
                        f.write(f"      - [{vuln.get('severity')}] {vuln.get('cve')}: {vuln.get('description')}\n")
                
                f.write("\n")
        
        return filename