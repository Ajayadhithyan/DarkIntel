"""
Threat Response Module - Automated IP blocking and network log checking.
Provides tools for incident response directly from the platform.
"""
import subprocess
import logging
import re
import sys

log = logging.getLogger("response")


class ThreatResponder:
    """Automated threat response actions (Windows)."""

    def check_connection(self, ip):
        """Check if this PC is currently connected to a malicious IP."""
        try:
            result = subprocess.run(
                ["netstat", "-an"],
                capture_output=True, text=True, timeout=10
            )
            lines = [l for l in result.stdout.splitlines() if ip in l]
            connected = len(lines) > 0
            return {
                "ip": ip,
                "connected": connected,
                "connections": lines,
                "status": "DANGER - Active connection found!" if connected else "SAFE - No connection found",
            }
        except Exception as e:
            return {"ip": ip, "connected": False, "error": str(e)}

    def check_dns_cache(self, ip):
        """Check if the IP appears in the DNS cache."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 f"Get-DnsClientCache | Where-Object {{$_.Data -eq '{ip}'}} | "
                 f"Select-Object Entry, Data | ConvertTo-Json"],
                capture_output=True, text=True, timeout=10
            )
            import json
            entries = json.loads(result.stdout) if result.stdout.strip() else []
            if isinstance(entries, dict):
                entries = [entries]
            return {
                "ip": ip,
                "found_in_dns": len(entries) > 0,
                "entries": entries,
            }
        except Exception:
            return {"ip": ip, "found_in_dns": False, "entries": []}

    def get_active_connections(self):
        """Get all active TCP connections with process info."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-NetTCPConnection -State Established | "
                 "Select-Object RemoteAddress, RemotePort, "
                 "@{Name='Process';Expression={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | "
                 "ConvertTo-Json"],
                capture_output=True, text=True, timeout=15
            )
            import json
            connections = json.loads(result.stdout) if result.stdout.strip() else []
            if isinstance(connections, dict):
                connections = [connections]
            return {"connections": connections, "count": len(connections)}
        except Exception as e:
            return {"connections": [], "count": 0, "error": str(e)}

    def block_ip_firewall(self, ip, direction="both"):
        """Block an IP in Windows Firewall using elevated netsh (triggers UAC prompt)."""
        import tempfile, os

        # Build the netsh commands
        commands = []
        if direction in ("both", "outbound"):
            commands.append(
                f'netsh advfirewall firewall add rule name="DarkIntel Block OUT - {ip}" '
                f'dir=out action=block remoteip={ip}'
            )
        if direction in ("both", "inbound"):
            commands.append(
                f'netsh advfirewall firewall add rule name="DarkIntel Block IN - {ip}" '
                f'dir=in action=block remoteip={ip}'
            )

        # Write commands to a temp batch file
        script_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), f"_block_{ip.replace('.','_')}.bat")
        with open(script_path, "w") as f:
            f.write("@echo off\n")
            for cmd in commands:
                f.write(cmd + "\n")
            f.write(f'echo.\necho IP {ip} has been BLOCKED.\necho.\npause\n')

        # Run the batch file with UAC elevation
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 f"Start-Process -FilePath '{script_path}' -Verb RunAs -Wait"],
                capture_output=True, text=True, timeout=30
            )

            # Clean up the temp file
            try:
                os.remove(script_path)
            except Exception:
                pass

            # Verify the rules were created
            verify = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule",
                 f"name=DarkIntel Block OUT - {ip}"],
                capture_output=True, text=True, timeout=10
            )

            if "DarkIntel" in verify.stdout:
                log.info(f"[Response] Firewall: BLOCKED {ip}")
                return {"ip": ip, "actions": [
                    {"direction": "Outbound", "status": "BLOCKED", "rule": f"DarkIntel Block OUT - {ip}"},
                    {"direction": "Inbound", "status": "BLOCKED", "rule": f"DarkIntel Block IN - {ip}"},
                ]}
            else:
                return {"ip": ip, "actions": [
                    {"direction": "Both", "status": "PENDING",
                     "error": "UAC prompt may have been declined. Click 'Yes' when Windows asks for permission."}
                ]}

        except Exception as e:
            log.error(f"[Response] Block failed: {e}")
            return {"ip": ip, "actions": [
                {"direction": "Both", "status": "ERROR", "error": str(e)}
            ]}

    def unblock_ip_firewall(self, ip):
        """Remove firewall block for an IP using elevated netsh."""
        import os

        script_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), f"_unblock_{ip.replace('.','_')}.bat")
        with open(script_path, "w") as f:
            f.write("@echo off\n")
            f.write(f'netsh advfirewall firewall delete rule name="DarkIntel Block OUT - {ip}"\n')
            f.write(f'netsh advfirewall firewall delete rule name="DarkIntel Block IN - {ip}"\n')
            f.write(f'echo.\necho IP {ip} has been UNBLOCKED.\necho.\npause\n')

        try:
            subprocess.run(
                ["powershell", "-Command",
                 f"Start-Process -FilePath '{script_path}' -Verb RunAs -Wait"],
                capture_output=True, text=True, timeout=30
            )
            try:
                os.remove(script_path)
            except Exception:
                pass
            return {"ip": ip, "status": "UNBLOCKED"}
        except Exception as e:
            return {"ip": ip, "status": "ERROR", "error": str(e)}

    def full_investigate(self, ip):
        """Run full investigation on an IP: connection check + DNS + firewall status."""
        conn = self.check_connection(ip)
        dns = self.check_dns_cache(ip)

        # Check if already blocked
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 f"Get-NetFirewallRule -DisplayName 'DarkIntel Block*{ip}*' "
                 f"-ErrorAction SilentlyContinue | Select-Object DisplayName, Enabled | ConvertTo-Json"],
                capture_output=True, text=True, timeout=10
            )
            import json
            rules = json.loads(result.stdout) if result.stdout.strip() else []
            if isinstance(rules, dict):
                rules = [rules]
            blocked = len(rules) > 0
        except Exception:
            rules = []
            blocked = False

        return {
            "ip": ip,
            "active_connection": conn["connected"],
            "connection_details": conn.get("connections", []),
            "in_dns_cache": dns["found_in_dns"],
            "dns_entries": dns.get("entries", []),
            "firewall_blocked": blocked,
            "firewall_rules": rules,
            "risk_assessment": (
                "CRITICAL - Active connection to malicious IP!" if conn["connected"]
                else "MODERATE - IP found in DNS cache" if dns["found_in_dns"]
                else "LOW - No evidence of contact with this IP"
            ),
        }
