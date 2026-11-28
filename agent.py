#!/usr/bin/env python3
# unified_agent.py
"""
Unified Agent (Security + Sniffer)
- TAP 1: Security / Asset Info
- TAP 2: Mini Wireshark full sniffer
Sends JSON reports to backend via UDP.
"""

import threading, time, socket, json, uuid, platform, subprocess, os, random
from datetime import datetime, timedelta
from collections import deque, Counter
from queue import Queue, Empty

# ==========================
# Optional imports
# ==========================
try:
    import netifaces
except ImportError:
    netifaces = None

try:
    from scapy.all import sniff, wrpcap, Packet, Raw
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import ARP
    from scapy.layers.dns import DNS, DNSQR
except ImportError:
    sniff = None

# ==========================
# Server config
# ==========================
SERVER_IP = os.getenv('AGENT_SERVER_IP', '127.0.0.1')  # Change via env if needed
SERVER_PORT = int(os.getenv('AGENT_SERVER_PORT', '5000'))  # Match the Flask server port

# Simulation control:
# AGENT_SIMULATE: 'auto' (default) -> simulate only if scapy missing
#                 '1' -> force simulate
#                 '0' -> never simulate (fail if scapy missing)
AGENT_SIMULATE = os.getenv('AGENT_SIMULATE', 'auto')

def get_desktop_path():
    """Get the Desktop path dynamically for the current user"""
    try:
        if platform.system() == "Windows":
            # Windows: Use USERPROFILE environment variable
            user_profile = os.getenv("USERPROFILE")
            if user_profile:
                return os.path.join(user_profile, "Desktop")
            # Fallback to expanduser
            return os.path.join(os.path.expanduser("~"), "Desktop")
        else:
            # Linux/Mac: Use HOME environment variable
            home = os.getenv("HOME") or os.path.expanduser("~")
            return os.path.join(home, "Desktop")
    except Exception:
        # Ultimate fallback
        return os.path.join(os.path.expanduser("~"), "Desktop")

AGENT_TOKEN = os.getenv('AGENT_TOKEN', '').strip()  # must match the server's AGENT_TOKEN


def send_report(data):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if AGENT_TOKEN and isinstance(data, dict):
            data = dict(data, token=AGENT_TOKEN)
        s.sendto(json.dumps(data).encode(), (SERVER_IP, SERVER_PORT))
        s.close()
    except Exception as e:
        print(f"[!] Error sending report: {e}")


# Blocked command patterns (destructive)
_BLOCKED_CMD_PATTERNS = [
    "format ", "del /f /s /q", "rm -rf /", "shutdown /s", "shutdown -s",
    "reg delete hklm", "bcdedit /delete", "diskpart", ":\\windows\\system32",
    "cipher /w", "vssadmin delete", "wmic process call terminate",
]


def execute_shell_command(command, timeout=30):
    """Execute a shell command on this machine and return output"""
    cmd_lower = command.lower().strip()
    for blocked in _BLOCKED_CMD_PATTERNS:
        if blocked in cmd_lower:
            return {
                "success": False,
                "command": command,
                "stdout": "",
                "stderr": f"Blocked: command matches dangerous pattern '{blocked}'",
                "exit_code": -1,
                "hostname": platform.node(),
                "cwd": os.getcwd(),
            }
    if not cmd_lower:
        return {"success": False, "stderr": "Empty command", "exit_code": -1}

    try:
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True,
            timeout=timeout, cwd=os.path.expanduser("~"),
            encoding="utf-8", errors="replace"
        )
        return {
            "success": result.returncode == 0,
            "command": command,
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
            "exit_code": result.returncode,
            "hostname": platform.node(),
            "cwd": os.getcwd(),
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False, "command": command,
            "stdout": "", "stderr": f"Timeout after {timeout}s",
            "exit_code": -1, "hostname": platform.node(), "cwd": os.getcwd(),
        }
    except Exception as e:
        return {
            "success": False, "command": command,
            "stdout": "", "stderr": str(e),
            "exit_code": -1, "hostname": platform.node(), "cwd": os.getcwd(),
        }

def save_results_to_file(results, filename=None):
    """Save results to a text file"""
    try:
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"security_scan_results_{timestamp}.txt"
        
        # Save to Desktop
        desktop_path = get_desktop_path()
        full_path = os.path.join(desktop_path, filename)
        
        with open(full_path, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("🔍 SECURITY & ASSET INFORMATION REPORT\n")
            f.write("="*80 + "\n")
            f.write(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            # System Information
            f.write("📋 SYSTEM INFORMATION:\n")
            asset = results.get('asset', {})
            f.write(f"   Hostname: {asset.get('hostname', 'Unknown')}\n")
            f.write(f"   Operating System: {asset.get('os', 'Unknown')}\n")
            f.write(f"   Architecture: {asset.get('architecture', 'Unknown')}\n")
            f.write(f"   Processor: {asset.get('processor', 'Unknown')}\n")
            f.write(f"   Machine Type: {asset.get('machine', 'Unknown')}\n")
            f.write(f"   Last Boot Time: {asset.get('uptime', 'Unknown')}\n")
            f.write(f"   Primary IP: {asset.get('primary_ip', 'Unknown')}\n")
            f.write(f"   Primary MAC: {asset.get('primary_mac', 'Unknown')}\n\n")
            
            # Network Interfaces
            f.write("🌐 NETWORK INTERFACES:\n")
            interfaces = asset.get('network_interfaces', [])
            for i, interface in enumerate(interfaces, 1):
                f.write(f"   Interface {i}: {interface.get('name', 'Unknown')}\n")
                if 'description' in interface and interface['description']:
                    f.write(f"     Description: {interface['description']}\n")
                if 'ipv4' in interface:
                    f.write(f"     IPv4: {interface['ipv4']}\n")
                if 'mac' in interface:
                    f.write(f"     MAC: {interface['mac']}\n")
                if 'netmask' in interface:
                    f.write(f"     Netmask: {interface['netmask']}\n")
                if 'gateway' in interface:
                    f.write(f"     Gateway: {interface['gateway']}\n")
                if 'ipv6' in interface:
                    f.write(f"     IPv6: {', '.join(interface['ipv6'])}\n")
            f.write("\n")
            
            # Open Ports
            f.write("🔌 OPEN PORTS & SERVICES:\n")
            checks = results.get('checks', {})
            open_ports = checks.get('open_ports', [])
            if open_ports:
                for port_info in open_ports:
                    f.write(f"   Port {port_info['port']}: {port_info['service']} - {port_info['status']}\n")
                    f.write(f"      📝 {port_info['description']}\n")
            else:
                f.write("   No common ports are open\n")
            f.write("\n")
            
            # Security Status
            f.write("🛡️  SECURITY STATUS:\n")
            f.write(f"   Firewall: {checks.get('firewall', 'Unknown')}\n")
            f.write(f"   SMB Service: {checks.get('smb', 'Unknown')}\n\n")
            
            # Vulnerabilities
            f.write("⚠️  VULNERABILITY SCAN RESULTS:\n")
            vuln_scan = checks.get('vulnerability_scan', {})
            f.write(f"   Total Vulnerabilities Found: {vuln_scan.get('total_vulnerabilities', 0)}\n")
            
            vulnerabilities = vuln_scan.get('vulnerabilities', [])
            if vulnerabilities:
                for vuln in vulnerabilities:
                    severity_icon = "🔴" if vuln['severity'] == "HIGH" else "🟡" if vuln['severity'] == "MEDIUM" else "🟢"
                    f.write(f"   {severity_icon} {vuln['type']} ({vuln['severity']})\n")
                    f.write(f"      {vuln['description']}\n")
            else:
                f.write("   ✅ No critical vulnerabilities detected\n")
            f.write("\n")
            
            # Recommendations
            recommendations = vuln_scan.get('recommendations', [])
            if recommendations:
                f.write("💡 SECURITY RECOMMENDATIONS:\n")
                for i, rec in enumerate(recommendations, 1):
                    f.write(f"   {i}. {rec}\n")
                f.write("\n")
            
            f.write("="*80 + "\n")
            f.write("✅ Report completed successfully!\n")
        
        print(f"📄 Results saved to: {full_path}")
        print(f"📁 File location: {desktop_path}")
        return full_path
    except Exception as e:
        print(f"❌ Error saving to file: {e}")
        return None

# ==========================
# TAP 1: Security / Asset Info
# ==========================
def get_system_uptime():
    """Get system uptime and last boot time"""
    try:
        if platform.system() == "Windows":
            # Get system uptime using wmic
            result = subprocess.run(['wmic', 'os', 'get', 'lastbootuptime'], 
                                  capture_output=True, text=True, shell=True)
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if 'T' in line and '.' in line:
                        # Parse Windows timestamp format
                        boot_time = line.strip()
                        return boot_time
        else:
            # For Linux/Unix systems
            with open('/proc/uptime', 'r') as f:
                uptime_seconds = float(f.readline().split()[0])
                boot_time = datetime.now() - timedelta(seconds=uptime_seconds)
                return boot_time.strftime('%Y-%m-%d %H:%M:%S')
    except:
        pass
    return "Unknown"

def get_network_interfaces():
    """Get detailed network interface information"""
    interfaces = []
    
    # Method 1: Try using netifaces if available
    if netifaces:
        try:
            for interface in netifaces.interfaces():
                iface_info = {"name": interface}
                
                # Get addresses for this interface
                addrs = netifaces.ifaddresses(interface)
                
                # Get IPv4 addresses
                if netifaces.AF_INET in addrs:
                    for addr in addrs[netifaces.AF_INET]:
                        iface_info["ipv4"] = addr.get('addr', 'Unknown')
                        iface_info["netmask"] = addr.get('netmask', 'Unknown')
                        iface_info["broadcast"] = addr.get('broadcast', 'Unknown')
                
                # Get MAC address
                if netifaces.AF_LINK in addrs:
                    for addr in addrs[netifaces.AF_LINK]:
                        iface_info["mac"] = addr.get('addr', 'Unknown')
                
                # Get IPv6 addresses
                if netifaces.AF_INET6 in addrs:
                    ipv6_addrs = []
                    for addr in addrs[netifaces.AF_INET6]:
                        ipv6_addrs.append(addr.get('addr', 'Unknown'))
                    iface_info["ipv6"] = ipv6_addrs
                
                interfaces.append(iface_info)
            return interfaces
        except Exception as e:
            print(f"   Warning: netifaces failed: {e}")
    
    # Method 2: Windows ipconfig parsing
    if platform.system() == "Windows":
        try:
            result = subprocess.run(['ipconfig', '/all'], 
                                  capture_output=True, text=True, shell=True)
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                current_interface = None
                
                for line in lines:
                    line = line.strip()
                    
                    # Detect interface name
                    if 'adapter' in line.lower() and ':' in line:
                        if current_interface:
                            interfaces.append(current_interface)
                        current_interface = {
                            "name": line.split(':')[0].strip(),
                            "description": line.split(':')[1].strip() if ':' in line else ""
                        }
                    
                    # Parse interface details
                    if current_interface:
                        if 'physical address' in line.lower():
                            mac = line.split(':')[-1].strip().replace('-', ':')
                            current_interface["mac"] = mac
                        elif 'ipv4 address' in line.lower():
                            ip = line.split(':')[-1].strip()
                            current_interface["ipv4"] = ip
                        elif 'subnet mask' in line.lower():
                            mask = line.split(':')[-1].strip()
                            current_interface["netmask"] = mask
                        elif 'default gateway' in line.lower():
                            gateway = line.split(':')[-1].strip()
                            current_interface["gateway"] = gateway
                
                # Add last interface
                if current_interface:
                    interfaces.append(current_interface)
                    
        except Exception as e:
            print(f"   Warning: ipconfig parsing failed: {e}")
    
    # Method 3: Fallback - basic interface detection
    if not interfaces:
        try:
            # Get all IP addresses
            hostname = socket.gethostname()
            ip_list = socket.gethostbyname_ex(hostname)[2]
            
            for i, ip in enumerate(ip_list):
                if not ip.startswith("127."):  # Skip loopback
                    interfaces.append({
                        "name": f"Interface-{i+1}",
                        "ipv4": ip,
                        "mac": "Unknown",
                        "description": "Auto-detected interface"
                    })
        except Exception as e:
            print(f"   Warning: Basic detection failed: {e}")
    
    # Final fallback
    if not interfaces:
        interfaces.append({
            "name": "Unknown",
            "ipv4": "Unknown",
            "mac": "Unknown",
            "description": "Could not detect network interfaces"
        })
    
    return interfaces

def get_detailed_asset_info():
    """Get comprehensive system information"""
    info = {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()} {platform.version()}",
        "architecture": platform.architecture()[0],
        "processor": platform.processor(),
        "machine": platform.machine(),
        "uptime": get_system_uptime(),
        "network_interfaces": get_network_interfaces(),
        "timestamp": str(datetime.now())
    }
    
    # Get primary IP and MAC
    try:
        hostname = socket.gethostname()
        info["primary_ip"] = socket.gethostbyname(hostname)
    except:
        info["primary_ip"] = "Unknown"

    try:
        mac = ':'.join(['{:02x}'.format((uuid.getnode() >> ele) & 0xff)
                        for ele in range(0,8*6,8)][::-1])
        info["primary_mac"] = mac
    except:
        info["primary_mac"] = "Unknown"

    return info

def get_port_service_info(port):
    """Get detailed service information for common ports"""
    services = {
        21: {"name": "FTP", "description": "File Transfer Protocol - Unencrypted file transfer service"},
        22: {"name": "SSH", "description": "Secure Shell - Encrypted remote access and file transfer"},
        23: {"name": "Telnet", "description": "Telnet - Unencrypted remote terminal access"},
        25: {"name": "SMTP", "description": "Simple Mail Transfer Protocol - Email sending service"},
        53: {"name": "DNS", "description": "Domain Name System - Domain name resolution service"},
        80: {"name": "HTTP", "description": "Hypertext Transfer Protocol - Web server service"},
        110: {"name": "POP3", "description": "Post Office Protocol v3 - Email retrieval service"},
        135: {"name": "RPC", "description": "Remote Procedure Call - Windows service communication"},
        139: {"name": "NetBIOS", "description": "NetBIOS Session Service - Legacy Windows networking"},
        143: {"name": "IMAP", "description": "Internet Message Access Protocol - Email management service"},
        443: {"name": "HTTPS", "description": "HTTP Secure - Encrypted web server service"},
        445: {"name": "SMB", "description": "Server Message Block - Windows file and printer sharing"},
        993: {"name": "IMAPS", "description": "IMAP over SSL - Secure email management service"},
        995: {"name": "POP3S", "description": "POP3 over SSL - Secure email retrieval service"},
        1433: {"name": "MSSQL", "description": "Microsoft SQL Server - Database service"},
        3306: {"name": "MySQL", "description": "MySQL Database - Open source database service"},
        3389: {"name": "RDP", "description": "Remote Desktop Protocol - Windows remote access"},
        5432: {"name": "PostgreSQL", "description": "PostgreSQL Database - Advanced database service"},
        5900: {"name": "VNC", "description": "Virtual Network Computing - Remote desktop service"},
        8080: {"name": "HTTP-Alt", "description": "Alternative HTTP - Alternative web server port"},
        8443: {"name": "HTTPS-Alt", "description": "Alternative HTTPS - Alternative secure web server port"},
        1521: {"name": "Oracle", "description": "Oracle Database - Enterprise database service"},
        6379: {"name": "Redis", "description": "Redis Database - In-memory data structure store"},
        27017: {"name": "MongoDB", "description": "MongoDB Database - NoSQL document database"},
        9200: {"name": "Elasticsearch", "description": "Elasticsearch - Search and analytics engine"},
        5601: {"name": "Kibana", "description": "Kibana - Data visualization and exploration"},
        3000: {"name": "Node.js", "description": "Node.js Application - JavaScript runtime server"},
        5000: {"name": "Flask", "description": "Flask Application - Python web framework"},
        8000: {"name": "Django", "description": "Django Application - Python web framework"}
    }
    return services.get(port, {"name": f"Port-{port}", "description": f"Unknown service on port {port}"})

def get_open_ports():
    """Get detailed open ports with service names and descriptions"""
    open_ports = []
    # Extended list of common ports to check
    common_ports = [21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,1521,3000,3306,3389,5000,5432,5900,6379,8000,8080,8443,9200,27017]
    
    print("   🔍 Scanning ports...")
    for port in common_ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            result = s.connect_ex(("127.0.0.1", port))
            if result == 0:
                service_info = get_port_service_info(port)
                open_ports.append({
                    "port": port,
                    "service": service_info["name"],
                    "description": service_info["description"],
                    "status": "Open"
                })
            s.close()
        except Exception as e:
            pass
    
    return open_ports

def vulnerability_scan():
    """Perform vulnerability scan and provide recommendations"""
    vulnerabilities = []
    recommendations = []
    
    # Check firewall status
    try:
        output = subprocess.check_output("netsh advfirewall show allprofiles", shell=True).decode()
        firewall_status = "ON" if "ON" in output else "OFF"
        if firewall_status == "OFF":
            vulnerabilities.append({
                "type": "Firewall Disabled",
                "severity": "HIGH",
                "description": "Windows Firewall is disabled"
            })
            recommendations.append("Enable Windows Firewall for better security")
    except:
        vulnerabilities.append({
            "type": "Firewall Check Failed",
            "severity": "MEDIUM",
            "description": "Could not determine firewall status"
        })
    
    # Check for dangerous open ports
    open_ports = get_open_ports()
    dangerous_ports = {
        21: "FTP - Unencrypted file transfer",
        23: "Telnet - Unencrypted remote access",
        135: "RPC - Remote procedure call",
        139: "NetBIOS - Legacy protocol",
        445: "SMB - File sharing protocol"
    }
    
    for port_info in open_ports:
        port = port_info["port"]
        if port in dangerous_ports:
            vulnerabilities.append({
                "type": f"Dangerous Port Open: {port}",
                "severity": "MEDIUM",
                "description": dangerous_ports[port]
            })
            recommendations.append(f"Consider closing port {port} if not needed")
    
    # Check for RDP (Remote Desktop)
    rdp_ports = [port_info for port_info in open_ports if port_info["port"] == 3389]
    if rdp_ports:
        vulnerabilities.append({
            "type": "Remote Desktop Enabled",
            "severity": "MEDIUM",
            "description": "RDP is accessible from network"
        })
        recommendations.append("Secure RDP with strong passwords and consider VPN access")
    
    # Check Windows version for known vulnerabilities
    try:
        os_version = platform.release()
        if os_version in ["7", "8", "8.1"]:
            vulnerabilities.append({
                "type": "Outdated Windows Version",
                "severity": "HIGH",
                "description": f"Windows {os_version} is no longer supported"
            })
            recommendations.append("Upgrade to Windows 10/11 for security updates")
    except:
        pass
    
    return {
        "vulnerabilities": vulnerabilities,
        "recommendations": recommendations,
        "total_vulnerabilities": len(vulnerabilities)
    }

def security_checks():
    """Enhanced security checks with vulnerability scanning"""
    checks = {}
    
    # Firewall check
    try:
        output = subprocess.check_output("netsh advfirewall show allprofiles", shell=True).decode()
        checks["firewall"] = "ON" if "ON" in output else "OFF"
    except:
        checks["firewall"] = "Unknown"
    
    # Open ports with service details
    checks["open_ports"] = get_open_ports()
    
    # SMB check
    smb_ports = [port_info for port_info in checks["open_ports"] if port_info["port"] == 445]
    checks["smb"] = "Enabled" if smb_ports else "Disabled"
    
    # Vulnerability scan
    checks["vulnerability_scan"] = vulnerability_scan()
    
    return checks

def run_security_scan():
    """Run security scan once and display results"""
    print("\n" + "="*80)
    print("🔍 SECURITY & ASSET INFORMATION REPORT")
    print("="*80)
    
    # Get detailed system information
    asset = get_detailed_asset_info()
    checks = security_checks()
    
    # Display system information
    print(f"\n📋 SYSTEM INFORMATION:")
    print(f"   Hostname: {asset['hostname']}")
    print(f"   Operating System: {asset['os']}")
    print(f"   Architecture: {asset['architecture']}")
    print(f"   Processor: {asset['processor']}")
    print(f"   Machine Type: {asset['machine']}")
    print(f"   Last Boot Time: {asset['uptime']}")
    print(f"   Primary IP: {asset['primary_ip']}")
    print(f"   Primary MAC: {asset['primary_mac']}")
    
    # Display network interfaces
    print(f"\n🌐 NETWORK INTERFACES:")
    for i, interface in enumerate(asset['network_interfaces'], 1):
        print(f"   Interface {i}: {interface['name']}")
        if 'description' in interface and interface['description']:
            print(f"     Description: {interface['description']}")
        if 'ipv4' in interface:
            print(f"     IPv4: {interface['ipv4']}")
        if 'mac' in interface:
            print(f"     MAC: {interface['mac']}")
        if 'netmask' in interface:
            print(f"     Netmask: {interface['netmask']}")
        if 'gateway' in interface:
            print(f"     Gateway: {interface['gateway']}")
        if 'ipv6' in interface:
            print(f"     IPv6: {', '.join(interface['ipv6'])}")
    
    # Display open ports
    print(f"\n🔌 OPEN PORTS & SERVICES:")
    if checks['open_ports']:
        for port_info in checks['open_ports']:
            print(f"   Port {port_info['port']}: {port_info['service']} - {port_info['status']}")
            print(f"      📝 {port_info['description']}")
    else:
        print("   No common ports are open")
    
    # Display security status
    print(f"\n🛡️  SECURITY STATUS:")
    print(f"   Firewall: {checks['firewall']}")
    print(f"   SMB Service: {checks['smb']}")
    
    # Display vulnerabilities
    vuln_scan = checks['vulnerability_scan']
    print(f"\n⚠️  VULNERABILITY SCAN RESULTS:")
    print(f"   Total Vulnerabilities Found: {vuln_scan['total_vulnerabilities']}")
    
    if vuln_scan['vulnerabilities']:
        for vuln in vuln_scan['vulnerabilities']:
            severity_icon = "🔴" if vuln['severity'] == "HIGH" else "🟡" if vuln['severity'] == "MEDIUM" else "🟢"
            print(f"   {severity_icon} {vuln['type']} ({vuln['severity']})")
            print(f"      {vuln['description']}")
    else:
        print("   ✅ No critical vulnerabilities detected")
    
    # Display recommendations
    if vuln_scan['recommendations']:
        print(f"\n💡 SECURITY RECOMMENDATIONS:")
        for i, rec in enumerate(vuln_scan['recommendations'], 1):
            print(f"   {i}. {rec}")
    
    # Create and send report
    report = {
        "type": "detailed_asset_info", 
        "asset": asset, 
        "checks": checks,
        "timestamp": str(datetime.now())
    }
    
    print(f"\n📤 Sending report to server...")
    send_report(report)
    
    print("="*80)
    print("✅ Security scan completed!")
    
    # Ask if user wants to save results to file
    try:
        save_choice = input("\n💾 Do you want to save results to file? (y/n): ").strip().lower()
        if save_choice in ['y', 'yes']:
            custom_name = input("📝 Enter custom filename (or press Enter for auto-generated name): ").strip()
            if custom_name:
                if not custom_name.endswith('.txt'):
                    custom_name += '.txt'
                filename = save_results_to_file(report, custom_name)
            else:
                filename = save_results_to_file(report)
            
            if filename:
                print(f"✅ Results saved successfully to: {filename}")
                print("📧 You can now send this file to the backend server.")
        else:
            print("📄 Results not saved to file.")
    except KeyboardInterrupt:
        print("\n📄 Results not saved to file.")
    except Exception as e:
        print(f"❌ Error in save prompt: {e}")
    
    return report

# ==========================
# TAP 2: Mini Wireshark full sniffer
# ==========================
MAX_STORE = 200000

# ---------------------------
# Background Reverse DNS resolver
# ---------------------------
class ReverseResolver:
    def __init__(self):
        self.queue = Queue()
        self.cache = {}        # ip -> name or None
        self.lock = threading.Lock()
        self.running = True
        t = threading.Thread(target=self._worker, daemon=True)
        t.start()

    def _worker(self):
        while self.running:
            try:
                ip = self.queue.get(timeout=0.5)
            except Empty:
                continue
            with self.lock:
                if ip in self.cache:
                    self.queue.task_done()
                    continue
            name = None
            try:
                name = socket.gethostbyaddr(ip)[0]
            except Exception:
                name = None
            with self.lock:
                self.cache[ip] = name
            self.queue.task_done()

    def enqueue(self, ip):
        with self.lock:
            if ip in self.cache:
                return
            try:
                self.queue.put_nowait(ip)
            except Exception:
                pass

    def get(self, ip):
        with self.lock:
            return self.cache.get(ip)

    def stop(self):
        self.running = False

# ---------------------------
# Parsers / extractors
# ---------------------------
def try_extract_http_info(payload_bytes: bytes):
    try:
        s = payload_bytes.decode('utf-8', errors='replace')
        lines = s.splitlines()
        if not lines:
            return None
        first = lines[0].strip()
        for method in ("GET","POST","HEAD","PUT","DELETE","OPTIONS","PATCH"):
            if first.startswith(method + " "):
                parts = first.split()
                path = parts[1] if len(parts)>1 else "/"
                host = None
                for line in lines[1:10]:
                    if line.lower().startswith("host:"):
                        host = line.partition(":")[2].strip()
                        break
                return ("http", method, path, host)
        if first.startswith("HTTP/"):
            return ("http_resp", first, None, None)
    except:
        pass
    return None

def try_extract_tls_sni(payload_bytes: bytes):
    try:
        b = payload_bytes
        if len(b)<5: return None
        ptr=0
        while ptr+5 <= len(b):
            content_type = b[ptr]
            if content_type != 22:
                rec_len = int.from_bytes(b[ptr+3:ptr+5],'big')
                ptr += 5 + rec_len
                continue
            rec_len = int.from_bytes(b[ptr+3:ptr+5],'big')
            rec_end = ptr + 5 + rec_len
            hptr = ptr+5
            while hptr+4 <= rec_end:
                hs_type = b[hptr]
                hs_len = int.from_bytes(b[hptr+1:hptr+4],'big')
                hs_end = hptr+4+hs_len
                if hs_type == 1 and hs_end<=rec_end:
                    ch_ptr = hptr+4
                    ch_ptr += 2+32
                    if ch_ptr>=hs_end: return None
                    sid_len = b[ch_ptr]
                    ch_ptr += 1+sid_len
                    if ch_ptr+2>hs_end: return None
                    cs_len = int.from_bytes(b[ch_ptr:ch_ptr+2],'big')
                    ch_ptr += 2+cs_len
                    if ch_ptr+1>hs_end: return None
                    comp_len = b[ch_ptr]
                    ch_ptr +=1+comp_len
                    if ch_ptr+2>hs_end: return None
                    ext_len = int.from_bytes(b[ch_ptr:ch_ptr+2],'big')
                    ch_ptr +=2
                    ext_end = ch_ptr+ext_len
                    while ch_ptr+4<=ext_end:
                        ext_type = int.from_bytes(b[ch_ptr:ch_ptr+2],'big')
                        ext_data_len = int.from_bytes(b[ch_ptr+2:ch_ptr+4],'big')
                        ch_ptr +=4
                        if ext_type == 0x0000:
                            if ch_ptr+2>ext_end: return None
                            list_len = int.from_bytes(b[ch_ptr:ch_ptr+2],'big')
                            ch_ptr +=2
                            list_end = ch_ptr+list_len
                            while ch_ptr+3<=list_end:
                                name_type = b[ch_ptr]
                                name_len = int.from_bytes(b[ch_ptr+1:ch_ptr+3],'big')
                                ch_ptr+=3
                                if ch_ptr+name_len>list_end: return None
                                if name_type==0:
                                    return b[ch_ptr:ch_ptr+name_len].decode('utf-8', errors='ignore')
                                ch_ptr+=name_len
                            return None
                        else:
                            ch_ptr += ext_data_len
                    return None
                else:
                    hptr = hs_end
            ptr = rec_end
        return None
    except:
        return None

def try_extract_dns_qname(pkt):
    try:
        if pkt.haslayer(DNS) and pkt.getlayer(DNS).qdcount>0:
            dns=pkt.getlayer(DNS)
            if dns.qd and isinstance(dns.qd, DNSQR):
                q=dns.qd.qname
                if isinstance(q, bytes):
                    return q.decode(errors='ignore').rstrip('.')
                else:
                    return str(q).rstrip('.')
    except:
        pass
    return None

def tcp_flags_str(tcp_layer):
    try:
        return str(tcp_layer.flags)
    except:
        return ""

# ---------------------------
# Sniffer Class
# ---------------------------
class Sniffer:
    def __init__(self, iface=None, bpf=None, count=0, timeout=0, output=None, resolve=False):
        self.iface=iface
        self.bpf=bpf
        self.count=count
        self.timeout=timeout
        self.output=output
        self.resolve=resolve
        self.packets=deque(maxlen=MAX_STORE)
        self.counter=0
        self.proto_counter=Counter()
        self.talkers=Counter()
        self.start_time=None
        self.running=False
        self.resolver=ReverseResolver() if resolve else None

    def _get_proto(self,pkt):
        if pkt.haslayer(TCP): return "TCP"
        if pkt.haslayer(UDP): return "UDP"
        if pkt.haslayer(ICMP): return "ICMP"
        if pkt.haslayer(IP): return "IP"
        return pkt.name

    def _endpoints_and_ports(self,pkt):
        src=dst="?"; sport=dport=""
        try:
            if pkt.haslayer(IP):
                ip=pkt[IP]; src=ip.src; dst=ip.dst
            if pkt.haslayer(TCP):
                sport=str(pkt[TCP].sport); dport=str(pkt[TCP].dport)
            elif pkt.haslayer(UDP):
                sport=str(pkt[UDP].sport); dport=str(pkt[UDP].dport)
            return (f"{src}:{sport}" if sport else src, f"{dst}:{dport}" if dport else dst, src, dst)
        except:
            return src,dst,src,dst

    def _info_and_site(self,pkt,proto):
        try:
            dns_q=try_extract_dns_qname(pkt)
            if dns_q: return f"DNS Q={dns_q}", dns_q
            if pkt.haslayer(Raw):
                raw=bytes(pkt[Raw].load)
                http=try_extract_http_info(raw)
                if http:
                    kind=http[0]
                    if kind=="http":
                        _,method,path,host=http
                        info=f"HTTP {method} {path}"
                        site=None
                        if host:
                            host_clean=host.split("://")[-1].rstrip("/")
                            path_clean=path if path.startswith("/") else "/"+path
                            site=f"{host_clean}{path_clean}"
                            info+=f" Host={host_clean}"
                        return info,site
                    else:
                        _,status,_,_=http
                        return f"HTTP_RESP {status}",None
                if proto=="TCP":
                    sni=try_extract_tls_sni(raw)
                    if sni: return f"TLS SNI={sni}",sni
            if proto=="TCP" and pkt.haslayer(TCP):
                return f"Flags={tcp_flags_str(pkt[TCP])}",None
            return pkt.summary(),None
        except:
            return pkt.summary(),None

    def _classify_traffic_risk(self, pkt, info, site):
        """Classify traffic risk level and get explanation"""
        try:
            risk_level = "Normal"
            explanation = ""
            
            # High Risk Traffic
            if pkt.haslayer(TCP):
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
                
                # Dangerous ports
                dangerous_ports = {
                    21: "FTP - Unencrypted file transfer (HIGH RISK)",
                    23: "Telnet - Unencrypted remote access (HIGH RISK)",
                    135: "RPC - Windows service communication (MEDIUM RISK)",
                    139: "NetBIOS - Legacy Windows networking (MEDIUM RISK)",
                    445: "SMB - File sharing protocol (MEDIUM RISK)",
                    3389: "RDP - Remote desktop access (MEDIUM RISK)"
                }
                
                if sport in dangerous_ports or dport in dangerous_ports:
                    port = sport if sport in dangerous_ports else dport
                    explanation = dangerous_ports[port]
                    if "HIGH RISK" in explanation:
                        risk_level = "Danger"
                    else:
                        risk_level = "Medium"
            
            # HTTP/HTTPS Analysis
            if "HTTP" in info:
                if "GET" in info:
                    explanation = "HTTP GET request - Normal web browsing"
                    risk_level = "Normal"
                elif "POST" in info:
                    explanation = "HTTP POST request - Data submission (check for sensitive data)"
                    risk_level = "Medium"
                else:
                    explanation = "HTTP traffic - Web communication"
                    risk_level = "Normal"
            elif "HTTPS" in info or "TLS" in info:
                explanation = "HTTPS/TLS - Encrypted secure communication"
                risk_level = "Normal"
            
            # DNS Analysis
            if "DNS" in info:
                if "Q=" in info:
                    domain = info.split("Q=")[1] if "Q=" in info else "unknown"
                    explanation = f"DNS Query - Resolving domain name: {domain}"
                    risk_level = "Normal"
                else:
                    explanation = "DNS traffic - Domain name resolution"
                    risk_level = "Normal"
            
            # ICMP Analysis
            if pkt.haslayer(ICMP):
                explanation = "ICMP - Network diagnostic (ping, traceroute, etc.)"
                risk_level = "Normal"
            
            # External IP Analysis
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                
                # Check for external connections
                is_external_src = not (src_ip.startswith("192.168.") or src_ip.startswith("10.") or 
                                     src_ip.startswith("172.") or src_ip == "127.0.0.1")
                is_external_dst = not (dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or 
                                     dst_ip.startswith("172.") or dst_ip == "127.0.0.1")
                
                if is_external_src or is_external_dst:
                    if not explanation:
                        explanation = f"External connection - {src_ip} <-> {dst_ip}"
                    if risk_level == "Normal":
                        risk_level = "Medium"
            
            # UDP Analysis
            if pkt.haslayer(UDP):
                sport = pkt[UDP].sport
                dport = pkt[UDP].dport
                
                udp_services = {
                    53: "DNS - Domain name resolution",
                    67: "DHCP - Dynamic IP assignment",
                    68: "DHCP - Client request",
                    123: "NTP - Network time protocol",
                    161: "SNMP - Network management",
                    162: "SNMP Trap - Network alerts",
                    500: "IKE - VPN key exchange",
                    4500: "IPSec NAT-T - VPN communication"
                }
                
                if sport in udp_services or dport in udp_services:
                    port = sport if sport in udp_services else dport
                    if not explanation:
                        explanation = udp_services[port]
            
            # Default explanation if none provided
            if not explanation:
                explanation = f"{info} - Network communication"
            
            return risk_level, explanation
        except:
            return "Normal", "Unknown traffic - Network communication"

    def _is_meaningful_traffic(self, pkt, info, site):
        """Filter to show only meaningful and important traffic"""
        try:
            # Skip loopback and internal traffic unless it's important
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                
                # Skip pure internal traffic (unless it's on important ports)
                is_internal_src = (src_ip.startswith("192.168.") or src_ip.startswith("10.") or 
                                 src_ip.startswith("172.") or src_ip == "127.0.0.1")
                is_internal_dst = (dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or 
                                 dst_ip.startswith("172.") or dst_ip == "127.0.0.1")
                
                # If both are internal, check if it's on important ports
                if is_internal_src and is_internal_dst:
                    if pkt.haslayer(TCP):
                        sport = pkt[TCP].sport
                        dport = pkt[TCP].dport
                        critical_internal_ports = [21, 23, 135, 139, 445, 3389, 1433, 3306]  # Only critical internal services
                        if not (sport in critical_internal_ports or dport in critical_internal_ports):
                            return False
                    elif pkt.haslayer(UDP):
                        sport = pkt[UDP].sport
                        dport = pkt[UDP].dport
                        critical_udp_ports = [53, 67, 68, 161, 162]  # DNS, DHCP, SNMP
                        if not (sport in critical_udp_ports or dport in critical_udp_ports):
                            return False
                    else:
                        return False  # Skip other internal traffic
            
            # Always show external connections (Internet traffic)
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                
                # Show traffic to/from external IPs
                if not (src_ip.startswith("192.168.") or src_ip.startswith("10.") or 
                       src_ip.startswith("172.") or src_ip == "127.0.0.1"):
                    return True
                if not (dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or 
                       dst_ip.startswith("172.") or dst_ip == "127.0.0.1"):
                    return True
            
            # Show meaningful HTTP/HTTPS traffic
            if "HTTP" in info:
                # Only show GET/POST requests, not just any HTTP
                if any(method in info for method in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]):
                    return True
            elif "TLS" in info or "HTTPS" in info:
                return True
            
            # Show DNS queries (but not responses unless they're interesting)
            if "DNS" in info and "Q=" in info:
                return True
            
            # Show specific critical ports only
            if pkt.haslayer(TCP):
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
                critical_ports = [21, 22, 23, 25, 53, 80, 443, 993, 995, 1433, 3306, 3389, 5432]
                if sport in critical_ports or dport in critical_ports:
                    return True
            
            # Show important UDP services
            if pkt.haslayer(UDP):
                sport = pkt[UDP].sport
                dport = pkt[UDP].dport
                important_udp_ports = [53, 67, 68, 123, 161, 162, 500, 4500]
                if sport in important_udp_ports or dport in important_udp_ports:
                    return True
            
            # Show ICMP only if it's not just routine pings
            if pkt.haslayer(ICMP):
                icmp_layer = pkt[ICMP]
                # Show non-echo ICMP (like destination unreachable, time exceeded)
                if icmp_layer.type not in [0, 8]:  # Skip echo request/reply
                    return True
                # Show echo only if it's to external IPs
                if pkt.haslayer(IP):
                    dst_ip = pkt[IP].dst
                    if not (dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or 
                           dst_ip.startswith("172.") or dst_ip == "127.0.0.1"):
                        return True
            
            return False
        except:
            return False

    def _get_packet_details(self, pkt):
        """Get detailed packet information for analysis"""
        details = []
        try:
            if pkt.haslayer(IP):
                ip_layer = pkt[IP]
                details.append(f"IP: {ip_layer.src} -> {ip_layer.dst}")
                details.append(f"TTL: {ip_layer.ttl}, ID: {ip_layer.id}")
                details.append(f"Flags: {ip_layer.flags}, Len: {ip_layer.len}")
            
            if pkt.haslayer(TCP):
                tcp_layer = pkt[TCP]
                details.append(f"TCP: {tcp_layer.sport} -> {tcp_layer.dport}")
                details.append(f"Seq: {tcp_layer.seq}, Ack: {tcp_layer.ack}")
                details.append(f"Flags: {tcp_layer.flags}, Win: {tcp_layer.window}")
            
            if pkt.haslayer(UDP):
                udp_layer = pkt[UDP]
                details.append(f"UDP: {udp_layer.sport} -> {udp_layer.dport}")
                details.append(f"Len: {udp_layer.len}, Chksum: {udp_layer.chksum}")
            
            if pkt.haslayer(ICMP):
                icmp_layer = pkt[ICMP]
                details.append(f"ICMP: Type {icmp_layer.type}, Code {icmp_layer.code}")
                details.append(f"ID: {icmp_layer.id}, Seq: {icmp_layer.seq}")
            
            if pkt.haslayer(Raw):
                raw_data = bytes(pkt[Raw].load)
                details.append(f"Payload: {len(raw_data)} bytes")
                if len(raw_data) > 0:
                    # Show first 50 bytes as hex
                    hex_data = raw_data[:50].hex()
                    details.append(f"Data: {hex_data}{'...' if len(raw_data) > 50 else ''}")
        
        except Exception as e:
            details.append(f"Error parsing packet: {e}")
        
        return details

    def _queue_sentinel_event(self, pkt):
        """Queue a raw, unfiltered packet summary for Sentinel's detectors/AI (batched, sent every ~1s)."""
        try:
            ev = {"ts": float(pkt.time), "length": len(pkt), "proto": "OTHER"}
            if pkt.haslayer(ARP):
                a = pkt[ARP]
                ev.update(proto="ARP", arp_op=int(a.op), arp_hwsrc=a.hwsrc, arp_psrc=a.psrc, src=a.psrc, dst=a.pdst)
            elif pkt.haslayer(IP):
                ev.update(src=pkt[IP].src, dst=pkt[IP].dst)
                if pkt.haslayer(TCP):
                    ev.update(proto="TCP", sport=int(pkt[TCP].sport), dport=int(pkt[TCP].dport), flags=str(pkt[TCP].flags), payload=len(pkt[TCP].payload))
                elif pkt.haslayer(UDP):
                    # Skip the agent's own UDP report channel: without this the sniffer
                    # sees its own ~1s report stream and the C2-beacon detector flags it.
                    if pkt[IP].dst == SERVER_IP and int(pkt[UDP].dport) == SERVER_PORT:
                        return
                    ev.update(proto="UDP", sport=int(pkt[UDP].sport), dport=int(pkt[UDP].dport), payload=len(pkt[UDP].payload))
                elif pkt.haslayer(ICMP):
                    ev.update(proto="ICMP")
            else:
                return
            buf = getattr(self, "_sentinel_buf", None)
            if buf is None:
                buf = self._sentinel_buf = []
                self._sentinel_last = time.time()
            buf.append(ev)
            if len(buf) >= 150 or time.time() - self._sentinel_last >= 1.0:
                send_report({"type": "sentinel_events", "events": buf})
                self._sentinel_buf = []
                self._sentinel_last = time.time()
        except Exception:
            pass

    def _pkt_callback(self,pkt):
        self._queue_sentinel_event(pkt)
        try:
            self.counter+=1
            ts=datetime.fromtimestamp(pkt.time).strftime("%H:%M:%S.%f")[:-3]
            proto=self._get_proto(pkt)
            src_field,dst_field,src_ip,dst_ip=self._endpoints_and_ports(pkt)
            length=len(pkt)
            info,site_suggested=self._info_and_site(pkt,proto)
            site=None
            if site_suggested: site=site_suggested
            else:
                if self.resolve and self.resolver:
                    if src_ip: self.resolver.enqueue(src_ip)
                    if dst_ip: self.resolver.enqueue(dst_ip)
                    cached=self.resolver.get(src_ip) or self.resolver.get(dst_ip)
                    site=cached
            site=site if site else "-"
            
            # Filter to show only meaningful traffic
            if not self._is_meaningful_traffic(pkt, info, site):
                return  # Skip this packet
            
            # Classify traffic risk and get explanation
            risk_level, explanation = self._classify_traffic_risk(pkt, info, site)
            
            # Get packet details for analysis
            packet_details = self._get_packet_details(pkt)
            
            self.packets.append(pkt)
            self.proto_counter[proto]+=1
            try:
                if pkt.haslayer(IP):
                    self.talkers[pkt[IP].src]+=1
                    self.talkers[pkt[IP].dst]+=1
            except:
                pass
            
            # Risk level icons and colors
            risk_icons = {
                "Danger": "🔴",
                "Medium": "🟡", 
                "Normal": "🟢"
            }
            
            risk_icon = risk_icons.get(risk_level, "⚪")
            
            # Main traffic line with risk classification
            print(f"{risk_icon} {self.counter:4d} {ts:12s} {src_field:28s} -> {dst_field:28s} {proto:5s} {length:4d} {risk_level:6s} {info:35s} {site}")
            
            # Explanation line
            print(f"    📝 {explanation}")
            
            # Packet details for analysis
            if packet_details:
                print(f"    🔍 Packet Details:")
                for detail in packet_details:
                    print(f"       {detail}")
            
            print()  # Empty line for readability
            
            # send report for important packets only
            report={"type":"sniffer_packet","total_packets":self.counter,
                    "source": src_field, "destination": dst_field,
                    "protocol": proto, "length": length,
                    "site": site,
                    "proto_counts":dict(self.proto_counter),
                    "top_talkers":dict(self.talkers),
                    "risk_level": risk_level,
                    "explanation": explanation}
            send_report(report)
        except Exception as e:
            print(f"[!] Packet error: {e}")

    def _print_header(self):
        print("\n=== 📡 LIVE NETWORK TRAFFIC MONITOR (Meaningful Traffic Only) ===")
        print(f"Interface: {self.iface or 'default'}, Filter: {self.bpf or 'None'}, Count: {self.count or 'inf'}, Timeout: {self.timeout or 'None'}, Resolve: {self.resolve}")
        print("🎯 Smart Filter: External traffic, Critical ports, HTTP requests, DNS queries, Security services")
        print("🔴 Danger  🟡 Medium  🟢 Normal  📝 Explanation  🔍 Packet Details")
        print(f"{'No':>4s} {'Time':12s} {'Source':28s} -> {'Destination':28s} {'Proto':5s} {'Len':4s} {'Risk':6s} {'Info':35s} {'Site'}")
        print("-"*180)
        if self.iface:
            print(f"📡 Monitoring interface: {self.iface}")
        else:
            print("📡 Monitoring default interface")

    def start(self):
        if sniff is None:
            print("[!] Scapy not installed.")
            return
        sniff_kwargs={"prn":self._pkt_callback,"store":False}
        if self.iface: sniff_kwargs["iface"]=self.iface
        if self.count>0: sniff_kwargs["count"]=self.count
        if self.timeout>0: sniff_kwargs["timeout"]=self.timeout
        if self.bpf: sniff_kwargs["filter"]=self.bpf
        self._print_header()
        self.start_time=datetime.now()
        self.running=True
        try:
            sniff(**sniff_kwargs)
        except PermissionError:
            print("Permission denied: run as sudo/Administrator")
        except Exception as e:
            print(f"Sniff failed: {e}")
        finally:
            self.running=False
            self._finish()

    def _finish(self):
        duration=(datetime.now()-self.start_time).total_seconds() if self.start_time else 0
        print("\nCapture stopped.")
        print(f"Captured packets: {self.counter}")
        print(f"Duration (s): {duration:.2f}")
        if self.proto_counter:
            print("Protocols summary:")
            for p,c in self.proto_counter.most_common():
                print(f"  {p:<6s} {c} packets")
        if self.talkers:
            print("Top talkers:")
            for ip,cnt in self.talkers.most_common(5):
                print(f"  {ip:20s} {cnt}")
        if self.output:
            pkts_list=list(self.packets)
            if pkts_list:
                try:
                    wrpcap(self.output,pkts_list)
                    print(f"Saved {len(pkts_list)} packets to {self.output}")
                except Exception as e:
                    print(f"Failed to save pcap: {e}")
            else:
                print("No packets to save.")
        if self.resolver:
            self.resolver.stop()

def get_scapy_interfaces():
    """Get interfaces compatible with Scapy (cross-platform)"""
    scapy_interfaces = []
    try:
        if sniff is not None:
            # Get interfaces from Scapy
            if platform.system() == "Windows":
                from scapy.arch.windows import get_windows_if_list
                scapy_interfaces = get_windows_if_list()
            else:
                from scapy.interfaces import get_if_list
                scapy_interfaces = get_if_list()
        else:
            # Fallback to netifaces
            if netifaces:
                scapy_interfaces = netifaces.interfaces()
    except:
        pass
    return scapy_interfaces

def get_available_interfaces():
    """Get list of available network interfaces"""
    interfaces = []
    try:
        # Get Scapy-compatible interface names
        scapy_interfaces = get_scapy_interfaces()
        
        if netifaces:
            for interface in netifaces.interfaces():
                iface_info = {"name": interface, "scapy_name": interface, "description": ""}
                
                # Get addresses for this interface
                addrs = netifaces.ifaddresses(interface)
                
                # Get IPv4 addresses
                if netifaces.AF_INET in addrs:
                    for addr in addrs[netifaces.AF_INET]:
                        iface_info["ipv4"] = addr.get('addr', 'No IP')
                        iface_info["description"] = f"IPv4: {iface_info['ipv4']}"
                
                # Get MAC address
                if netifaces.AF_LINK in addrs:
                    for addr in addrs[netifaces.AF_LINK]:
                        iface_info["mac"] = addr.get('addr', 'No MAC')
                        if iface_info["description"]:
                            iface_info["description"] += f", MAC: {iface_info['mac']}"
                        else:
                            iface_info["description"] = f"MAC: {iface_info['mac']}"
                
                # Try to find matching Scapy interface
                for scapy_if in scapy_interfaces:
                    if isinstance(scapy_if, dict):
                        scapy_name = scapy_if.get('name', '')
                        scapy_desc = scapy_if.get('description', '')
                    else:
                        scapy_name = str(scapy_if)
                        scapy_desc = ''
                    
                    # Match by name or description
                    if (interface.lower() in scapy_name.lower() or 
                        scapy_name.lower() in interface.lower() or
                        (scapy_desc and interface.lower() in scapy_desc.lower())):
                        iface_info["scapy_name"] = scapy_name
                        break
                
                interfaces.append(iface_info)
        elif platform.system() != "Windows" and sniff is not None:
            # Linux/macOS without netifaces: build the list from Scapy itself
            from scapy.arch import get_if_list, get_if_addr, get_if_hwaddr
            for name in get_if_list():
                iface_info = {"name": name, "scapy_name": name, "description": ""}
                try:
                    ipv4 = get_if_addr(name)
                    if ipv4 and ipv4 != '0.0.0.0':
                        iface_info["ipv4"] = ipv4
                        iface_info["description"] = f"IPv4: {ipv4}"
                except Exception:
                    pass
                try:
                    mac = get_if_hwaddr(name)
                    if mac:
                        iface_info["mac"] = mac
                        iface_info["description"] = (iface_info["description"] + ", " if iface_info["description"] else "") + f"MAC: {mac}"
                except Exception:
                    pass
                interfaces.append(iface_info)
        else:
            # Fallback for Windows using ipconfig
            import subprocess
            result = subprocess.run(['ipconfig'], capture_output=True, text=True, shell=True)
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                current_interface = None
                
                for line in lines:
                    line = line.strip()
                    if 'adapter' in line.lower() and ':' in line:
                        if current_interface:
                            interfaces.append(current_interface)
                        
                        full_name = line.split(':')[0].strip()
                        description = line.split(':')[1].strip() if ':' in line else ""
                        
                        # Try to find matching Scapy interface
                        scapy_name = full_name
                        for scapy_if in scapy_interfaces:
                            if isinstance(scapy_if, dict):
                                scapy_if_name = scapy_if.get('name', '')
                                scapy_if_desc = scapy_if.get('description', '')
                            else:
                                scapy_if_name = str(scapy_if)
                                scapy_if_desc = ''
                            
                            if (full_name.lower() in scapy_if_name.lower() or 
                                scapy_if_name.lower() in full_name.lower() or
                                (scapy_if_desc and full_name.lower() in scapy_if_desc.lower())):
                                scapy_name = scapy_if_name
                                break
                        
                        current_interface = {
                            "name": full_name,
                            "scapy_name": scapy_name,
                            "description": description,
                            "ipv4": "Unknown",
                            "mac": "Unknown"
                        }
                    elif current_interface:
                        if 'ipv4 address' in line.lower():
                            ip = line.split(':')[-1].strip()
                            current_interface["ipv4"] = ip
                            current_interface["description"] += f" - IPv4: {ip}"
                
                if current_interface:
                    interfaces.append(current_interface)
    except Exception as e:
        print(f"Warning: Could not get interfaces: {e}")
        interfaces.append({"name": "default", "scapy_name": "default", "description": "Default interface", "ipv4": "Unknown", "mac": "Unknown"})
    
    return interfaces

def select_interface():
    """Let user select network interface for monitoring"""
    print("\n🌐 Available Network Interfaces:")
    print("="*60)
    
    interfaces = get_available_interfaces()
    scapy_list = get_scapy_interfaces()
    # Normalize scapy_list entries to dicts for display
    norm_scapy = []
    for si in scapy_list:
        if isinstance(si, dict):
            norm_scapy.append(si.get('name',''))
        else:
            norm_scapy.append(str(si))
    
    if not interfaces:
        print("❌ No interfaces found. Using default interface.")
        return None
    
    for i, interface in enumerate(interfaces, 1):
        print(f"{i:2d}. {interface['name']}")
        print(f"    📝 {interface.get('description','')}")
        if 'ipv4' in interface and interface['ipv4'] != 'Unknown':
            print(f"    🌐 IP: {interface['ipv4']}")
        if 'mac' in interface and interface.get('mac','') != 'Unknown':
            print(f"    🔗 MAC: {interface.get('mac','')}")
        if interface.get('scapy_name') and interface['scapy_name'] != interface['name']:
            print(f"    🔧 Scapy Name: {interface['scapy_name']}")
        print()

    # Also show Scapy-detected interfaces for clarity
    if norm_scapy:
        print("Scapy-detected interfaces:")
        for i, name in enumerate(norm_scapy, 1):
            print(f"  S{i:2d}. {name}")
        print()
    
    while True:
        try:
            prompt = f"Select interface (1-{len(interfaces)}), Scapy S1..S{len(norm_scapy)} by S#, or enter Scapy name, or press Enter for default: "
            choice = input(prompt).strip()

            if not choice:  # Default choice
                print("✅ Using default interface")
                return None

            # If user selected S# for scapy index
            if choice.lower().startswith('s'):
                try:
                    sidx = int(choice[1:]) - 1
                    if 0 <= sidx < len(norm_scapy):
                        sc_name = norm_scapy[sidx]
                        print(f"✅ Selected Scapy interface: {sc_name}")
                        return sc_name
                except Exception:
                    pass

            # If numeric index for displayed interfaces
            try:
                choice_num = int(choice)
                if 1 <= choice_num <= len(interfaces):
                    selected = interfaces[choice_num - 1]
                    print(f"✅ Selected interface: {selected['name']}")
                    print(f"🔧 Using Scapy interface: {selected.get('scapy_name','')}")
                    return selected.get('scapy_name') or selected['name']
                else:
                    print(f"❌ Please enter a number between 1 and {len(interfaces)}")
                    continue
            except ValueError:
                pass

            # Otherwise treat input as scapy name or substring
            # Try to match among scapy names
            choice_lower = choice.lower()
            for name in norm_scapy:
                if choice_lower in name.lower() or name.lower() in choice_lower:
                    print(f"✅ Selected Scapy interface by name match: {name}")
                    return name

            print("❌ Could not match interface. Try a number, 'S#', or exact Scapy interface name.")

        except KeyboardInterrupt:
            print("\n👋 Cancelled interface selection")
            return None

def test_interface(interface_name):
    """Test if interface is valid for Scapy"""
    try:
        if sniff is None:
            return False

        if not interface_name:
            return False

        # Try to get interface info from Scapy
        try:
            if platform.system() == "Windows":
                from scapy.arch.windows import get_windows_if_list
                interfaces = get_windows_if_list()
            else:
                from scapy.interfaces import get_if_list
                interfaces = get_if_list()
        except Exception:
            interfaces = []

        for iface in interfaces:
            if isinstance(iface, dict):
                name = iface.get('name', '')
                desc = iface.get('description', '')
            else:
                name = str(iface)
                desc = ''

            if (interface_name.lower() in name.lower() or 
                name.lower() in interface_name.lower() or
                (desc and interface_name.lower() in desc.lower())):
                return True

        return False
    except:
        return False

def run_sniffer_thread(interface=None):
    # Test interface before using it
    if interface and not test_interface(interface):
        print(f"⚠️  Warning: Interface '{interface}' may not be compatible with Scapy")
        print("🔄 Trying to find alternative interface...")
        
        # Try to find a working interface
        try:
            if platform.system() == "Windows":
                from scapy.arch.windows import get_windows_if_list
                interfaces = get_windows_if_list()
            else:
                from scapy.interfaces import get_if_list
                interfaces = get_if_list()
            if interfaces:
                # Use first available interface
                if isinstance(interfaces[0], dict):
                    interface = interfaces[0].get('name', None)
                else:
                    interface = str(interfaces[0])
                print(f"✅ Using alternative interface: {interface}")
            else:
                interface = None
                print("✅ Using default interface")
        except:
            interface = None
            print("✅ Using default interface")
    
    # If Scapy isn't available, run a simulated sniffer that periodically
    # sends test reports to the server so the web UI (Tab 2) shows data.
    if sniff is None:
        def simulated_sniffer(iface=None, interval=2):
            print("[SIM] Scapy not installed — running simulated sniffer (test mode).")
            counter = 0
            try:
                while True:
                    counter += 1
                    proto_choices = ['TCP', 'UDP', 'ICMP']
                    proto_counts = {p: random.randint(0, 5) for p in proto_choices}
                    top_talkers = {f"192.168.1.{random.randint(2,254)}": random.randint(1, 10) for _ in range(3)}
                    risk = random.choice(['Normal', 'Medium', 'Danger'])
                    explanation = 'Simulated traffic for testing' if risk == 'Normal' else 'Simulated suspicious traffic'
                    report = {
                        'type': 'sniffer_packet',
                        'total_packets': counter,
                        'proto_counts': proto_counts,
                        'top_talkers': top_talkers,
                        'risk_level': risk,
                        'explanation': explanation
                    }
                    try:
                        send_report(report)
                        print(f"[SIM] Sent simulated report #{counter}")
                    except Exception as e:
                        print(f"[SIM] Failed sending simulated report: {e}")
                    time.sleep(interval)
            except KeyboardInterrupt:
                print("[SIM] Simulated sniffer stopped")
            except Exception as e:
                print(f"[SIM] Simulated sniffer error: {e}")

        t = threading.Thread(target=simulated_sniffer, args=(interface,), daemon=True)
        t.start()
        return

    # Decide if we should simulate when scapy is not available
    simulate = False
    if sniff is None:
        if AGENT_SIMULATE == '1' or AGENT_SIMULATE.lower() == 'true':
            simulate = True
        elif AGENT_SIMULATE == 'auto':
            simulate = True
        else:
            print("[!] Scapy not available and simulation disabled (set AGENT_SIMULATE=1 to enable).")
            return

    if simulate:
        def simulated_sniffer(iface=None, interval=2):
            print("[SIM] Running simulated sniffer (test mode).")
            counter = 0
            try:
                while True:
                    counter += 1
                    proto_choices = ['TCP', 'UDP', 'ICMP']
                    proto_counts = {p: random.randint(0, 5) for p in proto_choices}
                    top_talkers = {f"192.168.1.{random.randint(2,254)}": random.randint(1, 10) for _ in range(3)}
                    risk = random.choice(['Normal', 'Medium', 'Danger'])
                    explanation = 'Simulated traffic for testing' if risk == 'Normal' else 'Simulated suspicious traffic'
                    report = {
                        'type': 'sniffer_packet',
                        'total_packets': counter,
                        'proto_counts': proto_counts,
                        'top_talkers': top_talkers,
                        'risk_level': risk,
                        'explanation': explanation
                    }
                    try:
                        send_report(report)
                        print(f"[SIM] Sent simulated report #{counter}")
                    except Exception as e:
                        print(f"[SIM] Failed sending simulated report: {e}")
                    time.sleep(interval)
            except KeyboardInterrupt:
                print("[SIM] Simulated sniffer stopped")
            except Exception as e:
                print(f"[SIM] Simulated sniffer error: {e}")

        t = threading.Thread(target=simulated_sniffer, args=(interface,), daemon=True)
        t.start()
        return

    s = Sniffer(iface=interface, count=0, timeout=0, output=None, resolve=False)
    s.start()

def save_traffic_summary():
    """Save traffic monitoring summary to file"""
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"traffic_summary_{timestamp}.txt"
        
        # Save to Desktop
        desktop_path = get_desktop_path()
        full_path = os.path.join(desktop_path, filename)
        
        with open(full_path, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("📡 NETWORK TRAFFIC MONITORING SUMMARY\n")
            f.write("="*80 + "\n")
            f.write(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write("📊 This file contains a summary of network traffic monitoring.\n")
            f.write("🔍 Only important traffic was captured (HTTP, DNS, TLS, ICMP, etc.)\n")
            f.write("🌐 External connections and important ports were prioritized.\n\n")
            
            f.write("🔴 DANGER LEVEL TRAFFIC:\n")
            f.write("   - FTP (Port 21) - Unencrypted file transfer\n")
            f.write("   - Telnet (Port 23) - Unencrypted remote access\n\n")
            
            f.write("🟡 MEDIUM RISK TRAFFIC:\n")
            f.write("   - RPC (Port 135) - Windows service communication\n")
            f.write("   - NetBIOS (Port 139) - Legacy Windows networking\n")
            f.write("   - SMB (Port 445) - File sharing protocol\n")
            f.write("   - RDP (Port 3389) - Remote desktop access\n")
            f.write("   - HTTP POST - Data submission\n")
            f.write("   - External IP connections\n\n")
            
            f.write("🟢 NORMAL TRAFFIC:\n")
            f.write("   - HTTP GET - Web browsing\n")
            f.write("   - HTTPS/TLS - Encrypted communication\n")
            f.write("   - DNS - Domain name resolution\n")
            f.write("   - ICMP - Network diagnostics\n")
            f.write("   - DHCP, NTP, SNMP - Network services\n\n")
            
            f.write("📝 TRAFFIC ANALYSIS FEATURES:\n")
            f.write("   - Risk classification for each packet\n")
            f.write("   - Detailed explanations for traffic types\n")
            f.write("   - Packet details for deep analysis\n")
            f.write("   - IP, TCP, UDP, ICMP layer information\n")
            f.write("   - Payload data in hexadecimal format\n\n")
            
            f.write("💡 To view live traffic with analysis, run the traffic monitor again.\n")
            f.write("="*80 + "\n")
        
        print(f"📄 Traffic summary saved to: {full_path}")
        print(f"📁 File location: {desktop_path}")
        return full_path
    except Exception as e:
        print(f"❌ Error saving traffic summary: {e}")
        return None

def show_saved_files():
    """Show all saved files on Desktop"""
    try:
        import glob
        
        desktop_path = get_desktop_path()
        print(f"\n📁 Desktop location: {desktop_path}")
        print("\n📄 Saved files:")
        
        # Look for security scan files
        security_pattern = os.path.join(desktop_path, "security_scan_results_*.txt")
        security_files = glob.glob(security_pattern)
        if security_files:
            print("\n🔍 Security Scan Reports:")
            for file in sorted(security_files):
                file_name = os.path.basename(file)
                file_size = os.path.getsize(file)
                file_time = datetime.fromtimestamp(os.path.getmtime(file))
                print(f"   📄 {file_name} ({file_size} bytes) - {file_time.strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Look for traffic summary files
        traffic_pattern = os.path.join(desktop_path, "traffic_summary_*.txt")
        traffic_files = glob.glob(traffic_pattern)
        if traffic_files:
            print("\n📡 Traffic Summary Reports:")
            for file in sorted(traffic_files):
                file_name = os.path.basename(file)
                file_size = os.path.getsize(file)
                file_time = datetime.fromtimestamp(os.path.getmtime(file))
                print(f"   📄 {file_name} ({file_size} bytes) - {file_time.strftime('%Y-%m-%d %H:%M:%S')}")
        
        if not security_files and not traffic_files:
            print("   No saved files found on Desktop.")
        
        print(f"\n💡 Files are saved on Desktop: {desktop_path}")
        
    except Exception as e:
        print(f"❌ Error showing files: {e}")

# ==========================
# Main
# ==========================
if __name__=="__main__":
    print("🚀 Starting Security Agent...")
    print("📋 TAP 1: Security & Asset Information (On-Demand)")
    print("📡 TAP 2: Live Network Traffic Monitor (Important Traffic Only)")
    print("\nChoose mode:")
    print("1. Run TAP 1 only (Security Scan - One Time)")
    print("2. Run TAP 2 only (Live Network Monitor)")
    print("3. Interactive Mode (Both TAPs with commands)")

    try:
        choice = input("\nEnter choice (1/2/3): ").strip()

        if choice == "1":
            print("\n🔍 Running TAP 1: Security & Asset Information...")
            run_security_scan()

        elif choice == "2":
            print("\n📡 Starting TAP 2: Live Network Traffic Monitor...")
            print("   🎯 Smart Filter: Only meaningful traffic (External, Critical ports, HTTP requests, DNS, Security)")
            selected_interface = select_interface()
            print(f"\n🚀 Starting traffic monitoring on interface: {selected_interface or 'default'}")
            run_sniffer_thread(selected_interface)
            # Keep the main thread alive — the sniffer runs in a daemon thread
            print("\n📡 Monitoring live traffic... Press Ctrl+C to stop.")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                print("\n🛑 Stopping traffic monitor...")

        elif choice == "3":
            print("\n🚀 Starting Interactive Mode...")
            print("Commands:")
            print("  'scan' - Run security scan")
            print("  'traffic' - Start live traffic monitor")
            print("  'save' - Save traffic summary to file")
            print("  'files' - Show saved files on Desktop")
            print("  'quit' - Exit")

            while True:
                try:
                    cmd = input("\nEnter command: ").strip().lower()
                except KeyboardInterrupt:
                    print("\n👋 Exiting interactive mode")
                    break

                if cmd == "scan":
                    run_security_scan()

                elif cmd == "traffic":
                    print("\n📡 Starting live traffic monitor (background)...")
                    selected_interface = select_interface()
                    # run sniffer in background thread so interactive loop remains usable
                    t = threading.Thread(target=run_sniffer_thread, args=(selected_interface,), daemon=True)
                    t.start()

                elif cmd == "save":
                    save_traffic_summary()

                elif cmd == "files":
                    show_saved_files()

                elif cmd == "quit":
                    print("👋 Goodbye!")
                    break

                else:
                    print("❌ Unknown command. Use: scan, traffic, save, files, or quit")

        else:
            print("❌ Invalid choice. Running security scan by default...")
            run_security_scan()

    except KeyboardInterrupt:
        print("\n👋 Shutting down...")
    except Exception as e:
        print(f"❌ Error: {e}")
        print("🔍 Running security scan by default...")
        run_security_scan()
