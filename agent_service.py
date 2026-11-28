"""
Agent Service — controlled from Flask
"""
import sys
import os
import threading
import time

# Add the agent path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import agent functions
from agent import (
    run_security_scan as agent_run_security_scan,
    run_sniffer_thread as agent_run_sniffer_thread,
    get_available_interfaces,
    Sniffer
)

# Agent state
class AgentState:
    def __init__(self):
        self.security_scan_running = False
        self.network_monitoring_running = False
        self.network_interface = None
        self.sniffer_instance = None
        self.scan_thread = None
        self.monitor_thread = None
        self.last_scan_time = None
        self.last_scan_status = None
        self.lock = threading.Lock()
    
    def start_security_scan(self):
        """Start the security scan"""
        with self.lock:
            if self.security_scan_running:
                return False, "Security scan is already running"
            
            self.security_scan_running = True
            self.last_scan_status = "running"
            
            def scan_worker():
                try:
                    # Import the required functions directly from agent
                    import agent
                    from datetime import datetime
                    
                    # Run the scan without input/output
                    print("[Agent Service] ========================================")
                    print("[Agent Service] Starting security scan...")
                    
                    print("[Agent Service] Step 1: Getting asset info...")
                    asset = agent.get_detailed_asset_info()
                    print(f"[Agent Service] Asset info retrieved: {asset.get('hostname', 'Unknown')}")
                    
                    print("[Agent Service] Step 2: Running security checks...")
                    checks = agent.security_checks()
                    print(f"[Agent Service] Security checks completed. Found {checks.get('vulnerability_scan', {}).get('total_vulnerabilities', 0)} vulnerabilities")
                    
                    # Send the report
                    print("[Agent Service] Step 3: Creating report...")
                    report = {
                        "type": "detailed_asset_info",
                        "asset": asset,
                        "checks": checks,
                        "timestamp": str(datetime.now())
                    }
                    
                    print("[Agent Service] Step 4: Sending report to server...")
                    print(f"[Agent Service] Report size: {len(str(report))} bytes")
                    agent.send_report(report)
                    print("[Agent Service] Report sent successfully!")
                    print("[Agent Service] ========================================")
                    
                    with self.lock:
                        self.last_scan_time = time.time()
                        self.last_scan_status = "completed"
                        self.security_scan_running = False
                except Exception as e:
                    print(f"[Agent Service] ========================================")
                    print(f"[Agent Service] ERROR: Scan failed!")
                    print(f"[Agent Service] Error: {e}")
                    import traceback
                    traceback.print_exc()
                    print("[Agent Service] ========================================")
                    with self.lock:
                        self.last_scan_status = f"error: {str(e)}"
                        self.security_scan_running = False
            
            self.scan_thread = threading.Thread(target=scan_worker, daemon=True)
            self.scan_thread.start()
            return True, "Security scan started"
    
    def stop_security_scan(self):
        """Stop the security scan (cannot be cancelled, but status is reported)"""
        with self.lock:
            if not self.security_scan_running:
                return False, "Security scan is not running"
            return True, "Security scan is running"
    
    def start_network_monitoring(self, interface=None):
        """Start network monitoring"""
        with self.lock:
            if self.network_monitoring_running:
                return False, "Network monitoring is already running"
            
            self.network_monitoring_running = True
            self.network_interface = interface
            
            def monitor_worker():
                try:
                    # Run monitoring
                    agent_run_sniffer_thread(interface)
                except Exception as e:
                    print(f"[Agent Service] Monitor error: {e}")
                finally:
                    with self.lock:
                        self.network_monitoring_running = False
                        self.sniffer_instance = None
            
            self.monitor_thread = threading.Thread(target=monitor_worker, daemon=True)
            self.monitor_thread.start()
            return True, f"Network monitoring started on {interface or 'default interface'}"
    
    def stop_network_monitoring(self):
        """Stop network monitoring"""
        with self.lock:
            if not self.network_monitoring_running:
                return False, "Network monitoring is not running"
            
            # Stop the sniffer
            if self.sniffer_instance:
                try:
                    self.sniffer_instance.running = False
                except:
                    pass
            
            self.network_monitoring_running = False
            self.sniffer_instance = None
            return True, "Network monitoring stopped"
    
    def get_status(self):
        """Get agent status"""
        with self.lock:
            return {
                "security_scan_running": self.security_scan_running,
                "network_monitoring_running": self.network_monitoring_running,
                "network_interface": self.network_interface,
                "last_scan_time": self.last_scan_time,
                "last_scan_status": self.last_scan_status
            }

# Global instance
agent_state = AgentState()

# Functions used from Flask
def start_security_scan():
    """Start the security scan"""
    return agent_state.start_security_scan()

def stop_security_scan():
    """Stop the security scan"""
    return agent_state.stop_security_scan()

def start_network_monitoring(interface=None):
    """Start network monitoring"""
    return agent_state.start_network_monitoring(interface)

def stop_network_monitoring():
    """Stop network monitoring"""
    return agent_state.stop_network_monitoring()

def get_agent_status():
    """Get agent status"""
    return agent_state.get_status()

def get_interfaces():
    """List network interfaces"""
    try:
        return get_available_interfaces()
    except Exception as e:
        return []


def execute_command(command, timeout=30):
    """Execute a command on the local machine"""
    import agent
    return agent.execute_shell_command(command, timeout=timeout)


def get_hostname():
    """Hostname"""
    import platform
    return platform.node()


def run_attack_simulation(attack_id, target="127.0.0.1"):
    """Run an attack simulation"""
    from attack_lab import run_attack
    return run_attack(attack_id, target)
