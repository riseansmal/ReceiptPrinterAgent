#!/usr/bin/env python3
"""
Printer Discovery and Network Scanning Tool
Converted from PowerShell to Python with equivalent functionality
"""

import socket
import threading
import time
import json
import subprocess
import platform
import ipaddress
import concurrent.futures
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
import sys
import os

# For Windows-specific functionality
if platform.system() == "Windows":
    try:
        import wmi
        import win32com.client
        WINDOWS_AVAILABLE = True
    except ImportError:
        WINDOWS_AVAILABLE = False
        print("Warning: Windows-specific modules not available. Install pywin32 and WMI")
else:
    WINDOWS_AVAILABLE = False

# For network discovery
try:
    import zeroconf
    from zeroconf import ServiceBrowser, Zeroconf
    ZEROCONF_AVAILABLE = True
except ImportError:
    ZEROCONF_AVAILABLE = False
    print("Warning: zeroconf not available. Install zeroconf for printer discovery")

# For SNMP functionality
try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    SNMP_AVAILABLE = False
    print("Warning: pysnmp not available. Install pysnmp for SNMP functionality")


class ActivityOutput:
    """Activity output class to match PowerShell functionality"""
    
    def __init__(self, success: bool, message: str = "", data: Dict[str, Any] = None):
        self.success = success
        self.message = message
        self.out = data or {}
    
    @classmethod
    def Success(cls, data: Dict[str, Any]):
        return cls(True, "Success", data)
    
    @classmethod
    def Failure(cls, message: str, data: Dict[str, Any] = None):
        return cls(False, message, data)


class PrinterDiscovery:
    """Main class for printer discovery and network scanning"""
    
    def __init__(self):
        self.discovered_printers = []
        self.discovered_hosts = []
        self.zeroconf = None
        
    def load_printer_dependencies(self) -> ActivityOutput:
        """
        Loads required printer discovery dependencies and performs network printer discovery.
        Supports both printer and IPP protocols.
        """
        try:
            if not ZEROCONF_AVAILABLE:
                return ActivityOutput.Failure(
                    "Zeroconf library not available. Install with: pip install zeroconf",
                    {"error": "Zeroconf library not available"}
                )
            
            print("Starting printer discovery...")
            
            # Initialize Zeroconf
            self.zeroconf = Zeroconf()
            
            # Discover printers using Zeroconf
            zeroconf_printers = []
            
            # Discover _printer._tcp.local. services
            printer_services = self._discover_services('_printer._tcp.local.')
            for service in printer_services:
                zeroconf_printers.append({
                    'text': service.get('name', 'Unknown'),
                    'value': service.get('ip', 'Unknown'),
                    'properties': service,
                    'protocol': 'LPR',
                    'port': service.get('port', 515),
                    'discovered': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                })
            
            # Discover _ipp._tcp.local. services
            ipp_services = self._discover_services('_ipp._tcp.local.')
            for service in ipp_services:
                zeroconf_printers.append({
                    'text': service.get('name', 'Unknown'),
                    'value': service.get('ip', 'Unknown'),
                    'properties': service,
                    'protocol': 'IPP',
                    'port': service.get('port', 631),
                    'discovered': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                })
            
            # Remove duplicates based on IP address
            unique_printers = []
            seen_ips = set()
            for printer in zeroconf_printers:
                if printer['value'] not in seen_ips:
                    unique_printers.append(printer)
                    seen_ips.add(printer['value'])
            
            self.discovered_printers = unique_printers
            
            if unique_printers:
                print(f"Devices found: {len(unique_printers)}")
                printer_names = [p['text'] for p in unique_printers]
                print(", ".join(printer_names))
            
            return ActivityOutput.Success({
                'printers': json.dumps(unique_printers, indent=2)
            })
            
        except Exception as e:
            print(f"Error loading printer dependencies: {str(e)}")
            return ActivityOutput.Failure(str(e), {"error": str(e)})
    
    def _discover_services(self, service_type: str, timeout: int = 10) -> List[Dict[str, Any]]:
        """Discover services using Zeroconf"""
        services = []
        
        class ServiceListener:
            def __init__(self):
                self.services = []
            
            def add_service(self, zeroconf, type, name):
                info = zeroconf.get_service_info(type, name)
                if info:
                    service_data = {
                        'name': name,
                        'ip': socket.inet_ntoa(info.addresses[0]) if info.addresses else 'Unknown',
                        'port': info.port,
                        'properties': {k.decode() if isinstance(k, bytes) else k: 
                                     v.decode() if isinstance(v, bytes) else v 
                                     for k, v in info.properties.items()}
                    }
                    self.services.append(service_data)
            
            def remove_service(self, zeroconf, type, name):
                pass
            
            def update_service(self, zeroconf, type, name):
                pass
        
        listener = ServiceListener()
        browser = ServiceBrowser(self.zeroconf, service_type, listener)
        
        # Wait for discovery
        time.sleep(timeout)
        
        browser.cancel()
        return listener.services
    
    def port_scan_tcp(self, host: str, port: int, timeout: float = 0.1) -> bool:
        """Scan a TCP port on a host"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except Exception:
            return False
    
    def find_lan_hosts(self, ip_range: str = None, delay_ms: int = 2, clear_arp_cache: bool = False) -> List[Dict[str, str]]:
        """
        Find hosts on the local network using ARP scanning
        """
        try:
            if clear_arp_cache and platform.system() == "Windows":
                try:
                    subprocess.run(['arp', '-d'], capture_output=True, check=False)
                except Exception:
                    pass
            
            # Get local IP address
            if not ip_range:
                local_ip = self._get_local_ip()
                if local_ip:
                    # Get network range
                    network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
                    ip_range = str(network.network_address) + "/24"
                else:
                    return []
            
            # Parse IP range
            try:
                network = ipaddress.IPv4Network(ip_range, strict=False)
                ip_list = list(network.hosts())
            except Exception:
                return []
            
            # Scan hosts using ARP
            hosts = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
                # Submit all ping tasks
                future_to_ip = {
                    executor.submit(self._ping_host, str(ip), delay_ms): str(ip) 
                    for ip in ip_list
                }
                
                # Collect results
                for future in concurrent.futures.as_completed(future_to_ip):
                    ip = future_to_ip[future]
                    try:
                        if future.result():
                            # Get MAC address from ARP table
                            mac = self._get_mac_from_arp(ip)
                            hosts.append({
                                'IP': ip,
                                'MACAddress': mac or 'Unknown'
                            })
                    except Exception:
                        pass
            
            return hosts
            
        except Exception as e:
            print(f"Error finding LAN hosts: {str(e)}")
            return []
    
    def _get_local_ip(self) -> Optional[str]:
        """Get local IP address"""
        try:
            # Connect to a remote address to determine local IP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except Exception:
            return None
    
    def _ping_host(self, ip: str, delay_ms: int) -> bool:
        """Ping a host to populate ARP table"""
        try:
            # Use UDP ping to populate ARP table
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.1)
            sock.sendto(b'!', (ip, 1))
            sock.close()
            
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
            
            return True
        except Exception:
            return False
    
    def _get_mac_from_arp(self, ip: str) -> Optional[str]:
        """Get MAC address from ARP table"""
        try:
            if platform.system() == "Windows":
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if ip in line and 'dynamic' in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            return parts[1]
            else:
                # Linux/Mac ARP table parsing
                result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[2]
            return None
        except Exception:
            return None
    
    def scan_network_and_retrieve_hosts(self, port: int = 9100, timeout: int = 100) -> ActivityOutput:
        """
        Scans the network for hosts and retrieves detailed information.
        Specifically optimized for printer discovery.
        """
        start_time = datetime.now()
        print(f"Started scanning at {start_time}")
        
        try:
            # Get local IP and network range
            local_ip = self._get_local_ip()
            if not local_ip:
                return ActivityOutput.Failure("Unable to determine local IP address")
            
            # Find hosts on the network
            discovered_hosts = self.find_lan_hosts()
            
            # Filter hosts that respond to the specified port
            hosts = []
            for host in discovered_hosts:
                if self.port_scan_tcp(host['IP'], port, timeout / 1000.0):
                    hosts.append({
                        'value': host['IP'],
                        'port': str(port),
                        'mac': host['MACAddress']
                    })
            
            # Get additional information for each host
            for host in hosts:
                ip = host['value']
                
                # DNS Lookup
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                    host['name'] = hostname
                    host['aliases'] = []
                except Exception:
                    host['name'] = "Unknown"
                    host['aliases'] = []
                
                # SNMP Lookup
                if SNMP_AVAILABLE:
                    snmp_info = self._get_snmp_info(ip, timeout)
                    host.update(snmp_info)
                else:
                    host.update({
                        'snmp': 'Unknown',
                        'snmp_name': 'Unknown',
                        'snmp_location': 'Unknown',
                        'snmp_status': 'SNMP not available',
                        'printer_name': 'Unknown'
                    })
            
            print(f"Hosts Found: {len(hosts)}")
            printer_count = len([h for h in hosts if h.get('printer_name', 'Unknown') != 'Unknown'])
            print(f"Printers Found: {printer_count}")
            
            self.discovered_hosts = hosts
            
            return ActivityOutput.Success({
                'hosts': hosts
            })
            
        except Exception as e:
            print(f"Error during network scan: {str(e)}")
            return ActivityOutput.Failure(str(e), {"error": str(e)})
        finally:
            end_time = datetime.now()
            total_time = end_time - start_time
            print(f"Total Time: {total_time}")
            print(f"Finished scanning at {end_time}")
    
    def _get_snmp_info(self, ip: str, timeout: int) -> Dict[str, Any]:
        """Get SNMP information from a host"""
        snmp_info = {
            'snmp': 'Unknown',
            'snmp_name': 'Unknown',
            'snmp_location': 'Unknown',
            'snmp_status': 'Failed',
            'printer_name': 'Unknown'
        }
        
        try:
            # Get basic system info
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData('public'),
                UdpTransportTarget((ip, 161), timeout=timeout/1000.0),
                ContextData(),
                ObjectType(ObjectIdentity('1.3.6.1.2.1.1.1.0')),  # sysDescr
                ObjectType(ObjectIdentity('1.3.6.1.2.1.1.5.0')),  # sysName
                ObjectType(ObjectIdentity('1.3.6.1.2.1.1.6.0')),  # sysLocation
                lexicographicMode=False, ignoreNonIncreasingOid=True):
                
                if errorIndication:
                    break
                elif errorStatus:
                    break
                else:
                    for varBind in varBinds:
                        oid = str(varBind[0])
                        value = str(varBind[1])
                        
                        if oid == '1.3.6.1.2.1.1.1.0':
                            snmp_info['snmp'] = value
                        elif oid == '1.3.6.1.2.1.1.5.0':
                            snmp_info['snmp_name'] = value
                        elif oid == '1.3.6.1.2.1.1.6.0':
                            snmp_info['snmp_location'] = value
                    
                    snmp_info['snmp_status'] = 'Success'
                    break
            
            # Try to get printer-specific info
            try:
                for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                    SnmpEngine(),
                    CommunityData('public'),
                    UdpTransportTarget((ip, 161), timeout=timeout/1000.0),
                    ContextData(),
                    ObjectType(ObjectIdentity('1.3.6.1.2.1.43.5.1.1.16.1')),  # prtName
                    lexicographicMode=False, ignoreNonIncreasingOid=True):
                    
                    if errorIndication:
                        break
                    elif errorStatus:
                        break
                    else:
                        for varBind in varBinds:
                            snmp_info['printer_name'] = str(varBind[1])
                        break
            except Exception:
                pass
                
        except Exception as e:
            snmp_info['snmp_error'] = str(e)
        
        return snmp_info
    
    def get_printer_health(self, printer_ip: str, timeout: int = 1000) -> Dict[str, Any]:
        """
        Monitors printer health status and provides detailed diagnostics.
        Checks printer status, toner levels, paper status, and error conditions.
        """
        status = {
            'IP': printer_ip,
            'Status': 'Unknown',
            'TonerLevel': 'Unknown',
            'PaperStatus': 'Unknown',
            'ErrorConditions': [],
            'LastUpdated': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        
        if not SNMP_AVAILABLE:
            status['ErrorConditions'].append("SNMP not available")
            return status
        
        try:
            # Check printer status
            try:
                for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                    SnmpEngine(),
                    CommunityData('public'),
                    UdpTransportTarget((printer_ip, 161), timeout=timeout/1000.0),
                    ContextData(),
                    ObjectType(ObjectIdentity('1.3.6.1.2.1.25.3.5.1.1.1')),  # prtStatus
                    lexicographicMode=False, ignoreNonIncreasingOid=True):
                    
                    if not errorIndication and not errorStatus:
                        for varBind in varBinds:
                            printer_status = int(str(varBind[1]))
                            status['Status'] = {
                                1: "Other",
                                2: "Unknown", 
                                3: "Idle",
                                4: "Printing",
                                5: "Warmup"
                            }.get(printer_status, "Unknown")
                        break
            except Exception:
                status['ErrorConditions'].append("Could not determine printer status")
            
            # Check toner levels
            try:
                for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                    SnmpEngine(),
                    CommunityData('public'),
                    UdpTransportTarget((printer_ip, 161), timeout=timeout/1000.0),
                    ContextData(),
                    ObjectType(ObjectIdentity('1.3.6.1.2.1.43.11.1.1.9.1.1')),  # prtMarkerSuppliesLevel
                    lexicographicMode=False, ignoreNonIncreasingOid=True):
                    
                    if not errorIndication and not errorStatus:
                        for varBind in varBinds:
                            toner_level = str(varBind[1])
                            status['TonerLevel'] = f"{toner_level}%"
                        break
            except Exception:
                status['ErrorConditions'].append("Could not determine toner level")
            
            # Check paper status
            try:
                for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                    SnmpEngine(),
                    CommunityData('public'),
                    UdpTransportTarget((printer_ip, 161), timeout=timeout/1000.0),
                    ContextData(),
                    ObjectType(ObjectIdentity('1.3.6.1.2.1.43.8.2.1.12.1.1')),  # prtInputStatus
                    lexicographicMode=False, ignoreNonIncreasingOid=True):
                    
                    if not errorIndication and not errorStatus:
                        for varBind in varBinds:
                            paper_status = int(str(varBind[1]))
                            status['PaperStatus'] = {
                                1: "Other",
                                2: "Unknown",
                                3: "Ready", 
                                4: "Low",
                                5: "Empty"
                            }.get(paper_status, "Unknown")
                        break
            except Exception:
                status['ErrorConditions'].append("Could not determine paper status")
            
            # Check for error conditions
            try:
                for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                    SnmpEngine(),
                    CommunityData('public'),
                    UdpTransportTarget((printer_ip, 161), timeout=timeout/1000.0),
                    ContextData(),
                    ObjectType(ObjectIdentity('1.3.6.1.2.1.43.18.1.1.8.1.1')),  # prtAlertCode
                    lexicographicMode=False, ignoreNonIncreasingOid=True):
                    
                    if not errorIndication and not errorStatus:
                        for varBind in varBinds:
                            error_status = int(str(varBind[1]))
                            if error_status != 0:
                                status['ErrorConditions'].append(f"Printer error detected (Code: {error_status})")
                        break
            except Exception:
                status['ErrorConditions'].append("Could not check error status")
            
        except Exception as e:
            status['Status'] = 'Error'
            status['ErrorConditions'].append(f"Failed to connect to printer: {str(e)}")
        
        return status
    
    def run_network_scan(self) -> ActivityOutput:
        """Run the network scan"""
        return self.scan_network_and_retrieve_hosts()
    
    def cleanup(self):
        """Cleanup resources"""
        if self.zeroconf:
            self.zeroconf.close()


class PrinterTroubleshooting:
    """Windows printer troubleshooting and management functionality"""
    
    def __init__(self):
        self.activity_output = ActivityOutput(False, "", {})
    
    def print_test_page(self, printer_name: str) -> int:
        """
        Print a test page and check if it was successful.
        Returns 0 if successful, 1 if failed.
        """
        if not WINDOWS_AVAILABLE:
            print("Windows-specific functionality not available")
            return 1
        
        try:
            # Get WMI printer object
            c = wmi.WMI()
            printers = c.Win32_Printer(Name=printer_name)
            
            if not printers:
                print(f"Printer '{printer_name}' not found")
                return 1
            
            printer = printers[0]
            
            # Print test page
            print(f"Printing test page to {printer_name}...")
            result = printer.PrintTestPage()
            
            if result[0] == 0:  # Success
                print("Test page print command sent successfully")
                time.sleep(60)  # Wait for print job to complete
                
                # Check job queue
                queue = self.get_job_queue(printer_name)
                if len(queue) == 0:
                    print("Test page printed successfully")
                    return 0
                else:
                    print("Test page still in queue - may have failed")
                    return 1
            else:
                print(f"Failed to send test page print command: {result[1]}")
                return 1
                
        except Exception as e:
            print(f"Error printing test page: {str(e)}")
            return 1
    
    def clear_all_print_jobs(self, printer_name: str) -> bool:
        """
        Clear all print jobs from the specified printer.
        """
        if not WINDOWS_AVAILABLE:
            print("Windows-specific functionality not available")
            return False
        
        try:
            queue = self.get_job_queue(printer_name)
            
            for job in queue:
                try:
                    # Cancel print job using WMI
                    c = wmi.WMI()
                    jobs = c.Win32_PrintJob(PrinterName=printer_name, JobId=job['JobId'])
                    if jobs:
                        jobs[0].Cancel()
                        print(f"Cancelled print job {job['JobId']}: {job['Document']}")
                except Exception as e:
                    print(f"Failed to cancel job {job['JobId']}: {str(e)}")
            
            return True
            
        except Exception as e:
            print(f"Error clearing print jobs: {str(e)}")
            return False
    
    def check_printer_status(self, printer_name: str) -> Dict[str, Any]:
        """
        Check the status of a Windows printer and return detailed information.
        """
        status_info = {
            'printerState': 'Unknown',
            'exitCode': -1,
            'statusText': 'Unknown'
        }
        
        if not WINDOWS_AVAILABLE:
            status_info['statusText'] = 'Windows functionality not available'
            return status_info
        
        try:
            c = wmi.WMI()
            printers = c.Win32_Printer(Name=printer_name)
            
            if not printers:
                status_info['statusText'] = 'Printer not found'
                return status_info
            
            printer = printers[0]
            printer_state = printer.PrinterStatus
            
            # Map printer states to human-readable text
            state_map = {
                0: "Idle",
                1: "Paused", 
                2: "Error",
                3: "Pending Deletion",
                4: "Paper Jam",
                5: "Out of Paper",
                6: "Manual Feed",
                7: "Paper Problem",
                8: "Offline",
                9: "I/O Active",
                10: "Busy",
                11: "Printing",
                12: "Output Bin Full",
                13: "Not Available",
                14: "Waiting",
                15: "Processing",
                16: "Initialization",
                17: "Warming Up",
                18: "Toner Low",
                19: "No Toner",
                20: "Page Punt",
                21: "User Intervention Required",
                22: "Out of Memory",
                23: "Door Open",
                24: "Server Unknown",
                25: "Power Saving"
            }
            
            status_text = state_map.get(printer_state, "Unknown")
            print(f"Printer Status: {status_text}")
            
            status_info.update({
                'printerState': status_text,
                'exitCode': printer_state,
                'statusText': status_text
            })
            
            return status_info
            
        except Exception as e:
            print(f"Error checking printer status: {str(e)}")
            status_info['statusText'] = f"Error: {str(e)}"
            return status_info
    
    def get_job_queue(self, printer_name: str) -> List[Dict[str, Any]]:
        """
        Get the print job queue for a specific printer.
        """
        if not WINDOWS_AVAILABLE:
            return []
        
        try:
            c = wmi.WMI()
            jobs = c.Win32_PrintJob(PrinterName=printer_name)
            
            queue = []
            for job in jobs:
                queue.append({
                    'JobId': job.JobId,
                    'Document': job.Document,
                    'Status': job.Status,
                    'JobStatus': job.JobStatus,
                    'PagesPrinted': job.PagesPrinted,
                    'TotalPages': job.TotalPages
                })
            
            return queue
            
        except Exception as e:
            print(f"Error getting job queue: {str(e)}")
            return []
    
    def check_stuck_jobs(self, printer_name: str) -> None:
        """
        Check for and handle stuck print jobs.
        """
        print("Checking print queue for stuck jobs...")
        
        try:
            job_queue = self.get_job_queue(printer_name)
            
            for job in job_queue:
                try:
                    # Get job status
                    status = str(job['JobStatus']).split(',')[0].lower() if job['JobStatus'] else 'unknown'
                    
                    if status == 'paused':
                        print(f"Resuming paused job {job['JobId']}: {job['Document']}")
                        # Note: WMI doesn't have a direct resume method, would need PowerShell
                    elif status == 'error':
                        print(f"Clearing error job {job['JobId']}: {job['Document']}")
                        self.clear_all_print_jobs(printer_name)
                    elif status == 'deleting':
                        print(f"Clearing stuck deleting job {job['JobId']}: {job['Document']}")
                        self.clear_all_print_jobs(printer_name)
                    elif status == 'printing':
                        print(f"Job {job['JobId']} is currently printing: {job['Document']}")
                    # Other statuses like 'spooling', 'offline', 'blocked' are left as-is
                    
                except Exception as e:
                    print(f"Error processing job {job['JobId']}: {str(e)}")
                    
        except Exception as e:
            print(f"Error checking stuck jobs: {str(e)}")
    
    def set_default_printer(self, printer_name: str) -> bool:
        """
        Set the default printer.
        """
        if not WINDOWS_AVAILABLE:
            print("Windows-specific functionality not available")
            return False
        
        try:
            c = wmi.WMI()
            printers = c.Win32_Printer(Name=printer_name)
            
            if not printers:
                print(f"Printer '{printer_name}' not found")
                return False
            
            printer = printers[0]
            result = printer.SetDefaultPrinter()
            
            if result[0] == 0:
                print(f"Successfully set {printer_name} as default printer")
                return True
            else:
                print(f"Failed to set default printer: {result[1]}")
                return False
                
        except Exception as e:
            print(f"Error setting default printer: {str(e)}")
            return False
    
    def check_printer_connection(self, printer_name: str) -> str:
        """
        Check if a network printer is reachable.
        Returns 'True', 'False', or 'Local'.
        """
        if not WINDOWS_AVAILABLE:
            return "Windows functionality not available"
        
        try:
            c = wmi.WMI()
            printers = c.Win32_Printer(Name=printer_name)
            
            if not printers:
                return "Printer not found"
            
            printer = printers[0]
            
            # Check if it's a network printer
            if hasattr(printer, 'PortName') and printer.PortName:
                # Try to get printer port information
                try:
                    ports = c.Win32_TCPIpPrinterPort(Name=printer.PortName)
                    if ports:
                        port = ports[0]
                        if hasattr(port, 'HostAddress'):
                            printer_ip = port.HostAddress
                            
                            # Test connection to port 9100 (raw printing)
                            if self.port_scan_tcp(printer_ip, 9100, 5.0):
                                return "True"
                            else:
                                return "False"
                except Exception:
                    pass
            
            return "Local"
            
        except Exception as e:
            print(f"Error checking printer connection: {str(e)}")
            return "Error"
    
    def port_scan_tcp(self, host: str, port: int, timeout: float = 5.0) -> bool:
        """Scan a TCP port on a host"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except Exception:
            return False
    
    def export_logs(self, temp_dir: str = "C:\\Temp") -> str:
        """
        Export Windows event logs related to printing.
        Returns base64 encoded zip file.
        """
        if not WINDOWS_AVAILABLE:
            return "Windows functionality not available"
        
        try:
            import base64
            import zipfile
            import tempfile
            
            # Create temporary directory if it doesn't exist
            os.makedirs(temp_dir, exist_ok=True)
            
            log_files = [
                os.path.join(temp_dir, "adminEvents.evtx"),
                os.path.join(temp_dir, "OperationEvents.evtx"), 
                os.path.join(temp_dir, "ApplicationLogs.evtx")
            ]
            zip_file = os.path.join(temp_dir, "PrinterLogs.zip")
            
            # Clean up existing files
            for file_path in log_files + [zip_file]:
                if os.path.exists(file_path):
                    os.remove(file_path)
            
            # Export event logs using wevtutil
            try:
                subprocess.run(['wevtutil', 'epl', 'Microsoft-Windows-PrintService/Admin', log_files[0]], 
                             check=True, capture_output=True)
                subprocess.run(['wevtutil', 'epl', 'Microsoft-Windows-PrintService/Operational', log_files[1]], 
                             check=True, capture_output=True)
                subprocess.run(['wevtutil', 'epl', 'Application', log_files[2]], 
                             check=True, capture_output=True)
            except subprocess.CalledProcessError as e:
                print(f"Error exporting logs: {e}")
                return "Log export failed"
            
            # Create zip file
            with zipfile.ZipFile(zip_file, 'w', zipfile.ZIP_DEFLATED) as zipf:
                for log_file in log_files:
                    if os.path.exists(log_file):
                        zipf.write(log_file, os.path.basename(log_file))
            
            # Read zip file and convert to base64
            with open(zip_file, 'rb') as f:
                raw_zip = f.read()
                base64_zip = base64.b64encode(raw_zip).decode('utf-8')
            
            return base64_zip
            
        except Exception as e:
            print(f"Error exporting logs: {str(e)}")
            return f"Error: {str(e)}"
    
    def invoke_print_troubleshooting(self, printer_name: str = "NA") -> ActivityOutput:
        """
        Main printer troubleshooting function.
        """
        self.activity_output = ActivityOutput(False, "", {
            'printerState': 'State not found',
            'exitCode': '-1',
            'exitReason': 'Issue running activity',
            'logs': 'NA'
        })
        
        if printer_name == "NA":
            self.activity_output.out.update({
                'printerState': 'No printers installed',
                'exitCode': 'NA',
                'exitReason': 'No Printers Installed',
                'logs': 'NA'
            })
            self.activity_output.success = True
            return self.activity_output
        
        if not WINDOWS_AVAILABLE:
            self.activity_output.out.update({
                'exitCode': '2',
                'exitReason': 'Windows functionality not available',
                'logs': 'NA'
            })
            self.activity_output.success = True
            return self.activity_output
        
        try:
            print("Starting printer troubleshooting...")
            
            # Set default printer
            print(f"Setting default printer to {printer_name}")
            if not self.set_default_printer(printer_name):
                self.activity_output.out.update({
                    'exitCode': '1',
                    'exitReason': 'Failed to set default printer',
                    'logs': 'NA'
                })
                self.activity_output.success = True
                return self.activity_output
            
            # Test printer connection
            print("Testing printer connection...")
            connected = self.check_printer_connection(printer_name)
            
            if connected == "False":
                print("Unable to connect to printer")
                self.activity_output.out.update({
                    'exitCode': '3',
                    'exitReason': 'Could not connect to network printer',
                    'logs': self.export_logs()
                })
                self.activity_output.success = True
                return self.activity_output
            
            # Check for stuck jobs
            self.check_stuck_jobs(printer_name)
            
            # Print test page
            print("Printing test page...")
            test_result = self.print_test_page(printer_name)
            
            if test_result == 0:
                self.activity_output.out.update({
                    'printerState': 'Successfully Printed Test page',
                    'exitCode': '0',
                    'exitReason': 'No issues found',
                    'logs': 'NA'
                })
                self.activity_output.success = True
                return self.activity_output
            else:
                # Check printer status for issues
                status_info = self.check_printer_status(printer_name)
                self.activity_output.out.update({
                    'printerState': status_info['printerState'],
                    'exitCode': str(status_info['exitCode']),
                    'exitReason': f"Test page failed: {status_info['statusText']}",
                    'logs': self.export_logs()
                })
                self.activity_output.success = True
                return self.activity_output
                
        except Exception as e:
            print(f"Error during troubleshooting: {str(e)}")
            self.activity_output.out.update({
                'exitCode': '-1',
                'exitReason': f'Error: {str(e)}',
                'logs': 'NA'
            })
            self.activity_output.success = True
            return self.activity_output


def main():
    """Main function to demonstrate the printer discovery functionality"""
    print("Printer Discovery and Network Scanning Tool")
    print("=" * 50)
    
    # Initialize printer discovery
    discovery = PrinterDiscovery()
    
    try:
        # Load printer dependencies and discover printers
        print("\n1. Loading printer dependencies and discovering printers...")
        result = discovery.load_printer_dependencies()
        if result.success:
            print("✓ Printer discovery completed successfully")
            printers = json.loads(result.out['printers'])
            print(f"Found {len(printers)} printers")
        else:
            print(f"✗ Printer discovery failed: {result.message}")
        
        # Run network scan
        print("\n2. Running network scan...")
        result = discovery.run_network_scan()
        if result.success:
            print("✓ Network scan completed successfully")
            hosts = result.out['hosts']
            print(f"Found {len(hosts)} hosts")
            
            # Display some results
            for host in hosts[:5]:  # Show first 5 hosts
                print(f"  - {host['value']} ({host['name']}) - {host.get('printer_name', 'Not a printer')}")
        else:
            print(f"✗ Network scan failed: {result.message}")
        
        # Test printer health monitoring
        print("\n3. Testing printer health monitoring...")
        if discovery.discovered_hosts:
            # Test health monitoring on first discovered host
            test_host = discovery.discovered_hosts[0]
            health = discovery.get_printer_health(test_host['value'])
            print(f"Health status for {test_host['value']}:")
            print(f"  Status: {health['Status']}")
            print(f"  Toner Level: {health['TonerLevel']}")
            print(f"  Paper Status: {health['PaperStatus']}")
            if health['ErrorConditions']:
                print(f"  Errors: {', '.join(health['ErrorConditions'])}")
        
        # Test Windows printer troubleshooting (if on Windows)
        if platform.system() == "Windows" and WINDOWS_AVAILABLE:
            print("\n4. Testing Windows printer troubleshooting...")
            troubleshooting = PrinterTroubleshooting()
            
            # Get first available printer for testing
            try:
                c = wmi.WMI()
                printers = c.Win32_Printer()
                if printers:
                    test_printer = printers[0].Name
                    print(f"Testing troubleshooting with printer: {test_printer}")
                    result = troubleshooting.invoke_print_troubleshooting(test_printer)
                    print(f"Troubleshooting result: {result.out}")
                else:
                    print("No Windows printers found for troubleshooting test")
            except Exception as e:
                print(f"Windows printer troubleshooting test failed: {str(e)}")
        
    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
    except Exception as e:
        print(f"Unexpected error: {str(e)}")
    finally:
        discovery.cleanup()


if __name__ == "__main__":
    main()
