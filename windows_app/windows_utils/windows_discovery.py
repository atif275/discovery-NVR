import socket
import uuid
import platform
import subprocess
import cv2
import time
import os
import getpass
from urllib.parse import quote
from scapy.all import ARP, Ether, srp
from windows_utils.windows_common import (
    NVR_PORTS,
    MAX_CHANNELS,
    DISCARD_FRAMES,
    ENABLE_FEED_CAPTURE,
    DISCOVERY_STATUS_READY_TO_ONBOARD,
    DISCOVERY_STATUS_NVR_NOT_FOUND,
    DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE,
    DISCOVERY_STATUS_NO_FEED,
    NVR_STATUS_ONLINE,
    NVR_STATUS_OFFLINE,
    NVR_STATUS_NVR_AUTHENTICATION_FAILURE,
    NVR_STATUS_NO_FEED,
    RTSP_OPEN_TIMEOUT,
    RTSP_READ_TIMEOUT
)


class WindowsNVRDiscovery:
    """Windows-compatible NVR discovery implementation"""
    
    def __init__(self):
        self.stop_flag = False
        self.device_info = self._get_device_info()
        
    def _get_device_info(self):
        """Get Windows device information"""
        try:
            # Get MAC address as device ID
            mac = ':'.join(['{:02x}'.format((uuid.getnode() >> elements) & 0xff)
                           for elements in range(0, 2 * 6, 2)][::-1])
            
            # Get hostname
            hostname = socket.gethostname()
            
            # Get local IP address
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                # Connect to a public DNS server to get local IP
                s.connect(("8.8.8.8", 80))
                ip_address = s.getsockname()[0]
            except Exception:
                ip_address = "127.0.0.1"
            finally:
                s.close()
            
            # Get current username
            try:
                username = os.getenv('USERNAME') or getpass.getuser()
            except Exception:
                username = 'unknown'
            
            return {
                'device_id': mac,
                'hostname': hostname,
                'ip_address': ip_address,
                'username': username,
                'os': platform.system(),
                'os_version': platform.version()
            }
        except Exception as e:
            return {
                'device_id': 'unknown',
                'hostname': 'unknown',
                'ip_address': 'unknown',
                'username': 'unknown',
                'os': platform.system(),
                'os_version': platform.version()
            }
    
    def get_device_info(self):
        """Return device information"""
        return self.device_info
    
    def stop_discovery(self):
        """Stop the discovery process"""
        self.stop_flag = True
    
    def discover_nvrs(self, usernames, passwords, log_callback=None, progress_callback=None):
        """
        Discover NVRs on the local network
        
        Args:
            usernames: List of usernames to try
            passwords: List of passwords to try
            log_callback: Function to call for logging (optional)
            progress_callback: Function to call for progress updates (optional)
        
        Returns:
            Dictionary with discovery results
        """
        self.stop_flag = False
        
        def log(message):
            if log_callback:
                log_callback(message)
        
        def update_progress(value):
            if progress_callback:
                progress_callback(value)
        
        try:
            discovered_nvrs = []
            
            log("Starting NVR discovery on Windows...")
            update_progress(10)
            
            # Step 1: Identify IP range
            log("Identifying local IP range...")
            ip_range = self._identify_ip_range()
            if not ip_range:
                log("ERROR: Failed to identify IP range")
                return {
                    'status': DISCOVERY_STATUS_NVR_NOT_FOUND,
                    'nvrs': []
                }
            
            log(f"IP Range: {ip_range}")
            update_progress(20)
            
            if self.stop_flag:
                return {'status': 'STOPPED', 'nvrs': []}
            
            # Step 2: Scan network for devices with open NVR ports
            log(f"Scanning network for NVR devices on ports: {NVR_PORTS}")
            scan_results = self._scan_network_with_ports(ip_range, log)
            
            if not scan_results:
                log("No devices found with open NVR ports")
                return {
                    'status': DISCOVERY_STATUS_NVR_NOT_FOUND,
                    'nvrs': []
                }
            
            log(f"Found {len(scan_results)} device(s) with open ports")
            update_progress(40)
            
            if self.stop_flag:
                return {'status': 'STOPPED', 'nvrs': []}
            
            # Step 3: Get NVR substream formats
            log("Fetching NVR substream formats...")
            substream_formats = self._get_default_substream_formats()
            log(f"Testing {len(substream_formats)} substream format(s)")
            update_progress(50)
            
            # Step 4: Try to authenticate and discover channels
            total_devices = len(scan_results)
            auth_failed_count = 0
            
            for idx, (ip, ports) in enumerate(scan_results.items()):
                if self.stop_flag:
                    return {'status': 'STOPPED', 'nvrs': discovered_nvrs}
                
                for port in ports:
                    log(f"Testing {ip}:{port}...")
                    credentials_found = False
                    nvr_status = NVR_STATUS_OFFLINE
                    
                    # Try all username/password combinations
                    for username in usernames:
                        if credentials_found or self.stop_flag:
                            break
                        
                        for password in passwords:
                            if self.stop_flag:
                                break
                            
                            encoded_username = quote(username, safe='')
                            encoded_password = quote(password, safe='')
                            
                            log(f"  Trying {username}:{'*' * len(password)}")
                            
                            # Attempt channel discovery
                            active_channels, successful_format = self._attempt_channel_discovery(
                                ip, port, encoded_username, encoded_password, 
                                substream_formats, log
                            )
                            
                            if active_channels and successful_format:
                                log(f"  ✓ SUCCESS - Found {len(active_channels)} channels")
                                credentials_found = True
                                nvr_status = NVR_STATUS_ONLINE
                                
                                # Build RTSP URLs
                                rtsp_urls = []
                                for channel_num in active_channels:
                                    rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{successful_format.replace("{i}", str(channel_num))}'
                                    rtsp_urls.append(rtsp_url)
                                
                                discovered_nvrs.append({
                                    'edge_device_id': self.device_info['device_id'],
                                    'username': username,
                                    'password': password,
                                    'ip_address': ip,
                                    'port': port,
                                    'channels': len(active_channels),
                                    'substream_format': successful_format,
                                    'rtsp_urls': rtsp_urls,
                                    'nvr_status': nvr_status
                                })
                                
                                break
                    
                    if not credentials_found:
                        log(f"  ✗ Authentication failed for {ip}:{port}")
                        auth_failed_count += 1
                        
                        discovered_nvrs.append({
                            'edge_device_id': self.device_info['device_id'],
                            'username': None,
                            'password': None,
                            'ip_address': ip,
                            'port': port,
                            'channels': 0,
                            'substream_format': None,
                            'rtsp_urls': [],
                            'nvr_status': NVR_STATUS_NVR_AUTHENTICATION_FAILURE
                        })
                
                # Update progress
                progress = 50 + int((idx + 1) / total_devices * 40)
                update_progress(progress)
            
            update_progress(90)
            
            # Determine final status
            if len(discovered_nvrs) == 0:
                final_status = DISCOVERY_STATUS_NVR_NOT_FOUND
            else:
                online_nvrs = [nvr for nvr in discovered_nvrs if nvr['nvr_status'] == NVR_STATUS_ONLINE]
                
                if len(online_nvrs) == 0:
                    if auth_failed_count == len(discovered_nvrs):
                        final_status = DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE
                    else:
                        final_status = DISCOVERY_STATUS_NO_FEED
                else:
                    final_status = DISCOVERY_STATUS_READY_TO_ONBOARD
            
            update_progress(100)
            
            return {
                'status': final_status,
                'nvrs': discovered_nvrs
            }
            
        except Exception as e:
            log(f"ERROR in discover_nvrs: {str(e)}")
            return {
                'status': 'ERROR',
                'nvrs': [],
                'error': str(e)
            }
    
    def _identify_ip_range(self):
        """Identify the local IP range for scanning"""
        try:
            # Get local IP
            ip = self.device_info['ip_address']
            
            if ip == "127.0.0.1" or ip == "unknown":
                return None
            
            # Convert to /24 subnet
            ip_parts = ip.split('.')
            ip_range = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
            
            return ip_range
            
        except Exception:
            return None
    
    def _scan_network_with_ports(self, ip_range, log_callback=None):
        """
        Scan network for devices with open NVR ports
        
        Args:
            ip_range: IP range to scan (e.g., "192.168.1.0/24")
            log_callback: Optional logging function
        
        Returns:
            Dictionary mapping IP addresses to lists of open ports
        """
        def log(message):
            if log_callback:
                log_callback(message)
        
        # Try ARP scan first (requires Npcap)
        try:
            log("Performing ARP scan to find active devices...")
            
            # Create ARP request
            arp_request = ARP(pdst=ip_range)
            broadcast = Ether(dst='ff:ff:ff:ff:ff:ff')
            arp_request_broadcast = broadcast / arp_request
            
            # Send and receive packets
            # Increased timeout to 5 seconds - some devices respond slowly
            # Also use inter parameter to space out requests
            answered_list = srp(arp_request_broadcast, timeout=5, inter=0.1, verbose=False)[0]
            
            log(f"Found {len(answered_list)} active device(s)")
            
            # If ARP scan found 0 devices, fall back to direct IP scanning
            # (some devices don't respond to ARP or are on different network segments)
            if len(answered_list) == 0:
                log("ARP scan found no devices. Using direct IP range scan as fallback...")
                return self._scan_network_direct(ip_range, log_callback)
            
            scan_results = {}
            
            for element in answered_list:
                if self.stop_flag:
                    break
                
                ip = element[1].psrc
                log(f"Scanning ports on {ip}...")
                
                open_ports = self._scan_specific_ports(ip, NVR_PORTS)
                
                if open_ports:
                    scan_results[ip] = open_ports
                    log(f"  Found open ports: {open_ports}")
            
            return scan_results
            
        except Exception as e:
            error_msg = str(e)
            if "winpcap" in error_msg.lower() or "npcap" in error_msg.lower():
                log("ARP scan not available (Npcap not installed). Using direct IP range scan...")
                return self._scan_network_direct(ip_range, log_callback)
            else:
                if log_callback:
                    log(f"ERROR in network scan: {error_msg}")
                # Fallback to direct scan
                return self._scan_network_direct(ip_range, log_callback)
    
    def _scan_network_direct(self, ip_range, log_callback=None):
        """
        Scan network directly without ARP (fallback when Npcap is not available)
        Scans all IPs in the range for open NVR ports
        
        Args:
            ip_range: IP range to scan (e.g., "192.168.1.0/24")
            log_callback: Optional logging function
        
        Returns:
            Dictionary mapping IP addresses to lists of open ports
        """
        def log(message):
            if log_callback:
                log_callback(message)
        
        try:
            # Parse IP range (e.g., "192.168.1.0/24")
            ip_parts = ip_range.split('/')
            if len(ip_parts) != 2:
                return {}
            
            base_ip = ip_parts[0]
            prefix = int(ip_parts[1])
            
            if prefix != 24:
                log(f"Warning: Only /24 networks supported, got /{prefix}")
                return {}
            
            # Extract network base
            base_parts = base_ip.split('.')
            if len(base_parts) != 4:
                return {}
            
            network_base = f"{base_parts[0]}.{base_parts[1]}.{base_parts[2]}"
            
            log(f"Scanning IP range {network_base}.1-254 for open NVR ports...")
            log("This may take a few minutes...")
            
            scan_results = {}
            total_ips = 254
            scanned = 0
            
            # Scan all IPs in the range (1-254)
            for host in range(1, 255):
                if self.stop_flag:
                    break
                
                ip = f"{network_base}.{host}"
                scanned += 1
                
                # Progress update every 50 IPs
                if scanned % 50 == 0:
                    log(f"Scanned {scanned}/{total_ips} IPs...")
                
                open_ports = self._scan_specific_ports(ip, NVR_PORTS)
                
                if open_ports:
                    scan_results[ip] = open_ports
                    log(f"  Found open ports on {ip}: {open_ports}")
            
            if scan_results:
                log(f"Found {len(scan_results)} device(s) with open NVR ports")
            else:
                log("No devices found with open NVR ports")
            
            return scan_results
            
        except Exception as e:
            if log_callback:
                log(f"ERROR in direct network scan: {str(e)}")
            return {}
    
    def _scan_specific_ports(self, ip, ports):
        """
        Scan specific ports on an IP address
        
        Args:
            ip: IP address to scan
            ports: List of ports to check
        
        Returns:
            List of open ports
        """
        open_ports = []
        
        for port in ports:
            if self.stop_flag:
                break
            
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                
                if result == 0:
                    open_ports.append(port)
                
                sock.close()
            except socket.error:
                pass
        
        return open_ports
    
    def _get_default_substream_formats(self):
        """
        Get default NVR substream formats to test
        
        Returns:
            List of substream format strings
        """
        return [
            '/Streaming/Channels/{i}02',  # Hikvision substream
            '/Streaming/Channels/{i}01',  # Hikvision mainstream
            '/cam/realmonitor?channel={i}&subtype=1',  # Dahua
            '/h264/ch{i}/sub/av_stream',  # Generic H.264
            '/live/ch{i}',  # Generic
            '/stream{i}',  # Generic
            '/video{i}',  # Generic
        ]
    
    def _attempt_channel_discovery(self, ip, port, encoded_username, encoded_password, 
                                   substream_formats, log_callback=None):
        """
        Attempt to discover active channels on an NVR
        
        Args:
            ip: NVR IP address
            port: NVR port
            encoded_username: URL-encoded username
            encoded_password: URL-encoded password
            substream_formats: List of substream format strings to test
            log_callback: Optional logging function
        
        Returns:
            Tuple of (active_channels_list, successful_format) or ([], None)
        """
        def log(message):
            if log_callback:
                log_callback(message)
        
        for substream in substream_formats:
            if self.stop_flag:
                return [], None
            
            active_channels = []
            
            # Test first few channels to see if format works
            for i in range(1, min(5, MAX_CHANNELS + 1)):
                if self.stop_flag:
                    return [], None
                
                rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{substream.replace("{i}", str(i))}'
                
                if self._test_rtsp_stream(rtsp_url):
                    active_channels.append(i)
            
            # If we found channels, continue testing the rest
            if active_channels:
                log(f"    Format '{substream}' works! Testing remaining channels...")
                
                for i in range(5, MAX_CHANNELS + 1):
                    if self.stop_flag:
                        return active_channels, substream
                    
                    rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{substream.replace("{i}", str(i))}'
                    
                    if self._test_rtsp_stream(rtsp_url):
                        active_channels.append(i)
                
                return active_channels, substream
        
        return [], None
    
    def _test_rtsp_stream(self, rtsp_url):
        """
        Test if an RTSP stream is accessible
        
        Args:
            rtsp_url: RTSP URL to test
        
        Returns:
            True if stream is accessible, False otherwise
        """
        try:
            # Suppress OpenCV warnings
            import os
            import warnings
            os.environ['OPENCV_LOG_LEVEL'] = 'SILENT'
            
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                
                cap = cv2.VideoCapture(rtsp_url)
                cap.set(cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, RTSP_OPEN_TIMEOUT)
                cap.set(cv2.CAP_PROP_READ_TIMEOUT_MSEC, RTSP_READ_TIMEOUT)
                
                if cap.isOpened():
                    # Try to read a frame
                    ret, frame = cap.read()
                    cap.release()
                    return ret and frame is not None
                
                cap.release()
                
        except Exception:
            pass
        
        return False
