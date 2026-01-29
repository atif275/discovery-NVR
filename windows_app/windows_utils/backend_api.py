"""
Backend API integration for NVR Discovery Tool
Handles communication with the backend server
"""

import requests
from windows_utils.windows_common import BASE_BACKEND_URL


class BackendAPI:
    """Backend API client"""
    
    def __init__(self):
        self.base_url = f"https://{BASE_BACKEND_URL}"
    
    def register_device(self, device_id, hostname, ip_address, username=None):
        """
        Register a Windows device with the backend
        
        Args:
            device_id: Device MAC address
            hostname: Windows hostname
            ip_address: Local IP address
            username: Current Windows username (optional)
        
        Returns:
            Tuple of (status_code, response_data)
        """
        # Add _windows suffix to hostname for identification
        machine_name = f"{hostname}_windows"
        
        payload = {
            "edge_device_id": device_id,
            "tailscale_ip": ip_address,
            "tailscale_machine_name": machine_name,
            "device_status": "ONLINE",
            "discovery_status": "STARTUP"
        }
        if username:
            payload["tailscale_user"] = username
        
        try:
            response = requests.post(
                f"{self.base_url}/edge-devices/",
                json=payload,
                timeout=10
            )
            
            if response.status_code == 201:
                return response.status_code, response.json().get("data")
            else:
                return response.status_code, None
                
        except requests.exceptions.RequestException as e:
            print(f"Network error in register_device: {e}")
            return 500, None
        except Exception as e:
            print(f"Unexpected error in register_device: {e}")
            return 500, None
    
    def submit_credentials(self, device_id, usernames, passwords):
        """
        Submit NVR credentials to the backend
        
        Args:
            device_id: Device identifier
            usernames: List of usernames
            passwords: List of passwords
        
        Returns:
            Tuple of (status_code, response_data)
        """
        payload = {
            "edge_device_id": device_id,
            "nvr_usernames": usernames,
            "nvr_passwords": passwords
        }
        
        try:
            response = requests.patch(
                f"{self.base_url}/edge-devices/{device_id}",
                json=payload,
                timeout=10
            )
            
            if response.status_code == 200:
                return response.status_code, response.json().get("data")
            else:
                return response.status_code, None
                
        except requests.exceptions.RequestException as e:
            print(f"Network error in submit_credentials: {e}")
            return 500, None
        except Exception as e:
            print(f"Unexpected error in submit_credentials: {e}")
            return 500, None
    
    def update_discovery_status(self, device_id, discovery_status):
        """
        Update device discovery status
        
        Args:
            device_id: Device identifier
            discovery_status: New discovery status
        
        Returns:
            status_code
        """
        payload = {
            "discovery_status": discovery_status
        }
        
        try:
            response = requests.patch(
                f"{self.base_url}/edge-devices/{device_id}",
                json=payload,
                timeout=10
            )
            return response.status_code
            
        except requests.exceptions.RequestException as e:
            print(f"Network error in update_discovery_status: {e}")
            return 500
        except Exception as e:
            print(f"Unexpected error in update_discovery_status: {e}")
            return 500
    
    def post_discovered_nvrs(self, discovered_nvrs):
        """
        Post discovered NVRs to the backend
        
        Args:
            discovered_nvrs: List of discovered NVR dictionaries
        
        Returns:
            Tuple of (success_count, failed_count)
        """
        success_count = 0
        failed_count = 0
        
        for nvr in discovered_nvrs:
            # Match exact payload structure from utils/utils.py
            channels = nvr.get("channels", [])
            if isinstance(channels, list):
                channels = len(channels)
            
            payload = {
                "edge_device_id": nvr["edge_device_id"],
                "ip_address": nvr["ip_address"],
                "port": nvr["port"],
                "username": nvr.get("username"),
                "password": nvr.get("password"),
                "channels": channels,
                "substream_format": nvr.get("substream_format"),
                "rtsp_urls": nvr.get("rtsp_urls", []),
                "nvr_status": nvr["nvr_status"]
            }
            
            try:
                response = requests.post(
                    f"{self.base_url}/edge-discovered-nvrs/",
                    json=payload,
                    timeout=10
                )
                
                if response.status_code == 201:
                    success_count += 1
                else:
                    failed_count += 1
                    
            except requests.exceptions.RequestException as e:
                print(f"Network error posting NVR {nvr['ip_address']}:{nvr['port']}: {e}")
                failed_count += 1
            except Exception as e:
                print(f"Unexpected error posting NVR {nvr['ip_address']}:{nvr['port']}: {e}")
                failed_count += 1
        
        return success_count, failed_count
    
    def get_device_info(self, device_id):
        """
        Get device information from backend
        
        Args:
            device_id: Device identifier
        
        Returns:
            Tuple of (status_code, device_data, discovered_nvrs)
        """
        try:
            response = requests.get(
                f"{self.base_url}/edge-devices/{device_id}",
                timeout=10
            )
            
            if response.status_code in [200, 201]:
                data = response.json()["data"]
                
                device_data = {
                    "edge_device_id": data["edge_device_id"],
                    "hostname": data.get("tailscale_machine_name", "").replace("_windows", ""),  # Remove _windows suffix for display
                    "ip_address": data.get("tailscale_ip"),
                    "tailscale_user": data.get("tailscale_user"),
                    "device_status": data.get("device_status"),
                    "discovery_status": data.get("discovery_status"),
                    "nvr_usernames": data.get("nvr_usernames"),
                    "nvr_passwords": data.get("nvr_passwords")
                }
                
                discovered_nvrs = data.get("discovered_nvrs", [])
                
                return response.status_code, device_data, discovered_nvrs
            else:
                return response.status_code, None, []
                
        except requests.exceptions.RequestException as e:
            print(f"Network error in get_device_info: {e}")
            return 500, None, []
        except Exception as e:
            print(f"Unexpected error in get_device_info: {e}")
            return 500, None, []
