import requests
import subprocess
import socket
import time
import re
import scapy.all as scapy
import cv2
from pathlib import Path
from urllib.parse import quote
from utils.common import (
    BASE_BACKEND_URL, 
    LOG_FILE_PATH,
    NVR_PORTS,
    PORT_SCAN_TIMEOUT_SEC,
    PORT_SCAN_RETRIES,
    ENABLE_NMAP_FALLBACK,
    NMAP_SCAN_TIMEOUT_SEC,
    MAX_CHANNELS,
    DISCARD_FRAMES,
    ENABLE_FEED_CAPTURE,
    DISCOVERY_STATUS_READY_TO_ONBOARD,
    DISCOVERY_STATUS_NVR_NOT_FOUND,
    DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE,
    DISCOVERY_STATUS_NO_FEED,
    DISCOVERY_STATUS_DISCOVERING,
    NVR_STATUS_ONLINE,
    NVR_STATUS_OFFLINE,
    NVR_STATUS_NVR_AUTHENTICATION_FAILURE,
    NVR_STATUS_NO_FEED,
    HEARTBEAT_INTERVAL_SECONDS
)
from utils.logger import log_message, rotate_log_files

def normalize_credentials(nvr_usernames, nvr_passwords):
    raw = nvr_usernames if isinstance(nvr_usernames, list) else []

    # Comma sentinel means anonymous access (no username/password)
    if any(str(u).strip() == "," for u in raw if u is not None):
        return [], [], True

    usernames = [u for u in raw if u is not None and str(u) != ""]

    # Treat missing/empty password list as blank-password auth.
    if isinstance(nvr_passwords, list) and len(nvr_passwords) > 0:
        passwords = [p if p is not None else "" for p in nvr_passwords]
    else:
        passwords = [""]

    return usernames, passwords, False

def get_edge_device(edge_device_id):
    edge_device_data = None
    discovered_nvrs = []
    
    url = f"https://{BASE_BACKEND_URL}/edge-devices/{edge_device_id}"
    log_message(LOG_FILE_PATH, f"[Utils]: GET request to: {url}")
    
    try:
        response = requests.get(url)
        log_message(LOG_FILE_PATH, f"[Utils]: GET response status: {response.status_code}")
        
        if response.status_code in [200, 201]:
            data = response.json()["data"]
            log_message(LOG_FILE_PATH, f"[Utils]: Response data GET edge-devices: {response.json()}")
            edge_device_data = {
                "edge_device_id": data["edge_device_id"],
                "tailscale_ip": data["tailscale_ip"],
                "tailscale_machine_name": data["tailscale_machine_name"],
                "tailscale_user": data["tailscale_user"],
                "device_status": data["device_status"],
                "discovery_status": data["discovery_status"],
                "heartbeat": data["heartbeat"],
                "nvr_usernames": data.get("nvr_usernames"),
                "nvr_passwords": data.get("nvr_passwords")
            }
            
            for nvr in data.get("discovered_nvrs", []):
                discovered_nvrs.append({
                    "discovered_nvr_id": nvr["discovered_nvr_id"],
                    "edge_device_id": nvr["edge_device_id"],
                    "ip_address": nvr["ip_address"],
                    "port": nvr["port"],
                    "username": nvr["username"],
                    "password": nvr["password"],
                    "channels": nvr["channels"],
                    "substream_format": nvr["substream_format"],
                    "rtsp_urls": nvr["rtsp_urls"],
                    "last_seen_at": nvr["last_seen_at"],
                    "nvr_status": nvr["nvr_status"],
                    "created_at": nvr["created_at"],
                    "updated_at": nvr["updated_at"],
                    "deleted_at": nvr.get("deleted_at")
                })
        
        return response.status_code, edge_device_data, discovered_nvrs
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in get_edge_device: {e}")
        return 500, None, []
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in get_edge_device: {e}")
        return 500, None, []

def post_edge_device(edge_device_id, tailscale_ip, tailscale_machine_name, tailscale_user, device_status, discovery_status):
    edge_device_data = None
    
    payload = {
        "edge_device_id": edge_device_id,
        "tailscale_ip": tailscale_ip,
        "tailscale_machine_name": tailscale_machine_name,
        "tailscale_user": tailscale_user,
        "device_status": device_status,
        "discovery_status": discovery_status
    }
    
    try:
        response = requests.post(f"https://{BASE_BACKEND_URL}/edge-devices/", json=payload)
        
        if response.status_code == 201:
            data = response.json()["data"]
            log_message(LOG_FILE_PATH, f"[Utils]: Response data POST edge-devices: {response.json()}")
            edge_device_data = {
                "edge_device_id": data["edge_device_id"],
                "tailscale_ip": data["tailscale_ip"],
                "tailscale_machine_name": data["tailscale_machine_name"],
                "tailscale_user": data["tailscale_user"],
                "device_status": data["device_status"],
                "discovery_status": data["discovery_status"],
                "heartbeat": data["heartbeat"]
            }
        
        return response.status_code, edge_device_data
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in post_edge_device: {e}")
        return 500, None
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in post_edge_device: {e}")
        return 500, None

def update_device_status(edge_device_id, device_status):
    payload = {
        "device_status": device_status
    }
    
    try:
        response = requests.patch(f"https://{BASE_BACKEND_URL}/edge-devices/{edge_device_id}", json=payload)
        
        if response.status_code == 200:
            log_message(LOG_FILE_PATH, f"[Utils]: Device status updated to {device_status}")
            return response.status_code
        else:
            log_message(LOG_FILE_PATH, f"[Utils]: Failed to update device status: {response.status_code}")
            return response.status_code
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in update_device_status: {e}")
        return 500
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in update_device_status: {e}")
        return 500

def update_discovery_status(edge_device_id, discovery_status):
    payload = {
        "discovery_status": discovery_status
    }
    
    try:
        response = requests.patch(f"https://{BASE_BACKEND_URL}/edge-devices/{edge_device_id}", json=payload)
        
        if response.status_code == 200:
            log_message(LOG_FILE_PATH, f"[Utils]: Discovery status updated to {discovery_status}")
            return response.status_code
        else:
            log_message(LOG_FILE_PATH, f"[Utils]: Failed to update discovery status: {response.status_code}")
            return response.status_code
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in update_discovery_status: {e}")
        return 500
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in update_discovery_status: {e}")
        return 500

def get_nvr_models():
    nvr_models_data = []
    substream_format_list = []
    
    try:
        response = requests.get(f"https://{BASE_BACKEND_URL}/nvr-models/?limit=100")
        
        if response.status_code == 200:
            data = response.json()["data"]
            log_message(LOG_FILE_PATH, f"[Utils]: Fetched {len(data)} NVR models")
            
            substream_formats_set = set()
            
            for model in data:
                nvr_models_data.append({
                    "nvr_model_id": model["nvr_model_id"],
                    "name": model["name"],
                    "description": model.get("description"),
                    "url_format": model["url_format"],
                    "substream_format": model["substream_format"]
                })
                substream_formats_set.add(model["substream_format"])
            
            substream_format_list = list(substream_formats_set)
        
        return response.status_code, nvr_models_data, substream_format_list
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in get_nvr_models: {e}")
        return 500, [], []
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in get_nvr_models: {e}")
        return 500, [], []

def post_discovered_nvrs(discovered_nvrs_list):
    success_count = 0
    failed_count = 0
    
    for nvr in discovered_nvrs_list:
        payload = {
            "edge_device_id": nvr["edge_device_id"],
            "ip_address": nvr["ip_address"],
            "port": nvr["port"],
            "username": nvr["username"],
            "password": nvr["password"],
            "channels": len(nvr["channels"]) if isinstance(nvr["channels"], list) else nvr["channels"],
            "substream_format": nvr["substream_format"],
            "rtsp_urls": nvr["rtsp_urls"],
            "nvr_status": nvr["nvr_status"]
        }
        
        try:
            response = requests.post(f"https://{BASE_BACKEND_URL}/edge-discovered-nvrs/", json=payload)
            
            if response.status_code == 201:
                log_message(LOG_FILE_PATH, f"[Utils]: Successfully posted NVR {nvr['ip_address']}:{nvr['port']} with status {nvr['nvr_status']}")
                success_count += 1
            else:
                try:
                    error_body = response.json()
                except Exception:
                    error_body = response.text
                log_message(
                    LOG_FILE_PATH,
                    f"[Utils]: Failed to post NVR {nvr['ip_address']}:{nvr['port']} - Status: {response.status_code} - Response: {error_body}"
                )
                failed_count += 1
        
        except requests.exceptions.RequestException as e:
            log_message(LOG_FILE_PATH, f"[Utils]: Network error posting NVR {nvr['ip_address']}:{nvr['port']}: {e}")
            failed_count += 1
        except Exception as e:
            log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error posting NVR {nvr['ip_address']}:{nvr['port']}: {e}")
            failed_count += 1
    
    log_message(LOG_FILE_PATH, f"[Utils]: Posted {success_count} NVR(s) successfully, {failed_count} failed")
    return success_count, failed_count

def verify_nvr_feed(nvr):
    log_message(LOG_FILE_PATH, f"[Utils]: Verifying NVR {nvr['ip_address']}:{nvr['port']}...")
    
    rtsp_urls = nvr.get('rtsp_urls', [])
    if not rtsp_urls or len(rtsp_urls) == 0:
        log_message(LOG_FILE_PATH, f"[Utils]: No RTSP URLs found for {nvr['ip_address']}:{nvr['port']}")
        return NVR_STATUS_NO_FEED
    
    test_limit = min(3, len(rtsp_urls))
    successful_tests = 0
    
    for i in range(test_limit):
        rtsp_url = rtsp_urls[i]
        if test_rtsp_stream(rtsp_url):
            successful_tests += 1
            log_message(LOG_FILE_PATH, f"[Utils]: Stream {i+1} verified for {nvr['ip_address']}:{nvr['port']}")
    
    if successful_tests >= 2 or (test_limit < 2 and successful_tests >= 1):
        log_message(LOG_FILE_PATH, f"[Utils]: NVR {nvr['ip_address']}:{nvr['port']} is ONLINE ({successful_tests}/{test_limit} streams verified)")
        return NVR_STATUS_ONLINE
    elif successful_tests == 0:
        log_message(LOG_FILE_PATH, f"[Utils]: NVR {nvr['ip_address']}:{nvr['port']} has NO_FEED (0/{test_limit} streams verified)")
        return NVR_STATUS_NO_FEED
    else:
        log_message(LOG_FILE_PATH, f"[Utils]: NVR {nvr['ip_address']}:{nvr['port']} is OFFLINE ({successful_tests}/{test_limit} streams verified)")
        return NVR_STATUS_OFFLINE

def discover_nvrs(edge_device_id, nvr_usernames, nvr_passwords, substream_format_list):
    log_message(LOG_FILE_PATH, "[Utils]: Starting NVR discovery...")
    
    try:
        nvr_usernames, nvr_passwords, is_anonymous = normalize_credentials(nvr_usernames, nvr_passwords)
        if not nvr_usernames and not is_anonymous:
            log_message(LOG_FILE_PATH, "[Utils]: No valid NVR usernames provided")
            return (DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE, [])
        if is_anonymous:
            log_message(LOG_FILE_PATH, "[Utils]: Anonymous mode - will attempt discovery without credentials")
        elif nvr_passwords == [""]:
            log_message(LOG_FILE_PATH, "[Utils]: Password list missing/empty. Using blank password fallback ['']")

        discovered_nvrs_list = []
        devices_with_open_ports = []
        auth_failed_count = 0
        total_nvrs_found = 0
        
        if ENABLE_FEED_CAPTURE:
            image_dir = Path("./image")
            image_dir.mkdir(exist_ok=True)
            log_message(LOG_FILE_PATH, "[Utils]: Feed capture enabled, image directory created")
        
        ip_range = identify_ip_range()
        if not ip_range:
            log_message(LOG_FILE_PATH, "[Utils]: Failed to identify IP range")
            return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])
        
        scan_results = scan_network_with_ports(ip_range)
        if not scan_results:
            log_message(LOG_FILE_PATH, "[Utils]: No devices found with open NVR ports")
            return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])
        
        devices_with_open_ports = list(scan_results.keys())
        log_message(LOG_FILE_PATH, f"[Utils]: Found {len(devices_with_open_ports)} device(s) with open ports")
        
        for ip, ports in scan_results.items():
            for port in ports:
                total_nvrs_found += 1

                if is_anonymous:
                    # Anonymous mode: try without credentials
                    log_message(LOG_FILE_PATH, f"[Utils]: Trying anonymous access on {ip}:{port}")
                    active_channels, successful_format = attempt_channel_discovery(
                        ip, port, "", "", substream_format_list
                    )
                    if active_channels and successful_format:
                        log_message(LOG_FILE_PATH, f"[Utils]: Anonymous access SUCCESS - Found {len(active_channels)} channels on {ip}:{port}")
                        rtsp_urls = [
                            f'rtsp://{ip}:{port}{successful_format.replace("{i}", str(ch))}'
                            for ch in active_channels
                        ]
                        if ENABLE_FEED_CAPTURE:
                            log_message(LOG_FILE_PATH, f"[Utils]: Capturing feeds for {len(active_channels)} channel(s)...")
                            for channel_num in active_channels:
                                rtsp_url = f'rtsp://{ip}:{port}{successful_format.replace("{i}", str(channel_num))}'
                                if capture_channel_feed(rtsp_url, "", "", ip, port, successful_format, channel_num, image_dir):
                                    log_message(LOG_FILE_PATH, f"[Utils]: Captured feed for channel {channel_num}")
                        discovered_nvrs_list.append({
                            'edge_device_id': edge_device_id,
                            'username': None,
                            'password': None,
                            'ip_address': ip,
                            'port': port,
                            'channels': active_channels,
                            'substream_format': successful_format,
                            'rtsp_urls': rtsp_urls,
                            'nvr_status': NVR_STATUS_ONLINE
                        })
                    else:
                        log_message(LOG_FILE_PATH, f"[Utils]: Anonymous access failed for {ip}:{port} - no accessible feeds")
                        discovered_nvrs_list.append({
                            'edge_device_id': edge_device_id,
                            'username': None,
                            'password': None,
                            'ip_address': ip,
                            'port': port,
                            'channels': 0,
                            'substream_format': None,
                            'rtsp_urls': [],
                            'nvr_status': NVR_STATUS_NO_FEED
                        })
                else:
                    credentials_found = False
                    nvr_status = NVR_STATUS_OFFLINE

                    for username in nvr_usernames:
                        if credentials_found:
                            break

                        for password in nvr_passwords:
                            raw_username = username
                            raw_password = password
                            encoded_username = quote(username, safe='')
                            encoded_password = quote(password, safe='')

                            auth_mode_used = None

                            log_message(
                                LOG_FILE_PATH,
                                f"[Utils]: Trying RAW credentials on {ip}:{port} with {raw_username}:{raw_password}"
                            )
                            active_channels, successful_format = attempt_channel_discovery(
                                ip, port, raw_username, raw_password, substream_format_list
                            )
                            if active_channels and successful_format:
                                auth_mode_used = "RAW"
                            else:
                                if encoded_username != raw_username or encoded_password != raw_password:
                                    log_message(
                                        LOG_FILE_PATH,
                                        f"[Utils]: RAW credentials failed on {ip}:{port}. Trying ENCODED fallback {encoded_username}:{encoded_password}"
                                    )
                                    active_channels, successful_format = attempt_channel_discovery(
                                        ip, port, encoded_username, encoded_password, substream_format_list
                                    )
                                    if active_channels and successful_format:
                                        auth_mode_used = "ENCODED"
                                    else:
                                        log_message(
                                            LOG_FILE_PATH,
                                            f"[Utils]: ENCODED fallback also failed on {ip}:{port} for {username}:{password}"
                                        )
                                else:
                                    log_message(
                                        LOG_FILE_PATH,
                                        f"[Utils]: RAW credentials failed on {ip}:{port}. Skipping ENCODED fallback because credentials are unchanged after encoding"
                                    )

                            if active_channels and successful_format:
                                stream_username = raw_username if auth_mode_used == "RAW" else encoded_username
                                stream_password = raw_password if auth_mode_used == "RAW" else encoded_password

                                log_message(
                                    LOG_FILE_PATH,
                                    f"[Utils]: SUCCESS with {auth_mode_used} credentials - Found {len(active_channels)} channels on {ip}:{port}"
                                )
                                credentials_found = True
                                nvr_status = NVR_STATUS_ONLINE

                                rtsp_urls = []
                                for channel_num in active_channels:
                                    rtsp_url = f'rtsp://{stream_username}:{stream_password}@{ip}:{port}{successful_format.replace("{i}", str(channel_num))}'
                                    rtsp_urls.append(rtsp_url)

                                if ENABLE_FEED_CAPTURE:
                                    log_message(LOG_FILE_PATH, f"[Utils]: Capturing feeds for {len(active_channels)} channel(s)...")
                                    for channel_num in active_channels:
                                        rtsp_url = f'rtsp://{stream_username}:{stream_password}@{ip}:{port}{successful_format.replace("{i}", str(channel_num))}'
                                        if capture_channel_feed(rtsp_url, username, password, ip, port, successful_format, channel_num, image_dir):
                                            log_message(LOG_FILE_PATH, f"[Utils]: Captured feed for channel {channel_num}")

                                discovered_nvrs_list.append({
                                    'edge_device_id': edge_device_id,
                                    'username': username,
                                    'password': password,
                                    'ip_address': ip,
                                    'port': port,
                                    'channels': active_channels,
                                    'substream_format': successful_format,
                                    'rtsp_urls': rtsp_urls,
                                    'nvr_status': nvr_status
                                })

                                break
                            elif active_channels == [] and successful_format is None:
                                continue

                    if not credentials_found:
                        log_message(LOG_FILE_PATH, f"[Utils]: No valid credentials found for {ip}:{port}")
                        auth_failed_count += 1
                        nvr_status = NVR_STATUS_NVR_AUTHENTICATION_FAILURE

                        discovered_nvrs_list.append({
                            'edge_device_id': edge_device_id,
                            'username': None,
                            'password': None,
                            'ip_address': ip,
                            'port': port,
                            'channels': 0,
                            'substream_format': None,
                            'rtsp_urls': [],
                            'nvr_status': nvr_status
                        })
        
        if len(discovered_nvrs_list) == 0:
            log_message(LOG_FILE_PATH, "[Utils]: Discovery complete - No NVRs found")
            return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])
        
        online_nvrs = [nvr for nvr in discovered_nvrs_list if nvr['nvr_status'] == NVR_STATUS_ONLINE]
        
        if len(online_nvrs) == 0:
            if auth_failed_count == len(discovered_nvrs_list):
                log_message(LOG_FILE_PATH, "[Utils]: Discovery complete - Authentication failed for all NVRs")
                return (DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE, discovered_nvrs_list)
            else:
                log_message(LOG_FILE_PATH, "[Utils]: Discovery complete - NVRs found but no feeds accessible")
                return (DISCOVERY_STATUS_NO_FEED, discovered_nvrs_list)
        
        log_message(LOG_FILE_PATH, f"[Utils]: Discovery complete - Found {len(online_nvrs)}/{len(discovered_nvrs_list)} NVR(s) with accessible feeds")
        return (DISCOVERY_STATUS_READY_TO_ONBOARD, discovered_nvrs_list)
        
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: ERROR in discover_nvrs: {e}")
        return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])

def update_nvr_status(discovered_nvr_id, nvr_status):
    payload = {
        "nvr_status": nvr_status
    }
    
    try:
        response = requests.patch(f"https://{BASE_BACKEND_URL}/edge-discovered-nvrs/{discovered_nvr_id}", json=payload)
        
        if response.status_code == 200:
            log_message(LOG_FILE_PATH, f"[Utils]: NVR status updated to {nvr_status} for NVR ID: {discovered_nvr_id}")
            return response.status_code
        else:
            log_message(LOG_FILE_PATH, f"[Utils]: Failed to update NVR status: {response.status_code}")
            return response.status_code
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in update_nvr_status: {e}")
        return 500
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in update_nvr_status: {e}")
        return 500

def send_discovery_heartbeat(edge_device_id, discovered_nvrs):
    nvrs_payload = []
    for nvr in discovered_nvrs:
        nvrs_payload.append({
            "nvr_id": nvr.get("discovered_nvr_id"),
            "ip_address": nvr.get("ip_address")
        })
    
    payload = {
        "edge_device_id": edge_device_id,
        "nvrs": nvrs_payload
    }
    
    try:
        response = requests.post(f"https://{BASE_BACKEND_URL}/edge-devices/discovery-heartbeat", json=payload)
        
        if response.status_code == 200:
            log_message(LOG_FILE_PATH, f"[Utils]: Discovery heartbeat sent successfully")
            return response.status_code
        else:
            log_message(LOG_FILE_PATH, f"[Utils]: Failed to send discovery heartbeat: {response.status_code}")
            return response.status_code
    
    except requests.exceptions.RequestException as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Network error in send_discovery_heartbeat: {e}")
        return 500
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected error in send_discovery_heartbeat: {e}")
        return 500

def heartbeat_monitor(edge_device_id, edge_device_data, nvr_usernames, nvr_passwords, substream_format_list):
    log_message(LOG_FILE_PATH, "[Utils]: Starting heartbeat monitor...")
    
    while True:
        try:
            time.sleep(HEARTBEAT_INTERVAL_SECONDS)
            
            log_message(LOG_FILE_PATH, "[Utils]: Sending heartbeat...")
            
            # Rotate log files if needed
            rotate_log_files(LOG_FILE_PATH)
            
            status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)
            
            if status_code not in [200, 201]:
                log_message(LOG_FILE_PATH, f"[Utils]: Failed to get device data for heartbeat: {status_code}")
                continue
            
            if len(discovered_nvrs) == 0:
                log_message(LOG_FILE_PATH, "[Utils]: No NVRs to monitor")
                send_discovery_heartbeat(edge_device_id, [])
                continue
            
            log_message(LOG_FILE_PATH, f"[Utils]: Monitoring {len(discovered_nvrs)} NVR(s)...")
            
            nvr_failures = []
            online_nvrs = []
            
            for nvr in discovered_nvrs:
                nvr_status = verify_nvr_feed(nvr)
                
                if nvr_status != nvr.get('nvr_status'):
                    log_message(LOG_FILE_PATH, f"[Utils]: NVR {nvr['ip_address']}:{nvr['port']} status changed: {nvr.get('nvr_status')} -> {nvr_status}")
                    
                    if 'discovered_nvr_id' in nvr:
                        update_nvr_status(nvr['discovered_nvr_id'], nvr_status)
                
                if nvr_status != NVR_STATUS_ONLINE:
                    nvr_failures.append(nvr)
                else:
                    online_nvrs.append(nvr)
            
            send_discovery_heartbeat(edge_device_id, online_nvrs)
            
            if len(nvr_failures) > 0:
                log_message(LOG_FILE_PATH, f"[Utils]: {len(nvr_failures)} NVR(s) failed verification - Starting rediscovery...")
                
                update_discovery_status(edge_device_id, DISCOVERY_STATUS_DISCOVERING)
                
                status_code, nvr_models_data, substream_format_list_new = get_nvr_models()
                
                if status_code == 200:
                    discovery_status, discovered_nvrs_list = discover_nvrs(
                        edge_device_id,
                        edge_device_data["nvr_usernames"],
                        edge_device_data["nvr_passwords"],
                        substream_format_list_new
                    )
                    
                    log_message(LOG_FILE_PATH, f"[Utils]: Rediscovery completed with status: {discovery_status}")
                    
                    update_discovery_status(edge_device_id, discovery_status)
                    
                    if len(discovered_nvrs_list) > 0:
                        post_discovered_nvrs(discovered_nvrs_list)
            else:
                log_message(LOG_FILE_PATH, "[Utils]: All NVRs online - Heartbeat successful")
                
        except Exception as e:
            log_message(LOG_FILE_PATH, f"[Utils]: ERROR in heartbeat_monitor: {e}")
            time.sleep(HEARTBEAT_INTERVAL_SECONDS)

def identify_ip_range():
    log_message(LOG_FILE_PATH, "[Utils]: Identifying local IP range...")
    result = subprocess.run(['ip', 'addr'], capture_output=True, text=True)
    for line in result.stdout.split('\n'):
        if 'inet ' in line and not '127.0.0.1' in line:
            ip = line.split()[1]
            ip_range = ip.split('/')[0] + '/24'
            log_message(LOG_FILE_PATH, f"[Utils]: Identified IP range: {ip_range}")
            return ip_range
    return None

def scan_specific_ports(ip, ports):
    open_ports = []
    for port in ports:
        port_open = False
        for attempt in range(PORT_SCAN_RETRIES):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(PORT_SCAN_TIMEOUT_SEC)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
                    port_open = True
                    sock.close()
                    break
                sock.close()
            except socket.error as e:
                # Retry transient network/socket failures before marking closed.
                if attempt == PORT_SCAN_RETRIES - 1:
                    log_message(LOG_FILE_PATH, f"[Utils]: Port scan error on {ip}:{port} after {PORT_SCAN_RETRIES} attempts: {e}")
        if not port_open:
            continue
    if open_ports:
        log_message(LOG_FILE_PATH, f"[Utils]: Found open ports on {ip}: {open_ports}")
    return open_ports

def scan_network_with_ports(ip_range):
    log_message(LOG_FILE_PATH, f"[Utils]: Scanning network {ip_range} for NVR devices...")
    log_message(LOG_FILE_PATH, f"[Utils]: Scanning ports: {NVR_PORTS}")
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst='ff:ff:ff:ff:ff:ff')
    arp_request_broadcast = broadcast/arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]

    log_message(LOG_FILE_PATH, f"[Utils]: Found {len(answered_list)} active devices on network")
    scan_results = {}
    for element in answered_list:
        ip = element[1].psrc
        log_message(LOG_FILE_PATH, f"[Utils]: Scanning ports on {ip}...")
        open_ports = scan_specific_ports(ip, NVR_PORTS)
        if open_ports:
            scan_results[ip] = open_ports

    if not scan_results and answered_list and ENABLE_NMAP_FALLBACK:
        log_message(LOG_FILE_PATH, "[Utils]: No open ports found via TCP connect scan. Running nmap fallback on active hosts...")
        port_spec = ",".join(str(port) for port in NVR_PORTS)
        for element in answered_list:
            ip = element[1].psrc
            nmap_ports = scan_ports_with_nmap(ip, port_spec)
            if nmap_ports:
                scan_results[ip] = nmap_ports
    
    if scan_results:
        log_message(LOG_FILE_PATH, f"[Utils]: Found {len(scan_results)} NVR device(s) with open ports")
    else:
        log_message(LOG_FILE_PATH, "[Utils]: No NVR devices found with open ports")
    return scan_results

def scan_ports_with_nmap(ip, port_spec):
    try:
        cmd = ['nmap', '-n', '-Pn', '--open', '-p', port_spec, ip, '-oG', '-']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=NMAP_SCAN_TIMEOUT_SEC)
        if result.returncode not in (0, 1):
            log_message(LOG_FILE_PATH, f"[Utils]: nmap scan failed for {ip} with exit code {result.returncode}")
            return []

        open_ports = []
        for line in result.stdout.splitlines():
            if not line.startswith("Host:") or "Ports:" not in line:
                continue
            ports_part = line.split("Ports:", 1)[1]
            matches = re.findall(r'(\d+)/open/tcp', ports_part)
            open_ports.extend(int(port) for port in matches)

        if open_ports:
            unique_ports = sorted(set(open_ports))
            log_message(LOG_FILE_PATH, f"[Utils]: nmap fallback found open ports on {ip}: {unique_ports}")
            return unique_ports
        return []
    except FileNotFoundError:
        log_message(LOG_FILE_PATH, "[Utils]: nmap not installed; skipping nmap fallback")
        return []
    except subprocess.TimeoutExpired:
        log_message(LOG_FILE_PATH, f"[Utils]: nmap scan timed out for {ip}")
        return []
    except Exception as e:
        log_message(LOG_FILE_PATH, f"[Utils]: Unexpected nmap fallback error on {ip}: {e}")
        return []


ZERO_PADDED_FORMATS = {'/Preview_{i}_main', '/Preview_{i}_sub', '/live{i}_low', '/live{i}_rec'}

def attempt_channel_discovery(ip, port, encoded_username, encoded_password, substream_format_list):
    log_message(LOG_FILE_PATH, f"[Utils]: Discovering channels on {ip}:{port}...")

    for substream in substream_format_list:
        log_message(LOG_FILE_PATH, f"[Utils]: Testing substream format: {substream}")
        active_channels = []

        # /Preview_{i}_main and /Preview_{i}_sub use zero-padded two-digit channel
        # indices starting from 00 (e.g. 00, 01, ..., 09, 10, ...)
        if substream in ZERO_PADDED_FORMATS:
            channel_ids = [f"{i:02d}" for i in range(0, MAX_CHANNELS)]
        else:
            channel_ids = [str(i) for i in range(1, MAX_CHANNELS + 1)]

        for ch in channel_ids:
            if encoded_username or encoded_password:
                rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{substream.replace("{i}", ch)}'
            else:
                rtsp_url = f'rtsp://{ip}:{port}{substream.replace("{i}", ch)}'
            if test_rtsp_stream(rtsp_url):
                log_message(LOG_FILE_PATH, f"[Utils]: Channel {ch} is active")
                active_channels.append(ch)

        if active_channels:
            log_message(LOG_FILE_PATH, f"[Utils]: Found {len(active_channels)} active channel(s) with format: {substream}")
            return active_channels, substream

    log_message(LOG_FILE_PATH, f"[Utils]: No active channels found on {ip}:{port}")
    return [], None

def test_rtsp_stream(rtsp_url):
    # Suppress OpenCV warnings
    import os
    import warnings
    os.environ['OPENCV_LOG_LEVEL'] = 'SILENT'
    
    # Suppress Python warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            cap = cv2.VideoCapture(rtsp_url)
            # Set timeouts for faster testing
            cap.set(cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, 3000)
            cap.set(cv2.CAP_PROP_READ_TIMEOUT_MSEC, 3000)
            
            if cap.isOpened():
                # Try to read a frame to verify the stream is actually working
                ret, frame = cap.read()
                cap.release()
                return ret and frame is not None
            cap.release()
        except Exception:
            pass
    return False

def capture_channel_feed(rtsp_url, username, password, ip, port, substream_format, channel_num, image_dir):

    import os
    import warnings
    os.environ['OPENCV_LOG_LEVEL'] = 'SILENT'
    
    # Create subdirectory: image/{ip}-{port}/
    subdir = image_dir / f"{ip}-{port}"
    subdir.mkdir(parents=True, exist_ok=True)
    
    # Build filename: username_password_ip_port_substream_format_with_channel.jpg
    # Convert substream format with channel to filename-safe format
    path_part = substream_format.replace("{i}", str(channel_num)).lstrip('/').replace('/', '_')
    filename = f"{username}_{password}_{ip}_{port}_{path_part}.jpg"
    output_path = subdir / filename
    
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            cap = cv2.VideoCapture(rtsp_url)
            cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
            
            if not cap.isOpened():
                return False
            
            # Discard first 60 frames to let stream stabilize
            for i in range(DISCARD_FRAMES):
                ret, _ = cap.read()
                if not ret:
                    cap.release()
                    return False
            
            # Read and save the 31st frame
            ret, frame = cap.read()
            if ret and frame is not None:
                cv2.imwrite(str(output_path), frame)
                cap.release()
                return True
            
            cap.release()
        except Exception:
            pass
    return False
