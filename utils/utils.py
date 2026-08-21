import subprocess
import socket
import time
import re
import scapy.all as scapy
import cv2
from pathlib import Path
from urllib.parse import quote
import utils.common as common
from utils.common import (
    LOG_FILE_PATH,
    NVR_PORTS,
    FORMATS,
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
    NVR_STATUS_ONLINE,
    NVR_STATUS_OFFLINE,
    NVR_STATUS_NO_FEED,
    HEARTBEAT_INTERVAL_SECONDS
)
from utils.logger import log_message, rotate_log_files

def discover_nvrs(nvr_username, nvr_password):
    common.discovery_service_status = common.DISCOVERY_STATUS_DISCOVERING
    log_message(LOG_FILE_PATH, "[Utils]: Starting NVR discovery...")

    try:
        discovered_nvrs_list = []

        if ENABLE_FEED_CAPTURE:
            image_dir = Path("./image")
            image_dir.mkdir(exist_ok=True)
            log_message(LOG_FILE_PATH, "[Utils]: Feed capture enabled, image directory created")

        ip_range = identify_ip_range()
        if not ip_range:
            common.discovery_service_status = common.DISCOVERY_STATUS_NVR_NOT_FOUND
            log_message(LOG_FILE_PATH, "[Utils]: Failed to identify IP range")
            return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])

        scan_results = scan_network_with_ports(ip_range)
        if not scan_results:
            common.discovery_service_status = common.DISCOVERY_STATUS_NVR_NOT_FOUND
            log_message(LOG_FILE_PATH, "[Utils]: No devices found with open NVR ports")
            return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])

        log_message(LOG_FILE_PATH, f"[Utils]: Found {len(scan_results)} device(s) with open ports")

        for ip, ports in scan_results.items():
            for port in ports:
                active_channels = []
                successful_format = None
                auth_mode_used = None
                stream_username = nvr_username
                stream_password = nvr_password

                raw_username = nvr_username
                raw_password = nvr_password
                encoded_username = quote(nvr_username, safe="")
                encoded_password = quote(nvr_password, safe="")

                log_message(LOG_FILE_PATH, f"[Utils]: Trying RAW credentials on {ip}:{port} with {raw_username}:{raw_password}")

                for format_data in FORMATS:
                    format_name = format_data[0]
                    low_res_format = format_data[2]
                    zero_padded = format_data[3]
                    log_message(LOG_FILE_PATH, f"[Utils]: Testing {format_name} low-resolution format on {ip}:{port}")
                    current_format_channels = []

                    if zero_padded:
                        first_channel = 0
                        last_channel = MAX_CHANNELS - 1
                    else:
                        first_channel = 1
                        last_channel = MAX_CHANNELS

                    for channel_number in range(first_channel, last_channel + 1):
                        if zero_padded and channel_number <= 9:
                            channel_id = f"0{channel_number}"
                        else:
                            channel_id = str(channel_number)

                        rtsp_url = f'rtsp://{raw_username}:{raw_password}@{ip}:{port}{low_res_format.replace("{i}", channel_id)}'
                        if test_rtsp_stream(rtsp_url):
                            current_format_channels.append(channel_id)

                    if len(current_format_channels) > 0:
                        active_channels = current_format_channels
                        successful_format = low_res_format
                        auth_mode_used = "RAW"
                        break

                if len(active_channels) == 0:
                    log_message(LOG_FILE_PATH, f"[Utils]: RAW credentials failed on {ip}:{port}")

                if len(active_channels) == 0 and (encoded_username != raw_username or encoded_password != raw_password):
                    log_message(LOG_FILE_PATH, f"[Utils]: Trying ENCODED credentials on {ip}:{port} with {encoded_username}:{encoded_password}")

                    for format_data in FORMATS:
                        format_name = format_data[0]
                        low_res_format = format_data[2]
                        zero_padded = format_data[3]
                        log_message(LOG_FILE_PATH, f"[Utils]: Testing {format_name} low-resolution format on {ip}:{port}")
                        current_format_channels = []

                        if zero_padded:
                            first_channel = 0
                            last_channel = MAX_CHANNELS - 1
                        else:
                            first_channel = 1
                            last_channel = MAX_CHANNELS

                        for channel_number in range(first_channel, last_channel + 1):
                            if zero_padded and channel_number <= 9:
                                channel_id = f"0{channel_number}"
                            else:
                                channel_id = str(channel_number)

                            rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{low_res_format.replace("{i}", channel_id)}'
                            if test_rtsp_stream(rtsp_url):
                                current_format_channels.append(channel_id)

                        if len(current_format_channels) > 0:
                            active_channels = current_format_channels
                            successful_format = low_res_format
                            auth_mode_used = "ENCODED"
                            stream_username = encoded_username
                            stream_password = encoded_password
                            break

                    if len(active_channels) == 0:
                        log_message(LOG_FILE_PATH, f"[Utils]: ENCODED credentials failed on {ip}:{port}")

                if len(active_channels) == 0:
                    continue

                log_message(LOG_FILE_PATH, f"[Utils]: SUCCESS with {auth_mode_used} credentials - Found {len(active_channels)} channels on {ip}:{port}")
                rtsp_urls = []

                for channel_id in active_channels:
                    rtsp_url = f'rtsp://{stream_username}:{stream_password}@{ip}:{port}{successful_format.replace("{i}", channel_id)}'
                    rtsp_urls.append(rtsp_url)

                if ENABLE_FEED_CAPTURE:
                    log_message(LOG_FILE_PATH, f"[Utils]: Capturing feeds for {len(active_channels)} channel(s)...")
                    for index in range(len(active_channels)):
                        channel_id = active_channels[index]
                        rtsp_url = rtsp_urls[index]
                        if capture_channel_feed(rtsp_url, nvr_username, nvr_password, ip, port, successful_format, channel_id, image_dir):
                            log_message(LOG_FILE_PATH, f"[Utils]: Captured feed for channel {channel_id}")

                discovered_nvrs_list.append({
                    "username": nvr_username,
                    "password": nvr_password,
                    "ip_address": ip,
                    "port": port,
                    "channels": active_channels,
                    "substream_format": successful_format,
                    "rtsp_urls": rtsp_urls,
                    "nvr_status": NVR_STATUS_ONLINE
                })

        if len(discovered_nvrs_list) == 0:
            common.discovery_service_status = common.DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE
            log_message(LOG_FILE_PATH, "[Utils]: Discovery complete - NVR candidates found but no active streams")
            return (DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE, [])

        common.discovery_service_status = common.DISCOVERY_STATUS_READY_TO_ONBOARD
        log_message(LOG_FILE_PATH, f"[Utils]: Discovery complete - Found {len(discovered_nvrs_list)} NVR(s) with accessible feeds")
        return (DISCOVERY_STATUS_READY_TO_ONBOARD, discovered_nvrs_list)

    except Exception as e:
        common.discovery_service_status = common.DISCOVERY_STATUS_NVR_NOT_FOUND
        log_message(LOG_FILE_PATH, f"[Utils]: ERROR in discover_nvrs: {e}")
        return (DISCOVERY_STATUS_NVR_NOT_FOUND, [])

def heartbeat_monitor(discovered_nvrs):
    log_message(LOG_FILE_PATH, "[Utils]: Starting heartbeat monitor...")

    while True:
        try:
            time.sleep(HEARTBEAT_INTERVAL_SECONDS)
            rotate_log_files(LOG_FILE_PATH)
            log_message(LOG_FILE_PATH, f"[Utils]: Monitoring {len(discovered_nvrs)} NVR(s)...")

            rediscovery_required = False
            rediscovery_username = ""
            rediscovery_password = ""

            for nvr in discovered_nvrs:
                rtsp_urls = nvr.get("rtsp_urls", [])
                test_limit = min(3, len(rtsp_urls))
                successful_tests = 0

                for index in range(test_limit):
                    if test_rtsp_stream(rtsp_urls[index]):
                        successful_tests += 1

                if successful_tests >= 2 or (test_limit == 1 and successful_tests == 1):
                    new_status = NVR_STATUS_ONLINE
                else:
                    ping_result = subprocess.run(["ping", "-c", "1", "-W", "1", nvr["ip_address"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                    if ping_result.returncode == 0:
                        new_status = NVR_STATUS_NO_FEED
                    else:
                        new_status = NVR_STATUS_OFFLINE

                old_status = nvr.get("nvr_status")
                nvr["nvr_status"] = new_status

                log_message(LOG_FILE_PATH, f"[Utils]: NVR {nvr['ip_address']}:{nvr['port']} is {new_status} ({successful_tests}/{test_limit} streams verified)")

                if old_status != new_status:
                    log_message(LOG_FILE_PATH, f"[Utils]: NVR {nvr['ip_address']}:{nvr['port']} status changed: {old_status} -> {new_status}")

                if new_status == NVR_STATUS_NO_FEED or new_status == NVR_STATUS_OFFLINE:
                    if not rediscovery_required:
                        rediscovery_username = nvr.get("username", "")
                        rediscovery_password = nvr.get("password", "")
                    rediscovery_required = True

            if rediscovery_required:
                log_message(LOG_FILE_PATH, "[Utils]: NVR failure detected. Starting rediscovery...")
                rediscovery_status, rediscovered_nvrs = discover_nvrs(rediscovery_username, rediscovery_password)

                if rediscovery_status == DISCOVERY_STATUS_READY_TO_ONBOARD and len(rediscovered_nvrs) > 0:
                    old_ips = set()
                    new_ips = set()

                    for nvr in discovered_nvrs:
                        old_ips.add(nvr["ip_address"])

                    for nvr in rediscovered_nvrs:
                        new_ips.add(nvr["ip_address"])

                    removed_ips = sorted(old_ips - new_ips)
                    added_ips = sorted(new_ips - old_ips)

                    if len(removed_ips) == 1 and len(added_ips) == 1:
                        log_message(LOG_FILE_PATH, f"[Utils]: NVR IP changed: {removed_ips[0]} -> {added_ips[0]}")
                    else:
                        if len(removed_ips) > 0:
                            log_message(LOG_FILE_PATH, f"[Utils]: NVR IPs no longer present: {removed_ips}")
                        if len(added_ips) > 0:
                            log_message(LOG_FILE_PATH, f"[Utils]: New NVR IPs discovered: {added_ips}")

                    discovered_nvrs[:] = rediscovered_nvrs
                    if len(removed_ips) > 0 or len(added_ips) > 0:
                        common.discovery_service_status = common.DISCOVERY_STATUS_IP_CHANGED
                    else:
                        common.discovery_service_status = common.DISCOVERY_STATUS_READY_TO_ONBOARD
                    log_message(LOG_FILE_PATH, f"[Utils]: Rediscovery succeeded. Replaced in-memory list with {len(discovered_nvrs)} NVR(s)")
                else:
                    log_message(LOG_FILE_PATH, f"[Utils]: Rediscovery failed with status {rediscovery_status}. Keeping the existing NVR list")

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


def test_rtsp_stream(rtsp_url):
    # Suppress OpenCV warnings
    import os
    import warnings
    os.environ['OPENCV_LOG_LEVEL'] = 'SILENT'
    
    # Suppress Python warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            timeout_params = [
                cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, 3000,
                cv2.CAP_PROP_READ_TIMEOUT_MSEC, 3000
            ]
            cap = cv2.VideoCapture(rtsp_url, cv2.CAP_FFMPEG, timeout_params)
            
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
