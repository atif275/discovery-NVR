import scapy.all as scapy
import cv2
import csv
import socket
import subprocess
import argparse
from urllib.parse import quote
from pathlib import Path

# Global configuration (can be overridden by command-line arguments)
USERNAME = 'admin'
PASSWORD = 'dpro12345'
SUBSTREAM_FORMATS = [
    '/Streaming/Channels/{}01',
    '/unicast/c{}/s0/live',
    '/channel={}',
    '/mainStream{}'
]
NVR_PORTS = [554, 8554, 5540]
MAX_CHANNELS = 62
DISCARD_FRAMES = 60

def identify_ip_range():
    print("Identifying local IP range...")
    result = subprocess.run(['ip', 'addr'], capture_output=True, text=True)
    for line in result.stdout.split('\n'):
        if 'inet ' in line and not '127.0.0.1' in line:
            ip = line.split()[1]
            ip_range = ip.split('/')[0] + '/24'
            print(f"✓ Identified IP range: {ip_range}")
            return ip_range
    return None


def scan_specific_ports(ip, ports):
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(port)
            sock.close()
        except socket.error:
            pass
    if open_ports:
        print(f"  ✓ Found open ports on {ip}: {open_ports}")
    return open_ports


def scan_network_with_ports(ip_range):
    print(f"\nScanning network {ip_range} for NVR devices...")
    print(f"Scanning ports: {NVR_PORTS}")
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst='ff:ff:ff:ff:ff:ff')
    arp_request_broadcast = broadcast/arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]

    print(f"Found {len(answered_list)} active devices on network")
    scan_results = {}
    for element in answered_list:
        ip = element[1].psrc
        print(f"Scanning ports on {ip}...")
        open_ports = scan_specific_ports(ip, NVR_PORTS)
        if open_ports:
            scan_results[ip] = open_ports
    
    if scan_results:
        print(f"\n✓ Found {len(scan_results)} NVR device(s) with open ports:")
        for ip, ports in scan_results.items():
            print(f"  - {ip}:{ports}")
    else:
        print("\n✗ No NVR devices found with open ports")
    return scan_results


def attempt_channel_discovery(ip, port, encoded_username, encoded_password):
    print(f"\nDiscovering channels on {ip}:{port}...")
    
    for substream in SUBSTREAM_FORMATS:
        print(f"  Testing substream format: {substream}")
        active_channels = []
        
        for i in range(1, MAX_CHANNELS + 1):
            rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{substream.format(i)}'
            if test_rtsp_stream(rtsp_url):
                print(f"    ✓ Channel {i} is active")
                active_channels.append(i)
        
        # If we found active channels with this format, stop testing other formats
        if active_channels:
            print(f"  ✓ Found {len(active_channels)} active channel(s): {active_channels}")
            print(f"  ✓ Using substream format: {substream}")
            return active_channels, substream
    
    # No active channels found with any format
    print(f"  ✗ No active channels found")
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
    path_part = substream_format.format(channel_num).lstrip('/').replace('/', '_')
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


def main():
    global USERNAME, PASSWORD
    
    # Parse command-line arguments
    parser = argparse.ArgumentParser(description='NVR Discovery Tool - Scans network for NVR devices and discovers RTSP channels')
    parser.add_argument('-u', '--username', type=str, help='Username for RTSP authentication (default: admin)')
    parser.add_argument('-p', '--password', type=str, help='Password for RTSP authentication')
    parser.add_argument('--no-url-encode', action='store_true', help='Disable URL encoding of credentials (use if NVR does not support encoded credentials)')
    parser.add_argument('--feed', action='store_true', help='Capture and save feed images from active channels')
    parser.add_argument('--feedonly', action='store_true', help='Feed-only mode: skip discovery and capture feeds for specified IP/port/substream')
    parser.add_argument('-ip', '--ip', type=str, help='IP address (required for --feedonly)')
    parser.add_argument('-port', '--port', type=str, help='Port number (required for --feedonly)')
    parser.add_argument('-s', '--substream', type=str, help='Substream format (required for --feedonly)')
    args = parser.parse_args()
    
    # Initialize image directory if --feed or --feedonly is enabled
    if args.feed or args.feedonly:
        IMAGE_DIR = Path("image")
        IMAGE_DIR.mkdir(exist_ok=True)
    
    # Handle --feedonly mode
    if args.feedonly:
        # Validate required arguments
        if not args.username:
            print("✗ Error: --feedonly requires -u/--username argument")
            return
        if not args.password:
            print("✗ Error: --feedonly requires -p/--password argument")
            return
        if not args.ip:
            print("✗ Error: --feedonly requires -ip/--ip argument")
            return
        if not args.port:
            print("✗ Error: --feedonly requires -port/--port argument")
            return
        if not args.substream:
            print("✗ Error: --feedonly requires -s/--substream argument")
            return
        
        USERNAME = args.username
        PASSWORD = args.password
        ip = args.ip
        port = int(args.port)
        substream_format = args.substream
        
        # URL encode credentials unless disabled
        if args.no_url_encode:
            encoded_username = USERNAME
            encoded_password = PASSWORD
        else:
            encoded_username = quote(USERNAME, safe='')
            encoded_password = quote(PASSWORD, safe='')
        
        print("=" * 70)
        print("Feed-Only Mode")
        print("=" * 70)
        print(f"IP: {ip}")
        print(f"Port: {port}")
        print(f"Username: {USERNAME}")
        print(f"Password: {PASSWORD}")
        print(f"Substream Format: {substream_format}")
        print("=" * 70)
        print(f"\nCapturing feeds for channels 1-{MAX_CHANNELS}...")
        
        captured_count = 0
        for channel_num in range(1, MAX_CHANNELS + 1):
            rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{substream_format.format(channel_num)}'
            print(f"  Channel {channel_num}...", end=' ')
            if capture_channel_feed(rtsp_url, USERNAME, PASSWORD, ip, port, substream_format, channel_num, IMAGE_DIR):
                print("✓")
                captured_count += 1
            else:
                print("✗")
        
        print("\n" + "=" * 70)
        print(f"Feed capture complete. Captured {captured_count}/{MAX_CHANNELS} channel(s)")
        print("=" * 70)
        return
    
    # Override defaults if provided via command-line
    if args.username:
        USERNAME = args.username
    if args.password:
        PASSWORD = args.password
    
    # URL encode credentials unless disabled
    if args.no_url_encode:
        encoded_username = USERNAME
        encoded_password = PASSWORD
        print("=" * 70)
        print("NVR Discovery Tool")
        print("=" * 70)
        print(f"Username: {USERNAME} (not URL-encoded)")
        print(f"Password: {PASSWORD} (not URL-encoded)")
        print("=" * 70)
    else:
        encoded_username = quote(USERNAME, safe='')
        encoded_password = quote(PASSWORD, safe='')
        print("=" * 70)
        print("NVR Discovery Tool")
        print("=" * 70)
        print(f"Username: {USERNAME} -> {encoded_username}")
        print(f"Password: {PASSWORD} -> {encoded_password}")
        print("=" * 70)
    
    ip_range = identify_ip_range()
    if not ip_range:
        print("✗ Failed to identify IP range.")
        return

    scan_results = scan_network_with_ports(ip_range)
    final_results = []

    if scan_results:
        print("\n" + "=" * 70)
        print("Starting channel discovery...")
        print("=" * 70)
        
        for ip, ports in scan_results.items():
            for port in ports:
                active_channels, successful_format = attempt_channel_discovery(ip, port, encoded_username, encoded_password)
                if active_channels and successful_format:
                    # Build list of RTSP URLs for all active channels
                    rtsp_urls = []
                    for channel_num in active_channels:
                        rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{successful_format.format(channel_num)}'
                        rtsp_urls.append(rtsp_url)
                    
                    final_results.append({
                        'username': USERNAME,
                        'password': PASSWORD,
                        'ip_address': ip,
                        'port': port,
                        'max_channels': len(active_channels),
                        'substream_format': successful_format,
                        'channels': active_channels,
                        'rtsp_urls': rtsp_urls
                    })
                    
                    # Capture feeds if --feed flag is enabled
                    if args.feed:
                        print(f"\n  Capturing feeds for {len(active_channels)} channel(s)...")
                        for channel_num in active_channels:
                            rtsp_url = f'rtsp://{encoded_username}:{encoded_password}@{ip}:{port}{successful_format.format(channel_num)}'
                            print(f"    Channel {channel_num}...", end=' ')
                            if capture_channel_feed(rtsp_url, USERNAME, PASSWORD, ip, port, successful_format, channel_num, IMAGE_DIR):
                                print("✓")
                            else:
                                print("✗")

    print("\n" + "=" * 70)
    print("Saving results...")
    print("=" * 70)
    
    with open('nvr_discovery_results.csv', mode='w') as file:
        writer = csv.DictWriter(file, fieldnames=[
            'username', 'password', 'ip_address', 'port', 'max_channels', 
            'substream_format', 'channels', 'rtsp_urls'
        ])
        writer.writeheader()
        for result in final_results:
            writer.writerow(result)

    print(f"✓ Discovery complete. Found {len(final_results)} result(s).")
    print(f"✓ Results saved to nvr_discovery_results.csv")
    print("=" * 70)


if __name__ == "__main__":
    main()
