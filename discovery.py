import scapy.all as scapy
import cv2
import csv
import socket
import subprocess

# Global configuration
USERNAME = 'admin'
PASSWORD = 'dpro12345'
SUBSTREAM_FORMATS = [
    '/Streaming/Channels/{}01',
    '/channel={}',
    '/mainStream{}'
]
NVR_PORTS = [554, 8554, 5540]


def identify_ip_range():
    result = subprocess.run(['ip', 'addr'], capture_output=True, text=True)
    for line in result.stdout.split('\n'):
        if 'inet ' in line and not '127.0.0.1' in line:
            ip = line.split()[1]
            return ip.split('/')[0] + '/24'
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
    return open_ports


def scan_network_with_ports(ip_range):
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst='ff:ff:ff:ff:ff:ff')
    arp_request_broadcast = broadcast/arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]

    scan_results = {}
    for element in answered_list:
        ip = element[1].psrc
        open_ports = scan_specific_ports(ip, NVR_PORTS)
        if open_ports:
            scan_results[ip] = open_ports
    return scan_results


def attempt_channel_discovery(ip, port):
    active_channels = []
    for substream in SUBSTREAM_FORMATS:
        for i in range(1, 33):
            rtsp_url = f'rtsp://{USERNAME}:{PASSWORD}@{ip}:{port}{substream.format(i)}'
            if test_rtsp_stream(rtsp_url):
                active_channels.append(i)
    return active_channels


def test_rtsp_stream(rtsp_url):
    cap = cv2.VideoCapture(rtsp_url)
    if cap.isOpened():
        cap.release()
        return True
    return False


def main():
    ip_range = identify_ip_range()
    if not ip_range:
        print("Failed to identify IP range.")
        return

    scan_results = scan_network_with_ports(ip_range)
    final_results = []

    for ip, ports in scan_results.items():
        for port in ports:
            active_channels = attempt_channel_discovery(ip, port)
            if active_channels:
                for substream in SUBSTREAM_FORMATS:
                    max_channels = len(active_channels)
                    final_results.append({
                        'username': USERNAME,
                        'password': PASSWORD,
                        'ip_address': ip,
                        'port': port,
                        'max_channels': max_channels,
                        'substream_format': substream,
                        'channels': active_channels
                    })

    with open('nvr_discovery_results.csv', mode='w') as file:
        writer = csv.DictWriter(file, fieldnames=[
            'username', 'password', 'ip_address', 'port', 'max_channels', 
            'substream_format', 'channels'
        ])
        writer.writeheader()
        for result in final_results:
            writer.writerow(result)

    print("Discovery complete. Results saved to nvr_discovery_results.csv")


if __name__ == "__main__":
    main()
