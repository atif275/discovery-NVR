import cv2
import os

# Credentials and result file
USERNAME = 'admin'
PASSWORD = 'dpro12345' 
RESULTS_FILE = 'results.txt'

# Substream formats to attempt
SUBSTREAM_FORMATS = [
    '/Streaming/Channels/{}01',
    '/channel={}',
    '/mainStream{}'
]

# Ports relevant for NVR
NVR_PORTS = [554, 8554, 5540]


def attempt_channel_discovery(ip, port):
    active_channels = []
    for substream in SUBSTREAM_FORMATS:
        for i in range(1, 33):  # Assuming 32 channels
            rtsp_url = f'rtsp://{USERNAME}:{PASSWORD}@{ip}:{port}{substream.format(i)}'
            if test_rtsp_stream(rtsp_url):
                active_channels.append((i, substream.format(i)))
    return active_channels


def test_rtsp_stream(rtsp_url):
    cap = cv2.VideoCapture(rtsp_url)
    if cap.isOpened():
        cap.release()
        return True
    return False


def read_results_file():
    ips_with_ports = []
    with open(RESULTS_FILE, 'r') as file:
        lines = file.readlines()
    for line in lines:
        parts = line.split()
        if len(parts) == 2 and any(str(port) in parts[1] for port in NVR_PORTS):
            ips_with_ports.append(parts)
    return ips_with_ports


def main():
    ips_with_ports = read_results_file()
    for ip_port in ips_with_ports:
        ip, port = ip_port
        port = int(port)
        print(f'Attempting discovery on {ip}:{port}')
        active_channels = attempt_channel_discovery(ip, port)
        if active_channels:
            print(f'Successful channels for {ip}:{port} -> {active_channels}')
        else:
            print(f'No channels found for {ip}:{port}')


if __name__ == "__main__":
    main()
