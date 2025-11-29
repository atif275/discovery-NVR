import scapy.all as scapy
import socket


def scan_specific_ports(ip, ports):
    open_ports = []
    for port in ports:  # Scan specified NVR ports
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


def scan_network_with_ports(ip_range):
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst='ff:ff:ff:ff:ff:ff')
    arp_request_broadcast = broadcast/arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
    
    scan_results = {}
    for element in answered_list:
        ip = element[1].psrc
        # Update the list of ports to relevant NVR ports
        open_ports = scan_specific_ports(ip, [554, 8554, 5540])
        scan_results[ip] = open_ports
    return scan_results


def save_results_with_ports(scan_results):
    with open("results.txt", "w") as file:
        for ip, ports in scan_results.items():
            ports_str = ', '.join(map(str, ports))
            file.write(f"{ip} {ports_str}\n")


def main():
    # Change to your actual local network range
    ip_range = "192.168.0.0/24"
    scan_results = scan_network_with_ports(ip_range)
    save_results_with_ports(scan_results)
    print(f"Scan complete. {len(scan_results)} IPs found with active ports.")


if __name__ == "__main__":
    main()
