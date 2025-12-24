import subprocess
import os
from utils.utils import get_edge_device, post_edge_device

is_edge = subprocess.run("uname -m | grep -q aarch64", shell=True).returncode == 0

if is_edge:
    edge_device_id = subprocess.check_output(
        "ip route show default | awk '{print $5}' | head -1 | xargs -I {} cat /sys/class/net/{}/address",
        shell=True,
        text=True
    ).strip()

    tailscale_ip = subprocess.check_output(['tailscale', 'ip', '-4'], text=True).strip()

    tailscale_machine_name = subprocess.check_output(
        "tailscale status --peers=false | head -1 | awk '{print $2}'",
        shell=True,
        text=True
    ).strip()
else:
    edge_device_id = "theft-dev-123"
    tailscale_ip = "136.117.40.245"
    tailscale_machine_name = "theft-dev"

tailscale_user = os.environ.get('HOST_USER')
if not tailscale_user:
    try:
        tailscale_user = subprocess.check_output(['logname'], text=True).strip()
    except:
        tailscale_user = subprocess.check_output(['whoami'], text=True).strip()

print(f'"edge_device_id": {edge_device_id}')
print(f'"tailscale_ip": {tailscale_ip}')
print(f'"tailscale_machine_name": {tailscale_machine_name}')
print(f'"tailscale_user": {tailscale_user}')

edge_device_data = None
discovered_nvrs = []

# Scenario 1 & 2 - Step 4: Check DB for existing device
status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)

if status_code in [200, 201]:
    # Scenario 2 - Step 5: Existing device found
    print(f"Device found: {edge_device_data}")
    print(f"Discovered NVRs: {discovered_nvrs}")
    #check the device status if it is other than "ONLINE" then update the device status to "ONLINE"
    
elif status_code == 404:
    # Scenario 1 - Step 5: Fresh device
    print("Device not found - Fresh device")
    
    # Scenario 1 - Step 6: POST device data to backend
    status_code, edge_device_data = post_edge_device(
        edge_device_id, 
        tailscale_ip, 
        tailscale_machine_name, 
        tailscale_user, 
        "ONLINE", 
        "STARTUP"
    )
    
    if status_code == 201:
        print(f"Device registered successfully: {edge_device_data}")
    else:
        print(f"Registration failed: {status_code}")
else:
    print(f"Error: {status_code}")
