import subprocess
import os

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

