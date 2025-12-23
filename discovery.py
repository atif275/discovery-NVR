import subprocess
import os

BASE_BACKEND_URL = "backend.jinnlabs.ai/api/"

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

