import requests

BASE_BACKEND_URL = "backend.jinnlabs.ai/api"

def get_edge_device(edge_device_id):
    edge_device_data = None
    discovered_nvrs = []
    
    url = f"https://{BASE_BACKEND_URL}/edge-devices/{edge_device_id}"
    print(f"GET request to: {url}")
    response = requests.get(url)
    print(f"GET response status: {response.status_code}")
    
    if response.status_code in [200, 201]:
        data = response.json()["data"]
        print(f"Response data GET edge-devices: {response.json()}")
        edge_device_data = {
            "edge_device_id": data["edge_device_id"],
            "tailscale_ip": data["tailscale_ip"],
            "tailscale_machine_name": data["tailscale_machine_name"],
            "tailscale_user": data["tailscale_user"],
            "device_status": data["device_status"],
            "discovery_status": data["discovery_status"],
            "heartbeat": data["heartbeat"]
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
    
    response = requests.post(f"https://{BASE_BACKEND_URL}/edge-devices/", json=payload)
    
    if response.status_code == 201:
        data = response.json()["data"]
        print(f"Response data POST edge-devices: {response.json()}")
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

