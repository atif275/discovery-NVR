import subprocess
import os
import time
from utils.utils import (
    get_edge_device, 
    post_edge_device, 
    update_device_status, 
    update_discovery_status,
    get_nvr_models,
    discover_nvrs,
    post_discovered_nvrs,
    verify_nvr_feed,
    heartbeat_monitor
)
from utils.common import (
    DISCOVERY_STATUS_STARTUP,
    DISCOVERY_STATUS_INITIALIZED,
    DISCOVERY_STATUS_DISCOVERING,
    DISCOVERY_STATUS_READY_TO_ONBOARD,
    DISCOVERY_STATUS_NVR_NOT_FOUND,
    DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE,
    DISCOVERY_STATUS_NO_FEED,
    DISCOVERY_STATUS_IP_CHANGED,
    DEVICE_STATUS_ONLINE,
    DEVICE_STATUS_OFFLINE,
    POLL_INTERVAL_SECONDS,
    HEARTBEAT_INTERVAL_SECONDS,
    LOG_FILE_PATH,
    NVR_STATUS_ONLINE,
    NVR_STATUS_OFFLINE
)
from utils.logger import log_message, rotate_log_files

is_edge = subprocess.run("uname -m | grep -q aarch64", shell=True).returncode == 0

if is_edge:
    try:
        edge_device_id = subprocess.check_output(
            "ip route show default | awk '{print $5}' | head -1 | xargs -I {} cat /sys/class/net/{}/address",
            shell=True,
            text=True
        ).strip()
    except Exception as e:
        log_message(LOG_FILE_PATH, f"FATAL: Failed to get edge device ID (MAC address): {e}")
        log_message(LOG_FILE_PATH, "Cannot proceed without device identifier. Exiting.")
        exit(1)

    # Try to get Tailscale IP from environment variable first (for Docker containers)
    tailscale_ip = os.environ.get('TAILSCALE_IP')
    if not tailscale_ip:
        try:
            try:
                tailscale_ip = subprocess.check_output(
                    ['tailscale', 'ip', '-4'], 
                    text=True, 
                    stderr=subprocess.DEVNULL
                ).strip()
            except (FileNotFoundError, subprocess.CalledProcessError):
                tailscale_ip = subprocess.check_output(
                    ['snap', 'run', 'tailscale', 'ip', '-4'], 
                    text=True, 
                    stderr=subprocess.DEVNULL
                ).strip()
        except FileNotFoundError:
            log_message(LOG_FILE_PATH, "FATAL: Tailscale command not found. Is Tailscale installed?")
            log_message(LOG_FILE_PATH, "Device cannot register without Tailscale. Exiting.")
            exit(1)
        except Exception as e:
            log_message(LOG_FILE_PATH, f"FATAL: Failed to get Tailscale IP: {e}")
            log_message(LOG_FILE_PATH, "Is Tailscale connected? Device cannot register without Tailscale. Exiting.")
            exit(1)

    # Try to get Tailscale machine name from environment variable first (for Docker containers)
    tailscale_machine_name = os.environ.get('TAILSCALE_MACHINE_NAME')
    if not tailscale_machine_name:
        try:
            try:
                tailscale_machine_name = subprocess.check_output(
                    "tailscale status --peers=false 2>/dev/null | head -1 | awk '{print $2}'",
                    shell=True,
                    text=True
                ).strip()
            except subprocess.CalledProcessError:
                tailscale_machine_name = subprocess.check_output(
                    "snap run tailscale status --peers=false 2>/dev/null | head -1 | awk '{print $2}'",
                    shell=True,
                    text=True
                ).strip()
        except Exception as e:
            log_message(LOG_FILE_PATH, f"FATAL: Failed to get Tailscale machine name: {e}")
            log_message(LOG_FILE_PATH, "Device cannot register without Tailscale. Exiting.")
            exit(1)
else:
    edge_device_id = "theft-dev"
    tailscale_ip = "136.117.40.245"
    tailscale_machine_name = "theft-dev"

tailscale_user = os.environ.get('HOST_USER')
if not tailscale_user:
    try:
        tailscale_user = subprocess.check_output(['logname'], text=True).strip()
    except:
        try:
            tailscale_user = subprocess.check_output(['whoami'], text=True).strip()
        except Exception as e:
            log_message(LOG_FILE_PATH, f"FATAL: Failed to get user: {e}")
            log_message(LOG_FILE_PATH, "Cannot determine host user. Exiting.")
            exit(1)

log_message(LOG_FILE_PATH, f'"edge_device_id": {edge_device_id}')
log_message(LOG_FILE_PATH, f'"tailscale_ip": {tailscale_ip}')
log_message(LOG_FILE_PATH, f'"tailscale_machine_name": {tailscale_machine_name}')
log_message(LOG_FILE_PATH, f'"tailscale_user": {tailscale_user}')

edge_device_data = None
discovered_nvrs = []

# Scenario 1 & 2 - Step 4: Check DB for existing device
status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)

if status_code in [200, 201]:
    # Scenario 2 - Step 5: Existing device found
    log_message(LOG_FILE_PATH, f"Device found: {edge_device_data}")
    log_message(LOG_FILE_PATH, f"Discovered NVRs: {discovered_nvrs}")
    
    if edge_device_data["device_status"] != DEVICE_STATUS_ONLINE:
        update_device_status(edge_device_id, DEVICE_STATUS_ONLINE)
    
    # Scenario 2 - Step 6 & 7: Check discovery_status
    if edge_device_data["discovery_status"] == DISCOVERY_STATUS_STARTUP:
        log_message(LOG_FILE_PATH, "Discovery status is STARTUP. Waiting for credentials...")
        
        while True:
            time.sleep(POLL_INTERVAL_SECONDS)
            rotate_log_files(LOG_FILE_PATH)
            status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)
            
            usernames = edge_device_data.get("nvr_usernames")
            passwords = edge_device_data.get("nvr_passwords")
            has_usernames = isinstance(usernames, list) and any(u is not None and str(u) != "" for u in usernames)
            is_anonymous = isinstance(usernames, list) and any(str(u).strip() == "," for u in usernames if u is not None)

            if has_usernames or is_anonymous:
                if is_anonymous:
                    log_message(LOG_FILE_PATH, "Credentials received: comma sentinel -> proceeding in anonymous mode (no username/password)")
                elif not isinstance(passwords, list) or len(passwords) == 0:
                    log_message(LOG_FILE_PATH, "Credentials received: usernames present, passwords empty/missing -> using blank password fallback ['']")
                else:
                    log_message(LOG_FILE_PATH, f"Credentials received: usernames={usernames}, passwords={passwords}")
                break
            else:
                log_message(LOG_FILE_PATH, "Still waiting for credentials...")
    
    # TODO: Get NVR_details for this device
    status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)
    
    if len(discovered_nvrs) == 0:
        # Scenario 1 - Step 9-11: No NVR records, go to rediscovery
        
        # Step 9: Update discovery_status to DISCOVERING
        update_discovery_status(edge_device_id, DISCOVERY_STATUS_DISCOVERING)
        
        # Step 10: Get config from nvr_models table
        status_code, nvr_models_data, substream_format_list = get_nvr_models()
        
        if status_code == 200:
            log_message(LOG_FILE_PATH, f"Substream formats: {substream_format_list}")
            
            # Step 10-11: Call discovery function
            discovery_status, discovered_nvrs_list = discover_nvrs(
                edge_device_id, 
                edge_device_data["nvr_usernames"], 
                edge_device_data["nvr_passwords"], 
                substream_format_list
            )
            
            log_message(LOG_FILE_PATH, f"Discovery completed with status: {discovery_status}")
            log_message(LOG_FILE_PATH, f"Found {len(discovered_nvrs_list)} NVR(s)")
            
            # Update discovery status in backend
            update_discovery_status(edge_device_id, discovery_status)
            
            # Post discovered NVRs to backend
            if len(discovered_nvrs_list) > 0:
                success_count, failed_count = post_discovered_nvrs(discovered_nvrs_list)
                log_message(LOG_FILE_PATH, f"Posted {success_count} NVR(s) to backend, {failed_count} failed")
            
        else:
            log_message(LOG_FILE_PATH, f"Failed to fetch NVR models: {status_code}")
    else:
        # Scenario 2 - Step 8.1: Use existing credentials to verify feed
        log_message(LOG_FILE_PATH, f"Verifying {len(discovered_nvrs)} existing NVR(s)...")
        
        all_verified = True
        for nvr in discovered_nvrs:
            nvr_status = verify_nvr_feed(nvr)
            
            if nvr_status != NVR_STATUS_ONLINE:
                all_verified = False
                log_message(LOG_FILE_PATH, f"NVR {nvr['ip_address']}:{nvr['port']} verification failed with status: {nvr_status}")
        
        if all_verified:
            log_message(LOG_FILE_PATH, f"All NVRs verified successfully - discover Status: {edge_device_data['discovery_status']}")
            # check discovery_status
            if edge_device_data["discovery_status"] != DISCOVERY_STATUS_READY_TO_ONBOARD:
                update_discovery_status(edge_device_id, DISCOVERY_STATUS_READY_TO_ONBOARD)
        else:
            log_message(LOG_FILE_PATH, "Some NVRs failed verification - Starting rediscovery...")

            status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)
            # Rediscovery - Step 9-11 
            update_discovery_status(edge_device_id, DISCOVERY_STATUS_DISCOVERING)
            
            status_code, nvr_models_data, substream_format_list = get_nvr_models()
            
            if status_code == 200:
                log_message(LOG_FILE_PATH, f"Substream formats: {substream_format_list}")
                
                # Step 10-11: Call discovery function
                discovery_status, discovered_nvrs_list = discover_nvrs(
                    edge_device_id, 
                    edge_device_data["nvr_usernames"], 
                    edge_device_data["nvr_passwords"], 
                    substream_format_list
                )
                
                log_message(LOG_FILE_PATH, f"Rediscovery completed with status: {discovery_status}")
                log_message(LOG_FILE_PATH, f"Found {len(discovered_nvrs_list)} NVR(s)")
                
                update_discovery_status(edge_device_id, discovery_status)
                
                if len(discovered_nvrs_list) > 0:
                    success_count, failed_count = post_discovered_nvrs(discovered_nvrs_list)
                    log_message(LOG_FILE_PATH, f"Posted {success_count} NVR(s) to backend, {failed_count} failed")
            else:
                log_message(LOG_FILE_PATH, f"Failed to fetch NVR models: {status_code}")

    
    
elif status_code == 404:
    # Scenario 1 - Step 5: Fresh device
    log_message(LOG_FILE_PATH, "Device not found - Fresh device")
    
    # Scenario 1 - Step 6: POST device data to backend
    status_code, edge_device_data = post_edge_device(
        edge_device_id, 
        tailscale_ip, 
        tailscale_machine_name, 
        tailscale_user, 
        DEVICE_STATUS_ONLINE, 
        DISCOVERY_STATUS_STARTUP
    )
    
    if status_code == 201:
        log_message(LOG_FILE_PATH, f"Device registered successfully: {edge_device_data}")
        
        # Scenario 1 - Step 7: Wait for credentials
        log_message(LOG_FILE_PATH, "Discovery status is STARTUP. Waiting for credentials...")
        
        while True:
            time.sleep(POLL_INTERVAL_SECONDS)
            rotate_log_files(LOG_FILE_PATH)
            status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)
            
            usernames = edge_device_data.get("nvr_usernames")
            passwords = edge_device_data.get("nvr_passwords")
            has_usernames = isinstance(usernames, list) and any(u is not None and str(u) != "" for u in usernames)
            is_anonymous = isinstance(usernames, list) and any(str(u).strip() == "," for u in usernames if u is not None)

            if has_usernames or is_anonymous:
                if is_anonymous:
                    log_message(LOG_FILE_PATH, "Credentials received: comma sentinel -> proceeding in anonymous mode (no username/password)")
                elif not isinstance(passwords, list) or len(passwords) == 0:
                    log_message(LOG_FILE_PATH, "Credentials received: usernames present, passwords empty/missing -> using blank password fallback ['']")
                else:
                    log_message(LOG_FILE_PATH, f"Credentials received: usernames={usernames}, passwords={passwords}")
                break
            else:
                log_message(LOG_FILE_PATH, "Still waiting for credentials...")
        
        # Scenario 1 - Step 9-11: Discovery
        update_discovery_status(edge_device_id, DISCOVERY_STATUS_DISCOVERING)
        
        status_code, nvr_models_data, substream_format_list = get_nvr_models()
        
        if status_code == 200:
            log_message(LOG_FILE_PATH, f"Substream formats: {substream_format_list}")
            
            discovery_status, discovered_nvrs_list = discover_nvrs(
                edge_device_id, 
                edge_device_data["nvr_usernames"], 
                edge_device_data["nvr_passwords"], 
                substream_format_list
            )
            
            log_message(LOG_FILE_PATH, f"Discovery completed with status: {discovery_status}")
            log_message(LOG_FILE_PATH, f"Found {len(discovered_nvrs_list)} NVR(s)")
            
            update_discovery_status(edge_device_id, discovery_status)
            
            if len(discovered_nvrs_list) > 0:
                success_count, failed_count = post_discovered_nvrs(discovered_nvrs_list)
                log_message(LOG_FILE_PATH, f"Posted {success_count} NVR(s) to backend, {failed_count} failed")
        else:
            log_message(LOG_FILE_PATH, f"Failed to fetch NVR models: {status_code}")
    else:
        log_message(LOG_FILE_PATH, f"Registration failed: {status_code}")
else:
    log_message(LOG_FILE_PATH, f"Error: {status_code}")

log_message(LOG_FILE_PATH, "=" * 70)
log_message(LOG_FILE_PATH, "Initial discovery workflow completed")
log_message(LOG_FILE_PATH, "Starting continuous heartbeat monitoring...")
log_message(LOG_FILE_PATH, f"Heartbeat interval: {HEARTBEAT_INTERVAL_SECONDS} seconds")
log_message(LOG_FILE_PATH, "=" * 70)

if edge_device_data is None:
    log_message(LOG_FILE_PATH, "ERROR: edge_device_data is None, cannot start heartbeat monitor")
    log_message(LOG_FILE_PATH, "Attempting to fetch device data before starting heartbeat...")
    status_code, edge_device_data, discovered_nvrs = get_edge_device(edge_device_id)
    
    if status_code not in [200, 201] or edge_device_data is None:
        log_message(LOG_FILE_PATH, f"FATAL: Cannot fetch device data (status: {status_code}). Exiting.")
        exit(1)
    
    log_message(LOG_FILE_PATH, "Device data fetched successfully, starting heartbeat monitor")

heartbeat_monitor(
    edge_device_id,
    edge_device_data,
    edge_device_data.get("nvr_usernames", []) if edge_device_data else [],
    edge_device_data.get("nvr_passwords", []) if edge_device_data else [],
    []
)
