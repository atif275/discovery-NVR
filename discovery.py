import time

import utils.common as common
from utils.utils import discover_nvrs, heartbeat_monitor
from utils.common import HEARTBEAT_INTERVAL_SECONDS, POLL_INTERVAL_SECONDS, LOG_FILE_PATH
from utils.logger import log_message, rotate_log_files


def main():
    username = None
    password = None
    common.discovery_service_status = common.DISCOVERY_STATUS_STARTUP

    log_message(LOG_FILE_PATH, "Waiting for NVR credentials...")

    while username is None or password is None:
        rotate_log_files(LOG_FILE_PATH)

        # TODO: Get credentials from a remote source.
        # For testing, replace None with "" or a filled value.
        username = None
        password = None

        if username is None or password is None:
            log_message(LOG_FILE_PATH, "Still waiting for credentials...")
            time.sleep(POLL_INTERVAL_SECONDS)

    log_message(LOG_FILE_PATH, "Credentials received. Starting discovery...")

    discovery_status, discovered_nvrs = discover_nvrs(username, password)

    log_message(LOG_FILE_PATH, f"Discovery completed with status: {discovery_status}")
    log_message(LOG_FILE_PATH, f"Found {len(discovered_nvrs)} NVR(s)")
    log_message(LOG_FILE_PATH, f"Discovered NVR List: {discovered_nvrs}")
    if len(discovered_nvrs) == 0:
        log_message(LOG_FILE_PATH, f"Initial discovery failed with status: {discovery_status}. Keeping the service idle...")
        while True: # reason to add an idel loop so that we can query the status of the service and if we need to reinitate the discovery we can do that from external source
            time.sleep(100)

    log_message(LOG_FILE_PATH, f"Starting heartbeat monitoring every {HEARTBEAT_INTERVAL_SECONDS} seconds")

    heartbeat_monitor(discovered_nvrs)

if __name__ == "__main__":
    main()
