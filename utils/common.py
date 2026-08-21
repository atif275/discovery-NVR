DISCOVERY_STATUS_STARTUP = "STARTUP"
DISCOVERY_STATUS_DISCOVERING = "DISCOVERING"
DISCOVERY_STATUS_READY_TO_ONBOARD = "READY_TO_ONBOARD"
DISCOVERY_STATUS_NVR_NOT_FOUND = "NVR_NOT_FOUND"
DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE = "NVR_AUTHENTICATION_FAILURE"
DISCOVERY_STATUS_IP_CHANGED = "IP_CHANGED"

discovery_service_status = DISCOVERY_STATUS_STARTUP

NVR_STATUS_ONLINE = "ONLINE"
NVR_STATUS_OFFLINE = "OFFLINE"
NVR_STATUS_NO_FEED = "NO_FEED"

POLL_INTERVAL_SECONDS = 10
HEARTBEAT_INTERVAL_SECONDS = 60

LOG_FILE_PATH = "./logs/discovery.log"

NVR_PORTS = [554, 8554, 8555, 5540, 1554, 2554, 3554, 5541, 5542]
FORMATS = [
    ("TVST/TVT", "/?chID={i}&streamType=main", "/?chID={i}&streamType=sub", False),
    ("Hikvision", "/Streaming/Channels/{i}01", "/Streaming/Channels/{i}02", False),
    ("Dahua", "/cam/realmonitor?channel={i}&subtype=0", "/cam/realmonitor?channel={i}&subtype=1", False),
    ("Amcrest", "/channel={i}&streamType=main", "/channel={i}&streamType=sub", False),
    ("MagicU", "/mainStream{i}", "/subStream{i}", False),
    ("Uniview/Unicast", "/unicast/c{i}/s0/live", "/unicast/c{i}/s1/live", False),
    ("Reolink", "/Preview_{i}_main", "/Preview_{i}_sub", True),
    ("Lorex", "/live{i}_rec", "/live{i}_low", True),
]
PORT_SCAN_TIMEOUT_SEC = 1.5
PORT_SCAN_RETRIES = 3
ENABLE_NMAP_FALLBACK = True
NMAP_SCAN_TIMEOUT_SEC = 20
MAX_CHANNELS = 33
DISCARD_FRAMES = 15
ENABLE_FEED_CAPTURE = False
