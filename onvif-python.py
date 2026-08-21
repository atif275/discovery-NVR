#!/usr/bin/env python3

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

# The manual comparison script is named onvif.py, which would otherwise shadow
# the installed package named onvif when this file runs from the same directory.
SCRIPT_DIRECTORY = Path(__file__).resolve().parent
original_sys_path = list(sys.path)
sys.path = [path for path in sys.path if Path(path or ".").resolve() != SCRIPT_DIRECTORY]

try:
    from onvif import ONVIFClient, ONVIFDiscovery
    from zeep.helpers import serialize_object
except ImportError as error:
    print(f"Missing ONVIF dependency: {error}")
    print("Activate the virtual environment and run: pip install -r requirements.txt")
    raise SystemExit(1)
finally:
    sys.path = original_sys_path


# Hardcoded credentials. Empty strings are valid.
USERNAME = ""
PASSWORD = ""

DISCOVERY_TIMEOUT_SECONDS = 5
SOAP_TIMEOUT_SECONDS = 10


def print_step(title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def to_plain_data(value):
    try:
        return serialize_object(value)
    except Exception:
        return str(value)


def print_result(value):
    plain_value = to_plain_data(value)

    try:
        print(json.dumps(plain_value, indent=2, default=str))
    except Exception:
        print(plain_value)


def xml_to_text(value):
    if value is None:
        return None

    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    if isinstance(value, str):
        return value

    try:
        from lxml import etree
        return etree.tostring(value, pretty_print=True, encoding="unicode")
    except Exception:
        return str(value)


def print_last_soap_exchange(client):
    xml_plugin = getattr(client, "xml_plugin", None)
    if xml_plugin is None:
        print("No XML capture plugin is available for this client.")
        return

    request_xml = xml_to_text(getattr(xml_plugin, "last_sent_xml", None))
    response_xml = xml_to_text(getattr(xml_plugin, "last_received_xml", None))

    print("\nSOAP REQUEST CAPTURED BY THE LIBRARY:")
    print(request_xml or "No request XML was captured.")
    print("\nSOAP RESPONSE CAPTURED BY THE LIBRARY:")
    print(response_xml or "No response XML was captured.")


def get_value(value, name, default=None):
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def get_device_connection(device):
    host = device.get("host")
    port = device.get("port")
    use_https = False

    xaddrs = device.get("xaddrs", [])
    if isinstance(xaddrs, str):
        xaddrs = [xaddrs]

    if len(xaddrs) > 0:
        parsed_xaddr = urlparse(xaddrs[0])
        use_https = parsed_xaddr.scheme.lower() == "https"

        if not host:
            host = parsed_xaddr.hostname

        if not port:
            if parsed_xaddr.port:
                port = parsed_xaddr.port
            elif use_https:
                port = 443
            else:
                port = 80

    if not port:
        port = 80

    return host, int(port), use_https


def discover_devices():
    print_step("Step 1: Discover ONVIF devices using the onvif-python library")
    print(f"Creating ONVIFDiscovery(timeout={DISCOVERY_TIMEOUT_SECONDS})")
    print("Calling: discovery.discover()")

    discovery = ONVIFDiscovery(timeout=DISCOVERY_TIMEOUT_SECONDS)
    devices = discovery.discover()

    print(f"\nThe library returned {len(devices)} device(s):")
    for index, device in enumerate(devices, start=1):
        print(f"\nDISCOVERED DEVICE #{index}")
        print_result(device)

    return devices


def inspect_device(device, device_number):
    host, port, use_https = get_device_connection(device)
    result = {
        "discovery": device,
        "host": host,
        "port": port,
        "use_https": use_https,
        "device_information": None,
        "capabilities": None,
        "profiles": [],
    }

    print_step(f"Step 2: Connect to device #{device_number} at {host}:{port}")

    if not host:
        print("The discovery result did not contain a usable host. Skipping this device.")
        return result

    print("Creating ONVIFClient with hardcoded credentials and XML capture enabled.")
    client = ONVIFClient(
        host,
        port,
        USERNAME,
        PASSWORD,
        timeout=SOAP_TIMEOUT_SECONDS,
        use_https=use_https,
        verify_ssl=False,
        capture_xml=True,
    )

    print("Client created. The library automatically discovered the available ONVIF services.")
    print_last_soap_exchange(client)

    print_step(f"Step 3: Request device information from {host}:{port}")
    device_service = client.devicemgmt()
    print("Calling: client.devicemgmt().GetDeviceInformation()")
    device_information = device_service.GetDeviceInformation()
    result["device_information"] = to_plain_data(device_information)
    print("\nLIBRARY RESULT:")
    print_result(device_information)
    print_last_soap_exchange(client)

    print_step(f"Step 4: Request capabilities from {host}:{port}")
    print('Calling: client.devicemgmt().GetCapabilities(Category="All")')
    capabilities = device_service.GetCapabilities(Category="All")
    result["capabilities"] = to_plain_data(capabilities)
    print("\nLIBRARY RESULT:")
    print_result(capabilities)
    print_last_soap_exchange(client)

    print_step(f"Step 5: Request media profiles from {host}:{port}")
    media_service = client.media()
    print("Calling: client.media().GetProfiles()")
    profiles = media_service.GetProfiles()
    print(f"\nThe library returned {len(profiles)} media profile(s).")
    print_result(profiles)
    print_last_soap_exchange(client)

    for profile_index, profile in enumerate(profiles, start=1):
        profile_token = get_value(profile, "token")
        profile_name = get_value(profile, "Name")

        print_step(f"Step 6.{profile_index}: Request RTSP URI for profile {profile_token}")
        print(f"Profile name: {profile_name}")
        print("Calling: media.GetStreamUri(ProfileToken=..., StreamSetup=...)")

        stream_result = media_service.GetStreamUri(
            ProfileToken=profile_token,
            StreamSetup={
                "Stream": "RTP-Unicast",
                "Transport": {"Protocol": "RTSP"},
            },
        )

        stream_uri = get_value(stream_result, "Uri")
        print("\nLIBRARY RESULT:")
        print_result(stream_result)
        print(f"\nEXTRACTED RTSP URI: {stream_uri}")
        print_last_soap_exchange(client)

        result["profiles"].append({
            "profile": to_plain_data(profile),
            "token": profile_token,
            "name": profile_name,
            "stream": to_plain_data(stream_result),
            "rtsp_uri": stream_uri,
        })

    return result


def main():
    print_step("Standalone ONVIF test using the onvif-python library")
    print("This script takes no command-line arguments.")
    print(f"Configured username: {USERNAME!r}")
    print(f"Configured password: {PASSWORD!r}")

    try:
        devices = discover_devices()

        if len(devices) == 0:
            print_step("Final result")
            print("The onvif-python library did not discover any ONVIF devices.")
            return

        final_results = []

        for index, device in enumerate(devices, start=1):
            try:
                final_results.append(inspect_device(device, index))
            except Exception as error:
                print(f"\nDevice #{index} failed: {type(error).__name__}: {error}")
                final_results.append({
                    "discovery": device,
                    "error": f"{type(error).__name__}: {error}",
                })

        print_step("Final onvif-python results")
        print(json.dumps(final_results, indent=2, default=str))

    except KeyboardInterrupt:
        print("\nInterrupted by user.")
    except Exception as error:
        print(f"\nONVIF test failed: {type(error).__name__}: {error}")


if __name__ == "__main__":
    main()
