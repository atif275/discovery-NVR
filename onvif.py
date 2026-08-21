#!/usr/bin/env python3

import base64
import hashlib
import json
import socket
import ssl
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import (
    HTTPBasicAuthHandler,
    HTTPDigestAuthHandler,
    HTTPSHandler,
    HTTPPasswordMgrWithDefaultRealm,
    Request,
    build_opener,
)
from xml.dom import minidom
from xml.sax.saxutils import escape


# Hardcoded credentials. Empty strings are valid.
USERNAME = ""
PASSWORD = ""

WS_DISCOVERY_ADDRESS = "239.255.255.250"
WS_DISCOVERY_PORT = 3702
WS_DISCOVERY_TIMEOUT_SECONDS = 3
HTTP_TIMEOUT_SECONDS = 10

SOAP_ENV = "http://www.w3.org/2003/05/soap-envelope"
WS_ADDRESSING = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
WS_DISCOVERY = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
WS_SECURITY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WS_SECURITY_UTILITY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
PASSWORD_DIGEST_TYPE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
BASE64_ENCODING_TYPE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
ONVIF_DEVICE = "http://www.onvif.org/ver10/device/wsdl"
ONVIF_NETWORK = "http://www.onvif.org/ver10/network/wsdl"
ONVIF_MEDIA = "http://www.onvif.org/ver10/media/wsdl"
ONVIF_SCHEMA = "http://www.onvif.org/ver10/schema"

ACTION_GET_DEVICE_INFORMATION = f"{ONVIF_DEVICE}/GetDeviceInformation"
ACTION_GET_CAPABILITIES = f"{ONVIF_DEVICE}/GetCapabilities"
ACTION_GET_PROFILES = f"{ONVIF_MEDIA}/GetProfiles"
ACTION_GET_STREAM_URI = f"{ONVIF_MEDIA}/GetStreamUri"

# Many older devices advertise NetworkVideoTransmitter, while newer devices may
# advertise tds:Device. The script sends both probes and removes duplicate URLs.
PROBE_TYPES = [
    ("NetworkVideoTransmitter", "dn:NetworkVideoTransmitter"),
    ("ONVIF Device", "tds:Device"),
]

# Accept self-signed HTTPS certificates because this is a local diagnostic tool.
SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE


def print_step(title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def pretty_xml(xml_data):
    if isinstance(xml_data, bytes):
        xml_data = xml_data.decode("utf-8", errors="replace")

    try:
        return minidom.parseString(xml_data).toprettyxml(indent="  ")
    except Exception:
        return xml_data


def local_name(tag):
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def find_first_text(element, name):
    if element is None:
        return None

    for child in element.iter():
        if local_name(child.tag) == name and child.text:
            return child.text.strip()
    return None


def build_probe_message(probe_type):
    message_id = f"uuid:{uuid.uuid4()}"
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="{SOAP_ENV}"
            xmlns:w="{WS_ADDRESSING}"
            xmlns:d="{WS_DISCOVERY}"
            xmlns:dn="{ONVIF_NETWORK}"
            xmlns:tds="{ONVIF_DEVICE}">
  <e:Header>
    <w:MessageID>{message_id}</w:MessageID>
    <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action e:mustUnderstand="true">{WS_DISCOVERY}/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe>
      <d:Types>{probe_type}</d:Types>
    </d:Probe>
  </e:Body>
</e:Envelope>'''


def parse_probe_response(response_data, sender):
    devices = []

    try:
        root = ET.fromstring(response_data)
    except ET.ParseError as error:
        print(f"Could not parse discovery response from {sender}: {error}")
        return devices

    probe_matches = []
    for element in root.iter():
        if local_name(element.tag) == "ProbeMatch":
            probe_matches.append(element)

    for probe_match in probe_matches:
        xaddrs_text = find_first_text(probe_match, "XAddrs") or ""
        scopes_text = find_first_text(probe_match, "Scopes") or ""
        types_text = find_first_text(probe_match, "Types") or ""
        address_text = find_first_text(probe_match, "Address") or ""

        for xaddr in xaddrs_text.split():
            devices.append({
                "endpoint": xaddr,
                "sender_ip": sender[0],
                "endpoint_reference": address_text,
                "types": types_text,
                "scopes": scopes_text,
            })

    return devices


def discover_onvif_devices():
    discovered_by_endpoint = {}

    for probe_name, probe_type in PROBE_TYPES:
        print_step(f"WS-Discovery probe: {probe_name}")
        probe_message = build_probe_message(probe_type)
        print(f"Sending UDP multicast to {WS_DISCOVERY_ADDRESS}:{WS_DISCOVERY_PORT}")
        print("\nREQUEST PAYLOAD:")
        print(pretty_xml(probe_message))

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.bind(("", 0))
        sock.sendto(probe_message.encode("utf-8"), (WS_DISCOVERY_ADDRESS, WS_DISCOVERY_PORT))

        deadline = time.monotonic() + WS_DISCOVERY_TIMEOUT_SECONDS
        response_count = 0

        while time.monotonic() < deadline:
            remaining_time = deadline - time.monotonic()
            sock.settimeout(max(0.1, remaining_time))

            try:
                response_data, sender = sock.recvfrom(65535)
            except socket.timeout:
                break

            response_count += 1
            print(f"\nRESPONSE #{response_count} FROM {sender[0]}:{sender[1]}:")
            print(pretty_xml(response_data))

            for device in parse_probe_response(response_data, sender):
                discovered_by_endpoint[device["endpoint"]] = device

        sock.close()
        print(f"Received {response_count} response packet(s) for this probe.")

    devices = list(discovered_by_endpoint.values())
    print_step("WS-Discovery result")
    print(f"Found {len(devices)} unique ONVIF device endpoint(s).")

    for index, device in enumerate(devices, start=1):
        print(f"\nDevice endpoint #{index}: {device['endpoint']}")
        print(f"Response sender IP: {device['sender_ip']}")
        print(f"Endpoint reference: {device['endpoint_reference']}")
        print(f"Types: {device['types']}")
        print(f"Scopes: {device['scopes']}")

    return devices


def build_ws_security_header(username, password):
    if username == "" and password == "":
        return ""

    nonce_bytes = uuid.uuid4().bytes
    nonce_base64 = base64.b64encode(nonce_bytes).decode("ascii")
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    digest_source = nonce_bytes + created.encode("utf-8") + password.encode("utf-8")
    password_digest = base64.b64encode(hashlib.sha1(digest_source).digest()).decode("ascii")

    return f'''<wsse:Security s:mustUnderstand="1">
      <wsse:UsernameToken>
        <wsse:Username>{escape(username)}</wsse:Username>
        <wsse:Password Type="{PASSWORD_DIGEST_TYPE}">{password_digest}</wsse:Password>
        <wsse:Nonce EncodingType="{BASE64_ENCODING_TYPE}">{nonce_base64}</wsse:Nonce>
        <wsu:Created>{created}</wsu:Created>
      </wsse:UsernameToken>
    </wsse:Security>'''


def build_soap_envelope(body_xml, username, password):
    security_header = build_ws_security_header(username, password)
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="{SOAP_ENV}"
            xmlns:wsse="{WS_SECURITY}"
            xmlns:wsu="{WS_SECURITY_UTILITY}"
            xmlns:tds="{ONVIF_DEVICE}"
            xmlns:trt="{ONVIF_MEDIA}"
            xmlns:tt="{ONVIF_SCHEMA}">
  <s:Header>
    {security_header}
  </s:Header>
  <s:Body>
    {body_xml}
  </s:Body>
</s:Envelope>'''


def build_http_opener(endpoint, username, password):
    handlers = [HTTPSHandler(context=SSL_CONTEXT)]

    if username != "" or password != "":
        password_manager = HTTPPasswordMgrWithDefaultRealm()
        password_manager.add_password(None, endpoint, username, password)
        handlers.append(HTTPDigestAuthHandler(password_manager))
        handlers.append(HTTPBasicAuthHandler(password_manager))

    return build_opener(*handlers)


def send_soap_request(step_name, endpoint, action, body_xml, username, password):
    print_step(step_name)
    envelope = build_soap_envelope(body_xml, username, password)
    print(f"POST {endpoint}")
    print(f"SOAP action: {action}")
    print("\nREQUEST PAYLOAD:")
    print(pretty_xml(envelope))

    content_type = f'application/soap+xml; charset=utf-8; action="{action}"'
    request = Request(
        endpoint,
        data=envelope.encode("utf-8"),
        headers={
            "Content-Type": content_type,
            "SOAPAction": f'"{action}"',
        },
        method="POST",
    )

    opener = build_http_opener(endpoint, username, password)

    try:
        with opener.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            response_data = response.read()
            status_code = response.getcode()
    except HTTPError as error:
        response_data = error.read()
        status_code = error.code
    except URLError as error:
        print(f"\nREQUEST FAILED: {error}")
        return None
    except Exception as error:
        print(f"\nREQUEST FAILED: {type(error).__name__}: {error}")
        return None

    print(f"\nHTTP STATUS: {status_code}")
    print("\nRESPONSE PAYLOAD:")
    print(pretty_xml(response_data))

    if status_code < 200 or status_code >= 300:
        return None

    try:
        return ET.fromstring(response_data)
    except ET.ParseError as error:
        print(f"Could not parse SOAP response: {error}")
        return None


def get_device_information(device_endpoint, username, password):
    body = "<tds:GetDeviceInformation/>"
    root = send_soap_request(
        "Request device information",
        device_endpoint,
        ACTION_GET_DEVICE_INFORMATION,
        body,
        username,
        password,
    )

    if root is None:
        return {}

    return {
        "manufacturer": find_first_text(root, "Manufacturer"),
        "model": find_first_text(root, "Model"),
        "firmware_version": find_first_text(root, "FirmwareVersion"),
        "serial_number": find_first_text(root, "SerialNumber"),
        "hardware_id": find_first_text(root, "HardwareId"),
    }


def get_media_endpoint(device_endpoint, username, password):
    body = "<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>"
    root = send_soap_request(
        "Request device capabilities",
        device_endpoint,
        ACTION_GET_CAPABILITIES,
        body,
        username,
        password,
    )

    if root is None:
        return None

    for element in root.iter():
        if local_name(element.tag) != "Media":
            continue

        media_xaddr = find_first_text(element, "XAddr")
        if media_xaddr:
            print(f"\nMedia service endpoint extracted from capabilities: {media_xaddr}")
            return media_xaddr

    print("\nNo Media service endpoint was found in GetCapabilities response.")
    return None


def get_media_profiles(media_endpoint, username, password):
    body = "<trt:GetProfiles/>"
    root = send_soap_request(
        "Request media profiles",
        media_endpoint,
        ACTION_GET_PROFILES,
        body,
        username,
        password,
    )

    if root is None:
        return []

    profiles = []

    for element in root.iter():
        if local_name(element.tag) != "Profiles":
            continue

        token = element.attrib.get("token")
        if not token:
            continue

        profiles.append({
            "token": token,
            "name": find_first_text(element, "Name"),
            "encoding": find_first_text(element, "Encoding"),
            "width": find_first_text(element, "Width"),
            "height": find_first_text(element, "Height"),
            "rtsp_uri": None,
        })

    print(f"\nExtracted {len(profiles)} media profile(s):")
    for index, profile in enumerate(profiles, start=1):
        print(f"  {index}. token={profile['token']}, name={profile['name']}, encoding={profile['encoding']}, resolution={profile['width']}x{profile['height']}")

    return profiles


def get_stream_uri(media_endpoint, profile_token, username, password):
    body = f'''<trt:GetStreamUri>
  <trt:StreamSetup>
    <tt:Stream>RTP-Unicast</tt:Stream>
    <tt:Transport>
      <tt:Protocol>RTSP</tt:Protocol>
    </tt:Transport>
  </trt:StreamSetup>
  <trt:ProfileToken>{escape(profile_token)}</trt:ProfileToken>
</trt:GetStreamUri>'''

    root = send_soap_request(
        f"Request RTSP URI for profile {profile_token}",
        media_endpoint,
        ACTION_GET_STREAM_URI,
        body,
        username,
        password,
    )

    if root is None:
        return None

    stream_uri = find_first_text(root, "Uri")
    print(f"\nRTSP URI extracted for profile {profile_token}: {stream_uri}")
    return stream_uri


def inspect_device(discovered_device, device_number):
    device_endpoint = discovered_device["endpoint"]
    print_step(f"Inspect ONVIF device #{device_number}: {device_endpoint}")

    result = {
        "device_endpoint": device_endpoint,
        "sender_ip": discovered_device["sender_ip"],
        "endpoint_reference": discovered_device["endpoint_reference"],
        "types": discovered_device["types"],
        "scopes": discovered_device["scopes"],
        "device_information": {},
        "media_endpoint": None,
        "profiles": [],
    }

    result["device_information"] = get_device_information(device_endpoint, USERNAME, PASSWORD)
    result["media_endpoint"] = get_media_endpoint(device_endpoint, USERNAME, PASSWORD)

    if result["media_endpoint"] is None:
        print("Cannot continue to media profiles because no Media service endpoint was returned.")
        return result

    profiles = get_media_profiles(result["media_endpoint"], USERNAME, PASSWORD)

    for profile in profiles:
        profile["rtsp_uri"] = get_stream_uri(
            result["media_endpoint"],
            profile["token"],
            USERNAME,
            PASSWORD,
        )

    result["profiles"] = profiles
    return result


def main():
    print_step("Standalone ONVIF diagnostic tool")
    print("This script will print every discovery and SOAP request/response.")
    print(f"Configured username: {USERNAME!r}")
    print(f"Configured password: {PASSWORD!r}")

    try:
        discovered_devices = discover_onvif_devices()

        if len(discovered_devices) == 0:
            print_step("Final result")
            print("No ONVIF devices responded to WS-Discovery.")
            return

        final_results = []
        for index, device in enumerate(discovered_devices, start=1):
            final_results.append(inspect_device(device, index))

        print_step("Final ONVIF results")
        print(json.dumps(final_results, indent=2))

    except KeyboardInterrupt:
        print("\nInterrupted by user.")


if __name__ == "__main__":
    main()
