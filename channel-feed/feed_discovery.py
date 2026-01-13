#!/usr/bin/env python3
import cv2
import re
import threading
from pathlib import Path
from urllib.parse import quote

# =========================
# CONFIG (edit these)
# =========================
NVR_HOST = "98.174.93.164"   # public IP / hostname
NVR_PORT = 554               # external RTSP port
NVR_USER = "admin"
NVR_PASS = "Dz$8824"         # will be URL-encoded automatically

CHANNELS = range(1, 33)      # 1..32
TIMEOUT_SEC = 15

# Main-stream candidates (format-by-format)
FORMATS = [
    ("TVST/TVT (sub)",  "/?chID={ch}&streamType=sub"),
    ("TVST/TVT (main)", "/?chID={ch}&streamType=main"),
    ("channellls= (main)", "/channel={ch}&streamType=main"),
    ("Hikvision/TRENDnet", "/Streaming/Channels/{hik_ch}"),
    ("Dahua/Amcrest/CPPlus", "/cam/realmonitor?channel={ch}&subtype=0"),
    ("Uniview (unicast)", "/unicast/c{ch}/s0/live"),
    ("Uniview (media/video1)", "/media/video1"),
    ("Hanwha", "/profile1/media.smp"),
    ("AVTech", "/live/video/profile1"),
    ("Eneo", "/{ch}/stream1"),
    ("Other channel=", "/channel={ch}"),
    ("Other mainStream", "/mainStream{ch}"),
    ("TVST/TVT (main)", "/?chID={ch}&streamType=main"),
    ("TVST/TVT (sub)",  "/?chID={ch}&streamType=sub"),
]

IMAGE_DIR = Path("image")
IMAGE_DIR.mkdir(exist_ok=True)

def sanitize_filename(text: str) -> str:
    return re.sub(r"[^\w\-_\.]", "_", text)

def build_rtsp_url(path: str) -> str:
    user_enc = quote(NVR_USER, safe="")
    pass_enc = quote(NVR_PASS, safe="")
    return f"rtsp://{user_enc}:{pass_enc}@{NVR_HOST}:{NVR_PORT}{path}"

def capture_frame_from_rtsp(rtsp_url: str, output_path: Path, timeout: int = 15) -> bool:
    cap = None
    frame_captured = [False]
    error_occurred = [False]

    def read_frame():
        nonlocal cap
        try:
            cap = cv2.VideoCapture(rtsp_url)
            cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)

            if not cap.isOpened():
                error_occurred[0] = True
                return

            for _ in range(40):
                ret, _ = cap.read()
                if not ret:
                    error_occurred[0] = True
                    return

            ret, frame = cap.read()
            if ret and frame is not None:
                cv2.imwrite(str(output_path), frame)
                frame_captured[0] = True
        except Exception:
            error_occurred[0] = True
        finally:
            if cap is not None:
                cap.release()

    t = threading.Thread(target=read_frame, daemon=True)
    t.start()
    t.join(timeout=timeout)

    if t.is_alive():
        if cap is not None:
            cap.release()
        return False
    if error_occurred[0]:
        return False
    return frame_captured[0]

def path_for(fmt_template: str, ch: int) -> str:
    hik_ch = f"{ch}01"
    path = fmt_template.format(ch=ch, hik_ch=hik_ch)
    return path if path.startswith("/") else "/" + path

def main():
    print("=" * 70)
    print("RTSP Scanner: pick first format with >=2 active channels, then scan all 32")
    print("=" * 70)
    print(f"Target: {NVR_HOST}:{NVR_PORT} | User: {NVR_USER} | Channels: 1-32")
    print(f"Output: {IMAGE_DIR.resolve()}")
    print("=" * 70)

    chosen = None  # (name, template)

    for name, template in FORMATS:
        print(f"\nTrying format: {name}  |  template: {template}")
        successes = 0
        per_channel_ok = {}

        # First pass: scan channels until we find 2 active OR finish 32
        for ch in CHANNELS:
            p = path_for(template, ch)
            url = build_rtsp_url(p)

            out = IMAGE_DIR / f"{sanitize_filename(name)}__ch{ch:02d}.jpg"
            print(f"  ch{ch:02d} -> {p}")

            if capture_frame_from_rtsp(url, out, timeout=TIMEOUT_SEC):
                print(f"    ✅ saved {out.name}")
                successes += 1
                per_channel_ok[ch] = True
            else:
                print("    ❌ no frame")
                per_channel_ok[ch] = False

            if successes >= 2:
                chosen = (name, template)
                print(f"\n✅ Chosen format: {name} (found {successes} active channels). Will finish all 32 with this format.")
                break

        if chosen:
            # Finish remaining channels 1..32 using chosen format only
            name, template = chosen
            for ch in CHANNELS:
                # If already attempted in the first pass, skip re-capture if file exists
                out = IMAGE_DIR / f"{sanitize_filename(name)}__ch{ch:02d}.jpg"
                if out.exists():
                    continue

                p = path_for(template, ch)
                url = build_rtsp_url(p)
                print(f"  finish ch{ch:02d} -> {p}")

                if capture_frame_from_rtsp(url, out, timeout=TIMEOUT_SEC):
                    print(f"    ✅ saved {out.name}")
                else:
                    print("    ❌ no frame")
            break  # do NOT try other formats

        else:
            print(f"  -> Format '{name}' did not reach 2 active channels. Trying next...")

    if not chosen:
        print("\n❌ No format produced 2 active channels across 1..32.")
    else:
        print(f"\n✅ Done using format: {chosen[0]}")

if __name__ == "__main__":
    main()
