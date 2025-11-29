#!/usr/bin/env python3
import cv2
import os
import re
import threading
import time
from pathlib import Path

# Global RTSP base URL
RTSP_BASE_URL = "rtsp://admin:dpro12345@192.168.0.19:554/Streaming/Channels/"

# Create image directory if it doesn't exist
IMAGE_DIR = Path("image")
IMAGE_DIR.mkdir(exist_ok=True)

def sanitize_filename(url):
    """Convert RTSP URL to a valid filename"""
    # Replace special characters with underscores
    filename = re.sub(r'[^\w\-_\.]', '_', url)
    # Remove protocol prefix for cleaner filename
    filename = filename.replace('rtsp___', '').replace('://', '_')
    return filename

def capture_frame_from_rtsp(rtsp_url, output_path, timeout=15):
    """Capture a single frame from RTSP stream and save it"""
    cap = None
    frame_captured = [False]
    error_occurred = [False]
    
    def read_frame():
        """Thread function to read frame"""
        nonlocal cap
        try:
            cap = cv2.VideoCapture(rtsp_url)
            
            # Set buffer size to reduce latency
            cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
            
            if not cap.isOpened():
                error_occurred[0] = True
                return
            
            # Discard first 20 frames to let stream stabilize
            for i in range(20):
                ret, _ = cap.read()
                if not ret:
                    error_occurred[0] = True
                    return
            
            # Read and save the 21st frame
            ret, frame = cap.read()
            
            if ret and frame is not None:
                # Save the frame
                cv2.imwrite(str(output_path), frame)
                frame_captured[0] = True
        except Exception as e:
            error_occurred[0] = True
            print(f"  ❌ Exception: {e}")
        finally:
            if cap is not None:
                cap.release()
    
    try:
        print(f"Connecting to: {rtsp_url}")
        
        # Start frame capture in a thread
        thread = threading.Thread(target=read_frame)
        thread.daemon = True
        thread.start()
        thread.join(timeout=timeout)
        
        if thread.is_alive():
            print(f"  ❌ Timeout after {timeout}s: {rtsp_url}")
            if cap is not None:
                cap.release()
            return False
        
        if error_occurred[0]:
            print(f"  ❌ Failed to open or read from: {rtsp_url}")
            return False
        
        if frame_captured[0]:
            print(f"  ✓ Saved frame: {output_path}")
            return True
        else:
            print(f"  ❌ Failed to capture frame from: {rtsp_url}")
            return False
        
    except Exception as e:
        print(f"  ❌ Error processing {rtsp_url}: {e}")
        if cap is not None:
            cap.release()
        return False

def main():
    print("=" * 70)
    print("RTSP Channel Feed Capture")
    print("=" * 70)
    print(f"Base URL: {RTSP_BASE_URL}")
    print(f"Output directory: {IMAGE_DIR}")
    print(f"Attempting to connect to channels 1-32...")
    print("=" * 70)
    
    success_count = 0
    fail_count = 0
    
    for i in range(1, 33):
        # Construct RTSP URL: base_url + channel_number + "01"
        channel_url = f"{RTSP_BASE_URL}{i}01"
        
        # Create filename from RTSP URL
        filename = sanitize_filename(channel_url)
        # Use .jpg extension for image files
        if not filename.endswith('.jpg'):
            filename = filename + '.jpg'
        
        output_path = IMAGE_DIR / filename
        
        # Skip if already exists
        if output_path.exists():
            print(f"Channel {i}: {channel_url}")
            print(f"  ⚠ File already exists: {output_path}")
            continue
        
        print(f"\nChannel {i}: {channel_url}")
        if capture_frame_from_rtsp(channel_url, output_path):
            success_count += 1
        else:
            fail_count += 1
    
    print("\n" + "=" * 70)
    print(f"Summary: {success_count} successful, {fail_count} failed")
    print("=" * 70)

if __name__ == "__main__":
    main()

