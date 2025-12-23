#!/bin/bash

# Build the Docker image
echo "Building Docker image..."
docker build -t discovery-nvr .

# Run the container with host network mode (required for network scanning)
echo "Running discovery container..."
docker run -it --rm --network host \
  -v "$(pwd):/app" \
  -v /var/run/tailscale:/var/run/tailscale \
  -v /usr/bin/tailscale:/usr/bin/tailscale \
  -e HOST_USER="$(logname 2>/dev/null || whoami)" \
  discovery-nvr

