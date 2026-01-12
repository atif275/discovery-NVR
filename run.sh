#!/bin/bash

if [ "$1" == "--clean" ] && [ "$2" == "1" ]; then
    echo "Cleaning logs directory..."
    sudo rm -rf logs/*
    echo "Logs directory cleaned."
fi

mkdir -p logs

ARCH=$(uname -m)

if [ "$ARCH" = "aarch64" ]; then
    DOCKERFILE="Dockerfile"
    COMPOSE_FILE="docker-compose.jetson.yml"
    echo "Detected Jetson (aarch64). Using: $COMPOSE_FILE"
else
    DOCKERFILE="Dockerfile"
    COMPOSE_FILE="docker-compose.yml"
    echo "Detected x86_64. Using: $COMPOSE_FILE"
fi

echo "Building Docker image..."
docker build -f $DOCKERFILE -t discovery-nvr .

export HOST_USER=$(logname 2>/dev/null || whoami)

# Get Tailscale info from host (for Docker containers that can't run snap)
echo "Getting Tailscale information from host..."

# Try regular tailscale first, then snap version
if command -v tailscale &> /dev/null && [ ! -L "$(command -v tailscale)" ] || [ "$(readlink -f $(command -v tailscale))" != "/usr/bin/snap" ]; then
    # Regular tailscale installation (apt/binary)
    export TAILSCALE_IP=$(tailscale ip -4 2>/dev/null)
    export TAILSCALE_MACHINE_NAME=$(tailscale status --peers=false 2>/dev/null | head -1 | awk '{print $2}')
else
    # Snap installation
    export TAILSCALE_IP=$(sudo /snap/bin/tailscale ip -4 2>/dev/null)
    export TAILSCALE_MACHINE_NAME=$(sudo /snap/bin/tailscale status --peers=false 2>/dev/null | head -1 | awk '{print $2}')
fi

echo "Tailscale IP: $TAILSCALE_IP"
echo "Tailscale Machine Name: $TAILSCALE_MACHINE_NAME"

echo "Running discovery container..."
docker compose -f $COMPOSE_FILE up -d

