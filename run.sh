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

echo "Running discovery container..."
docker compose -f $COMPOSE_FILE up -d

