#!/bin/bash

# Build the Docker image
echo "Building Docker image..."
docker build -t discovery-nvr .

# Run the container with host network mode (required for network scanning)
echo "Running discovery container..."
docker run -it --rm --network host -v "$(pwd):/app" discovery-nvr

