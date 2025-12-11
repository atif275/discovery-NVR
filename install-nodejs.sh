#!/bin/bash
# Install Node.js 20.x on Ubuntu (for Jetson/edge devices)

# Update package list
sudo apt-get update

# Install curl if not already installed
sudo apt-get install -y curl

# Install Node.js 20.x from NodeSource
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs

# Verify installation
echo "Node.js version:"
node --version
echo "npm version:"
npm --version

