FROM python:3.11-slim

# Install system dependencies required for OpenCV and network tools
RUN apt-get update && apt-get install -y \
    iproute2 \
    nmap \
    libgl1 \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the discovery script
COPY . .

# Run the discovery script
CMD ["python", "discovery.py"]
# CMD ["bash"]

