import os
from datetime import datetime

# Constants
MAX_LOG_SIZE = 50 * 1024 * 1024  # 50MB
MAX_LOGS = 3

# Global dictionary to store open log files and their indices
log_files = {}
log_file_indices = {}

def create_dir_if_not_exists(path):
    """Create directory if it doesn't exist"""
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)
        return True
    return True

def get_file_size(filename):
    """Get file size in bytes"""
    try:
        return os.path.getsize(filename)
    except:
        return 0

def rotate_log_files(log_file_path):
    """Rotate log files when size exceeds limit"""
    # Check size
    size = get_file_size(log_file_path)
    if size < MAX_LOG_SIZE:
        return True
    
    # Close current file
    if log_file_path in log_files:
        log_files[log_file_path].close()
    
    # Get current index for this log file
    if log_file_path not in log_file_indices:
        log_file_indices[log_file_path] = 0
    
    # Backup current file
    log_file_indices[log_file_path] = (log_file_indices[log_file_path] + 1) % MAX_LOGS
    new_path = f"{log_file_path}_{log_file_indices[log_file_path]}"
    os.rename(log_file_path, new_path)
    
    # Create new file
    log_files[log_file_path] = open(log_file_path, "w")
    return True

def setup_logging(log_file_path):
    """Setup logging directory and file"""
    # Create logs directory
    logs_dir = os.path.dirname(log_file_path)
    create_dir_if_not_exists(logs_dir)
    
    # Open log file
    log_files[log_file_path] = open(log_file_path, "a")
    return True

def log_message(log_file_path, message):
    """Log message with timestamp to specified log file"""
    # Setup logging if file not opened yet
    if log_file_path not in log_files:
        setup_logging(log_file_path)

    # rotate_log_files(log_file_path)
    
    # Get timestamp
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Write message
    formatted_message = f"[{timestamp}] {message}\n"
    log_files[log_file_path].write(formatted_message)
    log_files[log_file_path].flush()