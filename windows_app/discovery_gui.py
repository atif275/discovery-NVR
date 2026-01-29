import sys
import threading
import queue
from datetime import datetime
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QPushButton, QLabel, QLineEdit, 
                             QTextEdit, QGroupBox, QProgressBar, QMessageBox)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QObject
from PyQt5.QtGui import QFont, QIcon
from windows_utils.windows_discovery import WindowsNVRDiscovery
from windows_utils.windows_common import (
    DISCOVERY_STATUS_STARTUP,
    DISCOVERY_STATUS_DISCOVERING,
    DISCOVERY_STATUS_READY_TO_ONBOARD,
    DISCOVERY_STATUS_NVR_NOT_FOUND,
    DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE,
    DISCOVERY_STATUS_NO_FEED,
    DEVICE_STATUS_ONLINE,
    DEVICE_STATUS_OFFLINE
)


class LogSignals(QObject):
    """Signals for thread-safe logging"""
    log_message = pyqtSignal(str)
    status_update = pyqtSignal(str)
    progress_update = pyqtSignal(int)
    discovery_complete = pyqtSignal(dict)


class NVRDiscoveryGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.discovery = WindowsNVRDiscovery()
        self.log_signals = LogSignals()
        self.is_discovering = False
        self.monitoring_thread = None
        
        # Connect signals
        self.log_signals.log_message.connect(self.append_log)
        self.log_signals.status_update.connect(self.update_status_label)
        self.log_signals.progress_update.connect(self.update_progress)
        self.log_signals.discovery_complete.connect(self.on_discovery_complete)
        
        self.init_ui()
        self.check_dependencies()
        
    def init_ui(self):
        """Initialize the user interface"""
        self.setWindowTitle("NVR Discovery Tool - Windows Edition")
        self.setGeometry(100, 100, 900, 700)
        
        # Central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # Title
        title_label = QLabel("Network Video Recorder Discovery Tool")
        title_font = QFont()
        title_font.setPointSize(16)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_label.setAlignment(Qt.AlignCenter)
        main_layout.addWidget(title_label)
        
        # Device Information Group
        device_group = QGroupBox("Device Information")
        device_layout = QVBoxLayout()
        
        self.device_id_label = QLabel("Device ID: Detecting...")
        self.ip_address_label = QLabel("IP Address: Detecting...")
        self.hostname_label = QLabel("Hostname: Detecting...")
        
        device_layout.addWidget(self.device_id_label)
        device_layout.addWidget(self.ip_address_label)
        device_layout.addWidget(self.hostname_label)
        device_group.setLayout(device_layout)
        main_layout.addWidget(device_group)
        
        # Credentials Group
        creds_group = QGroupBox("NVR Credentials")
        creds_layout = QVBoxLayout()
        
        # Username
        username_layout = QHBoxLayout()
        username_label = QLabel("Username(s):")
        username_label.setFixedWidth(100)
        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Enter username(s) separated by comma (e.g., admin, user)")
        username_layout.addWidget(username_label)
        username_layout.addWidget(self.username_input)
        creds_layout.addLayout(username_layout)
        
        # Password
        password_layout = QHBoxLayout()
        password_label = QLabel("Password(s):")
        password_label.setFixedWidth(100)
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Enter password(s) separated by comma (e.g., admin123, pass123)")
        self.password_input.setEchoMode(QLineEdit.Password)
        password_layout.addWidget(password_label)
        password_layout.addWidget(self.password_input)
        creds_layout.addLayout(password_layout)
        
        # Show password checkbox
        show_pass_layout = QHBoxLayout()
        show_pass_layout.addStretch()
        self.show_password_btn = QPushButton("Show Passwords")
        self.show_password_btn.setCheckable(True)
        self.show_password_btn.clicked.connect(self.toggle_password_visibility)
        show_pass_layout.addWidget(self.show_password_btn)
        creds_layout.addLayout(show_pass_layout)
        
        creds_group.setLayout(creds_layout)
        main_layout.addWidget(creds_group)
        
        # Status Group
        status_group = QGroupBox("Discovery Status")
        status_layout = QVBoxLayout()
        
        self.status_label = QLabel("Status: Ready")
        self.status_label.setStyleSheet("font-weight: bold; font-size: 12pt;")
        status_layout.addWidget(self.status_label)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        status_layout.addWidget(self.progress_bar)
        
        status_group.setLayout(status_layout)
        main_layout.addWidget(status_group)
        
        # Control Buttons
        button_layout = QHBoxLayout()
        
        self.start_btn = QPushButton("Start Discovery")
        self.start_btn.clicked.connect(self.start_discovery)
        self.start_btn.setStyleSheet("background-color: #4CAF50; color: white; font-size: 12pt; padding: 10px;")
        
        self.stop_btn = QPushButton("Stop Discovery")
        self.stop_btn.clicked.connect(self.stop_discovery)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setStyleSheet("background-color: #f44336; color: white; font-size: 12pt; padding: 10px;")
        
        self.clear_log_btn = QPushButton("Clear Log")
        self.clear_log_btn.clicked.connect(self.clear_log)
        
        button_layout.addWidget(self.start_btn)
        button_layout.addWidget(self.stop_btn)
        button_layout.addWidget(self.clear_log_btn)
        main_layout.addLayout(button_layout)
        
        # Log Display
        log_group = QGroupBox("Discovery Log")
        log_layout = QVBoxLayout()
        
        self.log_display = QTextEdit()
        self.log_display.setReadOnly(True)
        self.log_display.setStyleSheet("background-color: #1e1e1e; color: #00ff00; font-family: Consolas, monospace;")
        log_layout.addWidget(self.log_display)
        
        log_group.setLayout(log_layout)
        main_layout.addWidget(log_group)
        
        # Results Group
        results_group = QGroupBox("Discovery Results")
        results_layout = QVBoxLayout()
        
        self.results_label = QLabel("No NVRs discovered yet")
        results_layout.addWidget(self.results_label)
        
        results_group.setLayout(results_layout)
        main_layout.addWidget(results_group)
        
        # Load device info
        self.load_device_info()
        
    def check_dependencies(self):
        """Check if required dependencies are installed"""
        self.append_log("Checking dependencies...")
        
        missing_deps = []
        
        try:
            import cv2
            self.append_log("✓ OpenCV installed")
        except ImportError:
            missing_deps.append("opencv-python")
            self.append_log("✗ OpenCV not found")
        
        try:
            import requests
            self.append_log("✓ Requests installed")
        except ImportError:
            missing_deps.append("requests")
            self.append_log("✗ Requests not found")
        
        try:
            from scapy.all import ARP
            self.append_log("✓ Scapy installed")
        except ImportError:
            missing_deps.append("scapy")
            self.append_log("✗ Scapy not found")
        
        if missing_deps:
            self.append_log(f"\n⚠ Missing dependencies: {', '.join(missing_deps)}")
            self.append_log("Please run: pip install " + " ".join(missing_deps))
            QMessageBox.warning(self, "Missing Dependencies", 
                              f"Missing dependencies detected:\n{', '.join(missing_deps)}\n\n"
                              f"Please run:\npip install {' '.join(missing_deps)}")
        else:
            self.append_log("✓ All dependencies installed\n")
    
    def load_device_info(self):
        """Load and display device information"""
        device_info = self.discovery.get_device_info()
        
        self.device_id_label.setText(f"Device ID: {device_info['device_id']}")
        self.ip_address_label.setText(f"IP Address: {device_info['ip_address']}")
        self.hostname_label.setText(f"Hostname: {device_info['hostname']}")
        
        self.append_log(f"Device ID: {device_info['device_id']}")
        self.append_log(f"IP Address: {device_info['ip_address']}")
        self.append_log(f"Hostname: {device_info['hostname']}")
        self.append_log("")
    
    def toggle_password_visibility(self):
        """Toggle password visibility"""
        if self.show_password_btn.isChecked():
            self.password_input.setEchoMode(QLineEdit.Normal)
            self.show_password_btn.setText("Hide Passwords")
        else:
            self.password_input.setEchoMode(QLineEdit.Password)
            self.show_password_btn.setText("Show Passwords")
    
    def start_discovery(self):
        """Start the NVR discovery process"""
        # Get credentials
        usernames = [u.strip() for u in self.username_input.text().split(',') if u.strip()]
        passwords = [p.strip() for p in self.password_input.text().split(',') if p.strip()]
        
        if not usernames or not passwords:
            QMessageBox.warning(self, "Missing Credentials", 
                              "Please enter at least one username and password before starting discovery")
            return
        
        self.is_discovering = True
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.username_input.setEnabled(False)
        self.password_input.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        
        self.append_log("=" * 70)
        self.append_log("Starting NVR Discovery...")
        self.append_log(f"Usernames: {', '.join(usernames)}")
        self.append_log(f"Passwords: {'*' * len(passwords[0])} ({len(passwords)} password(s))")
        self.append_log("=" * 70)
        
        # Start discovery in a separate thread
        discovery_thread = threading.Thread(
            target=self.run_discovery,
            args=(usernames, passwords),
            daemon=True
        )
        discovery_thread.start()
    
    def run_discovery(self, usernames, passwords):
        """Run discovery in a separate thread"""
        try:
            self.log_signals.status_update.emit("Discovering...")
            self.log_signals.progress_update.emit(10)
            
            # Run discovery
            results = self.discovery.discover_nvrs(
                usernames=usernames,
                passwords=passwords,
                log_callback=self.thread_safe_log,
                progress_callback=self.thread_safe_progress
            )
            
            self.log_signals.discovery_complete.emit(results)
            
        except Exception as e:
            self.log_signals.log_message.emit(f"ERROR: {str(e)}")
            self.log_signals.status_update.emit("Error occurred")
            self.log_signals.progress_update.emit(0)
    
    def thread_safe_log(self, message):
        """Thread-safe logging"""
        self.log_signals.log_message.emit(message)
    
    def thread_safe_progress(self, value):
        """Thread-safe progress update"""
        self.log_signals.progress_update.emit(value)
    
    def on_discovery_complete(self, results):
        """Handle discovery completion"""
        self.is_discovering = False
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.username_input.setEnabled(True)
        self.password_input.setEnabled(True)
        self.progress_bar.setValue(100)
        
        status = results.get('status', 'UNKNOWN')
        nvrs = results.get('nvrs', [])
        
        self.append_log("=" * 70)
        self.append_log(f"Discovery Complete - Status: {status}")
        self.append_log(f"Found {len(nvrs)} NVR(s)")
        self.append_log("=" * 70)
        
        # Update status
        self.update_status_label(f"Complete: {status}")
        
        # Update results
        if len(nvrs) > 0:
            results_text = f"Found {len(nvrs)} NVR(s):\n\n"
            for i, nvr in enumerate(nvrs, 1):
                results_text += f"{i}. {nvr['ip_address']}:{nvr['port']}\n"
                results_text += f"   Status: {nvr['nvr_status']}\n"
                results_text += f"   Channels: {nvr['channels']}\n"
                results_text += f"   Format: {nvr['substream_format']}\n\n"
            self.results_label.setText(results_text)
        else:
            self.results_label.setText("No NVRs discovered")
        
        # Show completion message
        if status == DISCOVERY_STATUS_READY_TO_ONBOARD:
            QMessageBox.information(self, "Success", 
                                  f"Successfully discovered {len(nvrs)} NVR(s) with working feeds!")
        elif status == DISCOVERY_STATUS_NVR_NOT_FOUND:
            QMessageBox.warning(self, "No NVRs Found", 
                              "No NVR devices were found on the network.")
        elif status == DISCOVERY_STATUS_NVR_AUTHENTICATION_FAILURE:
            QMessageBox.warning(self, "Authentication Failed", 
                              "NVR devices found but authentication failed.\nPlease check your credentials.")
        elif status == DISCOVERY_STATUS_NO_FEED:
            QMessageBox.warning(self, "No Feed", 
                              "NVR devices found but no video feeds are accessible.")
    
    def stop_discovery(self):
        """Stop the discovery process"""
        self.is_discovering = False
        self.discovery.stop_discovery()
        self.append_log("Discovery stopped by user")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.username_input.setEnabled(True)
        self.password_input.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.update_status_label("Stopped")
    
    def append_log(self, message):
        """Append message to log display"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        formatted_message = f"[{timestamp}] {message}"
        self.log_display.append(formatted_message)
        # Auto-scroll to bottom
        self.log_display.verticalScrollBar().setValue(
            self.log_display.verticalScrollBar().maximum()
        )
    
    def update_status_label(self, status):
        """Update the status label"""
        self.status_label.setText(f"Status: {status}")
        
        # Color coding
        if "Complete" in status or "Ready" in status:
            self.status_label.setStyleSheet("font-weight: bold; font-size: 12pt; color: green;")
        elif "Error" in status or "Failed" in status:
            self.status_label.setStyleSheet("font-weight: bold; font-size: 12pt; color: red;")
        elif "Discovering" in status:
            self.status_label.setStyleSheet("font-weight: bold; font-size: 12pt; color: blue;")
        else:
            self.status_label.setStyleSheet("font-weight: bold; font-size: 12pt;")
    
    def update_progress(self, value):
        """Update progress bar"""
        self.progress_bar.setValue(value)
    
    def clear_log(self):
        """Clear the log display"""
        self.log_display.clear()
        self.append_log("Log cleared")


def main():
    app = QApplication(sys.argv)
    window = NVRDiscoveryGUI()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
