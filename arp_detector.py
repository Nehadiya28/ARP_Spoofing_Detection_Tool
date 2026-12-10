#!/usr/bin/env python3
"""
ARP Spoofing Detection Tool
Monitors network for ARP spoofing attacks in real-time
"""

from scapy.all import sniff, ARP, get_if_list
import datetime
import sys
import os

class ARPDetector:
    def __init__(self, log_file="arp_alerts.log"):
        """Initialize ARP detector with trusted table and logging"""
        self.arp_table = {}  # Trusted ARP table {IP: MAC}
        self.log_file = log_file
        self.packet_count = 0
        self.alert_count = 0
        
        # Create log file if it doesn't exist
        if not os.path.exists(self.log_file):
            with open(self.log_file, 'w') as f:
                f.write("=== ARP Spoofing Detection Log ===\n")
                f.write(f"Started: {datetime.datetime.now()}\n\n")
    
    def log_alert(self, message):
        """Write alerts to log file"""
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] {message}\n"
        
        with open(self.log_file, 'a') as f:
            f.write(log_entry)
    
    def detect_spoofing(self, ip, mac):
        """
        Analysis Engine: Compare observed packets with trusted table
        Detects inconsistencies indicating ARP spoofing
        """
        if ip in self.arp_table:
            # IP already in table - check if MAC matches
            if self.arp_table[ip] != mac:
                # MAC address changed = SPOOFING DETECTED!
                self.alert_count += 1
                self.send_alert(ip, mac, self.arp_table[ip])
                return True
        else:
            # New IP-MAC pair - add to trusted table
            self.arp_table[ip] = mac
            print(f"✓ [NEW DEVICE] IP: {ip} -> MAC: {mac}")
            self.log_alert(f"NEW DEVICE: {ip} -> {mac}")
        
        return False
    
    def send_alert(self, ip, new_mac, old_mac):
        """
        Alert System: Display and log spoofing detection
        """
        alert_msg = f"""
{'='*60}
⚠️  ARP SPOOFING DETECTED! ⚠️
{'='*60}
IP Address:     {ip}
Original MAC:   {old_mac}
New MAC:        {new_mac}
Time:           {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
Alert #:        {self.alert_count}

⚡ Possible Man-in-the-Middle (MITM) attack in progress!
{'='*60}
"""
        print(alert_msg)
        self.log_alert(f"SPOOFING ALERT #{self.alert_count}: IP={ip}, Old={old_mac}, New={new_mac}")
    
    def process_packet(self, packet):
        """
        Process each captured ARP packet
        Extracts IP and MAC, sends to analysis engine
        """
        if packet.haslayer(ARP):
            self.packet_count += 1
            
            # Extract IP and MAC from ARP packet
            ip_src = packet[ARP].psrc
            mac_src = packet[ARP].hwsrc
            
            # Analyze packet for spoofing
            self.detect_spoofing(ip_src, mac_src)
    
    def packet_capture(self, interface=None):
        """
        Packet Capture Module: Sniff ARP packets from network
        Uses Scapy to capture and filter ARP traffic
        """
        print(f"""
{'='*60}
    ARP SPOOFING DETECTION TOOL
{'='*60}
Status:         ACTIVE
Interface:      {interface if interface else 'Default'}
Log File:       {self.log_file}
{'='*60}
Monitoring network traffic... Press Ctrl+C to stop
""")
        
        try:
            # Sniff ARP packets continuously
            sniff(filter="arp", prn=self.process_packet, store=0, iface=interface)
        except PermissionError:
            print("\n❌ ERROR: Permission denied!")
            print("Run with administrator/root privileges:")
            print("  Windows: Run as Administrator")
            print("  Linux/Mac: sudo python3 arp_detector.py")
            sys.exit(1)
        except RuntimeError as e:
            # Scapy raises a RuntimeError when layer-2 packet capture isn't available
            # (common on Windows when WinPcap/Npcap is not installed)
            print("\n❌ ERROR: Packet sniffing at layer 2 is not available.")
            print(f"Reason: {e}")
            print("\nOn Windows this usually means Npcap (or WinPcap) is not installed or not available.")
            print("Please install Npcap and enable WinPcap API-compatible mode during installation.")
            print("Download: https://nmap.org/npcap/")
            print("\nInstallation steps:")
            print("  1) Download and run the Npcap installer as Administrator.")
            print("  2) If prompted, enable 'Install Npcap in WinPcap API-compatible Mode'.")
            print("  3) Reboot if the installer requests it.")
            print("  4) Run this script from an Administrator PowerShell:")
            print("       python arp_detector.py")
            sys.exit(1)
    
    def show_statistics(self):
        """Display detection statistics"""
        print(f"""
{'='*60}
DETECTION STATISTICS
{'='*60}
Total Packets Captured:     {self.packet_count}
Devices in ARP Table:       {len(self.arp_table)}
Spoofing Alerts:            {self.alert_count}
{'='*60}
""")
        
        if self.arp_table:
            print("\nTrusted ARP Table:")
            print(f"{'IP Address':<20} {'MAC Address':<20}")
            print("-" * 40)
            for ip, mac in self.arp_table.items():
                print(f"{ip:<20} {mac:<20}")
    
    def list_interfaces(self):
        """List available network interfaces"""
        print("\nAvailable network interfaces:")
        interfaces = get_if_list()
        for i, iface in enumerate(interfaces, 1):
            print(f"  {i}. {iface}")
        return interfaces


def main():
    """Main function to run the ARP detector"""
    print("\n🔍 Initializing ARP Spoofing Detection Tool...\n")
    
    # Create detector instance
    detector = ARPDetector(log_file="arp_alerts.log")
    
    # List available interfaces
    interfaces = detector.list_interfaces()
    
    # Let user choose interface (or use default)
    print("\nPress Enter for default interface, or enter interface name:")
    choice = input("> ").strip()
    
    interface = choice if choice else None
    
    try:
        # Start packet capture
        detector.packet_capture(interface=interface)
    except KeyboardInterrupt:
        print("\n\n⏹️  Stopping ARP detection tool...")
        detector.show_statistics()
        print(f"\n📝 Alerts saved to: {detector.log_file}")
        print("\n✅ Detection tool stopped successfully.\n")


if __name__ == "__main__":
    main()
