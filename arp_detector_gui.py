#!/usr/bin/env python3
"""
ARP Spoofing Detection Tool - GUI Version
Simple graphical interface for monitoring
"""

import tkinter as tk
from tkinter import scrolledtext, ttk
from scapy.all import sniff, ARP, get_if_list
import threading
import datetime


class ARPDetectorGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("ARP Spoofing Detection Tool")
        self.root.geometry("800x600")
        
        self.arp_table = {}
        self.is_running = False
        self.packet_count = 0
        self.alert_count = 0
        
        self.setup_gui()
    
    def setup_gui(self):
        """Setup GUI components"""
        # Title
        title = tk.Label(self.root, text="🔍 ARP Spoofing Detection Tool", 
                        font=("Arial", 16, "bold"))
        title.pack(pady=10)
        
        # Control Frame
        control_frame = tk.Frame(self.root)
        control_frame.pack(pady=5)
        
        # Interface selection
        tk.Label(control_frame, text="Interface:").grid(row=0, column=0, padx=5)
        self.interface_var = tk.StringVar()
        interfaces = get_if_list()
        self.interface_combo = ttk.Combobox(control_frame, textvariable=self.interface_var, 
                                           values=interfaces, width=20)
        self.interface_combo.grid(row=0, column=1, padx=5)
        if interfaces:
            self.interface_combo.current(0)
        
        # Start/Stop buttons
        self.start_btn = tk.Button(control_frame, text="▶ Start Detection", 
                                   command=self.start_detection, bg="#28a745", fg="white",
                                   font=("Arial", 10, "bold"), width=15)
        self.start_btn.grid(row=0, column=2, padx=5)
        
        self.stop_btn = tk.Button(control_frame, text="⏹ Stop Detection", 
                                 command=self.stop_detection, bg="#dc3545", fg="white",
                                 font=("Arial", 10, "bold"), width=15, state="disabled")
        self.stop_btn.grid(row=0, column=3, padx=5)
        
        # Statistics Frame
        stats_frame = tk.LabelFrame(self.root, text="Statistics", font=("Arial", 10, "bold"))
        stats_frame.pack(pady=10, padx=10, fill="x")
        
        self.packets_label = tk.Label(stats_frame, text="Packets: 0", font=("Arial", 10))
        self.packets_label.grid(row=0, column=0, padx=20, pady=5)
        
        self.devices_label = tk.Label(stats_frame, text="Devices: 0", font=("Arial", 10))
        self.devices_label.grid(row=0, column=1, padx=20, pady=5)
        
        self.alerts_label = tk.Label(stats_frame, text="Alerts: 0", font=("Arial", 10), 
                                     fg="red")
        self.alerts_label.grid(row=0, column=2, padx=20, pady=5)
        
        # Log display
        log_frame = tk.LabelFrame(self.root, text="Detection Log", font=("Arial", 10, "bold"))
        log_frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, width=90, height=20, 
                                                  font=("Courier", 9))
        self.log_text.pack(padx=5, pady=5, fill="both", expand=True)
        
        # Status bar
        self.status_label = tk.Label(self.root, text="Status: Idle", 
                                     relief=tk.SUNKEN, anchor="w")
        self.status_label.pack(side=tk.BOTTOM, fill=tk.X)
    
    def log_message(self, message, color="black"):
        """Add message to log display"""
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.update()
    
    def update_stats(self):
        """Update statistics display"""
        self.packets_label.config(text=f"Packets: {self.packet_count}")
        self.devices_label.config(text=f"Devices: {len(self.arp_table)}")
        self.alerts_label.config(text=f"Alerts: {self.alert_count}")
    
    def detect_spoofing(self, ip, mac):
        """Detect ARP spoofing"""
        if ip in self.arp_table:
            if self.arp_table[ip] != mac:
                self.alert_count += 1
                self.log_message(f"⚠️ SPOOFING ALERT! IP: {ip}, Old MAC: {self.arp_table[ip]}, New MAC: {mac}", "red")
                self.update_stats()
                return True
        else:
            self.arp_table[ip] = mac
            self.log_message(f"✓ New device: {ip} -> {mac}")
            self.update_stats()
        return False
    
    def process_packet(self, packet):
        """Process captured ARP packet"""
        if packet.haslayer(ARP) and self.is_running:
            self.packet_count += 1
            ip = packet[ARP].psrc
            mac = packet[ARP].hwsrc
            self.detect_spoofing(ip, mac)
            self.update_stats()
    
    def capture_packets(self):
        """Capture packets in background thread"""
        interface = self.interface_var.get() if self.interface_var.get() else None
        sniff(filter="arp", prn=self.process_packet, store=0, 
              stop_filter=lambda x: not self.is_running, iface=interface)
    
    def start_detection(self):
        """Start ARP detection"""
        self.is_running = True
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_label.config(text="Status: Monitoring...", bg="#28a745", fg="white")
        
        self.log_message("=== Detection Started ===")
        
        # Start capture in separate thread
        capture_thread = threading.Thread(target=self.capture_packets, daemon=True)
        capture_thread.start()
    
    def stop_detection(self):
        """Stop ARP detection"""
        self.is_running = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_label.config(text="Status: Stopped", bg="gray", fg="white")
        
        self.log_message("=== Detection Stopped ===")


def main():
    root = tk.Tk()
    app = ARPDetectorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
