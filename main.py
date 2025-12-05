# main.py
# Entry point - run as Administrator on Windows

from core.packet_sniffer import PacketSniffer
from core.arp_analyzer import ArpAnalyzer
from core.device_table import DeviceTable
from core.attacker import Attacker
from gui.gui_main import ARPGui
from utils.logger import setup_logger

import threading
import logging
import sys

LOGGER = logging.getLogger(__name__)

def main():
    setup_logger('data/alerts.log')

    device_table = DeviceTable()
    attacker = Attacker()
    analyzer = ArpAnalyzer(device_table, attacker)
    sniffer = PacketSniffer(callback=analyzer.process_packet)

    # Start sniffing in background thread
    sniffer_thread = threading.Thread(target=sniffer.start_sniffing, daemon=True)
    sniffer_thread.start()

    # Start GUI (blocks)
    gui = ARPGui(device_table, attacker, sniffer)
    try:
        gui.run()
    except KeyboardInterrupt:
        LOGGER.info("Shutting down")
        sniffer.stop()
        sys.exit(0)

if __name__ == '__main__':
    main()