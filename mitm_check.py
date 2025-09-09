#!/usr/bin/env python3
import argparse
import ipaddress
import json
import logging
import os
import queue
import signal
import socket
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime

from logging.handlers import RotatingFileHandler

from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.panel import Panel

try:
	from scapy.all import ARP, Ether, IP, UDP, DNS, DNSRR, sniff, sr1, conf, get_if_hwaddr
except Exception as e:
	print("[!] Missing scapy or failed to import: ", e)
	print("    Install deps: pip install -r requirements.txt")
	sys.exit(1)

try:
	import netifaces
except Exception as e:
	print("[!] Missing netifaces: ", e)
	print("    Install deps: pip install -r requirements.txt")
	sys.exit(1)

console = Console()

DEFAULT_LOG_FILE = os.path.join(os.getcwd(), "mitm-check.log")

class SafeSet(defaultdict):
	def __init__(self):
		super().__init__(set)


def get_default_gateway():
	gateways = netifaces.gateways()
	default_gw = gateways.get('default', {})
	# Prefer IPv4 default gateway
	gw_info = default_gw.get(netifaces.AF_INET)
	if not gw_info:
		return None, None
	gw_ip, iface = gw_info[0], gw_info[1]
	return gw_ip, iface


def resolve_mac(ip_addr: str, iface: str, timeout: int = 2) -> str | None:
	"""Actively resolve a MAC for an IP via ARP who-has."""
	try:
		pkt = ARP(pdst=ip_addr)
		ans = sr1(pkt, timeout=timeout, verbose=False, iface=iface)
		if ans and ans.haslayer(ARP):
			return ans[ARP].hwsrc
		return None
	except PermissionError:
		console.print("[red]Root privileges required to send ARP. Try with sudo.[/red]")
		raise
	except Exception:
		return None


def get_local_cidr(iface: str) -> ipaddress.IPv4Network | None:
	addrs = netifaces.ifaddresses(iface)
	ipv4 = addrs.get(netifaces.AF_INET)
	if not ipv4:
		return None
	info = ipv4[0]
	ip = info.get('addr')
	netmask = info.get('netmask')
	if not ip or not netmask:
		return None
	# derive prefix length from netmask
	try:
		cidr = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
		return cidr
	except Exception:
		return None


def setup_logger(log_file: str, verbose: bool) -> logging.Logger:
	logger = logging.getLogger("mitm-check")
	logger.setLevel(logging.DEBUG if verbose else logging.INFO)
	fmt = logging.Formatter('%(asctime)s %(levelname)s %(message)s')

	file_handler = RotatingFileHandler(log_file, maxBytes=2 * 1024 * 1024, backupCount=3)
	file_handler.setFormatter(fmt)
	file_handler.setLevel(logging.DEBUG)
	logger.addHandler(file_handler)

	stream_handler = logging.StreamHandler(sys.stdout)
	stream_handler.setFormatter(fmt)
	stream_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
	logger.addHandler(stream_handler)

	return logger


class ThreatIntel:
	"""Simple in-memory state for expectations and anomalies."""
	def __init__(self):
		self.gateway_ip: str | None = None
		self.gateway_mac_expected: str | None = None
		self.iface: str | None = None
		self.ip_to_mac: dict[str, str] = {}
		self.suspicions: list[dict] = []
		self.arps_seen: int = 0
		self.dns_seen: int = 0

	def record_suspicion(self, kind: str, details: dict):
		entry = {
			"time": datetime.utcnow().isoformat() + "Z",
			"type": kind,
			"details": details,
		}
		self.suspicions.append(entry)


def detect_arp_spoof(pkt, intel: ThreatIntel, logger: logging.Logger):
	if not pkt.haslayer(ARP):
		return
	intel.arps_seen += 1
	arp = pkt[ARP]
	arp_op = arp.op  # 1=request, 2=reply
	sender_ip = arp.psrc
	sender_mac = arp.hwsrc
	target_ip = arp.pdst

	# Learn normal mappings
	if sender_ip not in intel.ip_to_mac:
		intel.ip_to_mac[sender_ip] = sender_mac
	else:
		if intel.ip_to_mac[sender_ip] != sender_mac:
			logger.warning(f"ARP anomaly: {sender_ip} changed MAC {intel.ip_to_mac[sender_ip]} -> {sender_mac}")
			intel.record_suspicion("arp_mac_change", {
				"ip": sender_ip,
				"old_mac": intel.ip_to_mac[sender_ip],
				"new_mac": sender_mac,
				"target_ip": target_ip,
				"op": int(arp_op),
			})
			intel.ip_to_mac[sender_ip] = sender_mac

	# Gateway-specific check
	if intel.gateway_ip and sender_ip == intel.gateway_ip and intel.gateway_mac_expected:
		if sender_mac.lower() != intel.gateway_mac_expected.lower():
			logger.error(f"Gateway MAC mismatch: {sender_ip} expected {intel.gateway_mac_expected} got {sender_mac}")
			intel.record_suspicion("gateway_mac_mismatch", {
				"gateway_ip": sender_ip,
				"expected_mac": intel.gateway_mac_expected,
				"observed_mac": sender_mac,
				"target_ip": target_ip,
				"op": int(arp_op),
			})


class LiveView:
	def __init__(self, intel: ThreatIntel):
		self.intel = intel

	def render(self):
		summary = Table(title="MITM Check - Live")
		summary.add_column("Metric")
		summary.add_column("Value")
		summary.add_row("Interface", self.intel.iface or "?")
		summary.add_row("Gateway", f"{self.intel.gateway_ip or '?'} ({self.intel.gateway_mac_expected or '?'})")
		summary.add_row("ARP seen", str(self.intel.arps_seen))
		summary.add_row("DNS seen", str(self.intel.dns_seen))
		summary.add_row("Suspicions", str(len(self.intel.suspicions)))

		alerts = Table(title="Recent Suspicions (last 10)")
		alerts.add_column("Time")
		alerts.add_column("Type")
		alerts.add_column("Details")
		for entry in self.intel.suspicions[-10:]:
			details = json.dumps(entry["details"], ensure_ascii=False)
			alerts.add_row(entry["time"], entry["type"], details)

		return Panel.fit(Panel(summary), title="Overview") if not self.intel.suspicions else Panel.fit(alerts, title="Alerts")


def handle_dns(pkt, intel: ThreatIntel, logger: logging.Logger):
	if pkt.haslayer(DNS) and pkt.getlayer(DNS).an:
		intel.dns_seen += 1
		dns = pkt[DNS]
		for i in range(dns.ancount):
			ans = dns.an[i]
			if isinstance(ans, DNSRR) and ans.type == 1:  # A record
				dname = ans.rrname.decode(errors='ignore').rstrip('.')
				ip = ans.rdata
				# Heuristic: if a popular domain points inside local CIDR, flag
				if intel.gateway_ip and intel.iface:
					cidr = get_local_cidr(intel.iface)
					if cidr and isinstance(ip, str):
						try:
							addr = ipaddress.ip_address(ip)
							if addr in cidr:
								logger.warning(f"DNS anomaly: {dname} resolved to local address {ip}")
								intel.record_suspicion("dns_local_resolution", {"domain": dname, "ip": ip})
						except ValueError:
							pass


def main():
	parser = argparse.ArgumentParser(description="Detect potential MITM on local network (ARP spoofing, DNS anomalies)")
	parser.add_argument("--iface", help="Network interface to use (default: system default)")
	parser.add_argument("--log", default=DEFAULT_LOG_FILE, help=f"Log file path (default: {DEFAULT_LOG_FILE})")
	parser.add_argument("--no-live", action="store_true", help="Disable live console view")
	parser.add_argument("--verbose", action="store_true", help="Verbose logging")
	args = parser.parse_args()

	gw_ip, default_iface = get_default_gateway()
	iface = args.iface or default_iface
	if not iface:
		console.print("[red]No default interface found. Specify with --iface[/red]")
		sys.exit(1)

	logger = setup_logger(args.log, args.verbose)
	intel = ThreatIntel()
	intel.iface = iface
	intel.gateway_ip = gw_ip

	if gw_ip:
		try:
			mac = resolve_mac(gw_ip, iface)
			intel.gateway_mac_expected = mac
			if mac:
				logger.info(f"Gateway {gw_ip} has MAC {mac}")
		except PermissionError:
			return 1
	else:
		logger.warning("No IPv4 default gateway detected.")

	stop_event = threading.Event()

	def sigint_handler(signum, frame):
		stop_event.set()
		logger.info("Stopping...")

	signal.signal(signal.SIGINT, sigint_handler)
	signal.signal(signal.SIGTERM, sigint_handler)

	# Sniffing callback
	def on_packet(pkt):
		try:
			detect_arp_spoof(pkt, intel, logger)
			handle_dns(pkt, intel, logger)
		except Exception as e:
			logger.debug(f"Exception in packet handler: {e}")

	# Start sniffing thread
	def sniff_thread():
		# BPF filter for ARP or UDP/53
		flt = "arp or (udp port 53)"
		try:
			sniff(filter=flt, prn=on_packet, store=False, iface=iface, stop_filter=lambda p: stop_event.is_set())
		except PermissionError:
			console.print("[red]Root privileges required to sniff. Try running with sudo.[/red]")
			stop_event.set()
			return
		except Exception as e:
			logger.error(f"Sniff error: {e}")
			stop_event.set()

	worker = threading.Thread(target=sniff_thread, daemon=True)
	worker.start()

	if args.no_live:
		# headless mode
		while not stop_event.is_set():
			time.sleep(0.5)
	else:
		live_view = LiveView(intel)
		with Live(auto_refresh=True, screen=False) as live:
			while not stop_event.is_set():
				live.update(live_view.render())
				time.sleep(0.5)

	return 0


if __name__ == "__main__":
	sys.exit(main())
