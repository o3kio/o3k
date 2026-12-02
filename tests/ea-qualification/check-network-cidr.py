#!/usr/bin/env python3
"""Reject a candidate /24 overlapping libvirt networks, routes, or addresses."""
import ipaddress
import pathlib
import sys
import xml.etree.ElementTree as ET

candidate = ipaddress.ip_network(sys.argv[1], strict=True)
for path in sys.argv[2:-2]:
    root = ET.parse(path).getroot()
    for node in root.findall(".//ip"):
        address = node.get("address")
        if not address:
            continue
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            raise SystemExit(f"malformed libvirt network address: {address}")
        if parsed.version != 4:
            continue
        prefix = node.get("prefix")
        netmask = node.get("netmask")
        if not prefix and not netmask:
            raise SystemExit(f"libvirt network address has no prefix: {address}")
        try:
            existing = ipaddress.ip_network(f"{address}/{prefix or netmask}", strict=False)
        except ValueError:
            raise SystemExit(f"malformed libvirt network prefix: {address}")
        if candidate.overlaps(existing):
            raise SystemExit(f"campaign CIDR overlaps defined libvirt network: {existing}")
for path in sys.argv[-2:]:
    for field in pathlib.Path(path).read_text(encoding="utf-8").split():
        try:
            existing = ipaddress.ip_network(field, strict=False)
        except ValueError:
            continue
        if candidate.overlaps(existing):
            raise SystemExit(f"campaign CIDR overlaps host route/interface: {field}")
