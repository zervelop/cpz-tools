"""Fixed-address, paired-peer DHCP policy for the direct Ethernet prototype.

This module emits config only. It never reconfigures the host network and
is not enabled or packaged by the USB controller yet.
"""
import re

from cable import DirectEthernetHTTP as transport


def dhcp_config(peer_mac):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", peer_mac):
        raise ValueError("Expected the peer wired port's MAC address.")
    if int(peer_mac[:2], 16) & 1 or peer_mac == "00:00:00:00:00:00":
        raise ValueError("Expected a unicast hardware address.")
    interface = transport.iface.rstrip(bytes(1)).decode("ascii")
    return f"""port=0
interface={interface}
except-interface=lo
bind-interfaces
dhcp-range={transport.device_ip},static,255.255.255.252,1h
dhcp-host={peer_mac.lower()},id:*,{transport.host_ip}
dhcp-ignore=tag:!known
dhcp-lease-max=1
leasefile-ro
no-ping
dhcp-option=option:router
dhcp-option=option:dns-server
dhcp-option=12
user=nobody
"""
