# usbeth

A Gh0st OS 0.7 app for the Cardputer Zero. Toggle a point-to-point USB Ethernet link and see the device address, cable state, observed peer IP/MAC, transfer counters and link speed. Current build: 0.2.0.

## Try it

Install the ARM64 package on Gh0st OS with:

    sudo apt install ./usbeth_0.2.0_arm64.deb

Eject any attached USB storage first. Set the side USB switch to **Slave** and plug a data cable into the **right-hand USB-C2 port** and your host (for example Pi4). In **usbeth**, select **Turn on USB Ethernet** and confirm with the Cardputer device password. You can also enable usbeth in Host mode, then switch to Slave without rebooting. Like [Gh0st Keyboard](https://github.com/therezor/CardPuterZeroOS/blob/v0.7.0/crates/gh0st-keyboard/src/link/usb.rs), it uses the live USB controller state and only reports Host mode when the controller is unattached and the onboard hub is present. The built-in USB keyboard and other active gadgets must be turned off first. The cable uses CDC ECM Ethernet, intended for Linux and macOS. Windows and mobile hosts are not part of this first version.

Leave the host's **USB Ethernet interface** set to **Automatic (DHCP)**. If you already made a manual profile for usbeth, switch only that profile to automatic. The Cardputer assigns its single peer **172.31.254.1/30** and keeps **172.31.254.2/30** for itself. It does not advertise a gateway or DNS, so the host keeps its normal Wi-Fi or Ethernet for internet. To test, run `ping -c 3 172.31.254.2` from the host.

**USB peers** reports hosts seen by the kernel, not a scan or proof of every cable device. Ping once to populate the neighbour table. Press 7 to refresh, although the view also refreshes while foregrounded. **Link details** shows speed, counters and whether usbeth’s guard is active.

**Turn off USB Ethernet** stops DHCP, detaches the gadget and removes its own firewall table. Closing the app leaves the link up so it can be monitored later; rebooting starts with the link off. In Slave mode the hardware disconnects the USB-A and Ethernet hub, so USB-A storage isn't available at the same time.

## Scope

DHCP is scoped to usbeth0 and stops when the link is turned off. You need the Debian `dnsmasq-base` package (not the system-wide `dnsmasq` service). No SSH, DNS service, internet sharing, default route, forwarding, or LAN changes are enabled. The Cardputer firewall guard permits only local DHCP and IPv4 ping from the expected host address and otherwise denies traffic from usbeth; usbeth is not yet a package-upload service. No password is persisted. The system helper accepts only status, enable and disable, checks the actual socket peer, and requires a device administrator password for changes. It binds only its own gadget and refuses a busy controller or overlapping subnet. It does not change existing firewall rules. The separate setup service runs three fixed module loads on demand.

## Build and test

Use Gh0st's official ARM64 SDK v1 CI kit from the v0.7.0 release commit. The package includes its notices.

    GH0ST_SDK=/path/to/kit ./build-deb.sh
    python3 tests/test_usbeth.py

For the packet-level test, run `sudo unshare --net bash tests/netns.sh` on a Linux build host with dnsmasq installed. It checks a DHCP lease without default routes or DNS, no reply on a second interface, and the existing ping-only policy. The new DHCP flow still needs testing on a physical Cardputer.
