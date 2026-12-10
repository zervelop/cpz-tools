# usbeth

A Gh0st OS 0.7 app for the Cardputer Zero. Toggle a point-to-point USB Ethernet link and see the device address, cable state, observed peer IP/MAC, transfer counters and link speed. Current build: 0.1.1.

## Try it

Install the ARM64 package on Gh0st OS with:

    sudo apt install ./usbeth_0.1.1_arm64.deb

Eject any attached USB storage first. Set the side USB switch to **Slave** and plug a data cable into the **right-hand USB-C2 port** and your host (for example Pi4). In **usbeth**, select **Turn on USB Ethernet** and confirm with the Cardputer device password. You can also enable usbeth in Host mode, then switch to Slave without rebooting. Like [Gh0st Keyboard](https://github.com/therezor/CardPuterZeroOS/blob/v0.7.0/crates/gh0st-keyboard/src/link/usb.rs), it uses the live USB controller state and only reports Host mode when the controller is unattached and the onboard hub is present. The built-in USB keyboard and other active gadgets must be turned off first. The cable uses CDC ECM Ethernet, intended for Linux and macOS. Windows and mobile hosts are not part of this first version.

On the Linux host, find the new interface by comparing before and after plugging in:

    ip -br link

Configure only that new interface with **172.31.254.1/30** and no gateway or DNS. If NetworkManager manages it:

    nmcli connection add type ethernet ifname YOUR_USB_INTERFACE con-name cpz-usbeth \
      ipv4.method manual ipv4.addresses 172.31.254.1/30 ipv4.never-default yes \
      ipv6.method disabled connection.autoconnect no
    nmcli connection up cpz-usbeth
    ping -c 3 172.31.254.2

Replace YOUR_USB_INTERFACE before using the command. The Cardputer uses **172.31.254.2/30**. **USB peers** reports hosts seen by the kernel, not a scan or proof of every cable device. Ping once to populate the neighbour table. Press 7 to refresh, although the view also refreshes while foregrounded. **Link details** shows speed, counters and whether usbeth’s guard is active.

**Turn off USB Ethernet** detaches the gadget and removes its own firewall table. Closing the app leaves the link up so it can be monitored later; rebooting starts with the link off. In Slave mode the hardware disconnects the USB-A and Ethernet hub, so USB-A storage isn't available at the same time.

## Scope

No SSH server, DHCP, internet sharing, default route, forwarding, or LAN changes are enabled. The Cardputer firewall guard permits only IPv4 ping from the expected host address and otherwise denies traffic from usbeth; usbeth is not yet a package-upload service. No password is persisted. The system helper accepts only status, enable and disable, checks the actual socket peer, and requires a device administrator password for changes. It binds only its own gadget and refuses a busy controller or overlapping subnet. It does not change existing firewall rules. The separate setup service runs three fixed module loads on demand.

## Build and test

Use Gh0st's official ARM64 SDK v1 CI kit from the v0.7.0 release commit. The package includes its notices.

    GH0ST_SDK=/path/to/kit ./build-deb.sh
    python3 tests/test_usbeth.py

The first build is tested with a simulated configfs, a real isolated Linux firewall test, the Gh0st simulator and Debian packaging. Actual ECM enumeration on a Cardputer needs a physical test.
