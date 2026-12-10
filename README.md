# zervelop tools

The Home Screen lists this app as **zervelop**.

A Gh0st OS 0.7 app for the Cardputer Zero, formerly usbeth. The launcher and
repository are now **zervelop tools** and **cpz-tools**. Its Debian package ID
remains `usbeth` so a normal upgrade replaces the old launcher and services.

## USB Ethernet

Install with `sudo apt install ./usbtools_0.5.0_arm64.deb`. It needs
`dnsmasq-base` (not the system-wide dnsmasq service) and `openssl`.

Eject any attached Cardputer USB storage, switch to **Slave**, and connect the
**right-hand USB-C2 port** to the host with a data cable. Open **zervelop tools**
and turn on **USB Ethernet** using the Cardputer password. You can also
enable Ethernet in Host mode and then switch to Slave while running. As in
[Gh0st Keyboard](https://github.com/therezor/CardPuterZeroOS/blob/v0.7.0/crates/gh0st-keyboard/src/link/usb.rs),
the onboard hub only indicates Host when the USB device controller is
unattached. Other USB gadgets must be off.

- **DHCP server** is in the **Ethernet** menu and defaults to On. It runs only
  while Ethernet is enabled. Turn it off to set the host USB address manually
  to `172.31.254.1/30` on that interface only. zervelop tools remembers that choice.
  The Cardputer is always `172.31.254.2/30`.
- **Cable Installer** is independent of DHCP, and checks every offer's signing key.
- Turning Ethernet off disables both tools. Nothing is enabled at boot.
  Closing the app leaves the chosen tools running until disabled or rebooted.
- Open **Connection details** from the app menu for link details. USB peers uses the kernel neighbour table. Ping the Cardputer to populate
  the table. This cable advertises no gateway or DNS and does not forward traffic.

## Cable Installer

For the first setup, create an Ed25519 signing key on your trusted host:

    umask 077
    openssl genpkey -algorithm ED25519 -out cable-signer.pem
Never copy the private key to the Cardputer or repo. Existing provisioned
keys in `/etc/usbtools/trusted.pem` remain approved unless forgotten in the
app. Only sign packages you trust: accepted Debian packages can run
installation scripts as root. There is no unsigned fallback.

On the Linux host, use the USB link with DHCP or its static address and offer
one package (substitute your actual interface, package name and version):

    python3 tools/offer.py --interface YOUR_USB_INTERFACE --key cable-signer.pem \
      --package cardputer-zero-restic --version 0.5.1 cardputer-zero-restic_0.5.1_arm64.deb

The sender binds only to the selected interface at `172.31.254.1:8765`.
It serves the signed manifest, public key, and a fixed copy of the package.
The sender prints its SHA-256 public-key fingerprint. For receivers on
0.7.0 or newer, optionally add `--computer "My Pi4"` to sign a short name
alongside the offer. Omit this option when upgrading an older receiver.
If the host firewall blocks the port, allow it only on this USB interface
from `172.31.254.2`, not on LAN/Tailscale.

On the Cardputer, open **Install via USB** and approve enabling any missing
USB features. Keep the waiting screen open; it checks automatically and
prompts when a new signed offer arrives. For an unknown computer, compare
the full fingerprint with the sender, then choose **Deny**, **Allow once**,
or **Always allow**. **Allow once** applies to exactly that signed offer
on that cable path, expires within three minutes, and is consumed when the
package is staged. **Always allow** remembers the key across restarts.
Open **Approved computers** to view fingerprints and forget keys. A name
is just a label; the fingerprint identifies the key.

After key approval, review the package separately and approve with the
device password, or reject it. Leaving the waiting screen stops
checking and closes the installer connection permission, but leaves Ethernet
and DHCP alone.
The Cardputer initiates all connections; it doesn't open an SSH
or upload listener. It verifies the signature under the approved key, approved manifest,
size, SHA-256 and Debian metadata. It refuses downgrades.
Apps are limited to 32 MiB and must have
their dependencies already installed. Stop the sender with Ctrl+C. Check the
zervelop tools status for success, or `journalctl -u usbtools-install.service`
on the Cardputer for package-manager errors.

### Update zervelop tools itself

Install 0.4.0 locally once, for example from the SD card. From that version
on, Pi4 can offer a newer zervelop tools build through the same workflow:

    python3 tools/offer.py --interface YOUR_USB_INTERFACE --key cable-signer.pem \
      --self-update --package usbeth --version NEW_VERSION usbtools_NEW_VERSION_arm64.deb

In **Install via USB**, wait for the offer and approve it with the device
password. The fully verified package is staged before the app acknowledges
the request. The package upgrade then disconnects Ethernet, DHCP and Cable
Installer; it does not fetch anything else. Reopen zervelop tools to pick up
the new version and re-enable any tools you need. Equal or older zervelop tools
versions are rejected. No SSH or new listener is required.

## Build and test

    GH0ST_SDK=/path/to/gh0st-app-sdk-1-arm64 ./build-deb.sh
    python3 -B tests/test_usbeth.py
    sudo unshare --net bash tests/netns.sh
    sudo unshare --net bash tests/cable-netns.sh

The build uses the Gh0st ARM64 SDK v1. The packet test isolates its virtual
links from the host. No system-wide network rules are changed.

For the built-in RJ45 installer, see [Direct Ethernet](docs/direct-ethernet.md).
