# Install via direct Ethernet

This uses the Cardputer Zero's built-in RJ45 in **Host** mode, not USB-C
gadget Ethernet in Slave mode. Use a cable directly between the Cardputer
and the development computer. Don't attach an installer session to a LAN
or switch. The app asks to approve unknown signing keys and still requires separate approval
and the device password for every install.

## Pair from the Cardputer

Switch to Host mode, open **Install via Ethernet**, then choose to find
the wired computer. Connect a direct cable to a port using automatic
IPv4, or reconnect the cable if the computer already tried DHCP before
the pairing screen opened. Compare the detected Ethernet MAC with the
sender's wired MAC and confirm it on the Cardputer. No Cardputer terminal
is needed. Setup only inspects the onboard hub's first port ([M5Stack
wiring](https://docs.m5stack.com/en/CardputerZero#usb-20)) and does not
give out an address until the peer is confirmed. For adapters with a
changing MAC, the hardware path, driver and USB chipset identify the port.

On the sending computer, use a DHCP client profile for this port with
no default route or DNS. The app does not configure the sender's OS.
Pairing the cable does not approve the sender's app signing key.

## Manual provisioning (alternative for administrators)

Enrol the onboard CPZ port and the development computer's wired port.
There is no automatic selection of an arbitrary Ethernet or Wi-Fi device.

1. With the Cardputer in Host mode, inspect its onboard port's sysfs
   link at `/sys/class/net/<port>/device`, the `driver` symlink there,
   and `address` and `addr_assign_type` for the port. Establish that
   this is the built-in RJ45 (unplug any extra USB Ethernet adapters;
   check carrier with the direct cable). Use the built-in hub's USB
   interface identifier, the driver basename, and the port's permanent
   MAC (`addr_assign_type` must be 0). Use the *wired* MAC of the
   development host, not its Wi-Fi address. Do not substitute the example
   values below.
2. Provision `/etc/usbtools/direct-ethernet.json`, root-owned and mode
   `0600`. Ethernet pairing is separate from the app’s signing-key approvals.

   ```json
   {
     "usb_interface": "1-1.2:1.0",
     "driver": "example_driver",
     "device_mac": "02:00:00:00:00:02",
     "peer_mac": "02:00:00:00:00:01"
   }
   ```

3. Leave the CPZ wired interface unconfigured (no IP, bridge or routes).
   Prevent its network manager from auto-configuring the enrolled port
   if needed. Pin a dedicated DHCP client profile on the development host
   to its wired MAC, with no default route, DHCP-provided DNS, DHCP routes
   or IPv6. On NetworkManager, the IPv4 settings are `method auto`,
   `never-default yes`, `ignore-auto-dns yes` and
   `ignore-auto-routes yes`. Keep the existing Wi-Fi profile as-is.

## Send an app

1. On the Cardputer, open **zervelop tools → Install via Ethernet** and enable
   the session. The Cardputer configures only the paired port in a
   private network namespace. It uses `172.31.253.2/30` and leases
   `172.31.253.1/30` to the paired host. No gateway, DNS, IPv6 or forwarding.
2. When the sender has a lease, start `tools/offer.py --transport wired`
   with its wired interface, explicit package/version, and the existing
   signing key. If a host firewall rule is needed, limit it to the wired
   interface, source `.2`, destination `.1`, TCP 8765, and the run time.
3. Approve the signed offer on the Cardputer. Back out to close the
   session; loss of carrier or the 15-minute limit also shuts it down.
   The kernel returns the physical port from the private namespace when
   the service exits. USB keeps its own settings and subnet.

## Verification

```sh
sudo unshare --net bash tests/wired-netns.sh
sudo unshare --mount --net bash tests/wired-session.sh
sudo unshare --net bash tests/pairing-netns.sh
```

The tests exercise paired DHCP, refusal of an already configured port,
the signed package relay, and session shutdown after cable disconnect.
The latter uses veth devices, not a real Cardputer, so physical hub
identity, lease acquisition and port restoration still need a hardware test.

### Manage the RJ45 pairing

Open **Approved computers → Paired Ethernet computer** to see the saved wired
MAC and the installer link status. The port pairs with one computer at a time.
**Forget pairing** requires the device password, stops the wired session and
lets you pair another computer. It does not revoke the separate signing key;
forget that entry under **Approved computers** if you also want to revoke trust.
An administrator-provisioned pairing is shown as read-only.
