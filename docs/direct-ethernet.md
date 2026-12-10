# Direct Ethernet prototype

This branch demonstrates DHCP plus the existing signed offer protocol on a
separate wired subnet. It does not yet expose a Gh0st app action or change a
live interface. USB installs keep their original subnet and startup flow.

The Cardputer will use the built-in RJ45 in **Host** mode. It owns
`172.31.253.2/30`, leasing `172.31.253.1/30` to one enrolled host port MAC.
No other MAC gets a lease. The lease includes no router, DNS, or classless
routes. The USB subnet remains `172.31.254.0/30`.

Before exposing this mode in Gh0st:
- Verify the Cardputer's onboard port identity (USB hub topology, driver
  and permanent hardware address) on physical hardware. Enrol that port
  and the paired Pi4 Ethernet MAC in root-owned configuration. Never pick
  the first interface whose name starts with eth/en, or touch a Wi-Fi port.
- Operate the enrolled port in a private network namespace while the
  installer is open; refuse a port already carrying normal network
  traffic or an ambiguous match. DHCP and the receiver must both run
  inside that namespace. Never bridge it or add IP forwarding. Leave the
  other interfaces, DNS and routes alone. Restore the port on close, error
  or unplug, and verify restoration before enabling the next session.
- Keep the same signed manifest, pinned key, locally approved digest,
  offline package manager, and anti-downgrade checks as USB. Only the
  transport changes. Preview polling must stop when the waiting screen
  closes.
- On Pi4, use an automatic IPv4 profile for the enrolled filter-matched
  wired port, with no default route or DNS. Bind the host offer to that port
  and to its leased IP. Leave Wi-Fi unchanged.
- Verify cable insertion, lease, offer/reject/install, unplug cleanup and
  reconnect on both physical endpoints before shipping.

Prototype test (Linux with dnsmasq and OpenSSL):

    sudo unshare --net bash tests/wired-netns.sh

It exercises the wired path over separate disposable virtual links,
including silence for an unpaired MAC. The pinned address is configured
only in the test namespaces. The signed payload is a harmless byte fixture.
