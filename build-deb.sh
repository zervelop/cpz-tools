#!/bin/sh
set -eu
cd "$(dirname "$0")"
kit=$(realpath "${GH0ST_SDK:?Set GH0ST_SDK to the unpacked ARM64 SDK kit}")
pkg=usbeth
launcher=usbtools
ver=$(sed -n 's/^Version: //p' control)
dest="$PWD/dist/${launcher}_${ver}_arm64.deb"
test -f "$kit/lib/libgh0st_app.so.1"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
chmod 0755 "$root"
r="$root/root"
launch="$r/usr/share/APPLaunch"
app="$launch/apps/$launcher"
doc="$r/usr/share/doc/$pkg"
install -d "$root/control" "$launch/applications" "$launch/bin" "$launch/share/images" "$app/vendor/gh0st_app" "$doc" dist
install -m0644 app.py client.py "$app/"
printf '%s\n' "$ver" > "$app/version"
chmod 0644 "$app/version"
install -d "$r/usr/lib/$pkg" "$r/usr/lib/systemd/system" "$r/etc/pam.d" "$r/usr/lib/NetworkManager/conf.d"
install -m0644 system/usbeth.py system/cable.py system/keys.py system/pairing.py system/wired.py system/wired-session.py system/dhcp.conf "$r/usr/lib/$pkg/"
install -m0644 system/*.socket system/*.service "$r/usr/lib/systemd/system/"
install -m0644 system/90-usbeth-unmanaged.conf "$r/usr/lib/NetworkManager/conf.d/"
install -m0644 system/pam "$r/etc/pam.d/$pkg"
install -m0755 system/preinst system/postinst system/prerm "$root/control/"
install -m0644 "$kit"/python/gh0st_app/*.py "$kit/python/gh0st_app/py.typed" "$kit/lib/libgh0st_app.so.1" "$app/vendor/gh0st_app/"
install -m0644 "$launcher.desktop" "$launch/applications/"
install -m0644 icon.png "$launch/share/images/$launcher.png"
install -m0644 "$kit/NOTICES.txt" "$doc/gh0st-app-NOTICES.txt"
install -m0644 README.md docs/direct-ethernet.md "$doc/"
install -m0644 control "$root/control/control"
cat > "$launch/bin/$launcher" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/share/APPLaunch/apps/usbtools/app.py "$@"
EOF
chmod 0755 "$launch/bin/$launcher"
(
  cd "$root"
  printf '2.0\n' > debian-binary
  tar --format=gnu --sort=name --owner=0 --group=0 --numeric-owner -C control -cf - . | gzip -n > control.tar.gz
  tar --format=gnu --sort=name --owner=0 --group=0 --numeric-owner -C root -cJf data.tar.xz .
  ar rcD "$dest" debian-binary control.tar.gz data.tar.xz
)
sha256sum "$dest"
