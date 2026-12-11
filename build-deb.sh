#!/usr/bin/env bash
# Build a .deb that installs the binary to /usr/local/bin/kerbreaper.
# Name + version are read from pyproject.toml (single source of truth).
# Output: dist/kerbreaper_1.0.0_amd64.deb
# This script does NOT install the package — install it yourself with:
#   sudo dpkg -i dist/kerbreaper_1.0.0_amd64.deb
set -euo pipefail
cd "$(dirname "$0")"

read -r NAME VERSION <<< "$(python3 -c "
import tomllib
p = tomllib.load(open('pyproject.toml','rb'))['project']
print(p['name'], p['version'])
")"
ARCH=amd64
PKGDIR="build/deb/${NAME}_${VERSION}_${ARCH}"
DEB="dist/${NAME}_${VERSION}_${ARCH}.deb"

# Build the binary first if it is not there yet.
if [ ! -x "dist/$NAME" ]; then
    echo "Binary dist/$NAME not found — building it first..."
    ./build.sh
fi

rm -rf "$PKGDIR"
mkdir -p "$PKGDIR/DEBIAN" "$PKGDIR/usr/local/bin" "$PKGDIR/usr/share/doc/$NAME"

cp "dist/$NAME" "$PKGDIR/usr/local/bin/$NAME"
chmod 755 "$PKGDIR/usr/local/bin/$NAME"
cp README.md "$PKGDIR/usr/share/doc/$NAME/README.md"
cp LICENSE "$PKGDIR/usr/share/doc/$NAME/copyright"

cat > "$PKGDIR/DEBIAN/control" <<EOF
Package: $NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: KerbReaper <kerbreaper@example.invalid>
Description: Kerberoast with ACL abuse capabilities (targeted Kerberoasting)
 KerbReaper queries Active Directory via LDAP for users with SPNs,
 requests Kerberos TGS tickets and prints \$krb5tgs\$ hashes in
 hashcat/John format. For users without an SPN it can set a temporary
 SPN, request the TGS, then remove the SPN again.
 Based on ShutdownRepo/targetedKerberoast (GPL-3.0).
EOF

cat > "$PKGDIR/DEBIAN/postinst" <<EOF
#!/bin/sh
set -e
echo "KerbReaper $VERSION installed to /usr/local/bin/$NAME"
echo "Run: $NAME --help"
exit 0
EOF
chmod 755 "$PKGDIR/DEBIAN/postinst"
# dpkg-deb requires the control dir (and package tree) to be <=0775;
# the workspace dirs are setgid 2770, so normalise explicitly.
chmod 755 "$PKGDIR" "$PKGDIR/DEBIAN" "$PKGDIR/usr" "$PKGDIR/usr/local" \
    "$PKGDIR/usr/local/bin" "$PKGDIR/usr/share" "$PKGDIR/usr/share/doc" \
    "$PKGDIR/usr/share/doc/$NAME"
chmod 644 "$PKGDIR/DEBIAN/control" "$PKGDIR/usr/share/doc/$NAME/README.md" \
    "$PKGDIR/usr/share/doc/$NAME/copyright"

mkdir -p dist
dpkg-deb --build "$PKGDIR" "$DEB"

echo "--- verify ---"
dpkg-deb --info "$DEB"
dpkg-deb --contents "$DEB"
echo "Built: $DEB"
