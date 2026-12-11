#!/usr/bin/env bash
# Build a single-file Linux binary with PyInstaller -> dist/kerbreaper
# Name + version are read from pyproject.toml (single source of truth).
set -euo pipefail
cd "$(dirname "$0")"

read -r NAME VERSION <<< "$(python3 -c "
import tomllib
p = tomllib.load(open('pyproject.toml','rb'))['project']
print(p['name'], p['version'])
")"
echo "Building $NAME $VERSION ..."

# Install the project + PyInstaller if needed (venv recommended).
if [ -z "${VIRTUAL_ENV:-}" ] && [ -d .venv ]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
fi
python3 -m pip install -q -e . pyinstaller 2>&1 | tail -2 || true

# Hidden imports impacket/ldap3 need collecting explicitly, otherwise the
# frozen binary fails at runtime with ModuleNotFoundError.
pyinstaller --noconfirm --clean --onefile \
    --name "$NAME" \
    --paths src \
    --collect-all impacket \
    --collect-all ldap3 \
    --collect-all pyasn1 \
    --hidden-import impacket.krb5.ccache \
    --hidden-import impacket.krb5.kerberosv5 \
    --hidden-import impacket.krb5.types \
    --hidden-import impacket.krb5.asn1 \
    --hidden-import impacket.spnego \
    --hidden-import impacket.smbconnection \
    --hidden-import ldap3 \
    --hidden-import rich \
    --hidden-import kerbreaper.cli \
    --hidden-import kerbreaper.kerberos \
    --hidden-import kerbreaper.ldap_client \
    --hidden-import kerbreaper.logger \
    entry.py

echo "--- smoke test ---"
./dist/"$NAME" --help
echo "Built: dist/$NAME"
