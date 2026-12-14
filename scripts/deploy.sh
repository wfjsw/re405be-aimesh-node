#!/bin/sh
# Build and install the node on an RE405BE. Run from the repository root or
# anywhere else; paths are resolved relative to this script.
set -eu
HOST=${HOST:-192.168.50.119}
USER=${USER:-root}
PORT=${PORT:-22}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="$ROOT/target/aarch64-unknown-linux-musl/release/aimesh-node"
CFG=${CFG:-"$ROOT/config/aimesh-node.json"}

[ -f "$BIN" ] || { echo "build first: cargo build --release --target aarch64-unknown-linux-musl"; exit 1; }
[ -f "$CFG" ] || { echo "config missing: cp config/aimesh-node.example.json config/aimesh-node.json"; exit 1; }

LOCAL_MD5=$(md5sum "$BIN" | awk '{print $1}')
REQUIRED_KB=$(( ($(wc -c < "$BIN") + 1023) / 1024 + 64 ))

SSH=${SSH:-"ssh -p $PORT -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa"}
SCP=${SCP:-"scp -O -P $PORT -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa"}
if [ -n "${SSHPASS:-}" ]; then
    SSH="sshpass -p $SSHPASS $SSH"
    SCP="sshpass -p $SSHPASS $SCP"
fi

$SSH "$USER@$HOST" 'mkdir -p /tp_data/nodepkg /etc/init.d'
$SCP "$BIN" "$USER@$HOST:/tp_data/nodepkg/aimesh-node.new"
$SCP "$CFG" "$USER@$HOST:/tp_data/nodepkg/aimesh-br.json.new"
$SCP "$ROOT/init.d/aimesh-node" "$USER@$HOST:/etc/init.d/S97aimesh.new"
$SSH "$USER@$HOST" "EXPECTED_MD5=$LOCAL_MD5 REQUIRED_KB=$REQUIRED_KB sh -s" <<'REMOTE'
set -eu
BIN=/tp_data/nodepkg/aimesh-node
NEW="$BIN.new"
chmod 755 "$NEW" /etc/init.d/S97aimesh.new
chmod 600 /tp_data/nodepkg/aimesh-br.json.new
avail=$(df -Pk /tp_data | awk 'NR == 2 {print $4}')
avail=${avail:-0}
if [ "$avail" -lt "$REQUIRED_KB" ]; then
    echo "insufficient /tp_data space: ${avail}K free, need ${REQUIRED_KB}K" >&2
    rm -f "$NEW"
    exit 1
fi
actual=$(md5sum "$NEW" | awk '{print $1}')
if [ "$actual" != "$EXPECTED_MD5" ]; then
    echo "binary md5 mismatch: $actual != $EXPECTED_MD5" >&2
    rm -f "$NEW"
    exit 1
fi
# Atomic replacement: never cp over the live binary.
mv -f "$NEW" "$BIN"
mv -f /tp_data/nodepkg/aimesh-br.json.new /tp_data/nodepkg/aimesh-br.json
mv -f /etc/init.d/S97aimesh.new /etc/init.d/S97aimesh
cp /tp_data/nodepkg/aimesh-br.json /tmp/aimesh-br.json
REMOTE

if [ "${START:-0}" = 1 ]; then
    $SSH "$USER@$HOST" '/etc/init.d/S97aimesh restart'
fi
echo "deployed to $HOST; start with: $SSH $USER@$HOST /etc/init.d/S97aimesh start"
