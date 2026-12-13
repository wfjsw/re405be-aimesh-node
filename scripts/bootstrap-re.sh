#!/bin/sh
# Prepare an RE405BE for deployment. Run as root on the RE, not on the host.
# This script does not install the aimesh-node application.
set -eu

# Some RE images do not include /sbin in the default PATH.
PATH=/sbin:/usr/sbin:/bin:/usr/bin
export PATH

fail() {
    echo "bootstrap-re: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
grep -F ' /tp_data ubifs ' /proc/mounts >/dev/null || \
    fail "/tp_data is not a mounted UBIFS filesystem"
command -v uci >/dev/null 2>&1 || fail "uci is not available"
command -v passwd >/dev/null 2>&1 || fail "passwd is not available"
[ -x /etc/init.d/dropbear ] || fail "/etc/init.d/dropbear is missing"

if [ -n "${RE_ROOT_PASSWORD:-}" ]; then
    # BusyBox passwd reads the new password twice from standard input.
    printf '%s\n%s\n' "$RE_ROOT_PASSWORD" "$RE_ROOT_PASSWORD" | passwd root
else
    passwd root
fi

# This dropbear build uses getpwnam/crypt, not getspnam. If passwd only wrote
# /etc/shadow, mirror root's hash into /etc/passwd as well.
root_hash=$(awk -F: '$1 == "root" { print $2 }' /etc/shadow)
root_field=$(awk -F: '$1 == "root" { print $2 }' /etc/passwd)
if [ "$root_field" = "x" ] && [ -n "$root_hash" ] && [ "$root_hash" != "x" ]; then
    sed -i "s|^root:x:|root:$root_hash:|" /etc/passwd
fi

mkdir -p /tp_data/ovl/etc/upper /tp_data/ovl/etc/work

# Do not replace an existing section or any other stock fstab settings.
if ! uci -q get fstab.etcovl >/dev/null; then
    uci set fstab.etcovl=mount
    uci set fstab.etcovl.options='lowerdir=/etc,upperdir=/tp_data/ovl/etc/upper,workdir=/tp_data/ovl/etc/work'
    uci set fstab.etcovl.device='/tp_data/ovl'
    uci set fstab.etcovl.enabled_fsck='0'
    uci set fstab.etcovl.target='/etc'
    uci set fstab.etcovl.enabled='1'
    uci set fstab.etcovl.fstype='overlay'
    uci commit fstab
fi

expect_uci() {
    key=$1
    expected=$2
    actual=$(uci -q get "$key") || fail "missing UCI option $key"
    [ "$actual" = "$expected" ] || \
        fail "$key is '$actual', expected '$expected' (existing configuration was not changed)"
}

# Validate, rather than overwrite, a pre-existing mount configuration.
expect_uci fstab.etcovl.options 'lowerdir=/etc,upperdir=/tp_data/ovl/etc/upper,workdir=/tp_data/ovl/etc/work'
expect_uci fstab.etcovl.device '/tp_data/ovl'
expect_uci fstab.etcovl.target '/etc'
expect_uci fstab.etcovl.fstype 'overlay'
expect_uci fstab.etcovl.enabled '1'

# Do not rely on a stock account's web-login setting or a nonstandard port.
uci -q get dropbear.dropbear || uci set dropbear.dropbear=dropbear
uci set dropbear.dropbear.RootLogin=on
uci set dropbear.dropbear.RootPasswordAuth=on
uci set dropbear.dropbear.PasswordAuth=on
uci set dropbear.dropbear.SysAccountLogin=on
uci set dropbear.dropbear.Port=22
uci commit dropbear
/etc/init.d/dropbear enable
/etc/init.d/dropbear restart
pidof dropbear >/dev/null 2>&1 || fail "dropbear did not start"
ls /etc/rc.d/S*dropbear >/dev/null 2>&1 || fail "dropbear is not enabled at boot"

# Do not mount a second overlay when one is already present.
if ! grep -F ' /etc overlay ' /proc/mounts >/dev/null; then
    mount -t overlay \
        -o 'lowerdir=/etc,upperdir=/tp_data/ovl/etc/upper,workdir=/tp_data/ovl/etc/work' \
        /tp_data/ovl /etc
fi

etc_mount=$(grep -F ' /etc overlay ' /proc/mounts || true)
[ -n "$etc_mount" ] || fail "/etc is not mounted as overlay"
printf '%s\n' "$etc_mount" | grep -F '/tp_data/ovl /etc overlay ' >/dev/null || \
    fail "the existing /etc overlay is not backed by /tp_data/ovl"
printf '%s\n' "$etc_mount" | grep -F 'lowerdir=/etc' >/dev/null || \
    fail "the /etc overlay has no lowerdir=/etc"
printf '%s\n' "$etc_mount" | grep -F 'upperdir=/tp_data/ovl/etc/upper' >/dev/null || \
    fail "the /etc overlay has the wrong upperdir"
printf '%s\n' "$etc_mount" | grep -F 'workdir=/tp_data/ovl/etc/work' >/dev/null || \
    fail "the /etc overlay has the wrong workdir"

# Confirm that a write through /etc reaches the persistent upper directory.
probe=/etc/config/.bootstrap-re-write-test.$$
upper_probe=/tp_data/ovl/etc/upper/config/.bootstrap-re-write-test.$$
touch "$probe"
[ -f "$upper_probe" ] || fail "a write to /etc did not reach the persistent upper directory"
rm -f "$probe"

pidof dropbear >/dev/null 2>&1 || fail "dropbear is not running after configuration"
echo "bootstrap complete: /etc overlay is persistent and dropbear is enabled and running"
echo "The application was not installed; run scripts/deploy.sh from the host next."
