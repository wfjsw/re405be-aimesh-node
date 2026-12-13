# Installation and upgrades

This guide installs the AiMesh node on an RE405BE. It starts with a fresh RE:
there need not be a running dropbear service or a pre-existing writable `/etc`
overlay. Complete [shell-access.md](shell-access.md) first, then return here.

All host commands below are run from the repository root. Unless stated
otherwise, commands with `ssh` execute on the RE. The ASUS master at
`192.168.50.1` remains read-only. The RE address used in the examples is
`192.168.50.119`.

## 1. Prepare the RE and the host

Follow the shell runbook in this order:

1. Log in to `http://192.168.50.119`.
2. Start the temporary root telnetd with `tools/shell/telnetd.js` or the
   `revr.js` helper and verify `id -u` returns `0`.
3. Set the root password and enable/start `/etc/init.d/dropbear`.
4. Verify SSH before stopping telnet.
5. Run `scripts/bootstrap-re.sh` on the RE and verify the persistent
   `/tp_data/ovl` overlay on `/etc`.

The bootstrap script is not the application installer. It creates the overlay,
configures `fstab.etcovl` with UCI, and verifies dropbear; it does not copy the
node binary or its configuration.

On the host, install Rust stable and the ARM64 musl target:

```sh
rustup target add aarch64-unknown-linux-musl
```

You also need SSH and SCP. `sshpass` is optional for non-interactive password
authentication. A suitable musl linker is needed for the build; the build
script can use Rust's `rust-lld` if the host has no system musl linker.

Check that the RE still has the expected state before deploying:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 \
  'id -u; grep -F " /tp_data ubifs " /proc/mounts; grep -F " /tp_data/ovl /etc overlay " /proc/mounts; /sbin/uci -q get fstab.etcovl'
```

Expected results are `0`, a UBIFS `/tp_data` mount, an overlay `/etc` mount,
and `mount` from UCI. If any is missing, return to the shell runbook instead
of writing files into a temporary `/etc`.

## 2. Build the node

Build the release binary:

```sh
./scripts/build.sh
```

The output must be:

```text
target/aarch64-unknown-linux-musl/release/aimesh-node
```

Verify it before deploying:

```sh
test -f target/aarch64-unknown-linux-musl/release/aimesh-node
```

If the host has no suitable musl linker, point the build script at Rust's
linker:

```sh
RUST_LLD=/path/to/rust-lld ./scripts/build.sh
```

On Windows, the equivalent direct Cargo command is:

```sh
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER='C:/path/to/rust-lld.exe' \
  cargo build --release --target aarch64-unknown-linux-musl -p aimesh-node
```

If the build fails, correct the reported Rust target or linker problem and
rebuild. Do not deploy an old binary accidentally: check the output timestamp
or remove the old release binary before rebuilding. No files on the RE are
changed by this step, so no RE rollback is needed.

## 3. Create and review the node configuration

Create a local configuration from the example:

```sh
cp config/aimesh-node.example.json config/aimesh-node.json
```

If `config/aimesh-node.json` already contains local work, use `cp -n` or make
a backup first instead of replacing it.

Edit `config/aimesh-node.json` and review at least:

- `master`: the master's LAN IP address, normally `192.168.50.1`.
- `model`: `RE405BE` for this target.
- `backhaul`: `wired` or `wireless`; the default is `wired`.
- `backhaul_if`: the wireless backhaul interface, default `ath0` when
  applicable.
- `ssid` and `psk`: leave both empty to learn them automatically during
  onboarding. A supplied `psk` is the master's mesh/onboarding key, not a
  normal Guest password. A fresh user does not need to fill these fields.
- `ap_ifaces`: normally `["ath09", "ath16"]`; these are the main VAPs
  created by the node, not the RE's original APs.
- `cfg_key` and `cfg_group`: protocol inputs matching the current master.
- `key_path`: a writable parent directory, default
  `/tp_data/nodepkg/rsa.pem`.

For a wired first installation, leave `backhaul` at its default and leave
`ssid`/`psk` empty. For a wireless first installation, set `backhaul` to
`wireless`; supply credentials if available, otherwise use the automatic
WPS/obkey path supported by the firmware and node. Do not put a normal Guest
password in `psk` unless that is actually the master's onboarding key.

See the [configuration guide](configuration.md) for every field. The local
configuration can contain secrets; do not commit it to a public repository.
No RE changes occur in this step, so rollback is to restore the saved local
configuration or copy the example again.

## 4. Install with `scripts/deploy.sh`

Run the installer from the host:

```sh
HOST=192.168.50.119 USER=root SSHPASS='your-re-password' ./scripts/deploy.sh
```

`USER=root` is explicit so a host-side `USER` environment variable cannot
change the remote login. `scripts/deploy.sh` uses SSH/SCP with the required
legacy `ssh-rsa` options and uses `SSHPASS` when it is set. If `sshpass` is not
installed, omit `SSHPASS` and enter the password at the prompts:

```sh
HOST=192.168.50.119 USER=root ./scripts/deploy.sh
```

The installer:

1. Checks that the release binary and local configuration exist.
2. Creates `/tp_data/nodepkg` and `/etc/init.d` on the RE.
3. Copies the binary and configuration to `/tp_data/nodepkg` and the init
   script to `/etc/init.d/S97aimesh`.
4. Moves temporary `.new` files into place and copies the configuration to
   `/tmp/aimesh-br.json` for the current boot.

It does not start the node unless `START=1` is supplied. This guide uses a
separate start step so a successful copy and a successful daemon start are
verified independently.

If the script reports `build first`, repeat step 2 and verify the exact output
path. If it reports `config missing`, repeat step 3. If SCP fails, check the
root password, dropbear, host key options, and available space in `/tp_data`.
If `/etc/init.d` changes disappear after reboot, the `/etc` overlay was not
mounted or was not persistent; return to the shell runbook before deploying
again. Do not edit the stock master configuration to fix an RE error.

For an unattended upgrade that should restart immediately, the equivalent
command is:

```sh
HOST=192.168.50.119 USER=root START=1 SSHPASS='your-re-password' ./scripts/deploy.sh
```

The default `START=0` behavior is safer for a first installation because it
leaves the start and log checks explicit.

## 5. Start and verify the node

Start the service on the RE:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 '/etc/init.d/S97aimesh start'
```

Then check status and both logs:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 '
    /etc/init.d/S97aimesh status
    cat /tmp/s97.log
    tail -n 80 /tmp/node.log
  '
```

The status must be `running`; the wrapper and node PID files should be present
under `/var/run`. The startup log should contain `starting node`. The node log
is `/tmp/node.log`, and the init script's log is `/tmp/s97.log`.

`already running` is a successful start result when status is `running`.
If the binary is missing, check `/tp_data/nodepkg/aimesh-node`; if the
configuration is missing, check `/tp_data/nodepkg/aimesh-br.json`. If the
service stops, inspect the last 80 lines of `/tmp/node.log` before restarting
repeatedly. Do not treat an empty log as proof that the node is running.

To verify persistence after the first successful start, reboot the RE:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 'reboot'
```

Reconnect after the RE returns and verify the overlay, the installed files,
and the node status:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 '
    grep -F " /tp_data/ovl /etc overlay " /proc/mounts
    test -x /tp_data/nodepkg/aimesh-node
    test -f /etc/init.d/S97aimesh
    /etc/init.d/S97aimesh status
  '
```

The `S97aimesh` script waits for the UBIFS payload during boot. If the firmware
does not create an init link for this script automatically, start it with
`/etc/init.d/S97aimesh start` after boot; use the firmware's normal init
mechanism if automatic start is desired.

## 6. Upgrade

Review and save the local configuration, rebuild the release binary, and run
`scripts/deploy.sh` again. The installer writes `.new` files first and moves
them into place, so an interrupted copy does not normally replace the active
binary with a partial file.

For a controlled upgrade:

```sh
./scripts/build.sh
HOST=192.168.50.119 USER=root ./scripts/deploy.sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 '/etc/init.d/S97aimesh restart; /etc/init.d/S97aimesh status'
```

A restart is expected to interrupt the node briefly. Check `/tmp/s97.log` and
`/tmp/node.log` after it. The upgrade does not replace the stock dropbear or
`fstab` configuration.

## 7. Roll back the application

Stop the node before removing its files:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa \
  -o PubkeyAcceptedAlgorithms=+ssh-rsa \
  root@192.168.50.119 '
    /etc/init.d/S97aimesh stop
    rm -f /etc/init.d/S97aimesh
    rm -f /tp_data/nodepkg/aimesh-node /tp_data/nodepkg/aimesh-br.json
    rm -f /tmp/aimesh-br.json
  '
```

This removes only the application files installed by this project. Keep the
`rsa.pem` key if you want to reuse the node identity; remove it deliberately if
a fresh identity is required. Do not remove the stock `/etc/config/fstab` or
the dropbear configuration as part of application rollback. The overlay and
dropbear can remain enabled for the next installation.

If an upgrade is bad, restore the previous binary and configuration with the
same deployment process, then restart and inspect the logs. If the overlay
itself must be removed, follow the overlay rollback in the shell runbook;
do not remove `/tp_data` or its other contents.

## 8. Failure checklist

| Symptom | Check and recovery |
| --- | --- |
| No SSH on a fresh RE | Repeat the Web UI/telnet steps, set the root password, then run `/etc/init.d/dropbear enable` and `/etc/init.d/dropbear start`. Keep telnet open until SSH works. |
| `uci: not found` | Export `PATH=/sbin:/usr/sbin:/bin:/usr/bin` or call `/sbin/uci`; do not assume that `/etc` is writable. |
| `/etc` is not persistent | Verify UBIFS `/tp_data`, the `fstab.etcovl` UCI section, and the exact overlay mount options before deploying. |
| `Connection refused` on SSH | Check `pidof dropbear` and the service's existing configuration; start the service and inspect `logread -e dropbear`. |
| Deployment stops at `build first` or `config missing` | Fix the host-side build or configuration; the RE has not been partially configured by those checks. |
| `S97aimesh` says `binary missing` or `config missing` | Check the files under `/tp_data/nodepkg`; redeploy and verify the overlay if files vanished after reboot. |
| Node is not running after `start` | Read `/tmp/s97.log` and `/tmp/node.log`; use `/etc/init.d/S97aimesh status` rather than relying on the copy command's exit status. |

The Web UI injection, temporary telnetd, and legacy SSH algorithms are
compatibility measures for this RE firmware, not general TP-Link or OpenWrt
guarantees. Revalidate them after firmware changes.
