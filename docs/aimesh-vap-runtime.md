# Mesh front-haul VAPs at runtime (RE405BE)

The node broadcasts the SSID/PSK the master pushes, on **two extra VAPs** — the
extender's own `ath01`/`ath11` stay untouched and `/etc` is never written.
Verified 2026-11-15 on the lab RE (Windows client associated, MFP flag set,
2 ms RTT).

## Why it has to work this way

- `/etc/config/wireless` is an overlay on `/tp_data`; `uci commit` persists and
  the user wants the overlay clean for this feature. `uci set` without commit
  only touches `/tmp/.uci`, and `ubus call wifix update|reload` honours it for
  *existing* sections (SSID switch verified) — but a **new** section never
  materialises a netdev.
- The driver refuses plain `iw phy <phy> interface add <name> type ap`:
  `osif_create_vap_check: VAP ID should be provided when MAC request is enabled`.
  The VAP ID travels in a QCA vendor command (`CLONEPARAMS`, subcmd 225) sent by
  `wlanconfig` *before* `NEW_INTERFACE`. So: `wlanconfig` first, then `iw`.
- `hostapd` here is started as `-g /var/run/hostapd/global` without a conf file
  and logs nothing (a failing start is a silent `rc=1`). Per-BSS `ADD
  bss_config=` into wifid's instance returns `FAIL` for our VAPs, so each VAP
  gets its **own** hostapd with its own ctrl dir `/var/run/aim`.

## Recipe (exactly what `crates/re405be/src/wifi.rs` does)

```sh
# 1. clone params (exit status lies: it returns 44/255 even on success)
wlanconfig ath09 create wlandev wifi0 wlanmode ap vapid 6 -cfg80211
iw phy phy1 interface add ath09 type __ap
# 2. conf in /tmp, channel inherited from the radio so the phy does not retune
hostapd /tmp/aimesh-ath09.conf &
```

`channel_2g` and `channel_5g` are optional local bootstrap settings. When set,
the node aligns each VAP with `cfg80211tool <vap> channel <n>` before starting
hostapd. This keeps the RE and master on the same channel for `sta_monitor`
without adding `channel=` to a second hostapd on the same PHY.

`vapid` must not collide with an existing BSS of that radio (`ath01` uses 1).
Check with `/sys/class/net/*/address`: the BSSID is derived from the radio MAC
plus the VAP ID.

Vapid 6 is the mesh pair and 8 is never usable (it hands out the radio's own
MAC). The extra parallel SSIDs take the free **7, 5, 4, 3, 2, 1, 0** in that
order, one VAP per radio each (`ath07`/`ath17` for the first entry), and
`free_vapid` steps to the next id when one is held. Vapids 14 and 15 returned
`-22` in the RE405BE probe, so the safe cap is **7 parallel + 1 main = 8 VAPs per
band**. New slots use `ath02`/`ath12`, `athg01`/`athg11`, `athg00`/`athg10`.

## Multiple Guest APs and independent subnets

`aimesh::push` accepts `vlan_rulelist`. Each enabled record maps its `wl2gset` /
`wl5gset` VIF bit mask to a VLAN: bit `(vif_index - 1)` selects that VIF. Thus a
single Guest can have different per-band networks; for example `wl0.2` uses VLAN
501 and `wl1.2` uses VLAN 502. `vlan_enable=0` is a legacy default key and is not
used as a blanket disable.

**A VLAN mask alone does not decide placement of a `wlX.Y` VIF.** The masks name
VIF *slots*, so an unrelated SSID on the same `wlX.<n>` would be tagged too. On
the observed master the VLAN rules (501/502/503) belong to the disabled SDN
"Guest" profile (`apg2`, Empower0272), while the enabled "Customized" profile
(`apg1`, Elective7329, `vlan_idx 0`) sits on `wl0.2`/`wl1.2`, the same slot.
Tagging it sent its clients into `br-vlan501/502`, which the master cannot serve
(no VLAN interfaces, no DHCP), so their DHCP requests went unanswered.

`network_for_vif` therefore also reads `sdn_rl` (`idx>name>enable>vlan_idx>
subnet_idx>apg_idx>…`) and `apgN_enable` / `apgN_ssid`, and picks the owner of
the VIF's SSID:

| SSID's owner | Result |
|---|---|
| enabled non-system profile with `vlan_idx == 0` | LAN bridge (`br-lan`) |
| enabled non-system profile with `vlan_idx != 0` | the VLAN rule whose mask selects the VIF |
| no enabled profile / `apgN_enable=0` | LAN bridge |
| push has no `sdn_rl` or no `apgN_ssid` | legacy: mask lookup only |

`DEFAULT`, `MAINBH` and `MAINFH` never own an `apgN` SSID: their sixth field is
not an APG index (MAINBH carries 1, MAINFH 2, colliding with `apg1`/`apg2`).
BSSs built from `apgN` records themselves are always on the LAN bridge and are
skipped when `apgN_enable=0` (the master keeps `apgN_disabled=0` for an
off profile).

For a parallel VAP with a VLAN, hostapd writes `bridge=br-vlan<ID>`; the RE
creates `eth1.<ID>` and the bridge, then attaches both the VAP and the tagged
backhaul. It is an L2 bridge only: the master owns the gateway, DHCP and NAT.
The `subnet` from the rule is retained for diagnostics, not assigned as another
RE address. `br-lan` and the stock APs are untouched. With `iface=auto`, the
node prefers `br-lan` over `br-vlan*`, keeping its stable base MAC for JOIN and
APG DUT matching instead of adopting a Guest bridge's identity.

On startup, the AP loop also scans all existing own VAPs and tears down those
not in the current config. A restart with a removed Guest no longer leaves its
old SSID on air. Later pushed plans also clear slots absent from the newest plan.
It remains running while the main SSID is still empty, so a wired onboarding or a
later Guest push does not lose the VAP manager.

A capability-only `RSP_CHK` is not a complete Guest configuration. The JOIN
capability must advertise all supported VAP slots, not only the current
`parallel_aps` entries. In the A/B test, the 917-byte JOIN still produced the
same 293-byte `RSP_CHK`, so the larger capability alone does not explain that
response. An empty `dwb_mode` affects the separate dedicated-backhaul parameter
block; it is not by itself proof that Guest VIFs are absent. The Guest plan must
arrive through a configuration notification.
A local `simcfg` type-19 push with the master's actual `wl0.2`/`wl1.2` values was
verified on the RE: `ath02`/`ath12` came up on channels 2/48, in `br-vlan501` and
`br-vlan502`, respectively. This verifies RE application, not that the master has
already sent that Guest push.

## Generic APG profiles

Every `apgN` profile is parsed dynamically; APG1/APG2 are not special cases. An
`apgN_dut_list` record has the form `<MAC>band-mask`. The node selects the record
matching its own MAC, with bit 0 for 2.4 GHz and bit 1 for 5 GHz. The security
string contains `<band-mask>auth>crypto>psk>flags` records, so security is selected
per band rather than by taking the first record. The native band masks are 1, 2,
4, 8, 16, 32 and 64; on the RE405BE, the 2.4/5 GHz records therefore use masks 1/2.
An OWE record for mask 16 does not make the 2.4/5 GHz BSS OWE.

APG and `wlX.Y` profiles allocate slots independently, up to the seven parallel
slots. A profile removed from a later push clears its slot, so an old SSID does not
remain on air. APG `apgN_enable=0` (how the master reports a switched-off profile,
including its `apgN_disabled=0`), `apgN_disabled=1` and hidden flags are honored.
A push that never mentions `apgN_enable` leaves the profile on. `apgN_security` is the
source of the PSK and cipher when present; the standalone `apgN_psk`/`apgN_wpa_psk`
fields are the fallback.

A real `simcfg` payload using the master's `apg1`/`apg2` values brought up
`Elective7329` and `Empower0272` on both RE bands. A second payload disabled APG1
and applied `wl0.2`/`wl1.2` with `vlan_rulelist`; `Elective7329` then used
`br-vlan501` on 2.4 GHz and `br-vlan502` on 5 GHz, while `Empower0272` remained
active. These are local notify-19 tests, not proof that the master has sent a
normal live configuration push.

## Settings parity with the master

Sources are the master's nvram keys (`wlX.Y_*`), applied 1:1:

| master (`nvram`) | hostapd |
|---|---|
| `wlX.Y_ssid` | `ssid=` |
| `wlX.Y_wpa_psk` (the onboarding key, `/tp_data/nodepkg/obkey`) | `wpa_passphrase=` |
| `wlX.Y_auth_mode_x` = `psk2sae` | `wpa_key_mgmt=WPA-PSK SAE` + `ieee80211w=1` + `sae_pwe=2` |
| `wlX.Y_auth_mode_x` = `sae` | `wpa_key_mgmt=SAE` + `ieee80211w=2` |
| `wlX.Y_auth_mode_x` = `psk2` | `wpa_key_mgmt=WPA-PSK` |
| `wlX.Y_crypto` = `aes+gcmp256` | `rsn_pairwise=CCMP GCMP-256` |

Also mirrored: band/mode (`hw_mode=g|a`, 5 GHz additionally needs
`beacon_int=100` or the BSS never comes up), current radio channel.

**WPS is off** (`wps_state=0`, `ap_setup_locked=1`): the PIN path is the usual
way in and the mesh VAPs never need it.

## Pitfalls

- A leftover hostapd for the same conf makes the next start fail silently →
  sweep `/proc/*/cmdline` for `hostapd …/tmp/aimesh-<if>.conf` before starting.
- Killing *wifid's* hostapd (`-g /var/run/hostapd/global`) takes `ath01`/`ath11`
  down and nothing respawns it. Restore with
  `hostapd -g /var/run/hostapd/global -B -P /var/run/hostapd-global.pid`
  followed by `ubus call wifix reload '{"rname":""}'`; the node's retry loop
  rebuilds its own VAPs within 30 s.
- `wifix reload` tears down every netdev whose parent is the reloaded radio,
  including ours (`qcawificfg80211.sh:2877-2914`) → survivable **only** via the
  node's watchdog, and it is a ~30 s blind window, not a no-op. The portal
  2.4G/5G toggle is the milder case: it sets `ath01`/`ath11` `disabled=1` and
  leaves our netdevs and hostapd pids alone. Only the SSID-switch path is
  verified; radio-disable is verified for the stock VAPs only
  (`docs/aimesh-findings-2026-11-15.md` §8).

## Verification used

```sh
iw dev ath09 info | grep ssid          # the mesh SSID
hostapd_cli -p/var/run/aim -iath09 all_sta | head -2   # flags … [MFP]
ls -l /etc/config/wireless             # mtime unchanged
netsh wlan connect name=<mesh SSID> … ; ping <re>
```
