# RE405BE configuration

## Configuration files

Edit `config/aimesh-node.json` on the host. Deployment installs it as `/tp_data/nodepkg/aimesh-br.json`; the running node reads `/tmp/aimesh-br.json`.

This JSON supplies bootstrap and local RE hardware settings only; it is not a copy of the master's Wi-Fi configuration. Front-haul Wi-Fi settings are learned and updated from the master during onboarding.

Example:

```json
{
  "iface": "auto",
  "master": "192.168.50.1",
  "master_mac": null,
  "model": "RE405BE",
  "ssid": "",
  "psk": "",
  "backhaul": "wired",
  "backhaul_if": "ath0",
  "ap_ifaces": ["ath09", "ath16"],
  "ap_auth": "psk2sae",
  "ap_crypto": "aes+gcmp256",
  "channel_2g": 2,
  "channel_5g": 48,
  "cfg_key": "AAAABBBBCCCCDDDDEEEEFFFF00001111",
  "cfg_group": "F3A358C32DEFD786DB3E7388E5C16452",
  "key_path": "/tp_data/nodepkg/rsa.pem",
  "wevent": true,
  "clientlist": true,
  "steer_reply": true,
  "mlo": true,
  "parallel_aps": []
}
```

## Fields

| Field | Meaning |
|---|---|
| `iface` | LLDP receive interface; `auto` selects the bridge/wired members. |
| `send_iface` | Optional LLDP transmit interface; `null` uses the default bridge. |
| `master` | Master's LAN IP address. |
| `master_mac` | Master's LAN MAC; `null` discovers it through the ARP table. |
| `model` | Node model reported to the master; the example uses `RE405BE`. |
| `tcode` | Region code, for example `US/01`. |
| `ssid` | Optional bootstrap SSID and the default for `ap_ssid`. Empty means learn automatically; wireless backhaul uses WPS. |
| `psk` | Optional bootstrap/backhaul key and the default for `ap_psk`. Empty means learn automatically; not necessarily a Guest password. |
| `backhaul` | `wired` (default) uses Ethernet and needs no wireless station setup. `wireless` joins the backhaul on `backhaul_if`, using `ssid`/`psk` when supplied or WPS when they are empty. |
| `channel_2g` / `channel_5g` | Optional master channels. Set these to the master's current channels so its `sta_monitor` can hear RE clients. `null` or `0` leaves the current RE channel alone. `wl0_channel`/`wl1_channel` in `RSP_CHK` override them when present. |
| `backhaul_if` | Local wireless station interface for `wireless` backhaul; defaults to `ath0`. |
| `ap_ssid` / `ap_psk` | Optional main-VAP SSID/password overrides; `null` falls back to `ssid`/`psk`, including empty values. |
| `ap_auth` | `psk2sae`, `psk2`, `sae`, or `open`. |
| `ap_crypto` | For example `aes+gcmp256`; must be compatible with the master. |
| `ap_ifaces` | Main mesh VAP names, normally `ath09` and `ath16`. |
| `cfg_key` / `cfg_group` | Protocol key-derivation inputs, not ordinary Wi-Fi passwords. |
| `key_path` | Node RSA private-key path; generated on first run if absent. |
| `wevent` | Send WEVENT/client events; disable if the master rejects the format. |
| `wevent_join` | Extra JOIN on the beat socket; normally `false`. |
| `clientlist` | Upload the client list. |
| `steer_reply` | Answer NBREID and send roaming candidates. |
| `mlo` | Enable MLO configuration for the main mesh VAP. |
| `mld_mac` | Optional MLD MAC; normally `null`. |

`AIMESH_AP_SSID`, `AIMESH_AP_PSK`, `AIMESH_AP_AUTH`, and `AIMESH_AP_CRYPTO` override the corresponding JSON values. The new init script does not hard-code the laboratory SSID.

## Multiple Guest APs

`parallel_aps` accepts up to seven entries. Each entry creates one VAP per band:

```json
"parallel_aps": [
  {
    "ssid": "Guest501",
    "psk": "GuestPass123",
    "auth": "psk2",
    "vlan2g": 501,
    "vlan5g": 502
  },
  {
    "ssid": "Guest503",
    "psk": "GuestPass123",
    "vlan2g": 503,
    "vlan5g": 503
  }
]
```

- `vlan2g` and `vlan5g` are optional; without them, the VAP uses `br-lan`.
- The two bands can use different VLANs; do not assume one Guest means one subnet.
- If `auth` is omitted, the RE default authentication is used.
- Entry order determines the VAP slot. Entries after seven are ignored with a warning.
- Legacy `flat_ssid`/`flat_psk` and `guest_*`/`elective_*` aliases are still supported and appended to the parallel list.

When the master pushes configuration, the node parses `wlX.Y` and `vlan_rulelist`, selecting a VLAN per VAP from the `wl2gset`/`wl5gset` bit masks. `vlan_enable=0` is a legacy default field, not a global VLAN disable.

## Independent-subnet structure

```text
Guest VAP ─┐
           ├─ br-vlan<ID> ─ eth1.<ID> ─ tagged backhaul ─ master
Other VAP ─┘
```

The RE provides Layer-2 bridging only. The master owns the gateway, DHCP, and NAT; the subnet in `vlan_rulelist` is not an additional address that must be assigned to the RE.

## Runtime paths and VAP boundaries

- Main VAPs: `ath09` (2.4 GHz) and `ath16` (5 GHz).
- Parallel VAPs: `ath07`/`ath17`, `ath05`/`ath15`, `ath04`/`ath14`, `ath03`/`ath13`, plus `ath02`/`ath12`, `athg01`/`athg11`, and `athg00`/`athg10`.
- Hostapd configuration and control sockets are under `/tmp` and `/var/run/aim`; `/etc/config/wireless` is not edited.
- The RE's original APs, including `ath01`/`ath11`, remain untouched.
- On startup, the node scans its own VAPs and removes those no longer present in the configuration.

## Diagnostics

```sh
# Inspect VAPs, clients, and hostapd state
ls -l /var/run/aim
/usr/sbin/hostapd_cli -p /var/run/aim -i ath16 all_sta

# Execute one roaming order
/tp_data/nodepkg/aimesh-node steer '{"action_id":2,"data":{"AA:BB:CC:DD:EE:FF":{"BLOCK_TIME":"0","AP_TARGET_MAC":"7a:cf:84:45:83:e5"}}}'

# Request a Beacon Report or deauthenticate a client
/tp_data/nodepkg/aimesh-node bcn AA:BB:CC:DD:EE:FF
/tp_data/nodepkg/aimesh-node kick AA:BB:CC:DD:EE:FF

# Local UDP loopback to verify NBREID fallback
/tp_data/nodepkg/aimesh-node simstamon '{"RAST":{"EID":"2","STA":"AA:BB:CC:DD:EE:FF","RSSI":-60,"BAND":"1","AP_TARGET_MAC":"7a:cf:84:45:83:e5","RSSI_INFO_GATHER_METHOD":2}}'
```

`simstamon` requires a running node to have written `/tmp/aimesh.simgroup`; `simnotify` uses `/tmp/aimesh.simkey`. These diagnostics do not change master configuration.
