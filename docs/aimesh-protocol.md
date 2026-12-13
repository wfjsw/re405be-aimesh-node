# AiMesh wire protocol — static RE + live capture

Target: ASUS RT-BE88U, ASUSWRT-Merlin `3006.102.7_2` (build 102.7, kernel 4.19.294
aarch64, AiMesh master, `cfg_master=1`), firmware build date 2026-03-24.
Method: binaries pulled over SSH, IDA (ARM32), live LLDP/UDP captures on the LAN,
AES decryption with keys read from the running daemon, LLDP node emulation with scapy.

Status: discovery, crypto, key hierarchy, message table, steering events and the
onboarding state machine are reproduced with live evidence. The handshake now
runs live to `REQ_JOIN`, which the master NAKs because the node skipped the
`REQ_GROUPID` step (`cfg_relist` never filled); wire ids in §3.2 were corrected
from the pair array the same day. Session record:
`docs/aimesh-findings-2026-11-15.md`.

All artifacts: `artifacts/asus-mesh/{bin,lib,strings,meta,logs}` + `SHA256SUMS`.

---

## 1. Components and roles

| Component | Path | Role |
|---|---|---|
| `cfg_server` | `/usr/sbin/cfg_server` (1,203,896 B, stripped ARM32) | AiMesh control server: UDP+TCP 7788, onboarding, config/event bus, steer decisions |
| `cfg_client` | `/usr/sbin/cfg_client` (777,480 B) | Node-side counterpart: RES_NC/ACK_OK handling, REQ_JOIN sender, config apply |
| `libcfgmnt.so` | `/usr/lib/libcfgmnt.so` | JSON event formatting and IPC to `bsd`, `roamast`, nbr-monitor |
| `bsd` | `/usr/sbin/bsd` (228,832 B) | Broadcom band/steering daemon; Unix `bsd_ipc_socket`; UDP 45032/45064 on loopback |
| `roamast` | `/sbin/roamast` → rc applet | Roaming assistant; Unix `rast_ipc_socket` |
| `libamas-utils.so` | `/usr/lib/libamas-utils.so` | LLDP VSIE/obdinfo codec, shm state via `amas_lib` |
| `libasd.so` / `asd` | `/usr/lib/libasd.so`, `/usr/bin/asd` | ASUS Security Daemon (blocklists), **not** mesh |
| `mastiff` | `/usr/sbin/mastiff` | AAE cloud/account daemon, not mesh |
| `amas_lib`, `amas_lanctrl`, `amas_portstatus`, `amas_ssd_cd` | `/usr/sbin`, `/usr/bin` | AMAS state broker, port/LAN role, SSD/CD |
| `lldpd` + `lldpcli` | `/usr/sbin` | LLDP transmit engine; ASUS custom OUI TLVs |

Mesh service ports and sockets (Observed, `netstat`/`/proc/net/unix`):

- UDP **7788** and TCP **7788** — `cfg_server`, bound `0.0.0.0` (discovery + control)
- UDP 45032 and 45064 — `bsd` (steering internal)
- Unix `/var/run/amas_lib_socket` — amas state broker (any→cfg_server shared state)
- Unix `/var/run/bsd_ipc_socket`, `/var/run/rast_ipc_socket`, `/var/run/cfgmnt_ipc_socket`
- LLDP frames with OUI **F8:32:E4** every ~10 s on every bridge port

## 2. Discovery layer — ASUS LLDP custom TLVs (Observed, live capture)

`lldpd` is configured with `Interface pattern: eth2..eth9,wl0,wl1,...` and
`Override system name: RT-BE88U`. Custom TLVs are Organizationally Specific
(type 127), OUI `F8:32:E4`, one-byte subtype, value. Subtype map recovered from
`libamas-utils.so` setters and confirmed on the wire:

| Subtype | Field | Encoding |
|---|---|---|
| 1 | obstatus | u32 BE (1 OFF, 2 Available, 3 REQ, 4 LOCKED, 5 SUCCESS) |
| 2 | cost | u32 BE |
| 3 | VSIE id | 16-byte hash + u32 BE counter |
| 4 | LAN MAC | 6 raw bytes |
| 5 | model name | ASCII |
| 6 | timestamp | u32 BE |
| 7 | peer/new-RE MAC | 6 raw bytes (FF… when unknown) |
| 8 | onboarding session key | 48 raw bytes (first 32 used by AES) |
| 9 / 10 / 11 / 12 | SSID / auth / crypto / key | ASCII |
| 14 | selection timer | u32 BE |
| 15 / 16 / 17 | reboot / conn / traffic timeouts | u32 BE |
| 18 | RSSI score | u32 BE |
| 19 | wifi lastbyte | 4 bytes |
| 21 | eth role map | ASCII (`eth1:1>eth2:1>…`) |
| 22 | territory code | ASCII (`US/01`) |
| 23 | misc info | nested TLV bytes (subtype,len,value) |

**VSIE algorithm (verified byte-exact against a live frame):**

```
vsie = hex( SHA256( cfg_group[i] AND be32(time)[i%4] for i in 0..15 )[0:16] ) + hex(be32(time))
```

`cfg_group` is `F3A358C32DEFD786DB3E7388E5C16452` on this unit. Captured frame at
`meta/lldp.pcap` carries `cfbf2a69d49d328af863bd0e8aebf2e56af6ee76`; local recompute
with counter `0x6af6ee76` matches exactly. `group_id_check()` in libamas-utils parses
the last 4 bytes as the counter and re-derives the 16-byte hash; the group ID is never
sent. The VSIE therefore is an unkeyed membership proof and a clock oracle.

Onboarding advertisement sequence (Observed in `meta/lldp_ob.pcap`, 25 s):
idle set `18,19,3,2,21` → search start adds `7=FF..` → `4` LAN MAC → `6` timestamp
→ `5` model → `22` tcode → `23` misc → `1=2` (Available). After the UI selects the
node, subtype `7` changes to the node MAC and subtype `8` carries a fresh 48-byte
session key; obstatus moves to 4, and the record is held for 60 s (`onboarding failed (0)`
on timeout).

### Beacon vendor IE (Observed static)

`cfg_server` also builds a compact VSIE placed in beacons/probe responses
(`cm_geneateBeaconVsie`, `byte_147528`): concatenated TLVs `[type][flag][len][value]`
with cost (1), cfg_cost (2), group hash (3), LAN MAC (4), timestamp (7),
per-band radio MACs (18), cfg_master (19), role (21), MLO flags (28/29/31), plus a
fixed 6-byte prologue. Live copy in `/tmp/obvsie` (156 bytes) begins
`0101020201000314 2FDE…34343742 07046AF72A8C …`.

## 3. Control layer — TCP/UDP 7788 (Observed static + live)

Framing is identical on both transports:

```
u32 BE type | u32 BE payload_len | u32 BE crc32(payload) | payload
```

CRC is the table-driven CRC-32 (poly table at `0xe1d40`, init 0), verified inside
each handler. Payload is AES-256-ECB with PKCS#7 (`aes_encrypt`/`aes_decrypt` in
both binaries call `EVP_aes_256_ecb`, key length 32). No IV, no MAC, no nonce;
identical plaintext+salt produces identical ciphertext.

### 3.1 Key hierarchy

1. **Onboarding key** (`get_onboarding_key`, `0x261e0`): 32 bytes taken from
   `cfg_obkey`, else derived from the 2.4 GHz WPA credential (`wl0_wpa_psk` for
   psk2/sae, radius key, or WEP key1), zero-padded to 32. This is the only
   long-term secret protecting discovery/control. Same WiFi PSK = same key.
2. **Group keys** (`cm_generateGroupKey`, `0xda798`): 32 random bytes =
   SHA256(RAND_bytes(32)) chained twice; two slots with uptime expiry and a rekey
   timer (3600/3150 s observed). Distributed via `REQ_GKEY`/`REQ_GREKEY`.
3. **Per-peer session key**: created by the master in the `REP_OK` handler
   (`sub_98898`, `gen_session_key` at `0x222fc`) as
   `SHA256(cfg_key ‖ client-IP ‖ client-MAC)` (Inferred; the two context strings
   are copied from the accepted-connection record at `0xdword_147CFC`). Stored per
   client record with creation/expiry timestamps and rotated by `REQ_SREKEY`
   (`SHA256(rand1‖rand2‖rand3)`), whose reply carries the 32-byte key as
   `AA:BB:…` (`sub_259c8`).
4. **Mesh key** `cfg_key` = `3DD6B6320C2CA6AB515719B471EFF791`; delivered to a
   joining node by `REQ_GROUPID`/`REQ_MESHKEY`, encrypted with the onboarding key or
   session key. `cfg_group` = `F3A358C32DEFD786DB3E7388E5C16452`.
   `amas_gen_hash_id` builds the 20-byte group hash as
   `SHA256(random32 AND cfg_group)` prefix + random counter, verified by
   `amas_verify_hash_group_id`.

All three key strings live in clear in `/proc/<cfg_server>/mem`
(`0x147878` group, `0x1478c0` mesh key) and in nvram (`cfg_group`, `cfg_key`).

### 3.2 Message table

The daemon keeps a `(u32 id, char *name)` pair array at `0x112e08` (first pair
`1, "REQ_KU"`; the pair order is *not* monotonic — `5/REP_OK` appears twice,
`98/REP_MSG` and `99/ACK_MSG` sit after `44/RSP_SREKEY`). `sub_884ac` maps a
received type to a name for logs; the handler table at `0x145808` is keyed by the
same value. Verified by probing: 4=RES_NC, 5=REP_OK, 15=REQ_JOIN, 16=RSP_JOIN.

```
 1 REQ_KU      2 RES_KU       3 REQ_NC       4 RES_NC      5 REP_OK
 6 ACK_OK      7 RES_NAK      8 REQ_CHK      9 RSP_CHK    10 ACK_CHK
11 REQ_REK    12 REP_REK     13 REQ_NTF     14 RSP_NTF    15 REQ_JOIN
16 RSP_JOIN   17 ACK_JOIN    18 REQ_RPT     19 RSP_RPT    20 REQ_GKEY
21 RSP_GKEY   22 ACK_GKEY    23 REQ_GREKEY  24 RSP_GREKEY 25 REQ_WEVENT
26 RSP_WEVENT 27 REQ_STALIST 28 RSP_STALIST 29 REQ_FWSTAT 30 RSP_FWSTAT
31 REQ_CHANSYNC 32 RSP_CHANSYNC 33 ACK_CHANSYNC 34 REQ_COST 35 RSP_COST
36 REQ_CLIENTLIST 37 RSP_CLIENTLIST 38 REQ_ONBOARDING 39 RSP_ONBOARDING
40 REQ_GROUPID 41 RSP_GROUPID 42 ACK_GROUPID 43 REQ_SREKEY 44 RSP_SREKEY
98 REP_MSG    99 ACK_MSG
45 REQ_TOPOLOGY 46 RSP_TOPOLOGY 47 REQ_RADARDET 48 RSP_RADARDET
49 REQ_RELIST  50 RSP_RELIST   51 REQ_APLIST   52 RSP_APLIST
53 REQ_DBLIST  54 RSP_DBLIST   55 REQ_CHANGED_CONFIG 56 RSP_CHANGED_CONFIG
57 REQ_BACKHUALSTATUS 58 RSP_BACKHUALSTATUS 59 REQ_LEVEL 60 RSP_LEVEL
61 REQ_CONNDIAG 62 REQ_REPORTSTATUS 63 RSP_REPORTSTATUS 66 RSP_CONNDIAG
79 REQ_MESHKEY 80 RSP_MESHKEY 81 ACK_MESHKEY
```

Two `index+1` readings that this table used to carry are wrong from 45 on:
`REQ_CHANGED_CONFIG` is **55** (not 57), `REQ_APLIST` is 51, and `REP_MSG`/`ACK_MSG`
are 98/99 rather than 45/46. The 55 value is what `tools/aimesh-node-rs` uses.

Header-only requests accepted by `read_tcp_message` (12 bytes, no body):
20, 23, 34, 43, 59. Failure replies are type 7 (`RES_NAK`) with empty body.

### 3.3 Message semantics and JSON schemas (recovered)

Two different id spaces appear below: the TCP types of §3.2, and the UDP `EID`
space (`1`/`2` STAMON, `3`/`4` ACL, `5`/`6` CHKSTA). The two collide numerically
— `5` is `REP_OK` on TCP and `REQ_CHKSTA` on UDP; the socket, not the number,
decides.

- **15 REQ_JOIN** — payload is AES of the JSON body + NUL, no length/seq/MAC
  prefix. JSON must carry `mac`, `model_name`/`frs_model_name`, `vendor`,
  `capability`/`private_feature`, `wired_mac` (`cm_checkJoinData`, `0x4d0f0`).
  No offset-0 MAC: the handler runs a full `json_tokener_parse` over the
  plaintext (`sub_27888`) and then looks up the `"mac"` key, then
  `ht_get(client_table, ip)`.
- **5 REP_OK** — 12 bytes only. Creates the client record, derives the session key,
  replies `ACK_OK` (6). Node sends it after `RES_NC`.
- **4 RES_NC** — master has no handler (`no corresponding function pointer(4)`);
  it is a node-side notification consumed by `cfg_client` (`cm_processRES_NC`,
  `sub_67904`), which decrypts it with the LLDP session key, derives the session
  key from a fixed salt plus four string/int parts, and emits `REP_OK`.
- **1 REQ_STAMON / 2 RSP_STAMON (UDP)** — JSON `{"RAST":{…}}` with
  `STA,RSSI,BAND,SUPPORT_11K,FORCE_ROAMING,FORCE_ROAMING_BLOCKTIME,
  FORCE_ROAMING_TARGET,RSSI_INFO_GATHER_METHOD`; used to trigger/report BTM steering.
- **3 REQ_ACL / 4 REQ_STAFILTER (UDP)** — STA ACL and allow/deny list sync.
- **25 REQ_WEVENT (TCP, on the JOINed socket)** — client-list / association
  events. Body is three levels, node `br0` MAC → band key → STA MAC →
  `{"ts":int,"event":1|2,"ifname","wifi_auth"}`. Only `event` 1 (present) and 2
  (gone) exist; eid 6 is rejected with `unknown event id`. The old UDP
  `{"wevent":{…}}` two-level body makes `cm_processWevent` (`sub_3B224`)
  dereference a string as an object → `cfg_server` SIGSEGV (router oopses
  2026-11-15 21:01 and 21:38). The UDP framing also stamps the **master's own**
  `br0` MAC (`sub_28A4C` = `get_lan_hwaddr`), attributing every extender client
  to the master. Findings: `docs/aimesh-findings-2026-11-15.md` §4.
- **5 REQ_CHKSTA / 6 RSP_CHKSTA (UDP, conndiag)** — broadcast probe
  `{"CHKSTA":{"EID":"1","MODE":"2","SQNUM":255}}`; reply copies fields under `CFG`
  and adds `PIP` (source IP), forwarded to the conndiag collector.
- **38 REQ_ONBOARDING** — JSON list of AP/MLO configs; handler writes back an empty
  same-type ack and applies via `cm_checkIdData`.
- **40 REQ_GROUPID → ACK_GROUPID** — returns `{"id":"<cfg_group>",
  "mesh_key":"<cfg_key>"}`, encrypted with the onboarding key; the ID is checked by
  `amas_verify_hash_id` before the mesh key is released.
- **79 REQ_MESHKEY** — re-fetch of the mesh key after group-ID verification.
- **14 RSP_NTF** — generic notification, JSON `{"notify_type":N,…}` (steering
  up/down, radar, firmware status), sent over TCP to 7788 of a peer.

## 4. Onboarding state machine (Observed live + reverse)

```
UI/search  : ob_selection + onboarding → cfg_obstatus=2, 2-min window
LLDP       : node sends obstatus 3 (REQ) + VSIE + MACs + model + wifisec TLVs
selection  : {"action_mode":"ob_selection","new_re_mac":M,"ob_path":2}
onboarding : {"action_mode":"onboarding","re_mac":master,"new_re_mac":M}
master     : finds MAC in client list, locks (obst 4, 60 s), sets TLV 8 session
             key, stops the available search ("via ethernet", "negotiate ob key")
node       : opens TCP 7788, sends RES_NC (encrypted with the TLV 8 key)
node       : sends REP_OK (empty); master derives session key, creates record,
             ACK_OK
node       : sends REQ_JOIN (15) with identity JSON encrypted with session key
master     : validates ID/relist, ACK_JOIN, pushes group/mesh keys + config,
             obstatus 5 → device onboards

The JOIN socket is closed after `RSP_JOIN`. The initial RPT therefore uses a
fresh TCP connection and the mesh session key; a reply of type 19 was observed
on the RE. On keepalive age expiry, rejoin immediately (about 800 ms) rather
than adding the ordinary 30-second failure backoff, so the 60-second rejoin
window is not missed. NAK/connect failures retain their normal backoff.
```

`cfg_obstatus`: 1 OFF, 2 Available, 3 REQ, 4 LOCKED, 5 SUCCESS. Timeouts:
available 120 s, lock 60 s, reboot 60 s, conn/traffic 60 s (logged and in TLVs 14–17).
The whole loop is configured in `cfg_dbg.log` as `start onboarding search` /
`onboarding selection for new RE` / `onboarding failed (0)`.

## 5. Steering layer — `bsd` / `roamast` IPC (Observed static)

`libcfgmnt` formats `{"%s":{"%s":"%d"}}` and writes the line to:

- `/var/run/bsd_ipc_socket` (`send_event_to_bsd`)
- `/var/run/rast_ipc_socket` (`send_event_to_roamast`)
- `/var/run/cfgmnt_ipc_socket` (`send_cfgmnt_event`)

`cfg_server` emits AP-candidate decisions (`cm_sendApCandidate`, `0x7283c`):

```json
{"CFG":{"EID":"3","STA":"<sta>","STA_RSSI":-62,"CANDIDATE":"<bssid>",
 "AP_RSSI":-48,"AP_TARGET_CH":36,"AP_TARGET_MAC":"<bssid>",
 "STA_RSSI_FROM_AP":-60,"FORCE_ROAMING":0,"FORCE_ROAMING_BLOCKTIME":10,
 "AP_RSSI_CRITERIA":-70,"BAND":"5G"}}
```

EID values: 1 = CHKSTA probe/mode, 3 = AP candidate (BTM target), 6 = STA
reassociation event. `bsd` holds ACL/static-MAC lists from nvram, steering
policies (`wl0_bsd_steering_policy`, `sta_select_policy`), and the actual
11k/11v/MBO knobs; `roamast` executes BTM/deauth. BSD IPC is a Unix stream socket,
newline/JSON lines, fire-and-forget.

## 6. Crypto details (all Observed unless tagged)

- AES-256-ECB, PKCS#7 (`EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb, NULL, key, NULL)`).
- Keys are raw 32 bytes; the 48-byte TLV 8 value is truncated to 32 by OpenSSL.
- CRC32 table `0xe1d40`, init 0, over ciphertext; header fields are big-endian.
- `gen_session_key` = SHA256(concat of up to three (ptr,len) parts); `gen_rand` =
  SHA256(32 bytes from `RAND_bytes`); `gen_vsie_id`/`cm_geneateHashValue` =
  SHA256(group AND counter) prefix + counter hex (40 chars), as in §2.
- Onboarding key selection: `cfg_obkey` override, else `wl0_wpa_psk` (ASCII,
  zero-padded), `radius`/`shaed` variants for enterprise, WEP key1 for wep.
- Keys are never signed; messages are not authenticated beyond the CRC and the
  fact of successful PKCS#7 unpadding.

## 7. Security findings

1. **PSK is the discovery trust root.** Anyone who knows the WiFi PSK can derive
   the onboarding key and decrypt/forge UDP 7788 discovery and control, plus
   `REQ_GROUPID` to fetch `cfg_group` and `cfg_key`.
2. **LLDP leaks group membership and onboarding material in clear.** Subtype 3 is
   an offline-verifiable group oracle; during onboarding subtype 8 (session key),
   9–12 (SSID, auth, crypto, PSK) and 22/23 are published to the whole L2 segment.
3. **No message authentication.** AES-ECB + CRC32; a LAN attacker can splice
   replayed ciphertext blocks (ECB) or fed a wrong CRC/type to probe state. The
   CRC is not keyed.
4. **Deterministic session key (Inferred).** `SHA256(cfg_key‖IP‖MAC)` makes the
   "session" key constant per peer until rekey; no forward secrecy.
5. **Keys recoverable from memory.** `/proc/<pid>/mem` as the same uid yields the
   mesh/group keys at static addresses `0x1478c0`/`0x147878`; no mlock.
6. **Group ID is a hash, not a MAC.** `amas_gen_hash_id` is SHA256(group AND
   random) + random; verification is offline, so a 20-byte ID is replayable.
7. **Onboarding is MAC-trusting.** The master resolves identity from ARP and LLDP
   with no signature; a spoofed MAC/model is enough to appear as an ASUS node
   (demonstrated).
8. **Time is trusted.** VSIE counters and TLV 6 have no skew check in the parser
   path; an old VSIE stays valid as long as the group hash matches.

## 8. Relation to the TP-Link side (RE405BE task)

Both stacks use the same design family:

| Aspect | RE405BE tmpServer/TDP | ASUS cfg_mnt |
|---|---|---|
| Discovery | UDP broadcast TDP, CRC seed 0x5A6B7C8D, unauth info leak | UDP broadcast 7788, CRC32, AES with PSK-derived key |
| Header | 16-byte TDP header | 12-byte type/len/crc |
| Auth model | service mask + login, trust on LAN | PSK-derived key + group/session keys |
| Onboarding | attach_master / slave_key_offer | LLDP obstatus + RES_NC/REP_OK/JOIN |
| Steering | none (no 11k/v in stock config) | bsd/roamast, 11k/11v/MBO knobs |
| Client API | JSON over loopback 20002 | JSON over 7788, encrypted |

An AiMesh-compatible RE on the TP-Link would have to speak the second column:
LLDP agent with the F8:32:E4 TLVs and VSIE math, the AES key ladder, and the
onboarding JOIN state machine; 11k/v then comes from hostapd alone. A minimal
"roaming-only" integration can skip JOIN and just enable rrm/BTM (current
`tools/aimesh/enable_11kv.sh`), at the cost of not appearing in the AiMesh UI.

## 9. Evidence and NOT RUN

Artifacts (all under `artifacts/asus-mesh/`):

- `meta/lldp.pcap` — idle LLDP, subtypes 2/3/18/19/21; VSIE recompute matches
- `meta/lldp_ob.pcap` — onboarding build-up, subtype 1→2, 7=FF, 4/5/6/22/23
- `meta/lldp_emu.pcap` — emulated node, subtype 8 key and obstatus 4
- `meta/udp7788.txt` + `meta/sessionkey.txt` — decrypted `CHKSTA` packet
  (`{ "CHKSTA": { "EID": "1", "MODE": "2", "SQNUM": 255 } }`) with key recovered
  from `/proc/<pid>/mem`
- `logs/asd-live.txt`, `meta/maps.txt`, `meta/device.txt`
- `SHA256SUMS` for every pulled binary/library

NOT RUN:

- ~~Full JOIN completion~~ — **DONE 2026-11-14**, see "Live JOIN completion"
  at the end of this document. (Earlier text: the record `ht_get` stayed NULL for
  the synthetic wired node because the wired flow never reached the AMAS security
  exchange; the missing piece was the LLDP security TLVs, not the JOIN body.)
  Regression 2026-11-15: the `AIMESH_JOIN_NOW` shortcut skips `REQ_GROUPID`, so
  `cfg_relist` stays empty and `REQ_JOIN` is NAKed again — a sequencing bug, not
  a protocol one (`docs/aimesh-findings-2026-11-15.md` §3).
- `REQ_GKEY`/`REQ_SREKEY`/`REQ_MESHKEY` round-trips against a live master
  (message bodies recovered statically only).
- Beacon vendor-IE field-by-field decode beyond the recovered TLV map.
- Which notify-29 body shape a live master emits (nested `data`/uppercase vs flat
  lowercase `{sta,block_time,target_ap}`) — no 29 captured yet.
- `bsd` policy engine internals (flags and nvram policy names recovered, no
  execution).

## Live JOIN completion (2026-11-14)

Status: **executed and verified on live hardware** — extender 192.168.50.119
(build `c0147017c79ce275`) against master RT-BE88U 192.168.50.1. The node went
`onboarded`; the master returned `RSP_JOIN` (type 16, `{"private_feature":{}}`)
and its state moved to `cfg_recount=1`, `cfg_obcount=2`, `cfg_relist` containing
`A8:29:48:94:40:7C` three times.

Full chain (node log + master `cfg_dbg.log`):

1. LLDP lock: subtype 8 session key, subtype 1 obstatus 0 → handshake gen 1.
2. `REQ_KU` → `RES_KU` (452-byte PEM) → `REQ_NC` (RSA blob with two nonces) →
   `RES_NC` (TLV 2 ns, TLV 3 r2 echo) → `REP_OK`.
3. The master's `obd_monitor` (state machine `sub_15E010`) reads our LLDP:
   neighbour MAC (subtype 4) against `cfg_obnewre`, peer MAC (subtype 7) against
   `get_lan_hwaddr()`, subtype 8 against its encrypted sessionkey, subtype 13
   against the required security status 4. With all four matching it calls
   `amas_set_obstatus(3)`… `sub_C116C(3)`, which writes `cfg_obkey` and sets
   `onboarding.json` status 3 (`negotiate credential success`).
4. `REQ_GROUPID` — encrypted with `cfg_obkey`; the key is recovered by
   AES-256-ECB decrypting LLDP TLV 8 with
   `sha256(master_lan_mac ‖ our_mac ‖ 0000)` (16 bytes of input, no padding).
5. `RSP_GROUPID` (id `F3A358C32DEFD786DB3E7388E5C16452`, mesh_key
   `3DD6B6320C2CA6AB515719B471EFF791`) → `ACK_GROUPID`.
6. 4 s later, a fresh connection sends `REQ_JOIN` (pure JSON+NUL, MAC in `"mac"`).
7. `RSP_JOIN` type 16 → node logs `onboarded`.

Implementation requirements that were not obvious:

- **TLV 4 must be our MAC and TLV 7 the master's LAN MAC.** The lock event's
  `re_mac` is the *outer* key of `onboarding.json` (the reporting parent), and
  `sub_7F54C` compares it with `strcasecmp(re_mac, get_re_hwaddr())`; on a
  router `sub_24CDC()` is false, so `get_re_hwaddr()` is `get_lan_hwaddr()` —
  i.e. the master's own LAN MAC. `cfg_obnewre` (and thus the obd neighbour check)
  is the inner candidate key, which must be our MAC.
- **TLV 8 and TLV 13 are the AMAS security exchange.** Without them `obd_monitor`
  never leaves state 9/11 and never reports `ob_status 3`. Subtypes come from
  `amas_set_sessionkey()` (`LLDP_NBR_TLV_SET_HEX_BUFFER(8,…)`) and
  `amas_set_secstatus()` (`LLDP_NBR_TLV_SET_INT(13,…)`), both in
  `lib/libamas-utils.so`.
- **`ONBOARDING` (type 38) is authorized-gated pre-JOIN** — status 8 is optional
  on the wired path; its NAK also closes the connection. WPS/PBC is not needed.
- **GROUPID racing `cfg_obkey`**: the first request must wait until the TLV 8
  value decrypts (`cfg_obkey` is written ~1 s after the lock). A GROUPID NAK
  closes the socket, so each attempt needs its own connection — the session is
  keyed by MAC (`cm_getClientMac` from the source IP), so reconnecting keeps it.
- **JOIN races the relist**: `sub_C4488` sleeps ~3 s before `sub_46300` writes
  `cfg_relist`/`cfg_recount`; JOIN sent earlier hits `RE count is zero`. Wait
  ~4 s and use a fresh connection.
- RSP plaintexts are JSON with a trailing NUL — trim before `serde_json`.

NOT RUN: repeatability run, `REQ_GKEY`/`REQ_SREKEY` round-trips, and the
hand-off/steering test with a client.
