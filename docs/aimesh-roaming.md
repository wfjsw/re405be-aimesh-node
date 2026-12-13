# 漫游 / handoff

客户端在两台 AP 之间换 BSS，靠的是 master 的 `roamast`（+ `bsd` 频段引导）判定，
执行动作落在**客户端当前所在 AP**上：11v 的 BSS Transition Management Request
（BTM）由该 AP 的 hostapd 发出。RE 作为 mesh 节点必须收单并自己发帧。

## master 侧协议

`cm_notifyAction`（0xC965C）把动作打包成 notify 29 发给客户端所属节点：

```json
{"action_id": <N>, "data": {"<sta-mac>": {"BLOCK_TIME": "<秒>", "AP_TARGET_MAC": "<目标 BSSID>"}}}
```

- `action_id` 取自 `sub_531CC` 的 eid 表（`0x10D950`）：eid 9/10/11 → action 1/2/3，
  携带 `capAction`/`capType`；载荷由 `cm_actForceRomaing` 按 `FORCE_ROAMING` 语义拼装。
- 目标 MAC 是**要去的那个 BSSID**；`BLOCK_TIME` 是禁止回弹的秒数。
- 发送前 master 会查会话记录（`sub_992F4`）与能力位，节点离线就跳过。

## 信号比较：AiMesh 原生决策

native 不是由 RE 自己看到邻居就直接踢客户端，而是 master 的 `roamast` 统一决策：

1. 当前节点周期发送 `RAST EID=1` STAMON，至少带 `STA`、`RSSI`、`BAND`、
   `SERVED_AP_BSSID`、`SUPPORT_11K`；`RSSI_INFO_GATHER_METHOD=1` 表示优先使用
   客户端测量，`2` 表示使用 AP 测量（缺省按 2）。
2. 候选 AP 测客户端的上行 RSSI：ASUS `roamast sub_198C18` 调驱动 `sta_monitor`，
   每 500 ms 一次、共 3 次，取最强值。若客户端支持 11k，也可以使用客户端
   Beacon Report：RE 收集各 BSSID 的 RCPI，选 `best_rcpi > current_rcpi + cfg_rrt`
   的最强候选，`cfg_rrt` 缺省为 10，比较是严格大于。
3. master 用 `RAST EID=2`（NBREID）询问当前节点。节点回 `EID=3`，字段包括
   `STA_RSSI`、`AP_RSSI`、`STA_RSSI_FROM_AP`、`CANDIDATE`、`AP_TARGET_CH` 和
   `AP_TARGET_MAC`。客户端测量时 `STA_RSSI` 是当前 BSSID 的 RCPI、`AP_RSSI`
   是候选 BSSID 的 RCPI；AP 测量时两者分别是当前/候选 AP 收到的上行 RSSI。
4. `roamast sub_18E79C` 接受候选的条件是
   `AP_RSSI_CRITERIA < AP_RSSI` **或**
   `AP_RSSI - STA_RSSI > rast_weak_rssi_diff`（本机为 10）。相等不算更好；
   不是简单 `!=`。`FORCE_ROAMING` 不改变阈值，只改变执行方式。

最终动作仍由客户端当前所在 AP 发出：支持 11v 时发 BTM，force 路径走 ACL/kick。
因此节点负责“如实测量 + 回候选 + 执行 29”，master 负责“是否迁移”。

本实现的对应点：

- `RSSI_INFO_GATHER_METHOD=1` 时先 `req_beacon`；报告存在但没有更强 BSSID 时不回
  一个伪候选，拿不到报告才退回 AP RSSI。
- `req_beacon` 请求体是 13 字节：active mode 字节和 optional-subelements 长度
  都不能少；hostapd 返回非零 dialog token 才算成功，进程退出码 0 不够。
- `BEACON-RESP-RX` 的 RCPI/BSSID/channel 由 `steer.rs` 解析，候选选择和严格
  阈值在纯函数中测试。
- hostapd 事件监听的 stdin 必须保持打开；启动脚本给 EOF 时 hostapd_cli 会退出，
  之后看似发出了测量，实际没有任何事件收回来。

## Group-key renewal and a silent NBREID outage

The rolling group key is separate from the per-session JOIN key:

- Initial `REQ_GKEY`(20) → `RSP_GKEY`(21), followed by `ACK_GKEY`(22).
- Renewal `REQ_GREKEY`(23) → `RSP_GREKEY`(24).
- `run_stamon` renews every 300 seconds, before the master's 3600-second expiry
  and its rekey window. The request is encrypted with the current session key;
  the returned group key is used for subsequent STAMON and NBREID frames.
- `cfg_server::cm_rastPacketProcess` calls `cm_checkGroupKeyExpire` before
  dispatching EID2. An expired key therefore drops EID2 before the UDP packet
  reaches the RE, although STAMON can still be decrypted and `roamast` still
  sets `nac_bssid`.

Observed on the lab master: both key timestamps were 946230 and 949830 while
uptime was 1150880, with `cfg_gket=3600`; both keys were over 200000 seconds old.
A directional RE capture saw only RE→master type 1 and no master→RE type 2.
`trygkey` proved `REQ_GREKEY`/`RSP_GREKEY` works, but if the rekey window was
missed, the response can select an old alternate key without refreshing its
expiry timestamp. Periodic renewal prevents that state; an already expired
master may need a `cfg_server` restart to reinitialize its key state.

For `EE:81:41:AC:07:16`, `ext_capab=0000000000000000` and manual `bss_tm_req`
returned `FAIL`. Native `roamast` requires the 11v capability for the BTM path
(`sub_19D878`); without it, restoring EID2 does not by itself guarantee a BTM.
This is separate from the group-key problem affecting `12:10:3C:07:A5:74`.

## Live EID2 parsing and the -99 candidate

`RSP_STAMON` encrypts `strlen(json) + 1`, so the plaintext is NUL-terminated.
`parse_nbreid` trims trailing NUL bytes before `serde_json::from_str`. A loopback
body without the NUL did not expose this; live EID2 was rejected as `not an EID
2 NBREID request` until the parser was fixed.

After that fix, EID3 is emitted. For `12:10:3C:07:A5:74`, the live EID2 had
`RSSI=-99` and `AP_RSSI_CRITERIA=-99`; the reply had `STA_RSSI=-97` and
`AP_RSSI=-99`, giving `delta=-2`, below the 10 dB roam margin. `roamast` uses
its own `sta_monitor` result, not the RE-reported RSSI, as the candidate
measurement. A failed/zero monitor result makes the loop finish with `-99`, so
there is no valid candidate and no BTM. This is separate from the EID2 parser
and from the client's 11v support. `EE:81:41:AC:07:16` was not present in either
RE `all_sta` listing at the final check.

A second cause of `-99` is channel mismatch: the RE and master must use the
same channel for `sta_monitor` to receive the client's frames. The lab RE was
on 2.4G channel 10 while the master was on channel 2; 5G was 40 versus 48.
`channel_2g`/`channel_5g` now align the RE through `cfg80211tool` without
writing a second `channel=` into the VAP's hostapd configuration. A monitor
result of `-99` still means "no usable measurement", not necessarily a weak
client.

For clients without 11v, the node now uses the native kickout path: it adds the
ACL deny, uses `deauthenticate` instead of BTM, and falls back to deauthentication
when hostapd returns `FAIL` for a BTM request. A client with no usable master
candidate is left alone rather than blindly kicked.

A subsequent manual `action_id=3` (`ForceRoam`) BTM moved `12:10` off `ath09`.
The master's `clientlist.json` then listed it on `5G_1` with `rssi=-51`, versus
`-97` on the RE. This proves that the client can move; it does not prove that
the automatic `sta_monitor` path has recovered from its `-99` candidate.
`EE:81` was listed on the master's `5G_2` with `rssi=-57`.

## 节点侧

- conf 固定 `bss_transition=1` / `rrm_neighbor_report=1` / `rrm_beacon_report=1`。
- `ieee80211k=1` **不是这个 hostapd 的关键字**（`Line 21: unknown configuration item 'ieee80211k'`
  → 整个 conf 被判定 1 error、hostapd rc=1、BSS 不上线）。RRM 在这里由 `rrm_neighbor_report` /
  `rrm_beacon_report` 两项开启，RM 能力位由驱动 `cfg80211tool <vap> rrm 0x32` 填（与 master 的
  `wlX_rrm=0x32` 同值）——analyzer 已能看到该位，11k 可用。
- RM Enabled Capabilities IE 由**驱动**填，值取 `cfg80211tool <vap> rrm <bitmap>`（master 侧对应
  `wlX_rrm=0x32`）。这个命令会让 VAP 重 up 并踢掉 PMF 客户端，所以放在**建 VAP 之后、
  hostapd 启动之前**执行（`wifi.rs::rebuild`），不能在客户端在线时补。
- 内置 EasyMesh 走的是另一条路：`/usr/bin/{apsd,easymesh-agent,easymesh-controller,map_cli}` +
  `libieee1905.so` + `/etc/easymesh_cfg.json`（`ap_capability.sup_steer=true`），
  `map_cli clisend <bcnmetric|btm_mandate|btm_opportunity|kickout> <ifname> <sta> [neimac]`
  就是它的 steering 原语，`map_cli 1905_pcap` 还能抓 1905 帧。整套被 `meshd.meshd.enable=off`
  关着（`/etc/init.d/apsd` 的 `start()` 首行即 `return`），要用得先起 apsd（会动 br-lan 桥）。
- `run_stamon` 每 15 s 发送客户端报告，带 `RSSI_INFO_GATHER_METHOD=1`；
  `run_hostapd_events` 同时收 Beacon Report。
- `simstamon '<EID2-json>'` 在 RE 本机回环 EID2→EID3，使用 UDP 的
  `/tmp/aimesh.simgroup`，不是 TCP 的 `/tmp/aimesh.simkey`。
- 实测客户端 `12:10:3c:07:a5:74`：RRM 请求 `FAIL` 时 `bcn` 返回 false；`method=1`
  回环仍回 type 3，包含 `AP_TARGET_MAC`、`AP_TARGET_CH`、`AP_RSSI` 和
  `STA_RSSI_FROM_AP`。未观察到该客户端的 `BEACON-RESP-RX`，所以 RCPI 路径由
  帧解析/阈值单测覆盖，不冒充完成一次真实客户端迁移。
- 收到 29 后 `steer()`：按 `all_sta` 找到 STA 所在 VAP，发

  ```sh
  hostapd_cli -p/var/run/aim -i <vap> bss_tm_req <sta> bssid=<AP_TARGET_MAC> \
      abridged=1 disassoc_imminent=1 disassoc_timer=<BLOCK_TIME>
  ```

  `disassoc_imminent` 让客户端必须表态，`disassoc_timer` 就是 `BLOCK_TIME`。
- 手工复现（不惊动 master）：

  ```sh
  /tp_data/nodepkg/aimesh-node steer \
    '{"action_id":1,"data":{"54:f8:f0:b9:8b:09":{"AP_TARGET_MAC":"7a:cf:84:45:83:e5","BLOCK_TIME":"10"}}}'
  ```

  输出 `steer executed for 1 sta(s)` 且 `station dump` 里该 STA 消失即成功。

## 审计结论（2026-11-15）：BROKEN

这一整套按现状**不能用**，四处缺陷每一处都单独足以让它失效（地址与证据见
`docs/aimesh-findings-2026-11-15.md` §5）：

| # | 缺陷 | 证据 |
|---|---|---|
| a | `RAST` 不带 `SERVED_AP_BSSID`，`bsd` 无法把报告绑到某个 BSS | `roamast` `sub_18FB8C` @`0x18fd04` |
| b | `BAND` 必须写 `"1"`/`"2"`/`"4"`，不是 `2.4G`/`5G` 标签 | 同上解析器 |
| c | `REQ_ACL` / `REQ_STAFILTER` 从来没发过 | 事件 socket 上无帧 |
| d | 下发之后不落 ACL deny，客户端可以直接弹回来 | — |

另外 `action_id` 的语义：`1` 是 reboot 类 `notify_rc`、`2` 是 `restart_wireless`、
`3` 才是 force-roam（`cm_actForceRomaing`），且 force-roam 的载荷是**扁平小写**
`{sta,block_time,target_ap}`。本文上面写的“eid 9/10/11 → action 1/2/3 + 嵌套大写
`data`”是手工复现用过的形状；本次没有抓到过 master 真实下发的 29，哪种形状是线上的**未验证**。
11k/11v 在我们 VAP 上一直是开的（conf 里 `bss_transition`/`rrm_*`），这部分本来就成立。
steering 模块在写（agent Q）。

## 验证

```sh
PATH=$PATH:/usr/sbin hostapd_cli -p/var/run/aim -i ath09 all_sta   # 发帧前后对比 STA 是否还在
grep -a 'steer(action' /tmp/aimesh-node.log                         # steer(action N) … -> <bssid>（init.d 的 LOG）
```

本机没有可用的抓包通道（三条都试崩了）：`wlanconfig … wlanmode monitor` 只回显名字不建 netdev、
`iw phy phy1 interface add … type monitor` 给 -22、`tcpdump -i ath09` 收不到 beacon。
`cfg80211tool g_rrm_capie` 在 AP 口恒回 0，不能当证据。要证明 beacon 里真有 RM 能力位，
只能靠外部抓包（手机 Wi-Fi Analyzer 看 “802.11k” 位）或把 EasyMesh 栈拉起来用 `map_cli 1905_pcap`。

`/var/run/rast_ipc_socket` 的监听者可以是 `roamast` 自身，不能仅凭没有独立
`rast` 进程判定 roaming 停止。
