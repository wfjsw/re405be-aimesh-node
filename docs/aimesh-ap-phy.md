# 前传 AP 的 PHY 世代 / 带宽

目标是让我们的 BSS 与这块射频、与 master 的设置同代，而不是退化成 11n/11g。

## hostapd 关键字的坑

- `ieee80211k` **不在**这个 hostapd 的关键字表里（`Line N: unknown configuration item 'ieee80211k'`
  → 整份 conf 报废、hostapd rc=1、BSS 不上线）。RRM 由 `rrm_neighbor_report` /
  `rrm_beacon_report` 开启，RM 能力位由驱动 `cfg80211tool <vap> rrm 0x32` 填（与 master 的
  `wlX_rrm=0x32` 同值）。实测 analyzer 能看到 802.11k 位，说明这条路有效。
- `ieee80211n/ac/ax/be` 都支持。能力串不会自动推导：`ht_capab` / `vht_capab` 必须从
  `/sys/class/net/<if>/cfg80211_{ht,vht}caps` 读出来原样写入（原厂 `hostapd.sh` 也是这么做的）。

## 不能写 `channel=`（关键）

同一 phy 上已经有原厂 BSS（ath01/ath11）。第二个 hostapd 一旦写 `channel=`
→ `Could not set channel for kernel driver`，**只要带宽 >20 MHz 必失败**（20 MHz 反而通过）。
`iw dev ath16 set channel 40 80MHz` 也是静默不生效。

结论：conf 里不写 `channel`，hostapd 继承射频当前信道与带宽，只写带宽 IE：

- 5 GHz 且射频宽度 ≥80：`vht_oper_chwidth`/`he_oper_chwidth`/`eht_oper_chwidth`
  与 `*_centr_freq_seg0_idx`（160 时 seg0 = 段中心 50/114，80 时 = 主 80 中心 42/58/106/122）。
  160 视为单段，不需要 `seg1`。
- 其它情况：三个 `*_oper_chwidth=0`（20 MHz），不带 seg。
- 2.4G 的 40 MHz 不在 conf 里，而在**驱动**：VAP 建好、hostapd 起之前
  `cfg80211tool <vap> mode 11GEHT40PLUS` + `cfg80211tool <vap> chwidth 40`，
  仅主信道 1-9 可用 HT40+（此前 VAP 在驱动层就是 `get_mode 11GEHT20`，
  见 `docs/aimesh-findings-2026-11-15.md` §9）。conf 不能钉一个射频没在跑的宽度；
  回程是有线，不必跟 master 信道。

## 设置对齐

- 2.4G 射频在 UCI 里是 `hwmode 11beg` / `htmode HT40`，5G 是 `11bea` / `HT160`；master 侧
  `wl0_11ax`、`wl1_11ax=1`、`wl1_11be=1`。所以两频段都发 `ac/ax/be`，不区分。
- 加密仍按 master：`psk2sae` + `aes+gcmp256` + `ieee80211w=1`（见 `docs/aimesh-vap-runtime.md`）。

## 验证

```sh
grep -E '^(ieee80211|vht|he_|eht_)' /tmp/aimesh-ath09.conf
PATH=$PATH:/usr/sbin iw dev ath09 info | grep -E 'ssid|channel'     # 期望射频当前宽度（2.4G 为 HT40+，不再是 20 MHz-only）
PATH=$PATH:/usr/sbin hostapd_cli -p/var/run/aim -i ath09 all_sta    # 客户端仍可关联
```

外部证据用手机 Wi-Fi Analyzer 看 802.11ax / 802.11k 位；本机没有可用抓包通道（monitor 建不出来、
AP 口收不到 beacon、`g_rrm_capie` 恒 0）。
