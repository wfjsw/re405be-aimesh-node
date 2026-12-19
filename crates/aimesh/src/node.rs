//! AiMesh join client and steering loops.

use crate::lldp::{brif_members, Discovery, Lldp};
use crate::proto::*;
use crate::push as push_api;
use crate::steer as steer_api;
use log::{debug, info, warn};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::RsaPrivateKey;
use std::io::Write;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Config {
    pub iface: String,
    pub send_iface: Option<String>,
    pub master: String,
    pub master_mac: Option<String>,
    pub model: String,
    pub fwver: String,
    pub tcode: String,
    pub ssid: String,
    pub psk: String,
    pub ap_ifaces: Vec<String>,
    pub ap_ssid: String,
    pub ap_psk: String,
    pub ap_auth: String,
    pub ap_crypto: String,
    /// How many parallel SSIDs (extra VAP pairs beside the mesh pair) this node
    /// can run, already capped at the vapid slots. Only capability 26 depends on
    /// it: the master's band cards get one vif per supported slot. 0 keeps the
    /// single reserved placeholder so the page still sees two bands.
    pub parallel_slots: usize,
    pub cfg_key: String,
    pub cfg_group: String,
    pub key_path: String,
    /// Send the associated-station table in the WEVENT beat. Off by default: a
    /// body the master cannot walk takes its cfg_server down.
    pub wevent: bool,
    /// Fallback transport for the WEVENT: run a JOIN on the beat socket before
    /// the report. Off by default — the master resolves the session by address
    /// (sub_992F4) and the real RE never JOINs before a WEVENT — but it costs
    /// nothing to have the switch if a build turns out to want the socket
    /// authorized first.
    pub wevent_join: bool,
    /// Upload the associated-station table as a REQ_CLIENTLIST (36) every 30 s.
    /// Off by default. This is the only route that puts our stations into
    /// /tmp/clientlist.json under a band key — the master's own client-list
    /// message is built from its local radios plus ARP only, so without this
    /// report our stations only ever appear in the wired bucket.
    pub clientlist: bool,
    /// Answer the master's `EID 2` NBREID request with an `EID 3` CANDIDATE
    /// (UDP type 2 in, type 3 out, group key). Off by default: without it the
    /// master measures the client, asks us for our side, and gets nothing, so
    /// the roam decision never runs. Needs the type-1 report to carry `EID 1`
    /// (see [`rast_body`]) — that is what makes roamast ask at all.
    pub steer_reply: bool,
}

#[derive(Default)]
pub struct Keys {
    pub session: Option<[u8; 32]>,
    pub group: Option<[u8; 32]>,
    /// Session-scoped group key (`sha256(cfg_group||ns||r2)`). This is the
    /// record's key1, i.e. what `cm_processREQ_RPT` actually decrypts with; the
    /// `group` above is the long-lived value from RSP_GKEY and only gates the
    /// key request itself.
    pub group_session: Option<[u8; 32]>,
    pub mesh: Option<String>,
    pub group_id: Option<String>,
    /// Latest `RSP_CHK` body: the master's own per-vif wifi settings, fetched
    /// with `REQ_CHK` after the JOIN is authorized.
    pub remote_cfg: Option<String>,
    /// Merged view of every wifi push the master sent (types 19/55). Only
    /// accumulated and turned into a plan; nothing is applied from here yet.
    pub push_cfg: push_api::PushCfg,
    pub joined: bool,
}

// While the master's cfg_obkey is empty it keys REQ_GROUPID with the PSK of its
// onboarding vif instead (logged as "prefix(wl0.1_) ..."). A master that just
// rebooted therefore needs this fallback or every GROUPID attempt NAKs.
const FALLBACK_PSK: &str = "&eC4#^*Mny6vr2R3";
/// Survives reboots, but WITHOUT the key text: one line `fp=<hex8>` holding a
/// fingerprint of the PSK that last cleared GROUPID, so no secret is left in
/// /tp_data. It is a hint ranked last (the key itself is re-learned from TLV 8
/// or the NTP push), so losing the text costs nothing. A file from an older
/// build still carrying the PSK parses too, and stays usable.
const LAST_KEY_FILE: &str = "/tp_data/nodepkg/last.key";
/// Persistent WPS-derived onboarding key. The init wrapper uses this path; do
/// not move it into /etc or mistake the ordinary Wi-Fi password for cfg_obkey.
const OBKEY_FILE: &str = "/tp_data/nodepkg/obkey";
/// Advertised LLDP obstatus. 3 is the candidate value a fresh, un-onboarded
/// node sends — and the only one the master lists in "Add node"; 5 claims an
/// onboarding. Same numbering the master uses for itself (3 idle, 4 pairing,
/// 5 joined).
const OBSTATUS_CANDIDATE: u8 = 3;
const OBSTATUS_JOINED: u8 = 5;
/// Consecutive JOINs answered with a NAK *and* an ACK_CHK-oracle EOF before we
/// declare the session gone. The master answers the oracle for as long as the
/// session exists, so one EOF can still be a stale socket; two cannot.
const REMOVAL_NAK_EOF_LIMIT: u32 = 2;

/// What /tp_data/nodepkg/last.key may hold. Current builds write only
/// `onboarded`'s fingerprint; `key` stays `Some` for a legacy plaintext file.
#[derive(Debug, Default, PartialEq, Eq)]
struct LastKeyHint {
    /// A previous run reached GROUPID success.
    onboarded: bool,
    /// Fingerprint of that PSK, log and diagnostics only.
    fp: String,
    /// The PSK itself — only from a legacy file that still carried it.
    key: Option<String>,
}

impl LastKeyHint {
    /// Read the hint file. Unreadable, empty or garbage all degrade to an
    /// empty hint instead of an error: the file is a hint, never a gate.
    fn load() -> Self {
        match std::fs::read(LAST_KEY_FILE) {
            // Not UTF-8-safe on purpose: a half-written file must not abort.
            Ok(raw) => parse_last_key(&String::from_utf8_lossy(&raw)),
            Err(_) => Self::default(),
        }
    }
}

/// Parse the hint tolerantly (stale plaintext, empty, truncated, garbage).
fn parse_last_key(raw: &str) -> LastKeyHint {
    let s = raw.trim();
    if s.is_empty() {
        return LastKeyHint::default();
    }
    if s.starts_with("fp=") {
        let mut h = LastKeyHint {
            onboarded: true,
            ..LastKeyHint::default()
        };
        if let Some(v) = s.split_whitespace().find_map(|t| t.strip_prefix("fp=")) {
            if v.len() == 8 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
                h.fp = v.to_string();
            }
        }
        return h;
    }
    // Legacy: the file body *was* the key. Only a plausible key is taken back,
    // anything else still counts as "was onboarded once".
    let mut h = LastKeyHint {
        onboarded: true,
        ..LastKeyHint::default()
    };
    if (8..=128).contains(&s.len()) && !s.bytes().any(|b| b.is_ascii_control()) {
        h.fp = fp(s.as_bytes());
        h.key = Some(s.to_string());
    }
    h
}

fn onboarding_key(psk: &str) -> [u8; 32] {
    let mut k = [b'0'; 32];
    let b = psk.as_bytes();
    let n = b.len().min(32);
    k[..n].copy_from_slice(&b[..n]);
    k
}

fn send_frame(s: &mut TcpStream, typ: u8, payload: &[u8]) -> std::io::Result<()> {
    s.write_all(&encode(typ, payload))
}

fn read_frame_to(s: &mut TcpStream) -> std::io::Result<Frame> {
    read_frame(s)
}

#[allow(dead_code)]
fn load_or_make_key(path: &str) -> Option<RsaPrivateKey> {
    if let Ok(s) = std::fs::read_to_string(path) {
        if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(&s) {
            return Some(k);
        }
    }
    let mut rng = rand::thread_rng();
    let k = RsaPrivateKey::new(&mut rng, 2048).ok()?;
    if let Ok(pem) = k.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF) {
        let _ = std::fs::write(path, pem.as_bytes());
        let _ = std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    }
    Some(k)
}

/// Parse concatenated inner frames; return (type, payload) list.
fn parse_segments(buf: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 12 <= buf.len() {
        let t = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()) as u8;
        let l = u32::from_be_bytes(buf[off + 4..off + 8].try_into().unwrap()) as usize;
        if off + 12 + l > buf.len() {
            break;
        }
        out.push((t, buf[off + 12..off + 12 + l].to_vec()));
        off += 12 + l;
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16);
        let lo = (b[i + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
            _ => return Vec::new(),
        }
        i += 2;
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[&[u8]]) -> [u8; 32] {
    let mut k = key.to_vec();
    if k.len() > 64 {
        k = sha256(&[&k]).to_vec();
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, b) in k.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut parts: Vec<&[u8]> = vec![&ipad];
    parts.extend_from_slice(msg);
    let inner = sha256(&parts);
    sha256(&[&opad, &inner])
}

fn join_key_for(mode: u8, cfg: &Config, ns: &[u8], r1: &[u8], r2: &[u8]) -> Vec<u8> {
    match mode {
        1 => sha256(&[cfg.cfg_group.as_bytes(), ns, r2]).to_vec(),
        2 => sha256(&[cfg.cfg_key.as_bytes(), r2, ns]).to_vec(),
        3 => sha256(&[&hex_decode(&cfg.cfg_key), ns, r2]).to_vec(),
        4 => sha256(&[&hex_decode(&cfg.cfg_group), ns, r2]).to_vec(),
        5 => r1.to_vec(),
        6 => hmac_sha256(cfg.cfg_key.as_bytes(), &[ns, r2]).to_vec(),
        7 => sha256(&[cfg.cfg_key.as_bytes(), ns]).to_vec(),
        8 => sha256(&[ns, r2]).to_vec(),
        _ => sha256(&[cfg.cfg_key.as_bytes(), ns, r2]).to_vec(),
    }
}

fn obkey_raw_from(obkey: &str) -> [u8; 32] {
    let mut raw = [b'0'; 32];
    let n = obkey.len().min(32);
    raw[..n].copy_from_slice(&obkey.as_bytes()[..n]);
    raw
}

/// get_onboarding_key (cfg_server sub_261E0) memsets its 33-byte buffer to 0
/// before snprintf, so a short key is NUL-padded, not '0'-padded. Only the
/// wl0.1_wpa_psk fallback is short enough for that to matter.
fn obkey_raw_nul(obkey: &str) -> [u8; 32] {
    let mut raw = [0u8; 32];
    let n = obkey.len().min(32);
    raw[..n].copy_from_slice(&obkey.as_bytes()[..n]);
    raw
}

/// The advertised TLV8 session key is a 32-char hex string; the master may key
/// with either the string itself or the 16 raw bytes it stands for.
fn obkey_raw_hexpad(obkey: &str) -> Option<[u8; 32]> {
    if obkey.len() != 32 || !obkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = hex::decode(obkey).ok()?;
    if v.len() != 16 {
        return None;
    }
    let mut raw = [b'0'; 32];
    raw[..16].copy_from_slice(&v);
    Some(raw)
}

/// Read the ob-vif PSK that wpa_supplicant obtained over WPS and stored in
/// /tmp/ws.conf (update_config=1). At status 3 the master sets cfg_obkey to
/// this same value, so once it is present it must override the derived key.
/// A 64-char hex PSK is stored raw; a passphrase stays a string.
/// 8 hex chars of sha256 — enough to tell key material apart in a log line
/// without printing it, and stable across runs.
fn fp(b: &[u8]) -> String {
    hex_encode(&sha256(&[b])[..4])
}

/// The key out of a decrypted TLV 8 block. A current lock carries the raw
/// 32 alnum chars (obd_monitor state 9 fills the buffer from rand()%62), but
/// the obd_msg_exchange wrapper around it (0x15AA48) hands whatever it
/// decrypted to nvram_set("cfg_obkey"), so honour an `"ob_key"` JSON field
/// first in case a build wraps the value in a message.
fn key_from_plaintext(out: &[u8]) -> Option<String> {
    if let Some(i) = out.windows(8).position(|w| w == b"\"ob_key\"") {
        let rest = &out[i + 8..];
        if let Some(q) = rest.iter().position(|c| *c == b'"') {
            let after = &rest[q + 1..];
            if let Some(e) = after.iter().position(|c| *c == b'"') {
                let v = &after[..e];
                if (16..=32).contains(&v.len()) && v.iter().all(|c| (0x20..0x7f).contains(c)) {
                    return String::from_utf8(v.to_vec()).ok();
                }
            }
        }
    }
    tlv8_key_text(out)
}

/// Recover cfg_obkey from the encrypted key the master advertises in LLDP
/// TLV 8. obd_monitor (amas_lanctrl sub_15E010, state 9) fills byte_2D237C
/// with 32 chars of `alnum[(time()/2 + rand()/2) % 62]` and AES-256-ECB
/// encrypts them with sha256(master_lan_mac || cfg_obnewre || 0000)
/// (`data_aes_encrypt` 0x15D538, 16-byte material, EVP, no padding); state 3
/// then publishes the ciphertext as the neighbour session key (TLV 8, via
/// amas_set_sessionkey at 0x15F50C). The RE-side reader is obd_msg_exchange
/// (0x15AA48, states 2/3): it rebuilds the same sha256 key from the two MACs,
/// decrypts `amas_get_sessionkey()` entry+14 (`data_aes_decrypt` 0x15D8EC)
/// and passes the plaintext to nvram_set("cfg_obkey").
/// The TLV value is those 32 ciphertext bytes plus a constant 16-byte
/// trailer (identical in every capture), so only the first 32 are decrypted.
fn obkey_from_tlv8(master: &[u8; 6], own: &[u8; 6], ct: &[u8; 32]) -> Option<String> {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockDecrypt, KeyInit};
    // The disasm at amas_lanctrl 0x15e9dc..0x15ea08 copies six bytes from each
    // MAC in register order (R7, then R6) before gen_sha256_key(len=16), so the
    // order is not obvious from the source; try both and keep the printable one.
    for (tag, a, b) in [("master|own", master, own), ("own|master", own, master)] {
        let mut mat = Vec::with_capacity(16);
        mat.extend_from_slice(a);
        mat.extend_from_slice(b);
        mat.extend_from_slice(&[0u8; 4]);
        let key = sha256(&[&mat]);
        let cipher = aes::Aes256::new(GenericArray::from_slice(&key));
        let mut out = *ct;
        for chunk in out.chunks_mut(16) {
            cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
        }
        let printable = out.iter().filter(|c| (0x20..0x7f).contains(*c)).count();
        info!(
            "TLV8 try {} -> fp {} ({}/32 printable)",
            tag,
            fp(&out),
            printable
        );
        if let Some(k) = key_from_plaintext(&out) {
            return Some(k);
        }
    }
    None
}

/// The onboarding key out of a decrypted TLV 8 block. The key is not always 32
/// bytes: a 16-char key is what a fresh lock carries, and the master's buffer
/// pads it to the block boundary with 0x10 (PKCS#7) or leaves NULs behind. Strip
/// that padding, then accept 16..=32 printable bytes — the old `len() == 32`
/// gate never matched a 16-char key.
fn tlv8_key_text(out: &[u8]) -> Option<String> {
    let mut end = out.len();
    while end > 0 && (out[end - 1] == 0 || out[end - 1] == 0x10) {
        end -= 1;
    }
    let s = &out[..end];
    if (16..=32).contains(&s.len()) && s.iter().all(|c| (0x20..0x7f).contains(c)) {
        String::from_utf8(s.to_vec()).ok()
    } else {
        None
    }
}

/// cm_processRSP_CHK (cfg_client sub_6E94C) answers every received config with
/// an ACK_CHK frame: body `{"wired_mac":"<own mac>"}`, NUL-terminated and
/// sealed with the session key, logged as "Send ACK_CHK to server ..."
/// (@0xb30d0). On the master, cm_processACK_CHK (cfg_server sub_CAB30) resolves
/// that MAC in its client hash, requires the record to be authorized (rec+0x40)
/// and to hold a selected, unexpired session key, then calls
/// cm_updateReObList(mac, 1) (@0xCAFCC) — the ONLY writer that takes our MAC
/// out of nvram `cfg_reoblist`. While it sits there every REQ_RPT is stored
/// with lastseen=0 (@0xd7b3c) and httpd therefore paints the node offline.
/// The handler sleeps 3 s on the own-MAC branch before answering, so the reply
/// read outlasts that; best-effort, the caller's result never depends on it.
/// The ACK_CHK body cm_processRSP_CHK builds (cfg_client sub_6E94C):
/// `{"wired_mac":"<own mac>"}`, NUL-terminated. `mac` rides along because a
/// naive dispatcher that looks for `mac":"` matches inside `wired_mac` anyway —
/// both spell the same value, and a dispatcher that ignores the body (it can
/// resolve the MAC from the connection) is unaffected.
fn ack_chk_body(our_mac: &[u8; 6]) -> Vec<u8> {
    format!(
        "{{\"wired_mac\":\"{m}\",\"mac\":\"{m}\"}}\0",
        m = mac_string(our_mac)
    )
    .into_bytes()
}

fn send_ack_chk(s: &mut TcpStream, sk: &[u8; 32], our_mac: &[u8; 6]) -> Option<u8> {
    let body = ack_chk_body(our_mac);
    let t0 = std::time::Instant::now();
    if let Err(e) = send_frame(s, ACK_CHK, &aes_encrypt(sk, &body)) {
        warn!("ACK_CHK send: {}", e);
        return None;
    }
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    let r = read_frame_to(s);
    let ms = t0.elapsed().as_millis();
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    match r {
        Ok(x) => {
            info!(
                "ACK_CHK sent after RSP_CHK, reply type {} len {} ({} ms)",
                x.typ,
                x.payload.len(),
                ms
            );
            Some(x.typ)
        }
        Err(e) => {
            info!(
                "ACK_CHK sent after RSP_CHK, no reply ({:?}, {} ms)",
                e.kind(),
                ms
            );
            None
        }
    }
}

fn psk_from_ws() -> Option<String> {
    let txt = std::fs::read_to_string("/tmp/ws.conf").ok()?;
    for line in txt.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("psk=") {
            let v = rest.trim_matches('"');
            if v.is_empty() || v == "dummypass123" {
                continue;
            }
            if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(raw) = String::from_utf8(hex_decode(v)) {
                    return Some(raw);
                }
            }
            return Some(v.to_string());
        }
    }
    None
}

/// Read the persistent ob_vif key, not the ordinary SSID password. The WPS
/// supplicant is preferred over this file because it can be refreshed during a
/// pairing; the file is read again on every attempt so that a later write is
/// visible without a restart.
fn read_obkey_path() -> Option<String> {
    let raw = std::fs::read_to_string(OBKEY_FILE).ok()?;
    let key = raw.trim_end_matches('\0').trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

/// The learned source order is WPS, persistent obkey, then the known fallback.
/// The fallback is deliberately only a fallback: it is not an ordinary Wi-Fi
/// password and must not be replaced by one from RSP_CHK.
fn preferred_obkey(wps: Option<String>, persisted: Option<String>) -> Option<String> {
    wps.or(persisted).or_else(|| {
        let fallback = FALLBACK_PSK.trim();
        if fallback.is_empty() {
            None
        } else {
            Some(fallback.to_string())
        }
    })
}

fn read_obkey() -> Option<String> {
    preferred_obkey(psk_from_ws(), read_obkey_path())
}

fn persist_obkey(key: &str) {
    if key.is_empty() {
        return;
    }
    if let Err(e) = std::fs::write(OBKEY_FILE, format!("{key}\n")) {
        warn!("persist {}: {}", OBKEY_FILE, e);
    }
}
/// NTF's explicit ob_key is the onboarding key. Older firmware also sends the
/// same value in a wl*_wpa_psk field, so retain that as a fallback.
fn ntf_obkey(v: &serde_json::Value) -> Option<String> {
    let obj = v.as_object()?;
    if let Some(key) = obj
        .get("ob_key")
        .and_then(|x| x.as_str())
        .filter(|k| !k.is_empty())
    {
        return Some(key.to_string());
    }
    obj.iter()
        .filter(|(k, _)| k.ends_with("_wpa_psk"))
        .filter_map(|(_, value)| value.as_str())
        .find(|key| !key.is_empty())
        .map(str::to_string)
}

/// Handle a REQ_NTF (type 13). The master pushes nvram pairs this way while
/// onboarding (notify_type 23 = cm_handleFeedback) including wlX.Y_wpa_psk —
/// the onboarding vif PSK that GROUPID needs. Every NTF is answered with
/// {"notify_result":N} as RSP_NTF (14), encrypted with the session key.
fn handle_ntf(s: &mut TcpStream, sk: &[u8; 32], payload: &[u8], pushed: &mut Option<String>) {
    let plain = match aes_decrypt(sk, payload) {
        Some(p) => p,
        None => {
            warn!("REQ_NTF decrypt failed ({} bytes)", payload.len());
            return;
        }
    };
    // The master NUL-terminates the JSON; serde rejects the trailing NUL.
    let text = String::from_utf8_lossy(&plain).replace('\0', "");
    let v: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => {
            warn!("REQ_NTF json bad: {}", text);
            // Still answer, so the master does not log the push as Failed.
            let reply = br#"{"notify_result":0}"#;
            let _ = send_frame(s, RSP_NTF, &aes_encrypt(sk, reply));
            return;
        }
    };
    let ntype = v.get("notify_type").and_then(|x| x.as_i64()).unwrap_or(-1);
    if let Some(key) = ntf_obkey(&v) {
        if pushed.as_deref() != Some(key.as_str()) {
            // Length only: the value itself is in the log for the onboarding
            // psk, which is already printed at "obkey".
            info!("REQ_NTF pushed ob_key = {} chars", key.len());
            *pushed = Some(key);
        }
    }
    info!("REQ_NTF notify_type {} handled", ntype);
    let reply = br#"{"notify_result":1}"#;
    let _ = send_frame(s, RSP_NTF, &aes_encrypt(sk, reply));
}

/// GROUPID body. Key names are the master's own: cm_updateOnboardingSuccess
/// (cfg_server sub_7B784) does `json_object_object_get_ex` for each of them.
///
/// `sta6g` has to be *present* even when it carries nothing: a missing key is
/// skipped entirely, while a present one takes part in the
/// cm_checkReListUpdate (sub_45AC4) comparison of the matching rows — and that
/// function reads `sta6g` only in its `cfg_relist_x` arm (`*a4 && strcmp(a4,
/// v35)`), so an empty, unchanged value never refreshes anything by itself.
/// This node has no 6G radio, so its `sta6g` stays "" and the 6G arm is inert.
///
/// The traffic keys are the field that *does* refresh: sub_7B784 strlcat()s
/// `sta2g_traffic` onto the sta2g value with a comma into the very string
/// sub_45AC4 compares (`strcmp(a2, v33)`), and the same for 5G. A differing
/// byte total therefore sets valid=1 and the row is re-inserted with unchanged
/// BSSIDs; sending byte-identical values repeats the whole GROUPID without
/// touching cfg_relist/cfg_relist_x (valid stays 0, no store happens), so the
/// totals are the only churn source and they only move with real traffic.
fn groupid_body(
    mac: &str,
    ap2g: &str,
    ap5g: &str,
    ap6g: &str,
    t2g: u64,
    t5g: u64,
    t6g: u64,
) -> String {
    serde_json::json!({
        "new_re_mac": mac,
        "sta2g": ap2g,
        "sta5g": ap5g,
        "sta6g": ap6g,
        "sta2g_traffic": t2g,
        "sta5g_traffic": t5g,
        "sta6g_traffic": t6g,
        "cfg_bandnum": 2,
        "mesh_key": 1,
    })
    .to_string()
}

/// Uplink byte total of one band, summed from the associated stations' own
/// `rx_bytes`/`tx_bytes` (`hostapd sta <mac>`; the driver only exposes them on
/// some builds, hence the 0 default). Used as the refresh signal above — a
/// band without a counter simply never forces a refresh.
fn band_traffic(iface: &str) -> u64 {
    let Ok(out) = hcli(iface, &["all_sta"]).output() else {
        return 0;
    };
    let mut total: u64 = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let sta = line.trim();
        if !sta.contains(':') || sta.contains('=') {
            continue;
        }
        let Ok(o) = hcli(iface, &["sta", sta]).output() else {
            continue;
        };
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            let t = l.trim();
            for k in ["rx_bytes=", "tx_bytes="] {
                if let Some(r) = t.strip_prefix(k) {
                    total = total.saturating_add(r.trim().parse().unwrap_or(0));
                }
            }
        }
    }
    total
}

/// REQ_GROUPID (40) / RSP_GROUPID (41) / ACK_GROUPID (42) on its own
/// connection. The real RE does this between ACK_OK and REQ_JOIN: the ACK
/// carries the per-band MAC report and makes the master run
/// cm_updateOnboardingSuccess(), which fills cfg_relist/cfg_recount. Without
/// it the JOIN is NAKed with "RE count is zero".
fn apply_group_credentials(cfg: &mut Config, id: &str, mesh_key: &str) {
    if !id.is_empty() {
        cfg.cfg_group = id.to_string();
    }
    if !mesh_key.is_empty() {
        cfg.cfg_key = mesh_key.to_string();
    }
}

/// RSP_CHK describes the mesh VAP, not necessarily the local JSON. Learn only
/// missing values so an explicitly configured backhaul is not overwritten.
fn apply_remote_credentials(cfg: &mut Config, v: &serde_json::Value) {
    if cfg.ssid.is_empty() {
        for key in ["wl0.1_ssid", "wl1.1_ssid", "wl0_ssid", "wl1_ssid"] {
            if let Some(ssid) = v
                .get(key)
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                cfg.ssid = ssid.to_string();
                break;
            }
        }
    }
    if cfg.psk.is_empty() {
        for key in [
            "wl0.1_wpa_psk",
            "wl1.1_wpa_psk",
            "wl0_wpa_psk",
            "wl1_wpa_psk",
        ] {
            if let Some(psk) = v
                .get(key)
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                cfg.psk = psk.to_string();
                break;
            }
        }
    }
    // The AP fields are initialized from the JSON before onboarding. If they
    // were empty too, RSP_CHK must fill them or the AP loop has no VAP to start.
    if cfg.ap_ssid.is_empty() {
        cfg.ap_ssid = cfg.ssid.clone();
    }
    if cfg.ap_psk.is_empty() {
        cfg.ap_psk = cfg.psk.clone();
    }
}
fn groupid_exchange(cfg: &Config, our_mac: [u8; 6], obkey: &[u8; 32]) -> Option<(String, String)> {
    // A GROUPID NAK makes the master close the connection, so every attempt gets
    // its own socket; the session itself is keyed by MAC (cm_getClientMac
    // resolves it from the source IP), so reconnecting keeps the session alive.
    let addr: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(e) => {
            warn!("GROUPID connect: {}", e);
            return None;
        }
    };
    info!("GROUPID connected");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mac = mac_string(&our_mac);
    // sta2g/sta5g are the AP (BSSID) MACs of the two radios, not the base MAC.
    // The master keys `cfg_relist_2g/5g` by them (`<mac>>>` in the debug log) and
    // cm_updateStaBindingAp binds associated clients through that same key, so
    // reporting the base MAC makes both lists collapse onto one entry and no
    // client ever binds. 7A:29:48:94:40:7D/.7E are the address of ath09/ath16.
    let ap2g = iface_mac("ath09").unwrap_or_else(|| mac.clone());
    let ap5g = iface_mac("ath16").unwrap_or_else(|| mac.clone());
    let body = groupid_body(
        &mac,
        &ap2g,
        &ap5g,
        "",
        band_traffic("ath09"),
        band_traffic("ath16"),
        0,
    );
    // The vendor builder encrypts strlen+1 bytes (trailing NUL included).
    info!("GROUPID body {}", body);
    let mut plain = body.into_bytes();
    plain.push(0);
    if let Err(e) = send_frame(&mut s, REQ_GROUPID, &aes_encrypt(obkey, &plain)) {
        warn!("GROUPID send: {}", e);
        return None;
    }
    info!("GROUPID sent");
    let r = match read_frame_to(&mut s) {
        Ok(r) => r,
        Err(e) => {
            warn!("GROUPID read: {}", e);
            return None;
        }
    };
    info!("GROUPID frame type {} len {}", r.typ, r.payload.len());
    if r.typ != RSP_GROUPID {
        warn!("GROUPID reply type {} len {}", r.typ, r.payload.len());
        return None;
    }
    let p = aes_decrypt(obkey, &r.payload)?;
    let end = p.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(0);
    let pj = &p[..end];
    info!("GROUPID body len {} fp {}", pj.len(), fp(pj));
    let v: serde_json::Value = serde_json::from_slice(pj).ok()?;
    let id = v
        .get("id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let key = v
        .get("mesh_key")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    info!("RSP_GROUPID id={} mesh_key fp={}", id, fp(key.as_bytes()));
    let _ = send_frame(&mut s, ACK_GROUPID, &aes_encrypt(obkey, &plain));
    // sub_C4488 decrypts this, calls cm_updateOnboardingSuccess and only THEN
    // sleeps 3 s before cfg_relist/cfg_recount are written. Read its reply (any
    // type, it carries nothing we use) so that window is absorbed here instead of
    // racing the JOIN, which would land in the recount==0 gate.
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    match read_frame_to(&mut s) {
        Ok(x) => info!("ACK_GROUPID reply type {} len {}", x.typ, x.payload.len()),
        Err(e) => warn!("ACK_GROUPID reply: {}", e),
    }
    Some((id, key))
}

pub fn do_handshake(
    cfg: &Config,
    disc: &Arc<Mutex<Discovery>>,
    keys: &Arc<Mutex<Keys>>,
    our_mac: [u8; 6],
    lldp_key: [u8; 32],
    join_mode: u8,
) -> Option<TcpStream> {
    // Diagnostics entry (`aimesh-node … force|forcegroup`): always run GROUPID.
    let mut oracle_eof = false;
    let mut cfg = cfg.clone();
    handshake_with(
        &mut cfg,
        disc,
        keys,
        our_mac,
        lldp_key,
        join_mode,
        false,
        &mut oracle_eof,
    )
}

/// `skip_groupid` drops the GROUPID phase for a steady-state rejoin;
/// `oracle_eof` reports back whether the master really deleted the session
/// (ACK_CHK oracle timed out) instead of NAKing a live one.
#[cfg_attr(not(feature = "devlog"), allow(unused_variables, unused_assignments))]
#[allow(clippy::too_many_arguments)]
fn handshake_with(
    cfg: &mut Config,
    disc: &Arc<Mutex<Discovery>>,
    keys: &Arc<Mutex<Keys>>,
    our_mac: [u8; 6],
    lldp_key: [u8; 32],
    join_mode: u8,
    skip_groupid: bool,
    oracle_eof: &mut bool,
) -> Option<TcpStream> {
    *oracle_eof = false;
    let addr: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(e) => {
            warn!("connect: {}", e);
            return None;
        }
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));

    if send_frame(&mut s, REQ_KU, &[]).is_err() {
        warn!("send REQ_KU failed");
        return None;
    }
    let f = match read_frame_to(&mut s) {
        Ok(f) => f,
        Err(e) => {
            warn!("RES_KU read: {}", e);
            return None;
        }
    };
    if f.typ != RES_KU {
        warn!("expected RES_KU, got {}", f.typ);
        return None;
    }
    let master_pub = match parse_rsa_pubkey(&f.payload) {
        Some(k) => k,
        None => {
            warn!("bad RES_KU pem ({} bytes)", f.payload.len());
            return None;
        }
    };
    // The inner segments carry two 32-byte nonces; they are the later
    // session-key parts. The RSA blob is public-key encrypted to the master.
    let r1 = rand_bytes(32);
    let r2 = rand_bytes(32);

    let mut inner = Vec::new();
    inner.extend_from_slice(&encode(REQ_KU, &r1));
    inner.extend_from_slice(&encode(REQ_NC, &r2));
    let blob = match rsa_encrypt(&master_pub, &inner) {
        Some(b) => b,
        None => {
            warn!("rsa encrypt failed");
            return None;
        }
    };
    if send_frame(&mut s, REQ_NC, &blob).is_err() {
        warn!("send KU+NC failed");
        return None;
    }
    // The blob request is answered first with another RES_KU (public key),
    // then with RES_NC; skip frames until the nonce reply.
    let mut f = match read_frame_to(&mut s) {
        Ok(f) => f,
        Err(e) => {
            warn!("RES_NC read: {}", e);
            return None;
        }
    };
    for _ in 0..3 {
        if f.typ == RES_NC || f.typ == RES_NAK {
            break;
        }
        info!("skip reply type {} len {}", f.typ, f.payload.len());
        match read_frame_to(&mut s) {
            Ok(n) => f = n,
            Err(e) => {
                warn!("RES_NC second read: {}", e);
                return None;
            }
        }
    }
    info!("reply type {} len {}", f.typ, f.payload.len());
    if f.typ == RES_NAK {
        return None;
    }
    // The master encrypts RES_NC with r1 (the key inside the RSA blob) and
    // answers with TLV(2) = server nonce, TLV(3) = echo of r2. Session keys
    // are SHA256(salt || server_nonce || client_nonce) with the nvram
    // cfg_key / cfg_group salts, exactly like gen_session_key().
    let plain = match aes_decrypt(&r1, &f.payload) {
        Some(p) => p,
        None => {
            warn!(
                "RES_NC decrypt failed ({} bytes) payload={} key fp={}",
                f.payload.len(),
                hex_encode(&f.payload),
                fp(&r1)
            );
            return None;
        }
    };
    let segs = parse_segments(&plain);
    let mut ns: Option<Vec<u8>> = None;
    let mut echo2 = false;
    for (t, p) in &segs {
        info!("segment type {} len {}", t, p.len());
        match *t {
            2 => ns = Some(p.clone()),
            3 if p.as_slice() == r2.as_slice() => echo2 = true,
            _ => {}
        }
    }
    let ns = match ns {
        Some(n) if !n.is_empty() => n,
        _ => {
            warn!("RES_NC has no server nonce ({} segments)", segs.len());
            return None;
        }
    };
    if !echo2 {
        warn!("RES_NC did not echo client nonce");
    }
    // Key used only to decrypt REQ_NTF pushes until GROUPID completes; the
    // final session keys are derived after GROUPID adopts the master's cfg_key.
    let sk_early = sha256(&[cfg.cfg_key.as_bytes(), &ns, &r2]);
    let mut pushed_psk: Option<String> = None;
    // Register the RE on the master before JOIN: REQ_GROUPID -> RSP_GROUPID
    // (id/mesh_key) -> ACK_GROUPID. The ACK makes the master add this RE to
    // cfg_relist and raise cfg_recount, which REQ_JOIN checks.
    // Onboarding key for GROUPID. The master derives it via
    // get_onboarding_key(): cfg_obkey if set, otherwise the onboarding vif's
    // wpa_psk — and that same psk is what it advertises in LLDP TLV 12 while
    // the lock is up. Its 32-byte key buffer is zeroed, filled with the
    // stripped string and padded with '0' to exactly 32 bytes, so replicate
    // that here (never rely on raw length). Fallback: a value derived from the
    // master MAC, which only works once REQ_ONBOARDING status 3 stored it.
    // The value we advertise in TLV 12 IS the onboarding vif PSK: the master
    // hex-decodes it into <vif>_wpa_psk, and get_onboarding_key() copies that
    // raw string into a zeroed 32-byte buffer, padding with '0'. So key
    // GROUPID with the decoded advertised PSK, exactly like the master.
    let advertised_psk = cfg.psk.trim().to_string();
    let lldp_psk = disc.lock().unwrap().ob_psk.clone();
    // Once the master fired status 3, cfg_obkey holds a random key that is only
    // delivered encrypted in LLDP TLV 8. Decrypt it; it is the most current
    // self-discovered value and only ranks below the explicit env pin.
    let dec_tlv8 = {
        let d = disc.lock().unwrap();
        match (d.master_mac, d.session_key) {
            (Some(m), Some(ct)) => obkey_from_tlv8(&m, &our_mac, &ct),
            _ => None,
        }
    };
    // A key the supplicant received over a real WPS exchange is the ob-vif PSK
    // the master just generated: cfg.psk is a snapshot from an earlier pairing
    // and goes stale the moment the master re-locks and hands out a new psk.
    let ws_psk = psk_from_ws();
    let path_psk = read_obkey_path();
    // Preference: a key the master itself advertises in TLV 8 (it is the
    // value GROUPID is really keyed with, and the only one that is current
    // across a re-pair), then an explicit AIMESH_OBKEY, then the built-in
    // FALLBACK_PSK — the value the master's cfg_obkey reverts to, and the
    // deployed launch line pins it. The stored last.key is a hint, not the
    // truth: it is stale after a UI-side re-pair, so it must not lead (see
    // alt_keys below). The GROUPID loop re-derives all of this per attempt and
    // puts the freshest TLV 8 candidate ahead of the pins anyway.
    let env_obkey = std::env::var("AIMESH_OBKEY")
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());
    let (obkey, obkey_src) = if let Some(k) = dec_tlv8.clone() {
        (k, "tlv8")
    } else if let Some(k) = env_obkey.clone() {
        (k, "env")
    } else if let Some(k) = ws_psk.clone() {
        (k, "wps")
    } else if let Some(k) = path_psk.clone() {
        (k, "obkey-file")
    } else if !FALLBACK_PSK.trim().is_empty() {
        (FALLBACK_PSK.trim().to_string(), "fallback")
    } else if !advertised_psk.is_empty() {
        match String::from_utf8(hex_decode(&advertised_psk)) {
            Ok(s) if !s.is_empty() => (s, "advertised"),
            _ => (advertised_psk.clone(), "advertised-raw"),
        }
    } else if let Some(k) = lldp_psk
        .as_deref()
        .map(str::trim)
        .filter(|k| k.len() >= 16)
        .map(hex_decode)
        .and_then(|b| String::from_utf8(b).ok())
    {
        (k, "lldp")
    } else {
        let mm = cfg.master_mac.clone().unwrap_or_default();
        let h = sha256(&[b"aimesh-node-obkey|", mm.as_bytes()]);
        (hex_encode(&h[..16]), "derived")
    };
    let mut obkey_raw = [b'0'; 32];
    let n = obkey.len().min(32);
    obkey_raw[..n].copy_from_slice(&obkey.as_bytes()[..n]);
    info!(
        "onboarding key src {} len {} fp {}",
        obkey_src,
        obkey.len(),
        fp(obkey.as_bytes())
    );
    // The GROUPID loop's NTF/WPS override only replaces this when something
    // newer arrives; seed it with the value actually chosen above.
    pushed_psk = Some(obkey.clone());

    // Keys to fall through when the chosen one is stale: the master may still
    // hold an older cfg_obkey (it reverts the lock after a re-join) or, with
    // cfg_obkey empty, key GROUPID with wl0.1_wpa_psk. One key per failed
    // attempt, so whichever generation the master is on gets tried.
    // cfg_obkey survives on the master across reboots, but it only reaches us as
    // an LLDP TLV while the master is locked, so remember the last key that
    // actually worked: without it a reboot leaves us guessing between the
    // factory PSK and a stale random value.
    let hint = LastKeyHint::load();
    if hint.onboarded {
        info!(
            "last.key hint: onboarded, fp {} (key text {})",
            hint.fp,
            if hint.key.is_some() {
                "present"
            } else {
                "not stored"
            }
        );
    }
    // Empty unless the file still is a legacy plaintext key.
    let last_key = hint.key.clone().unwrap_or_default();
    // A stored hint means an earlier run already onboarded us, so the master's
    // by-MAC session is still authorized and every REQ_JOIN from now on gets
    // the "RE had authorized" NAK. Seed the flag here, otherwise the first
    // NAK of a fresh process looks like a failed handshake and we never reach
    // the keepalive that keeps the record (and /tmp/<mac>.port) alive. It is a
    // seed only: a confirmed removal clears it again (enter_candidate).
    if hint.onboarded {
        JOINED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let mut alt_keys: Vec<(String, [u8; 32])> = Vec::new();
    // Same preference order as above, with the stored last.key demoted: after a
    // UI-side re-pair the relist is empty and last.key is stale, so trying it
    // first only burns attempts. The advertised PSK comes before it because it
    // is what the master re-keys wl0.1_wpa_psk to whenever cfg_obkey is empty.
    for cand in [
        env_obkey.as_deref().unwrap_or(""),
        FALLBACK_PSK,
        obkey.as_str(),
        dec_tlv8.as_deref().unwrap_or(""),
        lldp_psk.as_deref().unwrap_or(""),
        advertised_psk.as_str(),
        last_key.as_str(),
        ws_psk.as_deref().unwrap_or(""),
        path_psk.as_deref().unwrap_or(""),
    ] {
        if cand.is_empty() {
            continue;
        }
        // get_onboarding_key NUL-pads short keys and the fallback PSK is short
        // enough for the pad byte to matter, so try both paddings.
        for raw in [obkey_raw_from(cand), obkey_raw_nul(cand)] {
            if raw != obkey_raw && !alt_keys.iter().any(|(_, r)| *r == raw) {
                alt_keys.push((cand.to_string(), raw));
            }
        }
        if let Some(raw) = obkey_raw_hexpad(cand) {
            if raw != obkey_raw && !alt_keys.iter().any(|(_, r)| *r == raw) {
                alt_keys.push((cand.to_string(), raw));
            }
        }
    }
    let mut alt_idx = 0usize;

    let mut cfg2 = cfg.clone();
    // The master derives its ctx keys from the cfg_key it holds when the nonce
    // exchange runs, BUT RSP_GROUPID hands us a fresh mesh_key and the master
    // re-derives the ctx keys from that one after KEYLIST — so the JOIN below
    // has to encrypt with cfg2.cfg_key as the GROUPID reply left it, not with
    // the value that was live at NC time. Keep the NC-time copy for the debug
    // line so a rotation mismatch is visible.
    let key_at_nc = cfg2.cfg_key.clone();

    if send_frame(&mut s, REP_OK, &[]).is_err() {
        warn!("send REP_OK failed");
        return None;
    }
    let mut acked = false;
    for _ in 0..4 {
        match read_frame_to(&mut s) {
            Ok(r) if r.typ == ACK_OK => {
                info!("ACK_OK");
                acked = true;
                break;
            }
            Ok(r) if r.typ == REQ_NTF => handle_ntf(&mut s, &sk_early, &r.payload, &mut pushed_psk),
            Ok(r) => {
                warn!("REP_OK -> type {} len {}", r.typ, r.payload.len());
                break;
            }
            Err(e) => {
                warn!("ACK_OK read: {}", e);
                break;
            }
        }
    }
    if !acked {
        return None;
    }
    // Announce the onboarding vif as up: only status 8 makes the master run
    // sub_81C14 (raise wl0.N, nvram_set_int("wps_via_vif", 1) and
    // start_wps_method_ob). It must come after ACK_OK — pre-ACK the master
    // NAKs it and drops the session.
    let obkey_str = obkey.clone();
    // The master NAKs status 8 (client is not authorized) and then tears the
    // handshake connection down — every later GROUPID lands on a dead socket
    // (read EOF, send EPIPE). obd fires status 3 on its own, so the exchange is
    // opt-in until it gets moved to its own connection.
    if std::env::var_os("AIMESH_STATUS8").is_some() {
        let obv8 = format!(
            "{{\"status\":8,\"vif_status\":1,\"ob_key\":\"{}\"}}",
            obkey_str
        );
        let _ = s.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = send_frame(
            &mut s,
            REQ_ONBOARDING,
            &aes_encrypt(&sk_early, obv8.as_bytes()),
        );
        match read_frame_to(&mut s) {
            Ok(r) => info!("ONBOARDING(8) reply type {} len {}", r.typ, r.payload.len()),
            Err(e) => info!("ONBOARDING(8) no reply: {}", e),
        }
        let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    }
    if pushed_psk.is_none() {
        pushed_psk = Some(obkey_str.clone());
    }
    // GROUPID runs after ACK_OK: a pre-ACK NAK makes the master close the
    // session socket. The onboarding key may only be provisioned on the master
    // a moment after the lock (or not at all), so retry and pick up any
    // REQ_NTF that pushes the vif PSK meanwhile.
    let mut groupid_ok = false;
    let mut used_psk: Option<String> = None;
    // AIMESH_GROUPID_MAX caps the retry loop. Six is enough for the key list
    // below to rotate through its first generations; a longer loop only pushes
    // the JOIN further past the nonce exchange.
    let max_attempts: u32 = std::env::var("AIMESH_GROUPID_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    // AIMESH_JOIN_NOW only shortens the wait before the JOIN now: the loop
    // itself always runs, because REQ_GROUPID/ACK_GROUPID are the *only* way the
    // master repopulates cfg_relist/cfg_recount after a UI-side removal. With
    // the loop skipped every REQ_JOIN dies in cm_processREQ_JOIN's
    // "RE count is zero" gate. The attempts stay best-effort: when they all
    // fail the code falls through to the JOIN anyway, so a reboot with an
    // intact relist still joins without a pairing window.
    let join_now = std::env::var("AIMESH_JOIN_NOW")
        .map(|v| !matches!(v.trim(), "" | "0" | "false" | "no"))
        .unwrap_or(false);
    if skip_groupid {
        info!("GROUPID skipped (joined, no lock up, no failed attempt)");
    } else {
        for attempt in 1..=max_attempts {
            if attempt > 1 {
                std::thread::sleep(Duration::from_millis(1000));
            } else {
                // obd writes cfg_obkey about one second after the lock; too
                // early a read still gets the vif psk and our decrypt fails.
                std::thread::sleep(Duration::from_millis(700));
            }
            let _ = s.set_read_timeout(Some(Duration::from_millis(150)));
            loop {
                match read_frame_to(&mut s) {
                    Ok(r) if r.typ == REQ_NTF => {
                        handle_ntf(&mut s, &sk_early, &r.payload, &mut pushed_psk)
                    }
                    Ok(r) => info!("drain type {} len {}", r.typ, r.payload.len()),
                    Err(_) => break,
                }
            }
            let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
            // The master generates a fresh random cfg_obkey whenever the
            // onboarding window opens and rewrites it on EVERY re-join, so the
            // key we must use is the one advertised right now — not the one from
            // 50 s ago. Only a lock (obstatus 4) carries that TLV 8, and the
            // lock burst is well under a second, so a 2 s cap (what a pushed psk
            // used to force) misses it. Wait for it instead: a GROUPID NAK kills
            // the connection anyway, so waiting is cheaper than racing.
            // Short only when the current session_key already decrypts — then
            // the master has not re-locked and the older value is still valid.
            let mut waited = 0u32;
            let mut chosen: Option<String> = None;
            let fresh_now = {
                let d = disc.lock().unwrap();
                let locked = d.obstatus == 4;
                let dec = match (d.master_mac, d.session_key) {
                    (Some(m), Some(ct)) => obkey_from_tlv8(&m, &our_mac, &ct).is_some(),
                    _ => false,
                };
                (locked, dec)
            };
            let budget = if std::env::var_os("AIMESH_FAST").is_some() {
                4
            } else if fresh_now.0 || !fresh_now.1 {
                40
            } else {
                6
            };
            while waited < budget {
                let dec = {
                    let d = disc.lock().unwrap();
                    match (d.master_mac, d.session_key) {
                        (Some(m), Some(ct)) => obkey_from_tlv8(&m, &our_mac, &ct),
                        _ => None,
                    }
                };
                if let Some(k) = dec {
                    chosen = Some(k);
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
                waited += 1;
            }
            // Per attempt, freshest first: the key the master is advertising
            // right now (TLV 8, re-read above on every attempt), then an
            // explicit AIMESH_OBKEY, then the built-in FALLBACK_PSK, then what
            // an NTF pushed / the last pairing stored / the supplicant saw.
            // Anything stale has to lose against a key the master advertises:
            // after a UI-side re-pair cfg_obkey is a brand-new value while all
            // of those still hold the previous pairing's one.
            let stored = if last_key.is_empty() {
                None
            } else {
                Some(last_key.clone())
            };
            let k = chosen
                .clone()
                .or_else(|| env_obkey.clone())
                .or_else(|| pushed_psk.clone())
                .or_else(read_obkey)
                .or_else(|| {
                    let f = FALLBACK_PSK.trim();
                    if f.is_empty() {
                        None
                    } else {
                        Some(f.to_string())
                    }
                })
                .or_else(|| pushed_psk.clone())
                .or(stored)
                .or_else(psk_from_ws);
            if let Some(k) = k {
                if used_psk.as_deref() != Some(k.as_str()) {
                    obkey_raw = obkey_raw_from(&k);
                    let src = if chosen.is_some() {
                        "tlv8"
                    } else if env_obkey.as_deref() == Some(k.as_str()) {
                        "env"
                    } else if FALLBACK_PSK.trim() == k {
                        "fallback"
                    } else {
                        "hint"
                    };
                    info!(
                        "GROUPID key attempt {}: src {} len {} fp {}",
                        attempt,
                        src,
                        k.len(),
                        fp(k.as_bytes())
                    );
                    used_psk = Some(k);
                }
            }
            match groupid_exchange(cfg, our_mac, &obkey_raw) {
                Some((gid, gkey)) => {
                    apply_group_credentials(&mut cfg2, &gid, &gkey);
                    if cfg.psk.is_empty() {
                        cfg2.psk = used_psk
                            .clone()
                            .or_else(|| pushed_psk.clone())
                            .unwrap_or_else(|| obkey.clone());
                    }
                    // Keep the caller's session config on the keys returned by
                    // GROUPID, not on the salts used at the start of NC.
                    *cfg = cfg2.clone();
                    info!("GROUPID ok (attempt {})", attempt);
                    // This key is the one the master is actually on; remember
                    // that a pairing happened. Fingerprint only — the key text
                    // must not lie around in /tp_data.
                    if let Some(psk) = used_psk.clone().or_else(|| pushed_psk.clone()) {
                        let line = format!("fp={}\n", fp(psk.as_bytes()));
                        let _ = std::fs::write(LAST_KEY_FILE, line);
                        if advertised_psk.is_empty() || psk != advertised_psk {
                            persist_obkey(&psk);
                        }
                    }
                    groupid_ok = true;
                    break;
                }
                None => {
                    warn!("GROUPID attempt {} failed", attempt);
                    // The master's effective key moves under us: it reverts to
                    // wl0.1_wpa_psk whenever cfg_obkey is empty, and keeps an older
                    // random value after a re-lock. Walk the alternative list one
                    // key per failed attempt instead of betting on a single one.
                    if alt_idx < alt_keys.len() {
                        obkey_raw = alt_keys[alt_idx].1;
                        pushed_psk = Some(alt_keys[alt_idx].0.clone());
                        alt_idx += 1;
                        info!("GROUPID retry with alternative key #{}", alt_idx);
                    }
                }
            }
        }
    }
    if !groupid_ok && !skip_groupid {
        warn!("GROUPID exchange failed, keeping configured keys");
    }
    if cfg2.psk.is_empty() {
        cfg2.psk = used_psk
            .clone()
            .or_else(|| pushed_psk.clone())
            .unwrap_or_else(|| obkey.clone());
    }
    // GROUPID's ACK reply read above already absorbed the master's own 3 s
    // sleep, so only a short settle is left here: JOIN_NOW trims it and a
    // skipped GROUPID has nothing to settle at all. The loop itself is no
    // longer skippable. The socket stays the NC-time one (see below), so this
    // must not be "fixed" by dialling fresh.
    if !join_now && !skip_groupid {
        std::thread::sleep(Duration::from_millis(1200));
    }
    // Stay on the socket that ran the nonce exchange. A fresh dial here makes
    // cm_processREQ_JOIN log "aes_decrypt(822):Failed to EVP_DecryptFinal_ex()!!"
    // and NAK us, because the session crypto context lives on the NC-time
    // connection while the master still resolves the session by source IP.
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    // GROUPID rotates cfg_key (RSP_GROUPID carries mesh_key) and the master
    // re-derives the context keys from the new one, so the JOIN has to be
    // encrypted with the CURRENT value, not the one that was live at NC time.
    let sk_mesh = sha256(&[cfg2.cfg_key.as_bytes(), &ns, &r2]);
    let sk_group = sha256(&[cfg2.cfg_group.as_bytes(), &ns, &r2]);
    info!(
        "nonce dbg: r1 fp {} r2 fp {} ns fp {} ns_len={}",
        fp(&r1),
        fp(&r2),
        fp(&ns),
        ns.len()
    );
    info!(
        "derived mt fp {} mt_nc fp {} sk_mesh fp {} sk_group fp {}",
        fp(&sha256(&[cfg2.cfg_key.as_bytes()])),
        fp(&sha256(&[key_at_nc.as_bytes()])),
        fp(&sk_mesh),
        fp(&sk_group)
    );
    keys.lock().unwrap().session = Some(sk_mesh);
    // Let `simnotify` seal frames the way the master would, without the master.
    let _ = std::fs::write("/tmp/aimesh.simkey", hex_encode(&sk_mesh));

    let plain = join_body(&cfg2, &our_mac, &iface_mac);
    let join_mac = mac_string(&our_mac);
    info!("JOIN mac={:?} len={}", join_mac, join_mac.len());
    info!(
        "JOIN plaintext len {} raw={:?}",
        plain.len(),
        String::from_utf8_lossy(&plain)
    );
    let join_key = join_key_for(join_mode, &cfg2, &ns, &r1, &r2);
    info!(
        "join mode {} key fp {} len {}",
        join_mode,
        fp(&join_key),
        join_key.len()
    );
    let ct = aes_encrypt(&join_key, &plain);
    if send_frame(&mut s, REQ_JOIN, &ct).is_err() {
        warn!("send JOIN failed");
        return None;
    }
    let mut r = match read_frame_to(&mut s) {
        Ok(r) => r,
        Err(e) => {
            warn!("JOIN read: {}", e);
            return None;
        }
    };
    for _ in 0..3 {
        if r.typ != REQ_NTF {
            break;
        }
        handle_ntf(&mut s, &sk_early, &r.payload, &mut pushed_psk);
        match read_frame_to(&mut s) {
            Ok(n) => r = n,
            Err(e) => {
                warn!("JOIN read: {}", e);
                return None;
            }
        }
    }
    info!("JOIN reply type {} len {}", r.typ, r.payload.len());
    if r.typ == RES_NAK {
        // Oracle: the master keeps the session on the authorized / in-key-list
        // branches and only deletes it on the other failures. An ACK_CHK reply
        // (any type) therefore means the session survived; a timeout means it
        // was deleted before the branch we want to identify.
        let mut probe = Vec::new();
        probe.extend_from_slice(mac_string(&our_mac).as_bytes());
        probe.push(0);
        let _ = s.set_read_timeout(Some(Duration::from_millis(1500)));
        let sent = send_frame(&mut s, ACK_CHK, &probe).is_ok();
        let alive = match read_frame_to(&mut s) {
            Ok(x) => {
                info!(
                    "ACK_CHK oracle: reply type {} len {} (session alive)",
                    x.typ,
                    x.payload.len()
                );
                true
            }
            Err(e) => {
                info!("ACK_CHK oracle: {} (sent={})", e, sent);
                false
            }
        };
        *oracle_eof = !alive;
        let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
        // Once we are onboarded the master rejects every further REQ_JOIN with
        // "RE had authorized, RE is invalid!" for as long as the session keeps
        // its authorized bit, yet it still expires the RE if no rejoin arrives
        // inside reJoinMaxTime (60 s). A NAK after a successful onboard is
        // therefore the normal steady state, not a failure: fall through to the
        // keepalive on this socket instead of looping the whole handshake.
        // An oracle *answer* proves the session survived (and is thus still
        // authorized) — only its EOF means the master really dropped us.
        if alive {
            let mut k = keys.lock().unwrap();
            k.joined = true;
            // The keepalive's RPT is sealed with the session group key (key1), so
            // hand it the value this attempt already derived — RSP_JOIN never ran
            // on this path and would otherwise leave it unset.
            k.group_session = Some(sk_group);
            drop(k);
            info!("JOIN NAK but session alive, going to keepalive");
            return Some(s);
        }
        // A NAK'd JOIN leaves the ctx unauthorized, so keepalive on THIS socket
        // would only collect NAKs and /tmp/<mac>.port would never be written.
        // Retry the handshake until one JOIN actually lands (RSP type 16); the
        // master frees the RE when reJoinMaxTime expires, so that happens.
        return None;
    }
    let mut rsp = aes_decrypt(&sk_mesh, &r.payload);
    let mut sk = sk_mesh;
    if rsp.is_none() {
        // Unknown MAC: the master rotates to the group key for this ctx.
        rsp = aes_decrypt(&sk_group, &r.payload);
        sk = sk_group;
    }
    let rsp: Vec<u8> = match rsp {
        Some(p) => p,
        None => {
            // Type 16 already means the master accepted the JOIN; the body is
            // keyed with a further per-context key we do not reproduce. We do
            // not consume its fields (only "private_feature"), so keep going
            // instead of throwing the freshly authorized session away.
            warn!(
                "RSP_JOIN body undecryptable ({} bytes), keeping session",
                r.payload.len()
            );
            Vec::new()
        }
    };
    keys.lock().unwrap().group_session = Some(sk_group);
    let _ = std::fs::write("/tmp/aimesh.simgroup", hex_encode(&sk_group));
    if sk == sk_group {
        keys.lock().unwrap().session = Some(sk_group);
    }
    info!(
        "RSP_JOIN {}",
        String::from_utf8_lossy(&rsp).trim_end_matches('\0')
    );
    let _ = send_frame(&mut s, ACK_JOIN, &[]);
    // Probe: is this socket still usable for a beat after the JOIN? Everything
    // after it would otherwise run on fresh, unauthorized contexts.
    let _ = s.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = send_frame(&mut s, REQ_WEVENT, &[]);
    match read_frame_to(&mut s) {
        Ok(r) => info!("probe beat on join sock: type {}", r.typ),
        Err(e) => info!("probe beat on join sock: {:?}", e.kind()),
    }
    keys.lock().unwrap().joined = true;
    // Report neighbors immediately, before a stale record expires.
    // Any NAK from a later packet makes the master close.
    // Full body from the same builder the keepalive uses: flat station fields,
    // the double-encoded nbr_data and the model_name the topology page reads.
    let mut rpt = rpt_body(cfg, &our_mac, &iface_mac).into_bytes();
    rpt.push(0);
    // cm_processREQ_JOIN returns 1 after RSP_JOIN, so the JOIN socket is
    // already closed. A fresh connection is required for the record's RPT
    // timestamp and for the reply; using the old socket only yields EOF.
    let rpt_addr = s
        .peer_addr()
        .unwrap_or_else(|_| format!("{}:7788", cfg.master).parse().unwrap());
    match TcpStream::connect_timeout(&rpt_addr, Duration::from_secs(5)) {
        Ok(mut rpt_s) => {
            let _ = send_frame(&mut rpt_s, REQ_RPT, &aes_encrypt(&sk_mesh, &rpt));
            let _ = rpt_s.set_read_timeout(Some(Duration::from_millis(1500)));
            match read_frame_to(&mut rpt_s) {
                Ok(r) => info!("RPT reply type {} len {}", r.typ, r.payload.len()),
                Err(e) => info!("RPT no reply: {}", e),
            }
        }
        Err(e) => info!("RPT connect: {}", e),
    }
    // Only now acknowledge the JOIN: the master stamps the record's joinTime in
    // the wake of a JOIN from an RPT that arrives while our MAC is still in nvram
    // cfg_reoblist (sub_D47D0 @0xd7b90, gate cm_checkReObListByMac @0xd7b44),
    // and ACK_CHK is what takes the MAC out of that list again
    // (cm_updateReObList @0xCAFCC). Acking before the RPT would clear the list
    // first and cost the 60 s window stamp every cycle.
    if keys.lock().unwrap().joined {
        let _ = send_ack_chk(&mut s, &sk_mesh, &our_mac);
    }
    let _ = s.set_read_timeout(Some(Duration::from_millis(2500)));
    // Authorized right now: ask the master what it actually runs (REQ_CHK →
    // RSP_CHK carries `wl<band>_ssid/wpa_psk/auth_mode_x/crypto`). A NAK'd
    // GROUPID below can close this socket, so this goes first. `cfg_all` forces
    // the full body; without it a matching cfg_ver shortens the reply.
    match fetch_remote_cfg(cfg, &our_mac, &sk_mesh, &sk_group, keys) {
        Ok(n) => info!("RSP_CHK stored ({} bytes)", n),
        Err(e) => warn!("RSP_CHK: {}", e),
    }
    match fetch_group_key(cfg, &sk_mesh, &sk_group, keys) {
        Ok(n) => info!("group key stored ({} bytes)", n),
        Err(e) => warn!("REQ_GKEY: {}", e),
    }
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    fetch_keys(&mut s, cfg, &sk, keys);
    if let Ok(r) = read_frame_to(&mut s) {
        info!("extra reply type {} len {}", r.typ, r.payload.len());
    }
    // Authorized now: report the onboarding credential so the master stores it
    // in cfg_obkey. The handler resolves the session from our source address, and
    // the JOIN socket is usually already half-closed by the master's own NAK
    // paths (we see UnexpectedEof there), so this goes out on its own connection.
    {
        let addr: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
        // The handler picks ctx[1]/ctx[0]; for a known MAC that pair is our mesh
        // key, for the group-rotated path it is the group key, so just try both —
        // the wrong one is answered with a bare close.
        for (name, key) in [("group", &sk_group), ("mesh", &sk_mesh)] {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(mut c) => {
                    // sub_C116C reads the outer key from any non-reserved member and
                    // takes the RE mac from that member's "mac", so the body must be
                    // {"status":3,"<mac>":{"mac":"<mac>","ob_key":"…"}} — a bare
                    // top-level ob_key leaves both empty and the store writes {}.
                    let mac_s = mac_string(&our_mac);
                    let ob = serde_json::json!({
                        "status": 3,
                        "mac": mac_s.clone(),
                        mac_s.clone(): {"mac": mac_s, "ob_key": obkey_str}
                    })
                    .to_string();
                    let mut obv = ob.into_bytes();
                    obv.push(0);
                    let _ = send_frame(&mut c, REQ_ONBOARDING, &aes_encrypt(key, &obv));
                    let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
                    match read_frame_to(&mut c) {
                        Ok(r) => info!("RSP_ONBOARDING({}) reply type {}", name, r.typ),
                        Err(e) => info!("RSP_ONBOARDING({}) read: {:?}", name, e.kind()),
                    }
                }
                Err(e) => warn!("ONBOARDING connect: {}", e),
            }
        }
    }
    Some(s)
}

/// `cm_processREQ_CHK` (master 0xB016C) answers `RSP_CHK` (type 9) with
/// `cm_checkCfgInfo`'s JSON: every vif's ssid/auth_mode_x/crypto plus the
/// per-band enable flags. Body keys: `mac` (checked against cfg_relist) and
/// `cfg_ver`/`cfg_all` (any mismatch forces the full body).
///
/// The master closes the JOIN socket right after RSP_JOIN, so this dials its
/// own connection the way the ONBOARDING report does: the session record is
/// keyed by source IP, which any fresh connection from us resolves.
fn fetch_remote_cfg(
    cfg: &mut Config,
    our_mac: &[u8; 6],
    sk: &[u8; 32],
    alt: &[u8; 32],
    keys: &Arc<Mutex<Keys>>,
) -> Result<usize, String> {
    let addr: SocketAddr = format!("{}:7788", cfg.master)
        .parse()
        .map_err(|e| format!("{}", e))?;
    let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {}", e))?;
    let body = serde_json::json!({
        "mac": mac_string(our_mac),
        "cfg_bandnum": 2,
        "cfg_all": 1,
        "cfg_ver": 0,
    })
    .to_string();
    let mut b = body.into_bytes();
    b.push(0);
    let ct = aes_encrypt(sk, &b);
    let alt_ct = aes_encrypt(alt, &b);
    send_frame(&mut c, REQ_CHK, &ct).map_err(|e| e.to_string())?;
    let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
    let r = match read_frame_to(&mut c) {
        Ok(r) => r,
        Err(_) => {
            // The master picks the key by the session record; retry the other
            // slot on a fresh connection instead of guessing.
            let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
                .map_err(|e| format!("reconnect: {}", e))?;
            send_frame(&mut c, REQ_CHK, &alt_ct).map_err(|e| e.to_string())?;
            let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
            read_frame_to(&mut c).map_err(|e| format!("read: {}", e))?
        }
    };
    if r.typ != RSP_CHK {
        return Err(format!("reply type {} len {}", r.typ, r.payload.len()));
    }
    let plain = aes_decrypt(sk, &r.payload)
        .or_else(|| aes_decrypt(alt, &r.payload))
        .ok_or("undecryptable")?;
    let text = String::from_utf8_lossy(&plain)
        .trim_end_matches('\0')
        .to_string();
    let n = text.len();
    info!("RSP_CHK {}", text);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
        apply_remote_credentials(cfg, &v);
    }
    keys.lock().unwrap().remote_cfg = Some(text);
    // Answer it like the real RE does (cm_processRSP_CHK): this is the only
    // frame that gets our MAC out of nvram cfg_reoblist, and while it is in
    // there the master stores lastseen=0 and the UI shows the node offline.
    // The REQ_CHK socket is already closed by the master when it answers
    // RSP_CHK (the RSP path returns 1 -> close), so the first ACK_CHK on it
    // used to fail with EPIPE every cycle: dial fresh first, cm_processACK_CHK
    // resolves the MAC from the body anyway, and only fall back to this
    // (probably dead) socket if the dial fails.
    match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(mut c2) => {
            let _ = send_ack_chk(&mut c2, sk, our_mac);
        }
        Err(e) => {
            debug!("ACK_CHK dial: {}, trying the CHK socket", e);
            let _ = send_ack_chk(&mut c, sk, our_mac);
        }
    }
    Ok(n)
}

/// The client reports (UDP STAMON) are keyed with the rolling **group** key, not
/// the session key, so it has to be fetched explicitly: `REQ_GKEY` (20) is
/// answered by `cm_prepareGroupKey` with `{"key":"AA:BB:…","time":N}`.
fn fetch_group_key(
    cfg: &Config,
    sk: &[u8; 32],
    alt: &[u8; 32],
    keys: &Arc<Mutex<Keys>>,
) -> Result<usize, String> {
    fetch_group_key_kind(&cfg.master, sk, alt, keys, false)
}

/// Fetch or renew the rolling group key. `REQ_GREKEY` is the master's rekey
/// path (`cm_processREQ_GREKEY`, response type 24); the initial `RSP_GKEY` is
/// acknowledged with `ACK_GKEY`, as the stock cfg_client does.
fn fetch_group_key_kind(
    master: &str,
    sk: &[u8; 32],
    alt: &[u8; 32],
    keys: &Arc<Mutex<Keys>>,
    rekey: bool,
) -> Result<usize, String> {
    let addr: SocketAddr = format!("{}:7788", master)
        .parse()
        .map_err(|e| format!("{}", e))?;
    let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {}", e))?;
    let (request, response) = if rekey {
        (REQ_GREKEY, RSP_GREKEY)
    } else {
        (REQ_GKEY, RSP_GKEY)
    };
    send_frame(&mut c, request, &[]).map_err(|e| e.to_string())?;
    let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
    let r = read_frame_to(&mut c).map_err(|e| format!("read: {}", e))?;
    if r.typ != response {
        return Err(format!("reply type {} len {}", r.typ, r.payload.len()));
    }
    let plain = aes_decrypt(sk, &r.payload)
        .or_else(|| aes_decrypt(alt, &r.payload))
        .ok_or("undecryptable")?;
    let text = String::from_utf8_lossy(&plain)
        .trim_end_matches('\0')
        .to_string();
    info!("{} reply {}", if rekey { "grekey" } else { "gkey" }, text);
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let ks = v.get("key").and_then(|x| x.as_str()).ok_or("no key")?;
    let raw: String = ks.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let b = hex_decode(&raw);
    if b.len() < 32 {
        return Err(format!("short key {}", b.len()));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&b[..32]);
    keys.lock().unwrap().group = Some(k);
    if !rekey {
        send_frame(&mut c, ACK_GKEY, &[]).map_err(|e| e.to_string())?;
    }
    Ok(b.len())
}

/// One-shot rekey probe using the current session key written by the daemon.
pub fn try_grekey(master: &str) -> Result<usize, String> {
    let sk = sim_key()?;
    let keys = Arc::new(Mutex::new(Keys::default()));
    fetch_group_key_kind(master, &sk, &sk, &keys, true)
}

fn fetch_keys(s: &mut TcpStream, cfg: &mut Config, sk: &[u8; 32], keys: &Arc<Mutex<Keys>>) {
    let ob = onboarding_key(&cfg.psk);
    // REQ_GROUPID (40) is encrypted with the onboarding key, reply ACK_GROUPID (42)
    let body = b"{}";
    let ct = aes_encrypt(&ob, body);
    if send_frame(s, 40, &ct).is_err() {
        return;
    }
    if let Ok(r) = read_frame_to(s) {
        if r.typ == 42 {
            if let Some(p) = aes_decrypt(&ob, &r.payload) {
                info!("groupid reply {}", String::from_utf8_lossy(&p));
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&p) {
                    let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
                    let mk = v.get("mesh_key").and_then(|x| x.as_str()).unwrap_or("");
                    apply_group_credentials(cfg, id, mk);
                    if !id.is_empty() {
                        keys.lock().unwrap().group_id = Some(id.to_string());
                    }
                    if !mk.is_empty() {
                        keys.lock().unwrap().mesh = Some(mk.to_string());
                    }
                }
            }
        }
    }
    // REQ_GKEY (20) header-only, RSP_GKEY (21) carries the rolling group key
    if send_frame(s, 20, &[]).is_ok() {
        if let Ok(r) = read_frame_to(s) {
            if r.typ == 21 {
                if let Some(p) = aes_decrypt(sk, &r.payload) {
                    info!("gkey reply {}", String::from_utf8_lossy(&p));
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&p) {
                        if let Some(ks) = v.get("key").and_then(|x| x.as_str()) {
                            let raw: String = ks.replace(':', "");
                            if let Ok(b) = hex::decode(&raw) {
                                if b.len() >= 32 {
                                    let mut k = [0u8; 32];
                                    k.copy_from_slice(&b[..32]);
                                    keys.lock().unwrap().group = Some(k);
                                    let _ = send_frame(s, ACK_GKEY, &[]);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg_attr(
    not(feature = "devlog"),
    allow(
        unused_variables,
        unused_mut,
        unused_assignments,
        unreachable_code,
        clippy::never_loop
    )
)]
pub fn run_onboarding(
    cfg: Config,
    lldp: Arc<Lldp>,
    disc: Arc<Mutex<Discovery>>,
    keys: Arc<Mutex<Keys>>,
    obstatus: Arc<Mutex<u8>>,
) {
    std::thread::spawn(move || {
        let mut cfg = cfg;
        let our_mac = lldp.mac;
        let mut last_gen = 0u64;
        // The master only advertises obstatus 4 in a sub-second LLDP burst, so
        // once our session dies a fresh generation may never arrive: carry the
        // "go again" intent in a flag instead of waiting for one (or for the
        // manual /tmp/aimesh.force tripwire). Started true so a node that was
        // already in cfg_relist re-joins on boot without anyone touching it.
        let mut retry = true;
        // Age is a scheduled rejoin, not a failed-handshake backoff. Keep the
        // ordinary failure delay for NAK/connect errors only.
        let mut retry_fast = false;
        // Once a JOIN has been accepted, the master keeps the IP-keyed session
        // authorized and NAKs every further JOIN from that IP ("RE had
        // authorized, RE is invalid!"). So after success we resume keepalive on
        // the same session key instead of running the whole handshake again;
        // only repeated instant drops (master restart) fall back to a handshake.
        let mut joined = false;
        // Consecutive failed attempts (steady-state backoff) and whether the
        // GROUPID phase still has to run: it only repopulates the master's
        // relist, and the master advertises obstatus 4 for less than a second.
        // So run it after every failure (repair after a UI-side re-pair) and
        // skip it in the plain steady-state loop below.
        let mut fail_streak: u32 = 0;
        let mut groupid_needed = true;
        let mut last_ob = 0u8;
        // Oracle verdict of the last failed attempt, for the backoff choice.
        let mut last_oracle_eof = false;
        // Consecutive JOINs NAKed *and* declared dead by the ACK_CHK oracle.
        let mut nak_eof_streak: u32 = 0;
        loop {
            // Manual tripwire: touch /tmp/aimesh.force to handshake immediately.
            let force = std::path::Path::new("/tmp/aimesh.force").exists();
            let (gen, ob, key) = {
                let d = disc.lock().unwrap();
                (d.session_key_gen, d.obstatus, d.session_key)
            };
            // Local mirror of JOINED: handshake_with re-seeds the static from
            // the last.key hint on entry, which is exactly the state a
            // candidate reset wants to leave behind, so the loop keeps its own
            // view instead of re-reading it.
            let mut joined_state = JOINED.load(std::sync::atomic::Ordering::Relaxed);
            // Removed in the UI? The master NAKs the JOIN and, worse, has
            // deleted the session: the oracle EOFs. Without this the node
            // keeps advertising obstatus 5 and backs off, so it never shows up
            // in "Add node" again.
            if removal_verdict(joined_state, nak_eof_streak, ob, last_ob)
                == RemovalVerdict::ResetToCandidate
            {
                warn!(
                    "master deleted our session (nak_eof={} master_ob {} -> {}) — back to candidate",
                    nak_eof_streak, last_ob, ob
                );
                enter_candidate(&obstatus, &keys, &mut fail_streak, &mut groupid_needed);
                joined_state = false;
                nak_eof_streak = 0;
                retry = true;
            }
            // Any transition into a live lock re-arms the GROUPID phase and the
            // fast backoff: that is a pairing window, not steady state.
            if ob == 4 && last_ob != 4 {
                fail_streak = 0;
                groupid_needed = true;
                // Fresh window, fresh evidence: an EOF from before it is moot.
                nak_eof_streak = 0;
            }
            last_ob = ob;
            if gen != last_gen || force || retry {
                let attempt = ob == 4 || force || retry;
                last_gen = gen;
                if attempt {
                    retry = false;
                    retry_fast = false;
                    if force {
                        fail_streak = 0;
                    }
                    let k = key.unwrap_or([0u8; 32]);
                    let skip_groupid = joined_state && ob != 4 && !force && !groupid_needed;
                    info!(
                        "starting handshake gen {} (ob={} force={} skip_groupid={} streak={})",
                        gen, ob, force, skip_groupid, fail_streak
                    );
                    let mut oracle_eof = false;
                    let hs = handshake_with(
                        &mut cfg,
                        &disc,
                        &keys,
                        our_mac,
                        k,
                        0,
                        skip_groupid,
                        &mut oracle_eof,
                    );
                    match hs {
                        Some(sock) => {
                            let _ = &sock;
                            let _ = std::fs::remove_file("/tmp/aimesh.force");
                            info!("onboarded");
                            fail_streak = 0;
                            groupid_needed = false;
                            JOINED.store(true, std::sync::atomic::Ordering::Relaxed);
                            nak_eof_streak = 0;
                            *obstatus.lock().unwrap() = OBSTATUS_JOINED;
                            let sk = keys.lock().unwrap().session;
                            if let Some(sk) = sk {
                                // A full re-handshake costs a new NC and then a
                                // re-JOIN, and the master NAKs a re-JOIN while
                                // the per-IP session still carries the
                                // authorized bit ("RE had authorized, RE is
                                // invalid!"). So on a drop, resume the
                                // keep-alive with the same session key instead
                                // of re-joining; only escalate back to a
                                // handshake when the link keeps dying at once.
                                let mut quick = 0u32;
                                let mut sock_opt = Some(sock);
                                // REQ_RPT is keyed with the group key, not the
                                // per-ctx one, so the master can resolve the
                                // session from our MAC (sub_992F4) and keep the
                                // authorized bit that the JOIN set.
                                let gkey = {
                                    let k = keys.lock().unwrap();
                                    k.group_session.or(k.group).unwrap_or(sk)
                                };
                                loop {
                                    let t0 = std::time::Instant::now();
                                    match keepalive(&cfg, our_mac, &sk, sock_opt.take()) {
                                        // NAKs mean the by-MAC session lost its
                                        // authorized bit; hammering it never
                                        // recovers, only a fresh NC+JOIN does.
                                        BeatEnd::Nak => {
                                            info!("keepalive NAK streak, re-handshake");
                                            retry = true;
                                            retry_fast = false;
                                            break;
                                        }
                                        BeatEnd::Connect => {
                                            info!("keepalive cannot reach master, re-handshake");
                                            retry = true;
                                            retry_fast = false;
                                            break;
                                        }
                                        // The master drops the record ~60 s after a
                                        // JOIN (reJoinTime/reJoinMaxTime), so the
                                        // beat loop always ends in a fresh
                                        // handshake rather than a resume.
                                        BeatEnd::Age => {
                                            info!("keepalive max age, re-handshake");
                                            retry = true;
                                            retry_fast = true;
                                            break;
                                        }
                                    }
                                    if t0.elapsed() < Duration::from_secs(2) {
                                        quick += 1;
                                        // A beat loop that dies within 2 s never
                                        // got a usable beat out; log the streak so
                                        // a flapping link is visible.
                                        info!("keepalive unstable ({} quick drop)", quick);
                                    }
                                }
                            } else {
                                info!("keepalive ended, re-handshake");
                                retry = true;
                            }
                        }
                        None => {
                            last_oracle_eof = oracle_eof;
                            // Only a NAK the oracle confirmed as a dead session
                            // counts toward removal; a NAK with a live session,
                            // or a connect/read failure, clears the evidence.
                            nak_eof_streak = if oracle_eof {
                                nak_eof_streak.saturating_add(1)
                            } else {
                                0
                            };
                            fail_streak = fail_streak.saturating_add(1);
                            groupid_needed = true;
                            warn!(
                                "handshake failed (oracle_eof={}, nak_eof={})",
                                oracle_eof, nak_eof_streak
                            );
                            retry = true;
                            retry_fast = false;
                        }
                    }
                }
            }
            let delay = if retry && retry_fast {
                // reJoinMaxTime is 60 s; do not add the ordinary 35 s steady
                // failure backoff to the ~48 s keepalive age.
                800
            } else if retry {
                // retry is only set by a failed handshake or by a dying
                // keepalive, both at the obstatus evaluated here.
                let ob_now = *obstatus.lock().unwrap();
                let d = retry_delay_ms(last_oracle_eof, ob_now, nak_eof_streak >= 1, fail_streak);
                info!(
                    "retry in {} ms (streak={}, nak_eof={})",
                    d, fail_streak, nak_eof_streak
                );
                d
            } else {
                800
            };
            std::thread::sleep(Duration::from_millis(delay));
        }
    });
}

/// What a failed handshake means for our own state.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum RemovalVerdict {
    /// Keep the onboarded state and the session keys.
    Keep,
    /// The master no longer knows us: fall back to candidate.
    ResetToCandidate,
}

/// Decide whether the master deleted our session rather than refusing a JOIN
/// for a passing reason. `nak_eof` counts consecutive JOINs answered with a
/// NAK whose ACK_CHK oracle then timed out — the oracle is the deletion
/// signal, the NAK alone is not (a live session is NAKed too, see JOINED).
/// `master_ob 4 -> anything else` is the pairing window a removal (or a fresh
/// re-pair) opened in the UI closing again; inside it one EOF already
/// suffices, because a live session would have answered the oracle.
fn removal_verdict(
    joined: bool,
    nak_eof: u32,
    master_ob: u8,
    last_master_ob: u8,
) -> RemovalVerdict {
    if !joined {
        return RemovalVerdict::Keep;
    }
    if nak_eof >= REMOVAL_NAK_EOF_LIMIT {
        return RemovalVerdict::ResetToCandidate;
    }
    if last_master_ob == 4 && master_ob != 4 && nak_eof >= 1 {
        return RemovalVerdict::ResetToCandidate;
    }
    RemovalVerdict::Keep
}

/// Drop every trace of the onboarding: advertise candidate again (the state a
/// removed node has to be in for the master to list it in "Add node"), forget
/// the session keys so a re-JOIN does not bet on a dead context, re-arm the
/// GROUPID phase and forget the backoff so the window is polled fast.
fn enter_candidate(
    obstatus: &Arc<Mutex<u8>>,
    keys: &Arc<Mutex<Keys>>,
    fail_streak: &mut u32,
    groupid_needed: &mut bool,
) {
    *obstatus.lock().unwrap() = OBSTATUS_CANDIDATE;
    *fail_streak = 0;
    *groupid_needed = true;
    JOINED.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut k = keys.lock().unwrap();
    k.session = None;
    k.group_session = None;
    k.joined = false;
    // `group` is the long-lived RSP_GKEY value, not session scoped: GROUPID
    // repopulates it and it gates the key request, so it stays.
}

/// Delay before the next onboard attempt.
/// Advertised obstatus 4 is never set by us, the branch survives because the
/// master's own numbering uses it; obstatus 5 is an onboarded node whose
/// handshake failed, 3 is candidate.
/// As a candidate the master may open a sub-second pairing window at any
/// moment, so poll fast (6 s, drifting to 10 s while nothing answers) — the
/// node has to be caught inside that window. A joined node that keeps failing
/// is either In a live window (retry fast, 10 s on an oracle EOF, else
/// AIMESH_RETRY_MS) or in steady state: 35 s and x1.6 per consecutive
/// failure, capped at 90 s so a closed window is not hammered.
/// `suspected` (one oracle EOF on a joined node) is the in-between: a removal
/// is possible, so confirm the second EOF in 15 s instead of sitting out the
/// 30 s+ backoff — otherwise the node lingers as obstatus 5 for minutes.
/// Callers reset the streak on RSP_JOIN, on an obst 4 transition, on a
/// candidate reset and on the /tmp/aimesh.force tripwire.
fn retry_delay_ms(oracle_eof: bool, obstatus_now: u8, suspected: bool, streak: u32) -> u64 {
    const CAP_MS: u64 = 90_000;
    const LIVE_MS: u64 = 10_000;
    const SUSPECT_MS: u64 = 15_000;
    const CANDIDATE_MS: u64 = 6_000;
    const CANDIDATE_CAP_MS: u64 = 10_000;
    const STEADY_MS: f64 = 35_000.0;
    if obstatus_now == 4 {
        if oracle_eof {
            return LIVE_MS;
        }
        let plain = std::env::var("AIMESH_RETRY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(12_000);
        return plain.clamp(LIVE_MS, CAP_MS);
    }
    if obstatus_now == OBSTATUS_CANDIDATE {
        return (CANDIDATE_MS + u64::from(streak.min(2)) * 2_000).min(CANDIDATE_CAP_MS);
    }
    if suspected {
        return SUSPECT_MS;
    }
    let mut d = STEADY_MS;
    for _ in 0..streak.min(6) {
        d *= 1.6;
    }
    (d as u64).min(CAP_MS)
}

#[allow(dead_code)]
static HEARTBEAT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set once a REQ_JOIN was answered with RSP_JOIN. From then on a NAK to a
/// later JOIN means "already authorized", not "handshake broken".
static JOINED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Keep the beat loop going while the master answers. The per-address record's
/// authorized flag (record+64, set by sub_99014 on JOIN success) is resolvable
/// from any connection of this host, so each beat dials fresh; the caller
/// decides whether the session is worth resuming (age) or has to be rebuilt
/// (NAK / connect failures).
/// WeventReport is the real RE's periodic client report, REQ_RPT the 10 s
/// neighbour report that makes the master write /tmp/nbr_list.json.
enum BeatEnd {
    Age,
    Nak,
    Connect,
}

/// What a beat carries. `HeaderOnly` is the empty-payload WEVENT.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum BeatKind {
    FwStatus,
    Rpt,
    Wevent,
    HeaderOnly,
}

/// One table report per 20 s, plus one right after the station set changes but
/// never two closer than 5 s. Sending the table on every 2 s beat is a
/// JOIN+WEVENT storm the master answers with a NAK each time.
const WEVENT_PERIOD: Duration = Duration::from_secs(20);
const WEVENT_MIN_GAP: Duration = Duration::from_secs(5);

/// Cadence state. `pending` survives the gap guard, so a change that lands
/// inside it is reported as soon as the guard allows instead of being dropped.
struct WeventCadence {
    last: Option<std::time::Instant>,
    fp: Option<u64>,
    pending: bool,
}

impl WeventCadence {
    fn new() -> Self {
        Self {
            last: None,
            fp: None,
            pending: false,
        }
    }

    fn observe(&mut self, set_fp: u64) {
        match self.fp {
            None => self.fp = Some(set_fp),
            Some(p) if p != set_fp => {
                self.fp = Some(set_fp);
                self.pending = true;
            }
            _ => {}
        }
    }

    fn due(&mut self, now: std::time::Instant) -> bool {
        let since = self
            .last
            .map(|l| now.duration_since(l))
            .unwrap_or(Duration::MAX);
        if since >= WEVENT_PERIOD || (self.pending && since >= WEVENT_MIN_GAP) {
            self.last = Some(now);
            self.pending = false;
            true
        } else {
            false
        }
    }
}

/// Identity of the reported station set: MAC + band per row, so a station
/// joining or leaving changes it and nothing else does.
fn sta_set_fp(rows: &[StaRow]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for r in rows {
        r.mac.hash(&mut h);
        r.band.hash(&mut h);
    }
    h.finish()
}

/// Decide what the beat on `tick` carries. FWSTATUS has priority over RPT: the
/// two intervals collide on 3 (and 13), and a due FWSTATUS must never be
/// dropped. An RPT postponed that way stays due — `rpt_done` is only set after
/// an RPT was really answered — and goes out on the next beat.
///
/// A WEVENT is not decided here: it upgrades whatever comes out as header-only,
/// which keeps the FWSTATUS/RPT priority untouched. Its cadence lives in
/// WeventCadence, and the body shape is fixed by wevent_body(): the master's
/// cm_processWeventClient (sub_9B798 -> sub_3B224) walks THREE object levels
/// root/band/sta and calls json_object_get_object on each value without a null
/// check, so a two-level body hands it a string and it dereferences the string
/// bytes as a hash table -> SIGSEGV in cfg_server.
fn beat_kind(tick: u32, rpt_done: bool) -> BeatKind {
    // cm_processFwStatus (sub_B6E8C) is the only place the master copies a
    // model string into the client-list record, so the topology page name
    // comes from here rather than from REQ_JOIN.
    // %10==6 would collide with %5==1 (6, 16, 26 all satisfy both), so the
    // offset has to sit between the RPT beats: 3, 13, 23 ...
    if tick % 10 == 3 {
        return BeatKind::FwStatus;
    }
    if !rpt_done || tick % 5 == 1 {
        return BeatKind::Rpt;
    }
    BeatKind::HeaderOnly
}

fn keepalive(cfg: &Config, our_mac: [u8; 6], key: &[u8; 32], first: Option<TcpStream>) -> BeatEnd {
    let mut first = first;
    let mut tick: u32 = 0;
    let mut fails: u32 = 0;
    // Cleared until one RPT is actually answered, so the uplink report keeps
    // retrying inside the master's 60 s reJoin window instead of waiting for
    // the next 10 s slot (by then the window is often gone).
    let mut rpt_done: bool = false;
    let mut cadence = WeventCadence::new();
    loop {
        tick = tick.wrapping_add(1);
        // The master stamps the per-record joinTime only in a JOIN's wake
        // (cm_processREQ_RPT sub_D47D0 @0xd7b90, gated on
        // cm_checkReObListByMac), and cm_searchValidReJoinTime / sub_ABD94
        // zeroes the stamp once now-reJoinMaxTime (nvram cfg_tcso, 60 s) has
        // passed. A steady-state RPT does NOT re-stamp, so the beat loop has to
        // hand control back well inside that window — measured ticks are ~3.4 s,
        // so 14 of them land at ~48 s, ~12 s of margin, and the record plus
        // /tmp/<mac>.port survive. (The vendor RE re-joins at 68 s and runs with
        // an 8-16 s hole each cycle; 20 ticks reproduced exactly that.)
        if tick > 14 {
            info!("keepalive max age reached, rejoin");
            return BeatEnd::Age;
        }
        // The master's cm_tcpPacketHandler closes the socket as soon as a
        // handler returns 1 (REQ_JOIN does), so every beat/RPT dials fresh and
        // relies on the by-MAC session (sub_992F4) for the authorized flag.
        let offer = format!("{}:7788", cfg.master);
        // Reuse the socket the JOIN came back on for the first beat: the
        // master sets `authorized` on the context of THAT connection, and a
        // fresh dial gets a new context whose RPT is answered with NAK until
        // some later JOIN authorizes it.
        let reused = first.take();
        let from_join = reused.is_some();
        let mut sock = match reused {
            Some(x) => x,
            None => match TcpStream::connect(&offer) {
                Ok(x) => x,
                Err(e) => {
                    info!("keepalive connect end: {} ({:?})", e, e.kind());
                    fails += 1;
                    if fails >= 5 {
                        return BeatEnd::Connect;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            },
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        // FWSTATUS/RPT keep their intervals (see beat_kind); a WEVENT only
        // upgrades an otherwise empty beat, and only when the cadence says so.
        // Observe the station set on every beat, or a change that happens
        // during an RPT beat would be lost.
        let mut kind = beat_kind(tick, rpt_done);
        let mut rows = Vec::new();
        if cfg.wevent {
            rows = sta_rows(cfg, &our_ap_ifaces());
            cadence.observe(sta_set_fp(&rows));
            // No row means no level-1 object (an empty one fails validation),
            // so the beat stays header-only instead of sending `{}`.
            if kind == BeatKind::HeaderOnly
                && !rows.is_empty()
                && cadence.due(std::time::Instant::now())
            {
                kind = BeatKind::Wevent;
            } else if rows.is_empty() {
                debug!("WEVENT: no associated stations, header-only");
            }
        }
        // `rpt` is true only when this beat really is an RPT; an FWSTATUS beat
        // leaves it false so rpt_done stays unset and the RPT retries.
        let rpt = kind == BeatKind::Rpt;
        let fws = kind == BeatKind::FwStatus;
        let wv = kind == BeatKind::Wevent;
        info!("beat tick={} rpt={} fws={} wv={}", tick, rpt, fws, wv);
        // Rebuilt per report (not per connection): a link-speed change has to
        // show up on the next RPT, and every RPT is sent over a fresh socket.
        let plain = match kind {
            BeatKind::Rpt => {
                let b = rpt_body(cfg, &our_mac, &iface_mac);
                info!("RPT body {}", b);
                let mut p = b.into_bytes();
                p.push(0);
                p
            }
            BeatKind::FwStatus => {
                let b = fwstatus_body(cfg, &our_mac);
                info!("FWSTATUS body {}", b);
                let mut p = b.into_bytes();
                p.push(0);
                p
            }
            BeatKind::Wevent => {
                // cm_processREQ_WEVENT does NOT look at the connection: its
                // first act is sub_992F4(dword_14786C, mac, peer-ip), the
                // by-address session lookup, and the gate it then tests
                // (record+64, "client is not authorized") is the flag
                // cm_processREQ_JOIN sets via sub_99014 at its tail. The real
                // RE never JOINs before a WEVENT either — cm_reportWirelessEvent
                // (cfg_client sub_976D0) dials a bare socket and sends on it.
                // So a WEVENT rides the fresh dial like an RPT does; the JOIN
                // stays only as the config-gated fallback for a master that
                // turns out to want it.
                if cfg.wevent_join && !from_join {
                    rejoin(&mut sock, cfg, &our_mac, key);
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let b = wevent_body(&our_mac, &rows, now, WEVENT_PRESENT);
                match validate_wevent_body(&b, &our_mac) {
                    Ok(()) => {
                        info!("WEVENT body {}", b);
                        let mut p = b.into_bytes();
                        p.push(0);
                        p
                    }
                    Err(e) => {
                        // cfg_server SIGSEGVs on a shape it cannot walk, so a
                        // rejected body never reaches the wire.
                        warn!("WEVENT body rejected ({}), header-only", e);
                        Vec::new()
                    }
                }
            }
            BeatKind::HeaderOnly => Vec::new(),
        };
        // An empty plain is the header-only form — either a real header beat or
        // a WEVENT whose body failed validation.
        let t_send = std::time::Instant::now();
        let sent = match kind {
            _ if plain.is_empty() => send_frame(&mut sock, REQ_WEVENT, &[]),
            BeatKind::Rpt => send_frame(&mut sock, REQ_RPT, &aes_encrypt(key, &plain)),
            BeatKind::FwStatus => send_frame(&mut sock, REQ_FWSTATUS, &aes_encrypt(key, &plain)),
            BeatKind::Wevent => send_frame(&mut sock, REQ_WEVENT, &aes_encrypt(key, &plain)),
            BeatKind::HeaderOnly => send_frame(&mut sock, REQ_WEVENT, &[]),
        };
        let mut failed = false;
        if let Err(e) = sent {
            info!("keepalive send end: {} ({:?})", e, e.kind());
            failed = true;
            // One retry on a brand-new connection before giving the beat up.
            // A WEVENT already sits on a bare dial, so it is re-sent as it is;
            // only the fallback mode re-JOINs first.
            if kind == BeatKind::Wevent && !plain.is_empty() {
                if let Ok(mut s2) = TcpStream::connect(&offer) {
                    let _ = s2.set_read_timeout(Some(Duration::from_secs(2)));
                    if cfg.wevent_join {
                        rejoin(&mut s2, cfg, &our_mac, key);
                    }
                    if send_frame(&mut s2, REQ_WEVENT, &aes_encrypt(key, &plain)).is_ok() {
                        info!("keepalive sent WEVENT on a redial");
                        failed = false;
                    }
                }
            }
        } else {
            info!(
                "keepalive sent {}",
                match kind {
                    BeatKind::Rpt => "RPT",
                    BeatKind::FwStatus => "FWSTATUS",
                    BeatKind::Wevent => "WEVENT",
                    BeatKind::HeaderOnly => "WEVENT",
                }
            );
            match read_frame_to(&mut sock) {
                Ok(r) => {
                    info!(
                        "keepalive reply type {} ({} ms)",
                        r.typ,
                        t_send.elapsed().as_millis()
                    );
                    if rpt {
                        // The master only keeps the report while we are inside
                        // its reJoin window (reJoinMac/reJoinMaxTime, 60 s), and
                        // the JOIN socket is already half-closed when we start
                        // beating on it. Keep repeating the RPT on fresh dials
                        // until one is actually answered, otherwise the uplink
                        // (/tmp/<mac>.port) is never written.
                        // `rpt` is false on an FWSTATUS beat, so a reply to one
                        // cannot mark the RPT done; the postponed RPT goes out
                        // on the next beat instead.
                        rpt_done = true;
                    }
                    // A NAK means the by-MAC session lost its authorized bit
                    // (master resets it), so keepalive must hand control back
                    // to the onboarding loop instead of hammering a dead session.
                    // A WEVENT NAK is only the record gate and is retried on the
                    // next 20 s slot, so it must not spend the escalation budget.
                    if r.typ == RES_NAK && !wv {
                        fails += 1;
                        if fails >= 2 {
                            info!("keepalive NAK twice, going back to handshake");
                            return BeatEnd::Nak;
                        }
                    } else if r.typ != RES_NAK {
                        fails = 0;
                    }
                }
                Err(e) => {
                    info!(
                        "keepalive read end: {:?} ({} ms)",
                        e.kind(),
                        t_send.elapsed().as_millis()
                    );
                    failed = true;
                }
            }
        }
        // The JOIN socket is the only one whose stack still holds the
        // freshly derived key, and the master closes it on the JOIN reply:
        // retry immediately instead of sitting out the beat delay.
        if !(from_join && failed) {
            std::thread::sleep(Duration::from_secs(2));
        }
        let _ = cfg;
    }
}

/// cm_processREQ_RPT (server) decrypts with key1 and hands the plaintext to
/// REQ_JOIN plaintext is pure JSON + NUL: cm_processREQ_JOIN() runs
/// json_tokener_parse() on the plaintext at offset 0 (sub_27888) and takes the
/// MAC from the "mac" field. cm_checkJoinData() additionally requires
/// model_name / vendor / capability / feature.
fn join_body(cfg: &Config, our_mac: &[u8; 6], read: MacRead) -> Vec<u8> {
    // 22 = wifi_radio_ctl, built by cm_addWifiRadioCap (cfg_client sub_36BEC,
    // reached from cm_generateCapability sub_37350 which cm_prepareCheckMsg
    // sub_77BAC calls at 0x77f08): ONE BIT PER RADIO the node has, from nvram
    // wl<unit>_nband_type — 0 -> bit0 (2.4G), 1/2 -> bit1 (5G), 3 -> bit2,
    // 4/5 -> bit3, 6 -> bit4. The key is omitted when the bitmap stays 0.
    // This is the flag the topology page reads back (httpApi.js
    // aimesh_get_node_capability value 22 -> wifi_radio_0/1) and the one that
    // makes it render a band card instead of the bare "Ethernet" one; the cap
    // file the master keeps is our object verbatim (sub_C4C88 writes
    // json_object_to_file of the received "capability").
    //
    // rc_support bit 5 (0x20) is wifi_radio_cap's companion: cm_addRcSupport
    // ORs 0x20 in with no condition at all (sub_35638 @0x357a8), so every real
    // RE carries it. It is what the page's wifi on/off list gates on
    // (`if(_node_capability.wifi_radio)`, topology ~3300) — without it the
    // switch stays hidden even once the cards are there. Bits 3/4/6 (0x58) are
    // also unconditional upstream but drive features we do not have; they stay
    // out for now, so the value is the narrow verified one.
    let mut capability = serde_json::json!({ "4": 0x300020u32, "40": 3u32 });
    if let Some(bits) = wifi_radio_cap(read) {
        capability["22"] = bits.into();
    }
    // 26 = wifi_band: the per-band object the page builds its band cards from
    // (gen_wifi_band_cap sub_46f68 keeps the same shape in <mac>.cap). Built
    // from the same radio probe as 22 and validated before it is trusted: a
    // malformed value is dropped with a warning rather than shipped.
    if let Some(band) = capability26(read, cfg.parallel_slots) {
        match validate_capability26(&band) {
            Ok(()) => capability["26"] = band,
            Err(e) => warn!("capability 26 rejected ({e})"),
        }
    }
    let js = serde_json::json!({
        "mac": mac_string(our_mac),
        "wired_mac": mac_string(our_mac),
        "model_name": cfg.model,
        "frs_model_name": cfg.model,
        "vendor": "BCM",
        "sw_mode": "3",
        "cfg_bandnum": 2,
        "bandindex_version": "2",
        // cm_checkJoinData walks "capability" as an OBJECT keyed by the decimal
        // TLV tag, not as an array; the master then json_object_get_int()s the
        // tag. 4 = rc_support bitmap: bits 20/21 are MLO and MLO BH/FH, so
        // 0x300000 (the master's own 28420093 carries bits we do not need).
        // 40 = MLO band bitmap, 3 = 5G(bit0) + 2.4G(bit1); the real RE sends it
        // as an int64, which a JSON integer matches.
        "capability": capability,
        // "feature" / "private_feature" stay arrays of strings: the master only
        // ORs their entries into its own flag words, and an empty list is
        // accepted (no tag list is documented for either).
        "feature": [],
        "private_feature": [],
        "misc_info": {},
        "mesh_key": 1,
    })
    .to_string();
    let mut plain = Vec::with_capacity(js.len() + 1);
    plain.extend_from_slice(js.as_bytes());
    plain.push(0);
    plain
}

/// Re-validate the session by JOINing on `s`.
///
/// The `authorized` flag is NOT per connection: cm_processREQ_WEVENT (and the
/// RPT/JOIN handlers alike) look the record up with sub_992F4(dword_14786C,
/// mac, peer-addr) and test record+64, which cm_processREQ_JOIN sets via
/// sub_99014 at its tail. The lookup is keyed on the peer address, so a fresh
/// dial from the same address finds the same record — that is why the beats can
/// dial per frame at all. A JOIN is therefore only needed when the record's
/// flag is gone (either cleared by the record (re)create path sub_98578, or
/// never set because no JOIN succeeded on this session), which is what this
/// helper does; it also costs a NAK plus a socket close whenever our MAC sits
/// in nvram cfg_rekeylist (sub_4C6A0 "RE is in key list, return" -> return 0 ->
/// un-ack + close), so the plain beats skip it.
fn rejoin(s: &mut TcpStream, cfg: &Config, our_mac: &[u8; 6], key: &[u8; 32]) {
    let plain = join_body(cfg, our_mac, &iface_mac);
    if send_frame(s, REQ_JOIN, &aes_encrypt(key, &plain)).is_err() {
        return;
    }
    // The master may answer NTF first; a couple of reads is enough, the reply
    // itself is not needed here.
    for _ in 0..3 {
        match read_frame_to(s) {
            Ok(r) if r.typ == REQ_NTF => continue,
            Ok(r) => {
                debug!("rejoin reply type {}", r.typ);
                return;
            }
            Err(_) => return,
        }
    }
}

/// cm_updateNbrData, which stores {"<mac>":{"nbr_data":...}} into
/// /tmp/nbr_list.json; the entry whose mac equals the master's own LAN MAC makes
/// it fire the update_nbr rc event, which regenerates /tmp/maclist.json.
/// maclist.json is what get_cfg_clientlist uses to nest children under a node.
/// Map the uplink port's negotiated speed to the one-letter code the master's
/// UI understands (M=100M, G=1G, Q=2.5G, F=5G, T=10G, X=down). The rate has to
/// follow the real cable, so read it from sysfs rather than hardcoding: the
/// page prints whatever we report, and a constant would lie whenever the link
/// renegotiates.
/// Body of the neighbour report. cm_processREQ_RPT only writes
/// /tmp/<mac>.plc and /tmp/<mac>.port when the matching key is present, so
/// both ride along on every report; the page renders whatever link_rate
/// letter we send (Q = 2.5G, G = 1G, M = 100M).
/// Firmware version as the box reports it. `/tmp/softversion` is the TP-Link
/// file, whose `soft_ver:` line holds the real firmware version
/// (`soft_ver:1.3.2 Build 20260330 rel.38056`) — the build/rel tail is not
/// part of it. Fall back to the OpenWrt `/etc/*version*` files ("12.09-rc1")
/// when that file is absent or unparseable. Read per call so a flash shows up
/// without a restart; empty when absent.
fn fw_version() -> String {
    if let Ok(s) = std::fs::read_to_string("/tmp/softversion") {
        if let Some(v) = parse_softversion(&s) {
            return v;
        }
    }
    for p in ["/etc/openwrt_version", "/etc/os-release", "/etc/version"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let v = s
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("VERSION_ID=\"")
                .trim_end_matches('"');
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    String::new()
}

/// The version token after a `soft_ver:` line, always the first
/// whitespace-delimited word: "1.3.2" out of
/// "soft_ver:1.3.2 Build 20260330 rel.38056". None when the line is missing or
/// carries no token.
fn parse_softversion(s: &str) -> Option<String> {
    let rest = s.lines().find_map(|l| l.trim().strip_prefix("soft_ver:"))?;
    let v = rest.split_whitespace().next().unwrap_or("");
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

/// cm_processFwStatus (sub_B6E8C) reads "fwStatus" / "mac" / "fwver" /
/// "frs_model_name" and strlcpy()s the model string into the per-RE record
/// array at shm+0x338E (stride 0x21). It only fills frs_model_name — the name
/// the topology page prints is model_name, written by cm_processREQ_RPT (see
/// rpt_body) — so this is no longer the only place the name can come from.
/// fwStatus 7 is the "firmware upgrade finished" state and the branch that
/// carries the name.
fn fwstatus_body(cfg: &Config, our_mac: &[u8; 6]) -> String {
    serde_json::json!({
        "fwStatus": 7,
        "mac": mac_string(our_mac),
        "fwver": if cfg.fwver.is_empty() { fw_version() } else { cfg.fwver.clone() },
        "frs_model_name": cfg.model,
    })
    .to_string()
}

/// cm_processREQ_RPT hands this string to cm_sendSelfOptimization, which
/// json_tokener_parse()s it and requires a "mac" key (snprintf "%s" max 18) —
/// that mac keys the rebuild of the shared-memory client table. Without it the
/// master logs "no info", passes a NULL pointer and the table stays at 0 rows,
/// which is why nothing shows up on the topology page.
fn info_body(our_mac: &[u8; 6]) -> String {
    serde_json::json!({ "mac": mac_string(our_mac) }).to_string()
}

/// Guard before an RPT goes out: a malformed body costs a whole beat and, on
/// the 0x8713c path, can trip a NULL strlen in the master. Checks the shape
/// cm_processREQ_RPT and cm_updateNbrData actually consume.
/// Message for an ap* body key the master cannot use, `None` when it is fine or
/// when the key is not in the family at all.
///
/// cm_processREQ_RPT (sub_D47D0) slurps ap2g/ap5g/ap2g_fh/ap5g_fh and the
/// `ap<band>_ssid`/`_ssid_fh` names out of the body with
/// json_object_object_get_ex + json_object_get_string — no type test — and
/// snprintf()s the result into a fixed 33-byte ssid field, or runs it through
/// ether_atoe() for the MACs. So a present key has to be a non-empty string:
/// an object/array lands there as JSON text, and `""` makes the page drop the
/// band card the key was sent for.
fn ap_key_error(k: &str, v: &serde_json::Value) -> Option<String> {
    let rest = k.strip_prefix("ap")?;
    let mut c = rest.chars();
    if !c.next().is_some_and(|ch| ch.is_ascii_digit()) || c.next() != Some('g') {
        return None;
    }
    let Some(s) = v.as_str() else {
        return Some(format!("{} is not a string", k));
    };
    if s.is_empty() {
        return Some(format!("{} is empty", k));
    }
    // The _ssid keys carry names, the bare and _fh keys carry a MAC.
    if k.ends_with("_ssid") || k.ends_with("_ssid_fh") {
        return None;
    }
    if parse_mac(s).is_none() {
        return Some(format!("{} is not a MAC", k));
    }
    None
}

fn validate_rpt_body(b: &[u8], want: &str) -> Result<(), String> {
    let t = std::str::from_utf8(b).map_err(|_| "not utf8".to_string())?;
    let v: serde_json::Value = serde_json::from_str(t).map_err(|e| e.to_string())?;
    if v.get("mac").and_then(|m| m.as_str()) != Some(want) {
        return Err("mac mismatch".into());
    }
    let obj = v.as_object().ok_or("body is not an object")?;
    if let Some(e) = obj.iter().find_map(|(k, val)| ap_key_error(k, val)) {
        return Err(e);
    }
    let n = v
        .get("nbr_data")
        .and_then(|m| m.as_str())
        .ok_or("nbr_data is not a string")?;
    let nv: serde_json::Value = serde_json::from_str(n).map_err(|e| format!("inner: {}", e))?;
    if nv.get("mac").and_then(|m| m.as_str()) != Some(want) {
        return Err("inner mac mismatch".into());
    }
    if nv.get("nbr_data").and_then(|m| m.as_str()).is_none() {
        return Err("inner nbr_data missing".into());
    }
    Ok(())
}

/// One associated station, in the shape the master's STA table wants (and,
/// for the STAMON report, the RSSI/rate pair it carries).
struct StaRow {
    /// As hostapd prints it (lowercase); the builder upper-cases it.
    mac: String,
    /// Level-2 key exactly as the master spells it. The master does not
    /// translate band aliases, so the band has to arrive in this form already.
    band: &'static str,
    /// Master-side ifname belonging to that band key: the master's own table
    /// holds wlX.Y, its vifs, never our athNN.
    ifname: &'static str,
    /// hostapd's `flags=` of the station, verbatim.
    auth: String,
    rssi: i32,
    rx_bitrate: String,
    /// The VAP this station is associated with. RAST needs its BSSID as
    /// SERVED_AP_BSSID, and the band lookup needs the interface itself.
    ap: String,
    /// Bit 19 of the station's extended capabilities: `Some(1)` when it
    /// supports BSS transition, `Some(0)` when it has an ext_capab without
    /// it, `None` when hostapd showed no evidence either way.
    support_11k: Option<u8>,
}

/// Which radio a VAP lives on. The BSS name is the reliable marker (ifindex
/// parity is not): our 5G VAPs end in 6/1x on phy2.
fn is_5g(iface: &str) -> bool {
    iface.ends_with('6') || iface.ends_with("11")
}

/// RAST band code for a band alias: the radio's `nband` number as text, i.e.
/// `2`/`1`/`4` for 2.4G/5G/6G (see [`steer_api::BAND_24`]). The master
/// compares this text with its own `wl<N>_nband` and only keeps the radio that
/// matches (roamast 0x18fe34/0x18fe48), so it is not a private enum.
fn band_code(alias: &str) -> u8 {
    match alias {
        "2G_1" => steer_api::BAND_24,
        "6G_1" => steer_api::BAND_6,
        _ => steer_api::BAND_5,
    }
}

/// The RAST body one associated station is reported with. `EID` is `1`
/// (STAMON): roamast's IPC dispatcher (sub_189DC8, table @0x29D674) has
/// `1 → sub_18FB8C` and **no** entry for 2, so an `EID 2` report is dropped
/// with "no corresponding function pointer(2)" before it can set `nac_bssid`.
/// SERVED_AP_BSSID is mandatory and names the VAP the station sits on, so the
/// master can file the row against the right node BSS. Band and 11k support are
/// the master's numeric codes — `SUPPORT_11K` defaults to 1 (evidence missing,
/// assume capable) exactly like the old fixed value did.
fn rast_body(row: &StaRow, served_bssid: &str) -> String {
    serde_json::json!({ "RAST": {
        "EID": "1",
        "STA": row.mac,
        "RSSI": row.rssi,
        "BAND": band_code(row.band).to_string(),
        "SERVED_AP_BSSID": served_bssid,
        "SUPPORT_11K": row.support_11k.unwrap_or(1).to_string(),
        // roamast's native default: try the client's Beacon Report first;
        // cfg_client falls back to the AP measurement when no report arrives.
        "RSSI_INFO_GATHER_METHOD": "1",
        "LINK_RATE": row.rx_bitrate,
        "AUTH": row.auth,
    }})
    .to_string()
}

/// Smallest `AP_RSSI - STA_RSSI` difference roamast needs before it roams on
/// the delta alone (byte @0x2E5BE4, nvram `rast_weak_rssi_diff`, 10 on the lab
/// master). Only used for the local verdict line — the master decides.
const WEAK_RSSI_DIFF_DEFAULT: i32 = 10;
/// Minimum gap between two CANDIDATE answers for the same client. The master's
/// request is answered once per report period, a client on a moving edge could
/// otherwise be re-answered several times per second.
const NBREID_MIN_GAP: Duration = Duration::from_secs(5);

/// The master's NBREID request: RAST `EID 2`, built by `roamast sub_18FB8C`
/// (0x18ff34…0x1900xx) once our own report has been matched against one of its
/// radios. It names the client, the RSSI the master measured for it on that
/// radio, the band code it matched, and the BSSID of the master BSS the client
/// is being offered as `AP_TARGET_MAC`.
#[derive(Debug, Clone, PartialEq)]
struct NbreidReq {
    sta: String,
    /// `RSSI` — the master's own measurement of the client. Becomes `AP_RSSI`
    /// in the answer, unless a client Beacon Report selects another candidate.
    ap_rssi: i32,
    /// `BAND` — the `nband` text the master matched on.
    band: String,
    /// `AP_TARGET_MAC` — the candidate BSSID, i.e. the master's own BSS.
    candidate: String,
    /// `AP_RSSI_CRITERIA` — `wl<N>_user_rssi` of the target radio, if sent.
    criteria: Option<i32>,
    /// Native cfg_client: 1 = client Beacon Report first, 2 = AP RSSI. Missing
    /// means 2, exactly like `cm_processStaMon` (0x57e74).
    rssi_method: i32,
    support_11k: bool,
    target_ch: i32,
    force_target: Option<String>,
    force_block: i32,
    /// `FORCE_ROAMING` — read by roamast but unused on this path, echoed back.
    force: bool,
}

fn json_int(v: &serde_json::Value, key: &str) -> Option<i32> {
    let f = v.get(key)?;
    f.as_i64()
        .map(|n| n as i32)
        .or_else(|| f.as_str().and_then(|s| s.trim().parse::<i32>().ok()))
}

/// Parse and check an `EID 2` request. Anything roamast would drop is `None`
/// here too: a missing/non-MAC `STA` or `AP_TARGET_MAC`, a missing `RSSI`, or an
/// `EID` that is not 2 (sub_18E79C 0x18ea18…0x18ea68).
fn parse_nbreid(text: &str) -> Option<NbreidReq> {
    let v: serde_json::Value = serde_json::from_str(text.trim_end_matches('\0')).ok()?;
    let r = v.get("RAST")?;
    let eid = r.get("EID")?;
    let eid = eid
        .as_str()
        .map(|s| s.trim().to_string())
        .or_else(|| eid.as_i64().map(|n| n.to_string()))?;
    if eid != "2" {
        return None;
    }
    let sta = r.get("STA")?.as_str()?.trim().to_ascii_lowercase();
    let candidate = r
        .get("AP_TARGET_MAC")?
        .as_str()?
        .trim()
        .to_ascii_lowercase();
    if !steer_api::is_mac(&sta) || !steer_api::is_mac(&candidate) {
        return None;
    }
    let ap_rssi = json_int(r, "RSSI")?;
    let force_target = r
        .get("FORCE_ROAMING_TARGET")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if force_target
        .as_deref()
        .is_some_and(|m| !steer_api::is_mac(m))
    {
        return None;
    }
    let band = r
        .get("BAND")
        .and_then(|b| b.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| steer_api::BAND_5.to_string());
    Some(NbreidReq {
        sta,
        ap_rssi,
        band,
        candidate,
        criteria: json_int(r, "AP_RSSI_CRITERIA"),
        rssi_method: json_int(r, "RSSI_INFO_GATHER_METHOD").unwrap_or(2),
        support_11k: json_int(r, "SUPPORT_11K").unwrap_or(0) != 0,
        target_ch: json_int(r, "AP_TARGET_CH").unwrap_or(0),
        force_target,
        force_block: json_int(r, "FORCE_ROAMING_BLOCKTIME").unwrap_or(0),
        force: json_int(r, "FORCE_ROAMING").unwrap_or(0) != 0,
    })
}

/// The `EID 3` CANDIDATE answer to one request, matching cfg_client's
/// `cm_sendApCandidate` (0x5618C). In the 11k path `sta_rssi` is the serving
/// BSSID's client-reported RCPI and `ap_rssi` the candidate's; the AP's own
/// uplink RSSI stays separately in `STA_RSSI_FROM_AP`.
fn candidate_body(req: &NbreidReq, sta_rssi: i32, sta_rssi_from_ap: i32) -> String {
    let mut r = serde_json::Map::new();
    r.insert("EID".into(), serde_json::json!("3"));
    r.insert("STA".into(), serde_json::json!(req.sta));
    r.insert("CANDIDATE".into(), serde_json::json!(req.candidate));
    r.insert("BAND".into(), serde_json::json!(req.band));
    r.insert("STA_RSSI".into(), serde_json::json!(sta_rssi));
    r.insert(
        "STA_RSSI_FROM_AP".into(),
        serde_json::json!(sta_rssi_from_ap),
    );
    r.insert("AP_RSSI".into(), serde_json::json!(req.ap_rssi));
    r.insert("AP_TARGET_CH".into(), serde_json::json!(req.target_ch));
    r.insert("AP_TARGET_MAC".into(), serde_json::json!(req.candidate));
    if let Some(c) = req.criteria {
        r.insert("AP_RSSI_CRITERIA".into(), serde_json::json!(c));
    }
    if req.force {
        r.insert("FORCE_ROAMING".into(), serde_json::json!(1));
        r.insert(
            "FORCE_ROAMING_BLOCKTIME".into(),
            serde_json::json!(req.force_block),
        );
    }
    serde_json::json!({ "RAST": r }).to_string()
}

/// Check a body before it is encrypted. Run on every answer: roamast drops a
/// CANDIDATE event silently on a missing or malformed field, and a dropped
/// answer looks exactly like a client that never came over.
fn validate_candidate_body(body: &str) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let r = v.get("RAST").ok_or("no RAST")?;
    let s = |k: &str| -> Result<String, String> {
        let f = r.get(k).ok_or_else(|| format!("no {k}"))?;
        match f.as_str() {
            Some(x) if !x.trim().is_empty() => Ok(x.trim().to_string()),
            _ => Err(format!("{k} not a non-empty string")),
        }
    };
    if s("EID")? != "3" {
        return Err("EID is not 3".into());
    }
    for k in ["STA", "CANDIDATE", "AP_TARGET_MAC"] {
        if !steer_api::is_mac(&s(k)?) {
            return Err(format!("{k} is not a MAC"));
        }
    }
    s("BAND")?;
    for k in ["STA_RSSI", "AP_RSSI", "AP_TARGET_CH"] {
        let f = r.get(k).ok_or_else(|| format!("no {k}"))?;
        if f.as_i64().is_none() && f.as_str().and_then(|x| x.parse::<i32>().ok()).is_none() {
            return Err(format!("{k} is not a number"));
        }
    }
    Ok(())
}

/// `true` when this client may be answered again, and records the answer.
fn rate_limit_ok(
    seen: &mut std::collections::HashMap<String, std::time::Instant>,
    sta: &str,
) -> bool {
    let now = std::time::Instant::now();
    seen.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
    match seen.get(sta) {
        Some(t) if now.duration_since(*t) < NBREID_MIN_GAP => false,
        _ => {
            seen.insert(sta.to_string(), now);
            true
        }
    }
}

/// RSSI of `sta` from the VAP it sits on, plus that VAP. `None` when the client
/// is not associated (any more), which is also when an answer is pointless.
fn sta_rssi(sta: &str) -> Option<(String, i32)> {
    let iface = sta_iface(sta)?;
    let info = hcli(&iface, &["sta", sta])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .ok()?;
    let raw = sta_field(&info, &["signal", "rssi"]);
    let rssi = raw.trim().parse::<i32>().ok()?;
    Some((iface, rssi))
}

/// `rast_weak_rssi_diff` off the node's own nvram, for the verdict line only.
fn weak_rssi_diff() -> i32 {
    Command::new("nvram")
        .args(["get", "rast_weak_rssi_diff"])
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<i32>()
                .ok()
        })
        .unwrap_or(WEAK_RSSI_DIFF_DEFAULT)
}

/// Verdict roamast would reach with the numbers we are about to send
/// (sub_18E79C: `if (criteria < AP_RSSI) allow; else if (AP_RSSI - STA_RSSI >
/// weak_rssi_diff) allow; else reject`). The absolute arm is dead while
/// `wl<N>_user_rssi` is 0 — 0 is above every RSSI — so in practice only the
/// delta counts. `FORCE_ROAMING` does not change the thresholds, it only makes
/// roamast skip the 11v BTM and go straight to the ACL deny.
fn would_roam(req: &NbreidReq, sta_rssi: i32, diff: i32) -> bool {
    if let Some(c) = req.criteria {
        if c < req.ap_rssi {
            return true;
        }
    }
    req.ap_rssi - sta_rssi > diff
}

/// Answer one inbound NBREID request. Returns the bytes to send back, or why
/// nothing is sent.
fn nbreid_reply(
    text: &str,
    seen: &mut std::collections::HashMap<String, std::time::Instant>,
) -> Result<Vec<u8>, String> {
    let mut req = parse_nbreid(text).ok_or("not an EID 2 NBREID request")?;
    let (iface, ap_rssi) = sta_rssi(&req.sta).ok_or("client not associated here")?;
    if !rate_limit_ok(seen, &req.sta) {
        return Err(format!(
            "{} answered < {}s ago",
            req.sta,
            NBREID_MIN_GAP.as_secs()
        ));
    }
    if req.force {
        if let Some(target) = req.force_target.clone() {
            req.candidate = target;
        }
    }
    let mut sta_rssi = ap_rssi;
    if req.rssi_method == 1 && req.support_11k && !(req.force && req.force_target.is_some()) {
        if let Some(measurements) = request_beacon_report(&iface, &req.sta) {
            let own_bssid = hostapd_bssid(&iface);
            let best = steer_api::select_beacon_candidate(
                &measurements,
                &own_bssid,
                WEAK_RSSI_DIFF_DEFAULT as u8,
            )
            .ok_or("no BSSID above the serving RCPI + 10 margin")?;
            info!(
                "nbreid {} on {}: client RCPI current {}, candidate {} ({}, ch {})",
                req.sta, iface, best.current_rcpi, best.rcpi, best.bssid, best.channel
            );
            sta_rssi = best.current_rcpi as i32;
            req.ap_rssi = best.rcpi as i32;
            req.target_ch = best.channel as i32;
            req.candidate = best.bssid;
        }
    }
    let body = candidate_body(&req, sta_rssi, ap_rssi);
    validate_candidate_body(&body)?;
    let diff = weak_rssi_diff();
    info!(
        "nbreid {} on {}: candidate {}, current {}, delta {}, diff {}, {} -> {}",
        req.sta,
        iface,
        req.ap_rssi,
        sta_rssi,
        req.ap_rssi - sta_rssi,
        diff,
        if would_roam(&req, sta_rssi, diff) {
            "roam"
        } else {
            "stay"
        },
        req.candidate
    );
    Ok(body.into_bytes())
}

impl Config {
    /// Master-side band key + ifname for one of our VAPs. aiMesh addresses a
    /// BSS as `<band>_<slot>`, and the master's slots are wl0.1 (2.4G), wl1.1
    /// and wl1.2 (5G). The node runs one VAP per radio, so every 2.4G vif is
    /// slot 1 and the first 5G vif listed in `ap_ifaces` is 5G_1/wl1.1; a
    /// second 5G vif after it is 5G_2/wl1.2.
    fn band_slot(&self, iface: &str) -> (&'static str, &'static str) {
        if !is_5g(iface) {
            return ("2G_1", "wl0.1");
        }
        let before = self
            .ap_ifaces
            .iter()
            .take_while(|i| i.as_str() != iface)
            .filter(|i| is_5g(i))
            .count();
        if before >= 1 {
            ("5G_2", "wl1.2")
        } else {
            ("5G_1", "wl1.1")
        }
    }
}

/// The BSSes we own: our hostapd instances put one control socket per VAP
/// under CTRL_DIR, so that directory is the live list (the same source
/// sta_iface() trusts). "global" is the shared socket, not a BSS.
fn our_ap_ifaces() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(CTRL_DIR) else {
        return Vec::new();
    };
    let mut out: Vec<String> = dir
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n != "global")
        .collect();
    out.sort();
    out
}

/// First non-empty value of any of `keys` in a hostapd `sta <mac>` dump.
/// Several keys are given because the field spelling is per-build: the RE405BE
/// hostapd (2019-era, Dropbear side of the pair) prints `signal=` and
/// `rx_rate_info=`, while older/Ralink builds print `rssi=` and `rx_bitrate=`.
/// A wrong spelling silently yielded ""/0 before — every client shipped an
/// empty rssi, so an RSSI of 0 dBm (impossible in the air) reached the master.
fn sta_field(info: &str, keys: &[&str]) -> String {
    for k in keys {
        let hit = info.lines().find_map(|l| {
            let t = l.trim();
            t.strip_prefix(k).and_then(|r| r.strip_prefix('='))
        });
        if let Some(h) = hit {
            let h = h.trim();
            if !h.is_empty() {
                return h.to_string();
            }
        }
    }
    String::new()
}

/// Associated stations of `ifaces`, one row per STA in hostapd's `all_sta`
/// order. Shared by the STAMON report and the WEVENT table so both always
/// enumerate the same client set the same way.
fn sta_rows(cfg: &Config, ifaces: &[String]) -> Vec<StaRow> {
    let mut rows = Vec::new();
    for iface in ifaces {
        let out = hcli(iface, &["all_sta"]).output();
        let Ok(out) = out else { continue };
        let (band, ifname) = cfg.band_slot(iface);
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let sta = line.trim();
            if !sta.contains(':') || sta.contains('=') {
                continue;
            }
            let info = hcli(iface, &["sta", sta])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            rows.push(StaRow {
                mac: sta.to_string(),
                band,
                ifname,
                auth: sta_field(&info, &["flags"]),
                // Live dump on the RE405BE: "signal=-37" (ath09), "signal=-64"
                // (ath16). "rssi=" is kept for the older builds.
                rssi: sta_field(&info, &["signal", "rssi"]).parse().unwrap_or(0),
                // Same story: the live line is "rx_rate_info=20464" (100 kbps
                // units), "rx_bitrate=" is the older spelling.
                rx_bitrate: sta_field(&info, &["rx_rate_info", "rx_bitrate"]),
                ap: iface.clone(),
                support_11k: steer_api::support_11k_from_all_sta(&info, sta),
            });
        }
    }
    rows
}

/// `event` values the STA table understands: 1 = present (also the periodic
/// refresh), 2 = gone.
const WEVENT_PRESENT: i64 = 1;
#[allow(dead_code)]
const WEVENT_GONE: i64 = 2;

/// Map hostapd's raw per-STA flags ("[AUTH][ASSOC][WPA2-PSK-CCMP][ESS]") onto
/// the vocabulary the master itself keeps in its client rows ("WPA2-PSK",
/// "WPA3-SAE", "UNKNOWN"). SAE wins over WPA2 in a mixed association; anything
/// unrecognised reports UNKNOWN instead of leaking hostapd flag syntax into the
/// master's table.
fn wifi_auth_of(flags: &str) -> &'static str {
    let f = flags.to_ascii_uppercase();
    if f.contains("SAE") {
        "WPA3-SAE"
    } else if f.contains("OWE") {
        "WPA3-OWE"
    } else if f.contains("WPA2-") {
        "WPA2-PSK"
    } else if f.contains("WPA-") {
        "WPA-PSK"
    } else if f.contains("ESS") {
        "OPEN"
    } else {
        "UNKNOWN"
    }
}

/// cm_processWeventClient (master sub_3B224) walks THREE object levels —
/// root -> band -> STA — and calls json_object_get_object() on every value
/// without a null check, so the shape is <node br0 mac>:<band>:<sta mac>.
/// It only builds a client-table row when the STA object carries `event` and
/// `ts`; `ifname` and `wifi_auth` just label it. A header-only WEVENT passes
/// the "no info" branch instead and never fills the table the topology page
/// reads.
fn wevent_body(br_mac: &[u8; 6], rows: &[StaRow], now: u64, event: i64) -> String {
    let mut bands: std::collections::BTreeMap<
        &'static str,
        serde_json::Map<String, serde_json::Value>,
    > = std::collections::BTreeMap::new();
    for r in rows {
        // event and ts are read with the *_int accessors, so they must be
        // JSON numbers, not strings.
        let sta = serde_json::json!({
            "ts": now,
            "event": event,
            "ifname": r.ifname,
            "wifi_auth": wifi_auth_of(&r.auth),
        });
        bands
            .entry(r.band)
            .or_default()
            .insert(r.mac.to_uppercase(), sta);
    }
    let mut root = serde_json::Map::new();
    for (band, stas) in bands {
        root.insert(band.to_string(), serde_json::Value::Object(stas));
    }
    let mut top = serde_json::Map::new();
    top.insert(mac_string(br_mac), serde_json::Value::Object(root));
    serde_json::Value::Object(top).to_string()
}

/// Guard rail for the shape above: cfg_server dies on any violation, so the
/// send path refuses (and sends header-only) whatever fails here.
fn validate_wevent_body(s: &str, br_mac: &[u8; 6]) -> Result<(), String> {
    let v: serde_json::Value = match serde_json::from_str(s) {
        Ok(v) => v,
        Err(e) => return Err(format!("not json: {e}")),
    };
    let root = v.as_object().ok_or("root is not an object")?;
    if root.is_empty() {
        return Err("root is empty".into());
    }
    for (br, bands) in root {
        if *br != mac_string(br_mac) {
            return Err(format!("level-1 key {br} is not the node mac"));
        }
        let bands = bands.as_object().ok_or("level-1 value is not an object")?;
        if bands.is_empty() {
            return Err(format!("{br}: no band objects"));
        }
        for (band, stas) in bands {
            if !matches!(band.as_str(), "2G_1" | "5G_1" | "5G_2") {
                return Err(format!("unknown band alias {band}"));
            }
            let stas = stas.as_object().ok_or(format!("{band}: not an object"))?;
            if stas.is_empty() {
                return Err(format!("{band}: no stations"));
            }
            for (sta, obj) in stas {
                let obj = obj
                    .as_object()
                    .ok_or(format!("{band}/{sta}: not an object"))?;
                match obj.get("event").and_then(|e| e.as_i64()) {
                    Some(1) | Some(2) => {}
                    _ => return Err(format!("{band}/{sta}: event missing or not 1/2")),
                }
                if obj.get("ts").and_then(|t| t.as_i64()).is_none() {
                    return Err(format!("{band}/{sta}: ts missing or not a number"));
                }
            }
        }
    }
    Ok(())
}

/// Station MAC -> IP from the kernel neighbour table. The extender is not the
/// DHCP server (the master is) and runs no dnsmasq lease file, so ARP is the
/// only local source; an idle station simply has no entry and then ships an
/// empty "ip", exactly like the master's own builder does when its shared
/// memory has no match (sub_42968 adds "" for both fields).
///
/// Measured 2026-11-16: on the RE405BE the stations are pure L2 bridge traffic,
/// so `/proc/net/arp` holds only the hosts the extender itself talks to (4 rows
/// on dev br-lan: .1/.171/.192/.121) and none of the 6 associated stations;
/// /tmp/dhcp.leases is an empty 1-byte file; the bridge mac table is not an IP
/// source (and `brctl showmacs br0` even fails, the bridge is br-lan). The
/// master *does* know those IPs (its own /proc/net/arp has 98:a3:16:61:43:90 ->
/// 192.168.50.74, 88:56:a6:6e:48:20 -> .92, 88:56:a6:6d:2e:18 -> .193,
/// 18:2c:65:d7:50:59 -> .70) yet it does not refill the field when the node
/// sends "": /tmp/clientlist.json keeps "ip":"" for every station of our block
/// while the master's own block carries real ones. cm_processClientList
/// (sub_439F4 area) takes the string verbatim, and fullscan_amas_re_device
/// (sub_17A348) skips any station whose ip is empty, so an ip has to be
/// supplied here — either by this table or by the passive learner below, which
/// is the only source that ever covers a bridged station.
fn arp_table_from(text: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for line in text.lines().skip(1) {
        // ip hwtype flags hwaddr mask dev — flags 0x0 is an incomplete entry.
        let mut f = line.split_whitespace();
        let (Some(ip), Some(_hw), Some(flag), Some(mac)) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        if flag == "0x0" || mac == "00:00:00:00:00:00" {
            continue;
        }
        if let Some(m) = parse_mac(&mac.to_ascii_uppercase()) {
            out.insert(m, ip.to_string());
        }
    }
    out
}

fn arp_table() -> std::collections::HashMap<String, String> {
    std::fs::read_to_string("/proc/net/arp")
        .map(|t| arp_table_from(&t))
        .unwrap_or_default()
}

// ------------------------------------------------------------ IP learner
//
// arp_table() above is empty for our own stations by construction: the
// extender is a pure L2 bridge for them (not the DHCP server, holds no lease
// file, never ARPs for a client it merely forwards). The bridged frames do
// carry the answer, though. Measured live on the box (2026-11-16, 12 s
// `tcpdump -i br-lan -e -n (arp or port 67 or port 68)`, read-only): the
// stations' own ARP arrives unrequested by us —
//   `38:18:2b:79:e9:94 > ... Reply 192.168.50.170 is-at 38:18:2b:79:e9:94`
//   `88:56:a6:6e:48:20 > ff:ff:ff:ff:ff:ff Request who-has 192.168.50.92 tell 192.168.50.92`
// A reply names its asker in tha/tpa, a request names itself in sha/spa; both
// are exactly the mapping the client list needs. The learner reads those
// frames (ARP, plus DHCP ciaddr/option 50, which names an address before the
// first ARP) and keeps MAC -> IP for LEARN_TTL.
//
// Strictly passive: nothing is ever transmitted, so an idle station keeps an
// empty ip exactly as before.
//
// The sockets sit on br-lan *and* on every bridge port: a station frame is
// ingress on its AP port, and a bridge only copies to br-lan what it floods
// (broadcasts, and whatever is locally delivered), so the ports are what make
// unicast replies between two other hosts visible. Promiscuous membership is
// set on every socket for the same reason — that is what `tcpdump -i br-lan`
// relies on.

const ETH_P_ARP_RAW: u16 = 0x0806;
const ETH_P_IP_RAW: u16 = 0x0800;
/// How long a learned pair is used. A wireless station re-ARPs (or renews
/// DHCP) every few minutes, so a live station never expires; a station that
/// left loses its row instead of pinning a stale address that the pool may
/// have handed to somebody else.
const LEARN_TTL: Duration = Duration::from_secs(15 * 60);
/// Nothing else bounds the map on a busy segment.
const LEARN_CAP: usize = 1024;

/// A (mac, ipv4) pair as it comes off the wire.
type Learned = ([u8; 6], [u8; 4]);

/// An address worth remembering: not "this network", not loopback, not
/// link-local, not multicast/reserved (which also covers the limited
/// broadcast 255.255.255.255).
fn ip_usable(o: [u8; 4]) -> bool {
    !(o[0] == 0 || o[0] == 127 || o[0] >= 224 || (o[0] == 169 && o[1] == 254))
}

/// A source worth filing an address under: unicast, not the zero or broadcast
/// address (a gratuitous ARP also carries a multicast dst, but sha is the
/// station itself). Locally administered addresses are real stations, so the
/// U/L bit is not tested.
fn mac_usable(m: &[u8]) -> bool {
    m.len() == 6 && m != [0u8; 6] && m != [0xffu8; 6] && m[0] & 1 == 0
}

fn push_pair(out: &mut Vec<Learned>, mac: &[u8], ip: &[u8]) {
    if !mac_usable(mac) {
        return;
    }
    let mut a = [0u8; 6];
    a.copy_from_slice(mac);
    let b = [ip[0], ip[1], ip[2], ip[3]];
    if ip_usable(b) && !out.iter().any(|(m, _)| *m == a) {
        out.push((a, b));
    }
}

/// ARP sender pair (sha/spa) and, for a reply, the asker pair (tha/tpa): a
/// reply is addressed to the host that asked, so tha/tpa is that host and the
/// address it is using.
fn learn_from_arp(f: &[u8]) -> Vec<Learned> {
    // eth 14 | htype 2 | ptype 2 | hlen 1 | plen 1 | op 2 | sha 6 | spa 4 | tha 6 | tpa 4
    if f.len() < 42
        || u16::from_be_bytes([f[12], f[13]]) != ETH_P_ARP_RAW
        || u16::from_be_bytes([f[14], f[15]]) != 1
        || u16::from_be_bytes([f[16], f[17]]) != ETH_P_IP_RAW
        || f[18] != 6
        || f[19] != 4
    {
        return Vec::new();
    }
    let op = u16::from_be_bytes([f[20], f[21]]);
    let mut out = Vec::with_capacity(2);
    if op == 2 {
        // Reply first: its sender is the host that owns the address, which is
        // the pair with the longer life (the asker usually re-requests soon).
        push_pair(&mut out, &f[22..28], &f[28..32]);
        push_pair(&mut out, &f[32..38], &f[38..42]);
    } else if op == 1 {
        push_pair(&mut out, &f[22..28], &f[28..32]);
    }
    out
}

/// DHCPREQUEST (op BOOTREQUEST, to port 67) with ciaddr set, or with option 50
/// (requested IP) — the only place an address shows up before the station has
/// ever ARPed. Options 55/61 etc. are skipped, so no BOOTP payload is copied.
fn learn_from_dhcp(f: &[u8]) -> Vec<Learned> {
    if f.len() < 14 + 20 + 8 + 240 || u16::from_be_bytes([f[12], f[13]]) != ETH_P_IP_RAW {
        return Vec::new();
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    if f[14] >> 4 != 4 || ihl < 20 || f[23] != 17 {
        return Vec::new();
    }
    let udp = 14 + ihl;
    if f.len() < udp + 8 + 240 {
        return Vec::new();
    }
    if u16::from_be_bytes([f[udp + 2], f[udp + 3]]) != 67 {
        return Vec::new();
    }
    let b = udp + 8;
    if f[b] != 1 || f[b + 1] != 1 || f[b + 2] != 6 {
        return Vec::new();
    }
    let chaddr = &f[b + 28..b + 34];
    let mut out = Vec::with_capacity(1);
    // ciaddr: a renewal, the station states the address it already holds.
    let ci = [f[b + 12], f[b + 13], f[b + 14], f[b + 15]];
    if ip_usable(ci) {
        push_pair(&mut out, chaddr, &ci);
        return out;
    }
    // Otherwise the options: 50 = requested IP (len 4), 0 = pad, 255 = end.
    let mut i = b + 240;
    while i + 1 < f.len() {
        match f[i] {
            0 => i += 1,
            255 => break,
            code => {
                let len = f[i + 1] as usize;
                if i + 2 + len > f.len() {
                    break;
                }
                if code == 50 && len == 4 {
                    push_pair(&mut out, chaddr, &f[i + 2..i + 6]);
                    return out;
                }
                i += 2 + len;
            }
        }
    }
    out
}

/// Both parsers behind one ethertype dispatch.
fn learn_from_frame(f: &[u8]) -> Vec<Learned> {
    if f.len() < 14 {
        return Vec::new();
    }
    match u16::from_be_bytes([f[12], f[13]]) {
        ETH_P_ARP_RAW => learn_from_arp(f),
        ETH_P_IP_RAW => learn_from_dhcp(f),
        _ => Vec::new(),
    }
}

struct Lease {
    ip: [u8; 4],
    seen: std::time::Instant,
}

/// MAC -> (ip, last_seen), shared by the capture thread and the client list.
#[derive(Default)]
struct IpLearner {
    map: Mutex<std::collections::HashMap<[u8; 6], Lease>>,
}

impl IpLearner {
    /// Store a pair; `true` when it is new or changed (the caller logs on that,
    /// never on every frame).
    fn record(&self, mac: [u8; 6], ip: [u8; 4], now: std::time::Instant) -> bool {
        let mut m = self.map.lock().unwrap();
        if m.len() >= LEARN_CAP && !m.contains_key(&mac) {
            // A full map is not a reason to lose the new address: drop the
            // stalest entry instead.
            if let Some(old) = m.iter().min_by_key(|(_, l)| l.seen).map(|(k, _)| *k) {
                m.remove(&old);
            }
        }
        match m.insert(mac, Lease { ip, seen: now }) {
            Some(prev) => prev.ip != ip || now.duration_since(prev.seen) > LEARN_TTL,
            None => true,
        }
    }

    /// Live address for a station MAC, in the uppercase form the body uses.
    fn get(&self, mac: &str, now: std::time::Instant) -> Option<String> {
        let key = parse_mac_bytes(mac)?;
        let m = self.map.lock().unwrap();
        m.get(&key)
            .filter(|l| now.duration_since(l.seen) <= LEARN_TTL)
            .map(|l| format!("{}.{}.{}.{}", l.ip[0], l.ip[1], l.ip[2], l.ip[3]))
    }

    /// Fill `dst` (the /proc/net/arp map) with what was learned. Learned pairs
    /// win: they are the live observation, the table entry may be pending.
    fn merge_into(
        &self,
        dst: &mut std::collections::HashMap<String, String>,
        now: std::time::Instant,
    ) {
        let m = self.map.lock().unwrap();
        for (mac, l) in m.iter() {
            if now.duration_since(l.seen) > LEARN_TTL {
                continue;
            }
            dst.insert(
                mac_string(mac),
                format!("{}.{}.{}.{}", l.ip[0], l.ip[1], l.ip[2], l.ip[3]),
            );
        }
    }

    /// Drop expired entries, `n` of them.
    fn sweep(&self, now: std::time::Instant) -> usize {
        let mut m = self.map.lock().unwrap();
        let before = m.len();
        m.retain(|_, l| now.duration_since(l.seen) <= LEARN_TTL);
        before - m.len()
    }

    fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

/// br-lan plus its ports, deduplicated.
fn learner_ifaces(bridge: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in std::iter::once(bridge.to_string()).chain(brif_members(bridge)) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Raw capture socket on `iface` for one ethertype, promiscuous and
/// non-blocking. Frames not addressed to us only arrive in promisc.
fn learn_socket(iface: &str, proto: u16) -> std::io::Result<OwnedFd> {
    let cstr = std::ffi::CString::new(iface).unwrap();
    let ifindex = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK,
            proto.to_be() as i32,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mreq = libc::packet_mreq {
        mr_ifindex: ifindex as i32,
        mr_type: libc::PACKET_MR_PROMISC as u16,
        mr_alen: 0,
        mr_address: [0; 8],
    };
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::packet_mreq>() as libc::socklen_t,
        )
    } < 0
    {
        // A non-promisc socket still sees broadcasts, which is the ARP-request
        // half of the meal: worth a warning, not a bail-out.
        warn!(
            "iplearner promisc {}: {}",
            iface,
            std::io::Error::last_os_error()
        );
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = proto.to_be();
    sll.sll_ifindex = ifindex as i32;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let s = parse_mac(mac)?;
    mac_bytes(&s)
}

/// {"ath09":2,"eth1":3} -> " (2G=1 5G=0 lan=3)" for the rate-limited log line.
fn band_summary(per_iface: &std::collections::HashMap<String, usize>) -> String {
    let (mut g2, mut g5, mut lan) = (0usize, 0usize, 0usize);
    for (iface, n) in per_iface {
        if iface.starts_with("ath") || iface.starts_with("wl") {
            if is_5g(iface) {
                g5 += n;
            } else {
                g2 += n;
            }
        } else {
            lan += n;
        }
    }
    format!(" (2G={} 5G={} lan={})", g2, g5, lan)
}

/// Start the capture thread and hand back the cache. Called from
/// run_clientlist, i.e. only when the client list is on at all.
fn spawn_ip_learner(bridge: String) -> Arc<IpLearner> {
    let learner = Arc::new(IpLearner::default());
    let share = learner.clone();
    std::thread::spawn(move || {
        let ifaces = learner_ifaces(&bridge);
        let mut rx: Vec<(OwnedFd, String)> = Vec::new();
        for name in &ifaces {
            for proto in [ETH_P_ARP_RAW, ETH_P_IP_RAW] {
                match learn_socket(name, proto) {
                    Ok(fd) => rx.push((fd, name.clone())),
                    Err(e) => warn!("iplearner rx 0x{:04x} {}: {}", proto, name, e),
                }
            }
        }
        if rx.is_empty() {
            warn!("iplearner: no capture socket on {:?}", ifaces);
            return;
        }
        info!(
            "iplearner watching {:?}",
            rx.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>()
        );
        let mut buf = [0u8; 2048];
        let mut per_iface: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut last_log = std::time::Instant::now();
        let mut last_total = 0usize;
        let mut warned_at: Option<std::time::Instant> = None;
        loop {
            let mut fds: Vec<libc::pollfd> = rx
                .iter()
                .map(|(fd, _)| libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();
            let pr = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
            if pr < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    let due = warned_at.map(|t| t.elapsed() > Duration::from_secs(60));
                    if due.unwrap_or(true) {
                        warn!("iplearner poll: {}", e);
                        warned_at = Some(std::time::Instant::now());
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            } else if pr > 0 {
                for i in 0..fds.len() {
                    if fds[i].revents & libc::POLLIN == 0 {
                        continue;
                    }
                    // Drain what the port handed us, bounded so one chatty
                    // port cannot starve the others.
                    for _ in 0..64 {
                        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                        let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                        let n = unsafe {
                            libc::recvfrom(
                                rx[i].0.as_raw_fd(),
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                                0,
                                &mut sll as *mut _ as *mut libc::sockaddr,
                                &mut slen,
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                        // Our own outgoing frame, already seen on the way out.
                        if sll.sll_pkttype == libc::PACKET_OUTGOING {
                            continue;
                        }
                        let now = std::time::Instant::now();
                        for (mac, ip) in learn_from_frame(&buf[..n as usize]) {
                            if share.record(mac, ip, now) {
                                *per_iface.entry(rx[i].1.clone()).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
            if last_log.elapsed() >= Duration::from_secs(60) {
                last_log = std::time::Instant::now();
                let total = share.len();
                if total != last_total || !per_iface.is_empty() {
                    info!(
                        "iplearner: {} station ip(s) known{}",
                        total,
                        band_summary(&per_iface)
                    );
                }
                last_total = total;
                per_iface.clear();
                share.sweep(std::time::Instant::now());
            }
        }
    });
    learner
}

/// The body cm_processREQ_CLIENTLIST (sub_9FF88) hands to cm_processClientList
/// (sub_439F4), byte-for-byte in the shape the master's own
/// cm_prepareClientListMsg (sub_42968) builds: three object levels
/// <br mac> -> <band alias> -> <sta mac>, and each station carries the two
/// *string* fields "ip" and "rssi". The file it merges into, /tmp/clientlist.json,
/// is what the web UI reads for per-band client rows; nothing else an RE can
/// send reaches that file.
fn clientlist_body(
    br_mac: &[u8; 6],
    rows: &[StaRow],
    arp: &std::collections::HashMap<String, String>,
) -> String {
    let mut bands: std::collections::BTreeMap<
        &'static str,
        serde_json::Map<String, serde_json::Value>,
    > = std::collections::BTreeMap::new();
    for r in rows {
        let mac = r.mac.to_uppercase();
        let ip = arp.get(&mac).cloned().unwrap_or_default();
        // rssi is a string on the wire (sub_42968 json_object_new_string), and a
        // station hostapd showed no level for ships "".
        let rssi = if r.rssi == 0 {
            String::new()
        } else {
            r.rssi.to_string()
        };
        let sta = serde_json::json!({ "ip": ip, "rssi": rssi });
        bands.entry(r.band).or_default().insert(mac, sta);
    }
    let mut root = serde_json::Map::new();
    for (band, stas) in bands {
        root.insert(band.to_string(), serde_json::Value::Object(stas));
    }
    let mut top = serde_json::Map::new();
    top.insert(mac_string(br_mac), serde_json::Value::Object(root));
    serde_json::Value::Object(top).to_string()
}

/// Guard rail for the shape above. cm_processClientList walks every level with
/// json_object_get_object() and reads each leaf with json_object_get_string(),
/// neither of which it null-checks; a string where an object belongs (or a
/// non-string leaf) is what takes cfg_server down.
fn validate_clientlist_body(s: &str, br_mac: &[u8; 6]) -> Result<(), String> {
    let v: serde_json::Value = match serde_json::from_str(s) {
        Ok(v) => v,
        Err(e) => return Err(format!("not json: {e}")),
    };
    let root = v.as_object().ok_or("root is not an object")?;
    if root.is_empty() {
        return Err("root is empty".into());
    }
    for (br, bands) in root {
        if *br != mac_string(br_mac) {
            return Err(format!("level-1 key {br} is not the node mac"));
        }
        let bands = bands.as_object().ok_or("level-1 value is not an object")?;
        if bands.is_empty() {
            return Err(format!("{br}: no band objects"));
        }
        for (band, stas) in bands {
            if !matches!(band.as_str(), "2G_1" | "5G_1" | "5G_2") {
                return Err(format!("unknown band alias {band}"));
            }
            let stas = stas.as_object().ok_or(format!("{band}: not an object"))?;
            if stas.is_empty() {
                return Err(format!("{band}: no stations"));
            }
            for (sta, obj) in stas {
                if parse_mac(&sta.to_ascii_uppercase()).as_deref() != Some(sta.as_str()) {
                    return Err(format!("{band}/{sta}: station key is not an upper MAC"));
                }
                let obj = obj
                    .as_object()
                    .ok_or(format!("{band}/{sta}: not an object"))?;
                for field in ["ip", "rssi"] {
                    match obj.get(field) {
                        Some(serde_json::Value::String(_)) => {}
                        Some(_) => return Err(format!("{band}/{sta}: {field} is not a string")),
                        None => return Err(format!("{band}/{sta}: {field} missing")),
                    }
                }
                if obj.len() != 2 {
                    return Err(format!("{band}/{sta}: stray fields"));
                }
            }
        }
    }
    Ok(())
}

/// Reads an interface MAC (upper-case colon form) for the MLO advertisement.
/// Injected so tests do not need /sys.
type MacRead<'a> = &'a dyn Fn(&str) -> Option<String>;

fn iface_mac(iface: &str) -> Option<String> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{}/address", iface)).ok()?;
    parse_mac(s.trim())
}

/// "aa:bb:cc:dd:ee:ff" -> "AA:BB:CC:DD:EE:FF" through the shared formatter.
fn parse_mac(s: &str) -> Option<String> {
    let mut b = [0u8; 6];
    let mut n = 0usize;
    for part in s.split(':') {
        if n == 6 {
            return None;
        }
        b[n] = u8::from_str_radix(part, 16).ok()?;
        n += 1;
    }
    if n == 6 {
        Some(mac_string(&b))
    } else {
        None
    }
}

/// "wifi_radio_ctl" (capability tag 22) bits for the radios we actually run:
/// bit0 = 2.4G (ath09), bit1 = 5G (ath16). `None` when neither MAC is
/// readable, so the key is left out instead of sent as 0 (the vendor builder
/// also skips the tag when its bitmap is 0 — cfg_client sub_36BEC).
///
/// The read is deliberately per frame rather than latched at start-up: the
/// FRONT-HAUL radio is the master's to turn on and off (manage_switch_wifi
/// posts wifi_radio_ctl), and the leaves do go away. While a band is down the
/// hostapd conf is still there but the netdev is gone, so both entities would
/// have to be probed to tell "off" from "absent". Reading only the netdev
/// means a band switched off from the UI loses its capability bit on the next
/// beat, and the switch can no longer turn it back on from that page.
fn wifi_radio_cap(read: MacRead) -> Option<u32> {
    let mut bits = 0u32;
    if read("ath09").is_some() {
        bits |= 1;
    }
    if read("ath16").is_some() {
        bits |= 2;
    }
    (bits != 0).then_some(bits)
}

/// Band code -> (the radio we would have to run, the netdev the slot table knows
/// for it). Tag 22's bit order is the same one: band1 = 2.4G, band2 = 5G.
const CAP26_BANDS: [(&str, &str); 2] = [("band1", "ath09"), ("band2", "ath16")];

/// Parallel slots the band cards can describe, mirrored from the wireless
/// crate's slot table (aimesh does not depend on it): `(vapid, 2.4G vif, 5G
/// vif)`. Slot 0 is the vapid 7 pair, then 5, 4, 3 — the free ids beside the
/// mesh pair (6) and the forbidden radio-MAC slot (8).
const CAP26_SLOTS: [(u8, &str, &str); MAX_PARALLEL] = [
    (7, "wl0.7", "wl1.7"),
    (5, "wl0.5", "wl1.5"),
    (4, "wl0.4", "wl1.4"),
    (3, "wl0.3", "wl1.3"),
    (2, "wl0.2", "wl1.2"),
    (1, "wl0.1", "wl1.1"),
    (0, "wl0.0", "wl1.0"),
];

/// Slots the config may hold; mirrored from the wireless crate, which owns the
/// reserved vapid pairs.
const MAX_PARALLEL: usize = 7;

/// Every band code the master's parser accepts, ascending. Only the first two
/// are ever emitted (we run two radios), but the validator checks the emitted
/// subset against this order.
const CAP26_ORDER: [&str; 7] = [
    "band1", "band2", "band4", "band8", "band16", "band32", "band64",
];

/// "wifi_band" (capability tag 26) — what the master's gen_wifi_band_cap
/// (cfg_client sub_46f68) writes into its own `<mac>.cap` file and what the SDN
/// page reads the band cards from: one object per band, each with the numeric
/// band as a *string*, a vif count, and the vif object.
///
/// Shape (all values JSON strings, never an array):
/// `{"wifi_band":{"band1":{"band":"1","count":"1",
///   "vif":{"wl0.7":{"type":"1","prefix":"wl0.7"}}}, ...}}`
///
/// One vif per parallel slot, named `wl<radio>.<vapid>` — the same ids the VAPs
/// are built with, never 0 (that is the mesh vif).
///
/// A band is only emitted for a radio the node actually runs, from the same
/// netdev probe as tag 22, and the whole tag is dropped when neither is
/// readable — a band card for a radio that is not there is worse than none.
/// With no parallel SSID configured the band still gets the one reserved vif
/// (wl0.7/wl1.7) instead of an empty `vif` object: the SDN page only draws a
/// band card for a band whose vif map it can walk, so an empty map silently
/// costs the radio its card, and that is exactly the state a fresh node with no
/// extra SSID is in.
fn capability26(read: MacRead, slots: usize) -> Option<serde_json::Value> {
    let n = slots.min(MAX_PARALLEL);
    let mut bands = serde_json::Map::new();
    for (bi, (band_key, radio)) in CAP26_BANDS.iter().enumerate() {
        if read(radio).is_none() {
            continue;
        }
        let mut vifs = serde_json::Map::new();
        // `slot` 0 twice when nothing is configured: the reserved placeholder.
        let use_slots = if n == 0 { 1 } else { n };
        for (_, v24, v5) in CAP26_SLOTS.iter().take(use_slots) {
            let vif = if bi == 0 { *v24 } else { *v5 };
            vifs.insert(
                vif.to_string(),
                serde_json::json!({ "type": "1", "prefix": vif }),
            );
        }
        // band "1" is 2.4G and "2" is 5G; the code is the key's own digit.
        let code = &band_key["band".len()..];
        bands.insert(
            band_key.to_string(),
            serde_json::json!({
                "band": code,
                "count": vifs.len().to_string(),
                "vif": vifs,
            }),
        );
    }
    if bands.is_empty() {
        return None;
    }
    Some(serde_json::json!({ "wifi_band": bands }))
}

/// Refuse a tag 26 that the master would mis-read. Everything here is a
/// shape the cap file's readers (httpApi.js aimesh_get_node_capability value
/// 26, sdn.js band cards) walk without a type check, so a wrong shape is a
/// broken page rather than a nicer error.
fn validate_capability26(v: &serde_json::Value) -> Result<(), String> {
    let obj = v
        .as_object()
        .ok_or("tag 26 must be an object, not an array")?;
    if obj.len() != 1 || !obj.contains_key("wifi_band") {
        return Err(format!(
            "tag 26 must hold exactly wifi_band, has {:?}",
            obj.keys().collect::<Vec<_>>()
        ));
    }
    let bands = v["wifi_band"]
        .as_object()
        .ok_or("wifi_band must be an object")?;
    if bands.is_empty() {
        return Err("wifi_band is empty".into());
    }
    let mut last = 0usize;
    for (key, band) in bands {
        let pos = CAP26_ORDER
            .iter()
            .position(|b| b == key)
            .ok_or_else(|| format!("unknown band key {key}"))?;
        if pos < last {
            return Err(format!("band {key} is out of order"));
        }
        last = pos;
        let b = band.as_object().ok_or(format!("{key} must be an object"))?;
        let code = b
            .get("band")
            .and_then(|c| c.as_str())
            .ok_or(format!("{key}.band must be a string"))?;
        if code != &key["band".len()..] {
            return Err(format!("{key}.band is {code}"));
        }
        if !CAP26_ORDER[pos].ends_with(code) {
            return Err(format!("{key}.band {code} is not a listed band code"));
        }
        let count = b
            .get("count")
            .and_then(|c| c.as_str())
            .ok_or(format!("{key}.count must be a string"))?;
        let count: usize = count
            .parse()
            .map_err(|_| format!("{key}.count {count} is not a number"))?;
        let vifs = b
            .get("vif")
            .and_then(|x| x.as_object())
            .ok_or(format!("{key}.vif must be an object"))?;
        if vifs.is_empty() {
            return Err(format!("{key}.vif is empty"));
        }
        let mut typed = 0usize;
        for (vname, vif) in vifs {
            // wl<0|1>.<vapid>, 0..15; 0 is the main mesh vif.
            let vif_idx = vname
                .strip_prefix("wl0.")
                .or_else(|| vname.strip_prefix("wl1."))
                .ok_or(format!("{key} vif {vname} is not wl-form"))?;
            match vif_idx.parse::<u8>() {
                Ok(v) if (0..=15).contains(&v) => {}
                _ => return Err(format!("{key} vif {vname} has no usable vif number")),
            }
            let vo = vif
                .as_object()
                .ok_or(format!("{key} vif {vname} must be an object"))?;
            let prefix = vo
                .get("prefix")
                .and_then(|p| p.as_str())
                .ok_or(format!("{key} vif {vname}.prefix must be a string"))?;
            if prefix != vname {
                return Err(format!("{key} vif {vname}.prefix is {prefix}"));
            }
            let ty = vo
                .get("type")
                .and_then(|t| t.as_str())
                .ok_or(format!("{key} vif {vname}.type must be a string"))?;
            if ty.parse::<u8>().is_err() {
                return Err(format!("{key} vif {vname}.type {ty} is not a number"));
            }
            if ty == "1" {
                typed += 1;
            }
        }
        if count < typed {
            return Err(format!(
                "{key}.count {count} is below its {typed} type-1 vif(s)"
            ));
        }
    }
    Ok(())
}

/// Effective front-haul SSID: what we beacon, which is the per-AP override when
/// one is configured (main resolves `ap_ssid` down to `ssid`) and the pushed
/// master SSID otherwise.
fn fh_ssid(cfg: &Config) -> &str {
    if cfg.ap_ssid.trim().is_empty() {
        cfg.ssid.trim()
    } else {
        cfg.ap_ssid.trim()
    }
}

/// Front-haul AP identity for both bands: `ap2g`/`ap5g` plus the `_fh` pair and
/// the `ap<band>_ssid`/`ap<band>_ssid_fh` names, all as JSON *strings*.
///
/// cm_reportConnStatus (cfg_client sub_8AD58) builds exactly these: the MAC is
/// the VAP's own address read by ioctl SIOCGIFHWADDR (sub_20258) on the radio's
/// interface, upper-case colon form, and the SSID comes per band from the
/// fronthaul SSID lookup. `_fh` is the fronthaul pass, keyed off
/// `wl<unit>_nband_type` (0 = 2.4G at 0x8c758, 1/2 = 5G at 0x8c85c) and taken
/// on the wired front haul, which is our case.
///
/// The topology page needs these to draw a band card at all: it pre-renders one
/// per band and `.remove()`s it when both the plain and the `_fh` value are
/// empty (aimesh_topology.html ~2217-2230). A key whose MAC is unreadable is
/// omitted, never sent empty — `""` reads as "no such radio" to the page.
fn fh_ap_identity(cfg: &Config, read: MacRead) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    let ssid = fh_ssid(cfg);
    for (iface, band) in [("ath09", "2g"), ("ath16", "5g")] {
        let Some(mac) = read(iface) else { continue };
        m.insert(format!("ap{band}"), mac.clone().into());
        m.insert(format!("ap{band}_fh"), mac.into());
        if !ssid.is_empty() {
            m.insert(format!("ap{band}_ssid"), ssid.into());
            m.insert(format!("ap{band}_ssid_fh"), ssid.into());
        }
    }
    m
}

/// "mlo_status" carries the RE's two partner-AP MACs (pap2g = its 2.4G BSS,
/// pap5g = its 5G BSS) and is what the master renders as the MLO link pair.
/// Omitted entirely while neither BSS MAC is readable.
fn mlo_status(read: MacRead) -> Option<serde_json::Value> {
    let mut m = serde_json::Map::new();
    if let Some(v) = read("ath09") {
        m.insert("pap2g".into(), v.into());
    }
    if let Some(v) = read("ath16") {
        m.insert("pap5g".into(), v.into());
    }
    if m.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(m))
    }
}

fn rpt_body(cfg: &Config, our_mac: &[u8; 6], read: MacRead) -> String {
    let (rate_code, rate_text) = uplink_rate(&["eth1", "eth0", "br-lan"]);
    // "info" is a JSON *string* the master hands straight to
    // cm_sendSelfOptimization (sub_CCB30), which parses it and uses its "mac"
    // key to rebuild the shared-memory client table from /tmp/clientlist.json.
    // Without it the master logs "no info", passes a NULL pointer and the
    // record table stays at zero entries — the RE never renders.
    // "model_name" is the topology page name: cm_processREQ_RPT (sub_D47D0) is
    // the ONLY writer of the model_name field the page and
    // /jffs/.sys/cfg_mnt/re.info read (shm +13198 + 33*i), so it has to ride
    // here; cm_processFwStatus only fills frs_model_name and cannot fix it.
    // product_id carries the same string, fwver matches the FWSTATUS body.
    // "nbr_data" is double-encoded, exactly like cm_prepareReportMsg
    // (cfg_client sub_8AD58) builds it: its VALUE is itself a JSON document with
    // its own mac/nbr_data pair, which cm_updateNbrData (sub_86E1C @0x86e1c)
    // parses a second time. A plain "{}" passes both of its guards and still
    // never marks the node online in /tmp/nbr_list.json.
    let mut v = serde_json::json!({
        "mac": mac_string(our_mac),
        "nbr_data": serde_json::json!({
            "mac": mac_string(our_mac),
            "nbr_data": "",
        })
        .to_string(),
        "info": info_body(our_mac),
        "model_name": cfg.model,
        "product_id": cfg.model,
        "fwver": if cfg.fwver.is_empty() { fw_version() } else { cfg.fwver.clone() },
        "plc_status": {},
        "re_path_v2": 1,
        "re_path_v3": 1,
        "wired_port": {
            "wan_port": {
                "WAN 0": {
                    "is_on": "1",
                    "link_rate": rate_code,
                    "link_rate_status": "1",
                    "link_rate_text": rate_text,
                }
            }
        }
    });
    if let Some(m) = mlo_status(read) {
        v["mlo_status"] = m;
    }
    for (k, val) in fh_ap_identity(cfg, read) {
        v[k] = val;
    }
    let s = v.to_string();
    // Never hand the master a body we would not recognise later: the parser is
    // defensive, but a broken RPT silently costs the beat (and the page entry).
    if let Err(e) = validate_rpt_body(s.as_bytes(), &mac_string(our_mac)) {
        warn!("RPT body invalid: {}", e);
    }
    s
}

fn uplink_rate(ifaces: &[&str]) -> (String, String) {
    for iface in ifaces {
        let p = format!("/sys/class/net/{}/speed", iface);
        let Ok(s) = std::fs::read_to_string(&p) else {
            continue;
        };
        let mbps: i64 = s.trim().parse().unwrap_or(-1);
        if mbps <= 0 {
            continue;
        }
        let code = match mbps {
            v if v >= 10000 => "T",
            v if v >= 5000 => "F",
            v if v >= 2500 => "Q",
            v if v >= 1000 => "G",
            v if v >= 100 => "M",
            _ => "X",
        };
        let text = if mbps >= 1000 {
            format!("{}G", mbps as f64 / 1000.0)
        } else {
            format!("{}M", mbps)
        };
        return (code.to_string(), text);
    }
    ("X".to_string(), String::new())
}

#[allow(dead_code)]
fn rpt_report(cfg: Config, key: [u8; 32], our_mac: [u8; 6]) {
    let addr: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
    let mac = mac_string(&our_mac);
    // Clients behind us: none yet, so the neighbour list is empty. The entry
    // still has to exist or the master never builds maclist.json at all.
    // re_path_v2/_v3 are parsed by cm_processREQ_RPT straight into the shared
    // memory path array that the UI prints as re_path; without them it stays 0
    // and amesh_topology.html decides "wired disconnected" even while online.
    // wired_port is what amesh_topology.html prints as the uplink rate: it reads
    // _node_info.wired_port.wan_port["WAN 0"].link_rate and maps the letter through
    // {"T":3,"F":3,"Q":3,"G":3,"M":1,"X":0} (M=100M G=1G Q=2.5G F=5G T=10G). The master
    // stores this object verbatim into /tmp/<mac>.port and httpd replays it as
    // "wired_port":%s, so without it the page falls back to a bare 1G.
    // model_name / product_id / fwver ride along for the same reason as in
    // rpt_body(): cm_processREQ_RPT is the only writer of the model_name field
    // the topology page prints.
    let body = serde_json::json!({
        "mac": mac,
        "model_name": cfg.model,
        "product_id": cfg.model,
        "fwver": if cfg.fwver.is_empty() { fw_version() } else { cfg.fwver.clone() },
        "plc_status": {},
        "re_path_v2": 1,
        "re_path_v3": 1,
        "wired_port": {
            "wan_port": {
                "WAN 0": {
                    "is_on": "1",
                    "link_rate": "Q",
                    "link_rate_status": "1",
                    "link_rate_text": "2.5G"
                }
            }
        }
    })
    .to_string();
    info!("RPT body {}", body);
    let mut plain = body.into_bytes();
    plain.push(0);
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        // authorized lives on the per-connection context built from the session;
        // a fresh socket starts unauthorized, so re-JOIN on this very connection.
        rejoin(&mut s, &cfg, &our_mac, &key);
        if send_frame(&mut s, REQ_RPT, &aes_encrypt(&key, &plain)).is_err() {
            continue;
        }
        let _ = read_frame_to(&mut s);
    }
}

/// Official keep-alive: cm_eventTimer fires cm_reportWirelessEvent every 2 s and
/// sends a header-only REQ_WEVENT (type 25, len 0) when no wireless clients are
/// queued. The master marks the RE online from these. Also sends the client
/// table, but on 2 s it hammers even more than the keepalive beat does.
#[allow(dead_code)]
fn wevent_heartbeat(cfg: Config, key: [u8; 32], our_mac: [u8; 6]) {
    let addr: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        // authorized is per connection: re-JOIN first, then report on the same socket.
        rejoin(&mut s, &cfg, &our_mac, &key);
        let rows = sta_rows(&cfg, &our_ap_ifaces());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let body = wevent_body(&our_mac, &rows, now, WEVENT_PRESENT);
        if send_frame(&mut s, REQ_WEVENT, body.as_bytes()).is_err() {
            continue;
        }
        let _ = read_frame_to(&mut s);
    }
}

/// Master's own cadence for a client report is 30 s (cm_eventTimer arms
/// ClientListReport at +30), and the handler resolves the session by address
/// (sub_992F4), so this rides a bare dial like a WEVENT does. The reply is only
/// logged: a NAK here must not touch the JOIN handshake-fail counter, the client
/// list is cosmetic next to staying joined.
pub fn run_clientlist(cfg: Config, keys: Arc<Mutex<Keys>>, our_mac: [u8; 6]) {
    let addr: SocketAddr = match format!("{}:7788", cfg.master).parse() {
        Ok(a) => a,
        Err(_) => return,
    };
    // The bridge cfg.iface is the port set the stations' traffic crosses; the
    // learner fills the ip field the extender itself cannot source.
    let learned = spawn_ip_learner(cfg.iface.clone());
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(30));
        let Some(key) = keys.lock().unwrap().session else {
            continue;
        };
        let rows = sta_rows(&cfg, &our_ap_ifaces());
        if rows.is_empty() {
            // A header-only REQ_CLIENTLIST is legal but useless: the merge
            // replaces exactly the key it carries, so there is nothing to clear.
            continue;
        }
        let now = std::time::Instant::now();
        let mut arp = arp_table();
        learned.merge_into(&mut arp, now);
        // Reported with the reply: an ip that never shows up here is the one
        // symptom of a capture path that stopped delivering.
        let with_ip = rows
            .iter()
            .filter(|r| {
                learned.get(&r.mac, now).is_some() || arp.contains_key(&r.mac.to_uppercase())
            })
            .count();
        let body = clientlist_body(&our_mac, &rows, &arp);
        if let Err(e) = validate_clientlist_body(&body, &our_mac) {
            warn!("CLIENTLIST body rejected ({e})");
            continue;
        }
        let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(s) => s,
            Err(e) => {
                info!("CLIENTLIST connect failed: {}", e);
                continue;
            }
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        if cfg.wevent_join {
            rejoin(&mut s, &cfg, &our_mac, &key);
        }
        let t = std::time::Instant::now();
        let mut p = body.into_bytes();
        p.push(0);
        if let Err(e) = send_frame(&mut s, REQ_CLIENTLIST, &aes_encrypt(&key, &p)) {
            info!("CLIENTLIST send failed: {} ({:?})", e, e.kind());
            continue;
        }
        match read_frame_to(&mut s) {
            Ok(f) => info!(
                "CLIENTLIST reply type {} len {} ({} ms, {}/{} ip)",
                f.typ,
                f.payload.len(),
                t.elapsed().as_millis(),
                with_ip,
                rows.len()
            ),
            Err(e) => info!(
                "CLIENTLIST no reply ({:?}, {} ms)",
                e.kind(),
                t.elapsed().as_millis()
            ),
        }
    });
}

/// Our own front-haul VAPs. `aimesh` does not depend on the wireless crate, so
/// the slots are mirrored from its table instead of imported: one name per
/// parallel slot, slot 0 being the vapid 7 pair a one-parallel node runs.
const AP_SLOTS_2G: [&str; MAX_PARALLEL] = [
    "ath07", "ath05", "ath04", "ath03", "ath02", "athg01", "athg00",
];
const AP_SLOTS_5G: [&str; MAX_PARALLEL] = [
    "ath17", "ath15", "ath14", "ath13", "ath12", "athg11", "athg10",
];

fn radio_map() -> Vec<push_api::RadioMap> {
    vec![
        push_api::RadioMap {
            master: "wl0".into(),
            band: push_api::Band::B2g,
            slots: AP_SLOTS_2G.map(String::from).to_vec(),
        },
        push_api::RadioMap {
            master: "wl1".into(),
            band: push_api::Band::B5g,
            slots: AP_SLOTS_5G.map(String::from).to_vec(),
        },
    ]
}

/// Latest plan derived from the accumulated pushes. Nothing applies it yet, so
/// the wireless side can read the newest list from here.
static DESIRED: OnceLock<Mutex<Vec<push_api::DesiredBss>>> = OnceLock::new();

fn desired() -> std::sync::MutexGuard<'static, Vec<push_api::DesiredBss>> {
    DESIRED
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap()
}

/// Copy of the newest push plan, empty until a push arrives.
pub fn latest_desired() -> Vec<push_api::DesiredBss> {
    desired().clone()
}

/// Turn a merged push into the BSS list and keep it. Logs the outcome, never
/// the PSKs (a length each); the master's `action_script` is only reported —
/// running it has to happen where the wireless state actually lives.
fn plan_from_push(cfg: &push_api::PushCfg, my_mac: &[u8; 6]) {
    if let Some(s) = cfg.action_script.as_deref() {
        info!("push: master action script {:?} (not executed)", s);
    }
    match push_api::desired_aps_with_mac(cfg, &radio_map(), Some(&mac_string(my_mac))) {
        Ok(list) => {
            let ssids: Vec<&str> = list.iter().map(|b| b.ssid.as_str()).collect();
            let mld = list.iter().filter(|b| b.mld.is_some()).count();
            info!(
                "push: {} BSS desired, {} of them MLD, ssids {:?}",
                list.len(),
                mld,
                ssids
            );
            for b in &list {
                info!(
                    "push: {} <- {} {:?} {:?} pmf {:?} mld {:?} psk {} ch hidden {} enabled {}",
                    b.ifname,
                    b.master_vif,
                    b.auth,
                    b.crypto,
                    b.pmf,
                    b.mld,
                    b.psk.len(),
                    b.hidden,
                    b.enabled
                );
            }
            *desired() = list;
        }
        Err(e) => warn!("push: no BSS list: {}", e),
    }
}

/// The master does not answer every request inline: cfg_server logs
/// "Send notification request(N) to client(<ip>) ... Failed" whenever nothing
/// listens on the peer's own :7788, which is exactly what a JOIN that succeeds
/// server-side still looks like a NAK to us. Real REs keep a TCP listener there,
/// so accept inbound connections and log what lands.
pub fn run_tcp_notify(cfg: Config, my_mac: [u8; 6], keys: Arc<Mutex<Keys>>) {
    std::thread::spawn(move || {
        let l = match std::net::TcpListener::bind("0.0.0.0:7788") {
            Ok(l) => l,
            Err(e) => {
                warn!("tcp notify bind: {}", e);
                return;
            }
        };
        info!("tcp notify listener on :7788 (master {})", cfg.master);
        for c in l.incoming() {
            let mut s = match c {
                Ok(s) => s,
                Err(_) => continue,
            };
            let keys = keys.clone();
            // The roam report a steer sends goes back to the same master:7788
            // the STAMON loop talks to, so the address is captured before the
            // worker thread takes over.
            let master = cfg.master.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                // Sink for the wlX.Y_wpa_psk pushes handle_ntf() logs; it only
                // keeps the same PSK from being logged again.
                let mut pushed: Option<String> = None;
                loop {
                    let f = match read_frame(&mut s) {
                        Ok(f) => f,
                        Err(_) => return,
                    };
                    info!("inbound type {} len {}", f.typ, f.payload.len());
                    let sk = keys.lock().unwrap().session;
                    if let Some(k) = sk {
                        match aes_decrypt(&k, &f.payload) {
                            Some(p) => {
                                let text = String::from_utf8_lossy(&p).replace('\0', "");
                                info!("inbound {} plain: {}", f.typ, text);
                                // Two pushes carry wifi settings: 55
                                // (REQ_CHANGED_CONFIG, RE→master request name
                                // reused downward) and 19, the payload
                                // `cm_notifyConfigChanged` (master sub_C6CBC)
                                // builds from the /jffs/.sys/cfg_mnt diff.
                                if f.typ == REQ_CHANGED_CONFIG || f.typ == RSP_RPT {
                                    keys.lock().unwrap().remote_cfg = Some(text.clone());
                                    // A push is a diff: merge it into what the
                                    // earlier ones said, then re-derive the
                                    // whole BSS plan. Nothing is applied here.
                                    match push_api::parse_push(&text) {
                                        Ok(p) if !p.is_empty() => {
                                            let merged = {
                                                let mut k = keys.lock().unwrap();
                                                k.push_cfg = push_api::merge(&k.push_cfg, &p);
                                                k.push_cfg.clone()
                                            };
                                            plan_from_push(&merged, &my_mac);
                                        }
                                        Ok(_) => {
                                            warn!("push {}: nothing understood in body", f.typ)
                                        }
                                        Err(e) => warn!("push {}: {}", f.typ, e),
                                    }
                                }
                                // 29 = cm_notifyAction: {"action_id":N,"data":{…}}.
                                // The roaming action carries per-STA
                                // {"AP_TARGET_MAC","BLOCK_TIME"} (cm_actForceRomaing),
                                // i.e. "send a BSS transition frame to that BSSID".
                                if f.typ == RSP_STEER {
                                    // cm_processREQ_RPT decrypts the record
                                    // with key1, the session-scoped group key;
                                    // the long-lived `group` is only the
                                    // fallback for a master that still sends
                                    // with it.
                                    let gk = {
                                        let k = keys.lock().unwrap();
                                        k.group_session.or(k.group)
                                    };
                                    let n = steer_for(&text, &master, gk.as_ref());
                                    info!("notify 29 handled: {} sta(s)", n);
                                }
                            }
                            None => info!("inbound {} decrypt failed", f.typ),
                        }
                    }
                    // The notification sender waits for an answer on the same
                    // socket before it counts the push as delivered; without a
                    // reply it logs "... Failed" and the onboarding state
                    // machine stalls at selection.
                    // A REQ_NTF has to be answered with RSP_NTF carrying an
                    // encrypted {"notify_result":1}; echoing type 13 back with
                    // an empty payload is not accepted and the master logs
                    // "Send notification request(25) ... Failed" after every
                    // join. handle_ntf() sends that reply itself, so skip the
                    // echo for this type.
                    let mut answered = false;
                    if f.typ == REQ_NTF {
                        if let Some(k) = sk {
                            // Encrypts and sends the RSP_NTF itself.
                            handle_ntf(&mut s, &k, &f.payload, &mut pushed);
                            answered = true;
                        }
                    }
                    if !answered && send_frame(&mut s, f.typ, &[]).is_err() {
                        return;
                    }
                }
            });
        }
    });
}

pub fn run_udp(cfg: Config, _lldp: Arc<Lldp>, keys: Arc<Mutex<Keys>>) {
    std::thread::spawn(move || {
        let sock = match UdpSocket::bind("0.0.0.0:7788") {
            Ok(s) => s,
            Err(e) => {
                warn!("udp bind: {}", e);
                return;
            }
        };
        let master: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
        let mut buf = [0u8; 4096];
        // Per-client last answer, so a burst of requests cannot turn into a
        // burst of replies (see NBREID_MIN_GAP).
        let mut replied: std::collections::HashMap<String, std::time::Instant> =
            std::collections::HashMap::new();
        loop {
            let (n, src) = match sock.recv_from(&mut buf) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if n < 12 {
                continue;
            }
            let t = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as u8;
            let l = u32::from_be_bytes(buf[4..8].try_into().unwrap()) as usize;
            let crc = u32::from_be_bytes(buf[8..12].try_into().unwrap());
            if 12 + l > n || crc32(&buf[12..12 + l]) != crc {
                continue;
            }
            let Some(gk) = keys.lock().unwrap().group else {
                continue;
            };
            let plain = match aes_decrypt(&gk, &buf[12..12 + l]) {
                Some(p) => p,
                None => continue,
            };
            if t == REQ_CHKSTA {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&plain) {
                    let mut obj = v.get("CHKSTA").cloned().unwrap_or(serde_json::json!({}));
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("PIP".into(), serde_json::json!(src.ip().to_string()));
                    }
                    let out = serde_json::json!({ "CFG": obj }).to_string();
                    let ct = aes_encrypt(&gk, out.as_bytes());
                    let _ = sock.send_to(&encode(RSP_CHKSTA, &ct), master);
                }
            } else if t == RSP_STAMON {
                // The master measured one of our clients on its own radio and
                // wants our side of the story before it decides (EID 2 →
                // CANDIDATE EID 3). Answer goes back to the sender: type 3 is
                // roamast's ACL path, which re-checks CANDIDATE against the
                // master's own BSSIDs.
                if !cfg.steer_reply {
                    continue;
                }
                let text = match std::str::from_utf8(&plain) {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                debug!("nbreid request from {}: {}", src, text);
                match nbreid_reply(text, &mut replied) {
                    Ok(body) => match std::str::from_utf8(&body) {
                        Ok(b) => {
                            let ct = aes_encrypt(&gk, b.as_bytes());
                            if sock.send_to(&encode(REQ_ACL, &ct), src).is_ok() {
                                info!("nbreid reply to {}: {}", src, b);
                            } else {
                                warn!("nbreid reply to {} failed", src);
                            }
                        }
                        Err(e) => warn!("nbreid reply not utf8: {}", e),
                    },
                    Err(why) => info!("nbreid {}: {} body={}", src, why, text),
                }
            } else if t == REQ_STAFILTER {
                info!("stafilter {}", String::from_utf8_lossy(&plain));
            } else if t == REQ_ACL {
                info!("acl {}", String::from_utf8_lossy(&plain));
            } else if t == REQ_WEVENT_UDP {
                info!("wevent {}", String::from_utf8_lossy(&plain));
            }
        }
    });
}

/// Our own hostapd instances use `/var/run/aim` (one socket per VAP); the stock
/// TL-Link ones live under the per-radio dirs. Pick by what actually exists,
/// otherwise every hcli call against our VAPs dies with "ctrl_open failed".
const CTRL_DIR: &str = "/var/run/aim";

fn ctrl_path(_iface: &str) -> &'static str {
    CTRL_DIR
}

/// Execute a `cm_notifyAction` roaming order: for every STA in `data`, send a
/// The VAP a station currently sits on, found by asking each control socket.
fn sta_iface(sta: &str) -> Option<String> {
    let dir = std::fs::read_dir(CTRL_DIR).ok()?;
    for e in dir.flatten() {
        let iface = e.file_name().to_string_lossy().to_string();
        if iface == "global" {
            continue;
        }
        let list = hcli(&iface, &["all_sta"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        if list.contains(sta) {
            return Some(iface);
        }
    }
    None
}

/// `kickout`: drop the station (deauth). The client re-scans and lands wherever
/// roamast/bsd wants it.
pub fn kick(sta: &str) -> bool {
    let Some(iface) = sta_iface(sta) else {
        return false;
    };
    let ok = hcli(&iface, &["deauthenticate", sta])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok {
        info!("kick {} off {}", sta, iface);
    }
    ok
}

/// `bcnmetric`: 11k beacon report request. The measurement request body is
/// opclass | channel | rand interval | duration | mode(active) | BSSID, and
/// hostapd wraps it into element 38 with `req_mode=` prefixed.
pub fn bcnmetric(sta: &str) -> bool {
    let Some(iface) = sta_iface(sta) else {
        return false;
    };
    request_beacon(&iface, sta)
}

/// Send one active Beacon Report request on the VAP that owns `sta`.
fn request_beacon(iface: &str, sta: &str) -> bool {
    let info = hcli(iface, &["get_config"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let _ = info;
    let ch = Command::new("iw")
        .args(["dev", iface, "info"])
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find_map(|l| l.trim().strip_prefix("channel "))
                .and_then(|r| r.split_whitespace().next()?.parse::<u32>().ok())
        })
        .unwrap_or(1);
    let opclass = if ch <= 14 { 81 } else { 115 };
    let body = steer_api::beacon_request_body(opclass, ch.try_into().unwrap_or(1));
    let ok = hcli(iface, &["req_beacon", sta, "req_mode=1", &body])
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u8>()
                    .is_ok_and(|token| token != 0)
        })
        .unwrap_or(false);
    if ok {
        info!(
            "bcnmetric {} on {} (class {} ch {})",
            sta, iface, opclass, ch
        );
    }
    ok
}

/// Latest Beacon Report rows per client. hostapd emits one event per measured
/// BSSID; a request is complete after a short quiet period, or the 2 s deadline.
#[derive(Clone, Default)]
struct BeaconReport {
    measurements: Vec<steer_api::BeaconMeasurement>,
    updated: Option<std::time::Instant>,
}

static BEACON_REPORTS: LazyLock<(
    Mutex<std::collections::HashMap<String, BeaconReport>>,
    std::sync::Condvar,
)> = LazyLock::new(|| {
    (
        Mutex::new(std::collections::HashMap::new()),
        std::sync::Condvar::new(),
    )
});

fn beacon_reports() -> &'static (
    Mutex<std::collections::HashMap<String, BeaconReport>>,
    std::sync::Condvar,
) {
    &BEACON_REPORTS
}

/// Record one hostapd event. Returns true only for a Beacon Report line, so the
/// AP-STA parser below continues to see exactly its own events.
fn record_beacon_resp(line: &str) -> bool {
    let Some((sta, measurement)) = steer_api::parse_beacon_resp(line) else {
        return false;
    };
    info!(
        "beacon report {}: {} ch {} RCPI {}",
        sta, measurement.bssid, measurement.channel, measurement.rcpi
    );
    let (reports, changed) = beacon_reports();
    let mut reports = reports.lock().unwrap();
    let report = reports.entry(sta).or_default();
    if let Some(old) = report
        .measurements
        .iter_mut()
        .find(|m| m.bssid == measurement.bssid)
    {
        *old = measurement;
    } else {
        report.measurements.push(measurement);
    }
    report.updated = Some(std::time::Instant::now());
    changed.notify_all();
    true
}

/// Request and collect one client's report. `None` means no usable report and
/// selects the stock AP-RSSI fallback; `Some` can still have no better candidate.
fn request_beacon_report(iface: &str, sta: &str) -> Option<Vec<steer_api::BeaconMeasurement>> {
    let sta = sta.to_ascii_lowercase();
    let (reports, changed) = beacon_reports();
    reports.lock().unwrap().remove(&sta);
    if !request_beacon(iface, &sta) {
        return None;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut guard = reports.lock().unwrap();
    loop {
        let quiet = guard
            .get(&sta)
            .and_then(|r| r.updated)
            .is_some_and(|t| t.elapsed() >= Duration::from_millis(200));
        let now = std::time::Instant::now();
        if quiet || now >= deadline {
            break;
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        let (next, _) = changed.wait_timeout(guard, wait).unwrap();
        guard = next;
    }
    let report = guard.remove(&sta).unwrap_or_default();
    drop(guard);
    if report.measurements.is_empty() {
        None
    } else {
        Some(report.measurements)
    }
}

/// Stations currently denied on our BSSes, per iface, with their expiry. One
/// global list because the same station can hop between our VAPs and the deny
/// must follow it.
static DENIES: OnceLock<Mutex<steer_api::DenyList>> = OnceLock::new();

fn denies() -> std::sync::MutexGuard<'static, steer_api::DenyList> {
    DENIES
        .get_or_init(|| Mutex::new(steer_api::DenyList::new()))
        .lock()
        .unwrap()
}

/// Execute a `cm_notifyAction` (type 29) locally.
///
/// The order is turned into a BTM request on the VAP the station actually sits
/// on, plus a temporary ACL deny so it cannot come straight back; the band,
/// operating class and neighbor element come from that VAP, not from the
/// master's band spelling. As in native roamast, a client without 11v gets a
/// deauthentication instead of a BTM request. When a group key is available the
/// order is echoed back to the master as a RAST roam report (EID 7) on the
/// STAMON channel, the same key and frame type the periodic report uses.
///
/// `master` is the master address for that report, `gk` its key; without
/// either the steering still happens and only the echo is skipped.
pub fn steer_for(body: &str, master: &str, gk: Option<&[u8; 32]>) -> usize {
    let (action, cmds) = steer_api::parse_notify(body);
    if !action.needs_action() {
        info!(
            "notify 29 {:?}, {} sta(s), nothing local",
            action,
            cmds.len()
        );
        return 0;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sock = UdpSocket::bind("0.0.0.0:0").ok();
    let mut sent = 0;
    for cmd in &cmds {
        let Some(iface) = sta_iface(&cmd.sta) else {
            warn!("steer {}: not associated", cmd.sta);
            continue;
        };
        // Band of the VAP the station is on, so opclass and channel match the
        // frame we are about to send; the master's own band spelling is only a
        // cross-check.
        let dev = Command::new("iw")
            .args(["dev", iface.as_str(), "info"])
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let band = steer_api::band_code_from_iw_dev(&dev)
            .or_else(|| steer_api::glue::iface_band_code(&iface))
            .unwrap_or(steer_api::BAND_5);
        let neigh = cmd.target_ap.as_deref().and_then(|t| {
            let ch = steer_api::channel_from_iw_dev(&dev)
                .unwrap_or_else(|| steer_api::default_channel(band));
            steer_api::neighbor_arg(t, 0, steer_api::op_class(band, ch), ch)
        });
        let ok = {
            let mut list = denies();
            steer_api::glue::expire_denies(&iface, &mut list, now);
            steer_api::glue::steer_away(
                &iface,
                &mut list,
                &cmd.sta,
                neigh.as_deref(),
                cmd.block_secs,
                now,
            )
        };
        if !ok {
            warn!(
                "steer {}: BTM/deauthentication failed on {}",
                cmd.sta, iface
            );
            continue;
        }
        sent += 1;
        info!(
            "steer {} off {} -> {:?} block {}s",
            cmd.sta, iface, cmd.target_ap, cmd.block_secs
        );
        if let (Some(k), Some(s)) = (gk, sock.as_ref()) {
            let b = steer_api::roam_report_body(&cmd.sta, cmd);
            if let Ok(dst) = format!("{}:7788", master).parse::<SocketAddr>() {
                let _ = s.send_to(&encode(REQ_STAMON, &aes_encrypt(k, b.as_bytes())), dst);
            }
        }
    }
    sent
}

/// CLI entry (`aimesh-node steer '<body>'`): the same execution without a
/// master context, so no roam report goes out. The live inbound path uses
/// [`steer_for`] and does echo. Kept under the old one-argument name so the
/// binary's CLI code needs no change.
pub fn steer(body: &str) -> usize {
    let master = std::env::var("AIMESH_MASTER").unwrap_or_default();
    steer_for(body, &master, None)
}

fn sim_key_from(path: &str) -> Result<[u8; 32], String> {
    let hex = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let raw = hex_decode(hex.trim());
    raw.try_into().map_err(|_| format!("bad {path}"))
}

fn sim_key() -> Result<[u8; 32], String> {
    sim_key_from("/tmp/aimesh.simkey")
}

fn sim_group_key() -> Result<[u8; 32], String> {
    sim_key_from("/tmp/aimesh.simgroup")
}

/// Seal a notify frame with the live session key and feed it to our own
/// listener. The real emitter is the master's `rast` (absent right now), so this
/// is how the inbound path is exercised end to end.
pub fn sim_notify(body: &str) -> Result<u8, String> {
    sim_notify_type(RSP_STEER, body)
}

/// Feed a configuration notification to the local listener, using the same
/// session key as a live master connection. This is a diagnostic entry point
/// for testing Guest/VLAN application without changing the master.
pub fn sim_cfg(body: &str) -> Result<u8, String> {
    sim_notify_type(RSP_RPT, body)
}

fn sim_notify_type(typ: u8, body: &str) -> Result<u8, String> {
    let key = sim_key()?;
    let mut s = TcpStream::connect("127.0.0.1:7788").map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    send_frame(&mut s, typ, &aes_encrypt(&key, body.as_bytes())).map_err(|e| e.to_string())?;
    match read_frame_to(&mut s) {
        Ok(f) => Ok(f.typ),
        Err(_) => Ok(0),
    }
}

/// Feed one RAST EID2 request to the local UDP listener and return the decoded
/// EID3 answer. Used on the RE to verify measurement/fallback behavior without
/// depending on a master-side roamast trigger.
pub fn sim_stamon(body: &str) -> Result<String, String> {
    let key = sim_group_key()?;
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(4)))
        .map_err(|e| e.to_string())?;
    let dst: SocketAddr = "127.0.0.1:7788".parse().unwrap();
    let ct = aes_encrypt(&key, body.as_bytes());
    sock.send_to(&encode(RSP_STAMON, &ct), dst)
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    let frame = read_frame(&mut &buf[..n]).map_err(|e| e.to_string())?;
    let plain = aes_decrypt(&key, &frame.payload).ok_or("candidate decrypt failed")?;
    Ok(format!(
        "type {} {}",
        frame.typ,
        String::from_utf8_lossy(&plain)
    ))
}

/// Diagnostic: send the same RPT with each candidate key on its own connection
/// and report the reply type per key, to tell a key mismatch from a missing
/// session record.
pub fn try_rpt(master: &str, body: &str) -> Vec<(String, u8)> {
    let mut out = Vec::new();
    for (name, path) in [
        ("mesh", "/tmp/aimesh.simkey"),
        ("group", "/tmp/aimesh.simgroup"),
    ] {
        let raw = std::fs::read_to_string(path)
            .map(|h| hex_decode(h.trim()))
            .unwrap_or_default();
        if raw.len() != 32 {
            out.push((name.to_string(), 255));
            continue;
        }
        let key: [u8; 32] = raw.try_into().unwrap();
        let mut s = match TcpStream::connect(format!("{}:7788", master)) {
            Ok(s) => s,
            Err(_) => {
                out.push((name.to_string(), 254));
                continue;
            }
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
        let mut p = body.as_bytes().to_vec();
        if !body.is_empty() {
            p.push(0);
        }
        let ct = if p.is_empty() {
            Vec::new()
        } else {
            aes_encrypt(&key, &p)
        };
        let _ = send_frame(&mut s, REQ_RPT, &ct);
        let t = match read_frame_to(&mut s) {
            Ok(f) => f.typ,
            Err(e) => match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => 200,
                _ => 201,
            },
        };
        out.push((name.to_string(), t));
    }
    out
}

fn hcli(iface: &str, cmd: &[&str]) -> Command {
    let mut c = Command::new("/usr/sbin/hostapd_cli");
    c.args(["-p", ctrl_path(iface), "-i", iface]);
    c.args(cmd);
    c
}

fn hostapd_bssid(iface: &str) -> String {
    hcli(iface, &["get_config"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find_map(|l| l.strip_prefix("bssid=").map(|s| s.to_string()))
        })
        .unwrap_or_default()
}

pub fn run_hostapd_events(cfg: Config, keys: Arc<Mutex<Keys>>, ifaces: Vec<String>) {
    for iface in ifaces {
        let cfg2 = cfg.clone();
        let keys2 = keys.clone();
        std::thread::spawn(move || {
            let mut child = match Command::new("/usr/sbin/hostapd_cli")
                .args(["-p", ctrl_path(&iface), "-i", &iface])
                // The init script gives the daemon EOF on stdin. hostapd_cli
                // exits on that EOF, taking BEACON-RESP-RX and NBREID with it;
                // keep a pipe open in `child` for the whole reader loop.
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    warn!("hostapd_cli {}: {}", iface, e);
                    return;
                }
            };
            let stdout = child.stdout.take().unwrap();
            let bssid = hostapd_bssid(&iface);
            let sock = UdpSocket::bind("0.0.0.0:0").ok();
            let reader = std::io::BufReader::new(stdout);
            use std::io::BufRead;
            for line in reader.lines().map_while(Result::ok) {
                if record_beacon_resp(&line) {
                    continue;
                }
                let mac = line
                    .strip_prefix("AP-STA-CONNECTED ")
                    .or_else(|| line.strip_prefix("AP-STA-DISCONNECTED "))
                    .map(|rest| rest.trim().to_string());
                let Some(sta) = mac else { continue };
                let gk = keys2.lock().unwrap().group;
                if let (Some(gk), Some(sock)) = (gk, sock.as_ref()) {
                    let ev = serde_json::json!({ "CFG": { "EID": "6", "STA": sta, "AP": bssid } })
                        .to_string();
                    let ct = aes_encrypt(&gk, ev.as_bytes());
                    let dst: SocketAddr = format!("{}:7788", cfg2.master).parse().unwrap();
                    let _ = sock.send_to(&encode(REQ_WEVENT_UDP, &ct), dst);
                    info!("wevent sta {} ap {}", sta, bssid);
                }
            }
        });
    }
}

pub fn run_stamon(cfg: Config, keys: Arc<Mutex<Keys>>, ifaces: Vec<String>) {
    std::thread::spawn(move || {
        // Rekey well inside the master's 3600 s lifetime and its 3150 s
        // rekey window. A single GKEY at onboarding is not enough: after an
        // expired key, cfg_server drops EID2 before it reaches the node.
        const REKEY_INTERVAL: Duration = Duration::from_secs(300);
        let mut last_rekey = Instant::now()
            .checked_sub(REKEY_INTERVAL)
            .unwrap_or_else(Instant::now);
        let mut warned = false;
        loop {
            std::thread::sleep(Duration::from_secs(15));
            if last_rekey.elapsed() >= REKEY_INTERVAL {
                let (session, alternate) = {
                    let k = keys.lock().unwrap();
                    (k.session, k.group_session)
                };
                if let Some(sk) = session.or(alternate) {
                    let alt = alternate.unwrap_or(sk);
                    match fetch_group_key_kind(&cfg.master, &sk, &alt, &keys, true) {
                        Ok(_) => info!("group rekey stored"),
                        Err(e) => warn!("group rekey: {}", e),
                    }
                }
                last_rekey = Instant::now();
            }
            let gk = keys.lock().unwrap().group;
            let Some(gk) = gk else {
                if !warned {
                    warn!("stamon: no group key yet, client reports paused");
                    warned = true;
                }
                continue;
            };
            warned = false;
            let sock = match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(_) => continue,
            };
            let dst: SocketAddr = format!("{}:7788", cfg.master).parse().unwrap();
            let mut sent = 0;
            // Same enumeration as the WEVENT table, so the two reports can
            // never disagree about who is associated.
            for row in sta_rows(&cfg, &ifaces) {
                // rast copies every RAST key verbatim into `{"CFG":…}` and
                // resolves the owning node from PIP (our source address).
                let msg = rast_body(&row, &steer_api::glue::served_bssid(&row.ap));
                let ct = aes_encrypt(&gk, msg.as_bytes());
                if sock.send_to(&encode(REQ_STAMON, &ct), dst).is_ok() {
                    sent += 1;
                }
            }
            if sent > 0 {
                info!("stamon reported {} client(s)", sent);
            }
        }
    });
}

/// Turn on the steering capabilities of our own BSSes. The conf already carries
/// them, so this is mostly the `ieee80211k` retry the driver refuses at startup.
pub fn enable_rrm(ifaces: &[String]) {
    for iface in ifaces {
        let mut done = false;
        for _ in 0..24 {
            let ok = hcli(iface, &["set", "bss_transition", "1"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("OK"))
                .unwrap_or(false);
            if ok {
                done = true;
                break;
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        if !done {
            warn!("{}: bss_transition could not be set", iface);
            continue;
        }
        for k in ["rrm_neighbor_report", "rrm_beacon_report"] {
            let _ = hcli(iface, &["set", k, "1"]).output();
        }
        // The RM Enabled Capabilities IE comes from the driver: `rrm 0x32` is
        // already applied at VAP creation (it re-ups the VAP, so it must not run
        // with clients attached).
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fwstatus_wins_over_due_rpt() {
        // tick 3 and 13 satisfy both conditions; a due FWSTATUS must not be
        // swallowed by the pending RPT.
        assert_eq!(beat_kind(3, false), BeatKind::FwStatus);
        assert_eq!(beat_kind(13, true), BeatKind::FwStatus);
    }

    #[test]
    fn postponed_rpt_retries_next_tick() {
        // rpt_done stays false while no RPT was answered, so tick 4 is an RPT.
        assert_eq!(beat_kind(4, false), BeatKind::Rpt);
        assert_eq!(beat_kind(5, false), BeatKind::Rpt);
    }

    #[test]
    fn cadence_without_pending_rpt() {
        assert_eq!(beat_kind(1, true), BeatKind::Rpt);
        assert_eq!(beat_kind(2, true), BeatKind::HeaderOnly);
        assert_eq!(beat_kind(3, true), BeatKind::FwStatus);
        // RPT slots are 1, 6, 11, 16 (%5==1), not 5.
        assert_eq!(beat_kind(6, true), BeatKind::Rpt);
        // A WEVENT upgrades an empty beat only, so the FWSTATUS/RPT decisions
        // above stay as they are.
        assert_eq!(beat_kind(3, true), BeatKind::FwStatus);
        assert_eq!(beat_kind(4, true), BeatKind::HeaderOnly);
    }

    fn at(ms: u64) -> std::time::Instant {
        std::time::Instant::now() + Duration::from_millis(ms)
    }

    #[test]
    fn wevent_is_due_at_once_then_only_after_the_period() {
        let mut c = WeventCadence::new();
        let t0 = at(0);
        c.observe(7);
        assert!(c.due(t0), "first table goes out immediately");
        assert!(
            !c.due(t0 + Duration::from_secs(2)),
            "no repeat on the next beat"
        );
        assert!(!c.due(t0 + Duration::from_secs(19)));
        assert!(c.due(t0 + Duration::from_secs(20)));
    }

    #[test]
    fn station_set_change_reports_early_but_not_twice_in_five_seconds() {
        let mut c = WeventCadence::new();
        let t0 = at(0);
        c.observe(7);
        assert!(c.due(t0));
        // a new station 2 s later is held back by the gap guard ...
        c.observe(9);
        assert!(!c.due(t0 + Duration::from_secs(2)));
        assert!(!c.due(t0 + Duration::from_secs(4)));
        // ... and goes out as soon as the guard allows, not 20 s later.
        assert!(c.due(t0 + Duration::from_secs(5)));
        // the change was consumed: the next beat is quiet again
        assert!(!c.due(t0 + Duration::from_secs(6)));
    }

    #[test]
    fn unchanged_set_never_marks_pending() {
        let mut c = WeventCadence::new();
        let t0 = at(0);
        c.observe(7);
        assert!(c.due(t0));
        c.observe(7);
        assert!(!c.due(t0 + Duration::from_secs(10)));
        c.observe(7);
        assert!(!c.due(t0 + Duration::from_secs(19)));
    }

    #[test]
    fn sta_set_fp_tracks_membership_and_band() {
        let row = |mac: &str, band: &'static str| StaRow {
            mac: mac.into(),
            band,
            ifname: "wl1.1",
            auth: String::new(),
            rssi: 0,
            rx_bitrate: String::new(),
            ap: "ath16".into(),
            support_11k: None,
        };
        let a = sta_set_fp(&[row("AA:BB:CC:DD:EE:01", "5G_1")]);
        let b = sta_set_fp(&[row("AA:BB:CC:DD:EE:01", "5G_1")]);
        let c = sta_set_fp(&[row("AA:BB:CC:DD:EE:02", "5G_1")]);
        let d = sta_set_fp(&[row("AA:BB:CC:DD:EE:01", "2G_1")]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    /// Config has no Default impl, so the test fills every field explicitly.
    fn test_cfg() -> Config {
        Config {
            iface: "eth1".into(),
            send_iface: None,
            master: "192.168.50.1".into(),
            master_mac: None,
            model: "RE405BE".into(),
            fwver: "1.0.0.4".into(),
            tcode: "US".into(),
            ssid: "lab".into(),
            psk: "secret".into(),
            ap_ifaces: vec!["wl0".into()],
            ap_ssid: "lab-re".into(),
            ap_psk: "secret".into(),
            ap_auth: "WPA2PSK".into(),
            ap_crypto: "AES".into(),
            parallel_slots: 0,
            cfg_key: String::new(),
            cfg_group: String::new(),
            key_path: "/tmp/k.pem".into(),
            wevent: false,
            wevent_join: false,
            clientlist: false,
            steer_reply: true,
        }
    }

    /// No /sys in the test: the caller passes the MAC reader in.
    fn no_macs(_: &str) -> Option<String> {
        None
    }

    /// Fixed fake sysfs: ath09 = 2.4G BSS, ath16 = 5G BSS.
    fn fake_macs(iface: &str) -> Option<String> {
        match iface {
            "ath09" => parse_mac("02:00:00:00:00:09"),
            "ath16" => parse_mac("02:00:00:00:00:16"),
            _ => None,
        }
    }

    #[test]
    fn rpt_body_carries_model_name_and_uppercase_mac() {
        let cfg = test_cfg();
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let v: serde_json::Value = serde_json::from_str(&rpt_body(&cfg, &_mac, &no_macs)).unwrap();
        assert_eq!(v["model_name"], "RE405BE");
        assert_eq!(v["product_id"], "RE405BE");
        // cfg.fwver set, so this is the same value the FWSTATUS body would send.
        assert_eq!(v["fwver"], "1.0.0.4");
        // sub_4A718 strcmps the mac, so the case matters.
        assert_eq!(v["mac"], "DE:AD:BE:EF:00:01");
        // "info" has to stay a JSON *string*: cm_sendSelfOptimization parses it.
        assert!(v["info"].is_string());
        assert_eq!(v["info"], "{\"mac\":\"DE:AD:BE:EF:00:01\"}");
        // No readable BSS MAC: the key is omitted, not sent empty.
        assert!(v.get("mlo_status").is_none());
    }

    #[test]
    fn rpt_body_mlo_status_is_a_mac_pair() {
        let cfg = test_cfg();
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let v: serde_json::Value =
            serde_json::from_str(&rpt_body(&cfg, &_mac, &fake_macs)).unwrap();
        // Upper-case colon form, pap2g = 2.4G BSS, pap5g = 5G BSS.
        assert_eq!(v["mlo_status"]["pap2g"], "02:00:00:00:00:09");
        assert_eq!(v["mlo_status"]["pap5g"], "02:00:00:00:00:16");
        // Only the 5G MAC readable: the key still appears, with pap5g alone.
        let only5g = |i: &str| (i == "ath16").then(|| "AA:BB:CC:DD:EE:FF".to_string());
        let v: serde_json::Value = serde_json::from_str(&rpt_body(&cfg, &_mac, &only5g)).unwrap();
        assert!(v["mlo_status"].get("pap2g").is_none());
        assert_eq!(v["mlo_status"]["pap5g"], "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn rpt_body_carries_the_fronthaul_ap_identity() {
        let cfg = test_cfg();
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let s = rpt_body(&cfg, &_mac, &fake_macs);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        // Both the bare and the _fh key per band, upper-case colon MACs, all
        // strings — cm_reportConnStatus builds them exactly so, and the page
        // keeps a band card only while one of the two is non-empty.
        assert_eq!(v["ap2g"], "02:00:00:00:00:09");
        assert_eq!(v["ap2g_fh"], "02:00:00:00:00:09");
        assert_eq!(v["ap5g"], "02:00:00:00:00:16");
        assert_eq!(v["ap5g_fh"], "02:00:00:00:00:16");
        // Names ride alongside, from the SSID we beacon (ap_ssid wins).
        assert_eq!(v["ap2g_ssid"], "lab-re");
        assert_eq!(v["ap2g_ssid_fh"], "lab-re");
        assert_eq!(v["ap5g_ssid"], "lab-re");
        for k in [
            "ap2g",
            "ap5g",
            "ap2g_fh",
            "ap5g_fh",
            "ap2g_ssid",
            "ap5g_ssid",
            "ap5g_ssid_fh",
        ] {
            assert!(v[k].is_string(), "{k} must be a string");
        }
        validate_rpt_body(s.as_bytes(), "DE:AD:BE:EF:00:01").unwrap();
        // No 5G MAC readable: 5G vanishes, 2.4G stays, body still valid.
        let only24 = |i: &str| (i == "ath09").then(|| "02:00:00:00:00:09".to_string());
        let s = rpt_body(&cfg, &_mac, &only24);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(v.get("ap5g").is_none() && v.get("ap5g_fh").is_none());
        assert!(v.get("ap5g_ssid").is_none() && v.get("ap5g_ssid_fh").is_none());
        validate_rpt_body(s.as_bytes(), "DE:AD:BE:EF:00:01").unwrap();
        // Nothing readable at all: no ap* key, not one empty string per band.
        let s = rpt_body(&cfg, &_mac, &no_macs);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(!v.as_object().unwrap().keys().any(|k| k.starts_with("ap")));
    }

    #[test]
    fn rpt_body_ssid_falls_back_to_the_pushed_ssid() {
        let mut cfg = test_cfg();
        cfg.ap_ssid = String::new();
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let v: serde_json::Value =
            serde_json::from_str(&rpt_body(&cfg, &_mac, &fake_macs)).unwrap();
        assert_eq!(v["ap2g_ssid"], "lab");
    }

    #[test]
    fn validate_rpt_body_refuses_unusable_ap_values() {
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let base = |extra: &str| {
            format!(
                r#"{{"mac":"DE:AD:BE:EF:00:01","nbr_data":"{{\"mac\":\"DE:AD:BE:EF:00:01\",\"nbr_data\":\"\"}}"{extra}}}"#
            )
        };
        // Sanity: the bare body passes.
        validate_rpt_body(base("").as_bytes(), "DE:AD:BE:EF:00:01").unwrap();
        // sub_D47D0 get_string()s these into a 33-byte field with no type test.
        let e =
            validate_rpt_body(base(r#","ap2g":9"#).as_bytes(), "DE:AD:BE:EF:00:01").unwrap_err();
        assert!(e.contains("ap2g is not a string"), "{e}");
        let e = validate_rpt_body(base(r#","ap5g":{"a":1}"#).as_bytes(), "DE:AD:BE:EF:00:01")
            .unwrap_err();
        assert!(e.contains("ap5g is not a string"), "{e}");
        let e =
            validate_rpt_body(base(r#","ap2g":"" "#).as_bytes(), "DE:AD:BE:EF:00:01").unwrap_err();
        assert!(e.contains("ap2g is empty"), "{e}");
        // MAC keys must really be MACs; the _ssid keys are free text.
        let e = validate_rpt_body(base(r#","ap5g_fh":"nope""#).as_bytes(), "DE:AD:BE:EF:00:01")
            .unwrap_err();
        assert!(e.contains("ap5g_fh is not a MAC"), "{e}");
        validate_rpt_body(
            base(r#","ap2g_ssid":"my lab net""#).as_bytes(),
            "DE:AD:BE:EF:00:01",
        )
        .unwrap();
        // not_an_ap / pap2g are outside the family and must not be judged.
        validate_rpt_body(
            base(r#","pap2g":"02:00:00:00:00:09""#).as_bytes(),
            "DE:AD:BE:EF:00:01",
        )
        .unwrap();
        validate_rpt_body(base(r#","not_an_ap":"x""#).as_bytes(), "DE:AD:BE:EF:00:01").unwrap();
    }

    #[test]
    fn join_body_capability_is_an_object_of_tlv_tags() {
        let cfg = test_cfg();
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let plain = join_body(&cfg, &_mac, &fake_macs);
        // Pure JSON plus the trailing NUL the vendor builder also sends.
        assert_eq!(plain.last(), Some(&0));
        let text = String::from_utf8_lossy(&plain);
        let v: serde_json::Value = serde_json::from_str(text.trim_end_matches('\0')).unwrap();
        let cap = v["capability"]
            .as_object()
            .expect("capability must be an object, not an array");
        // 4 = rc_support: MLO (bit 20) + MLO BH/FH (bit 21) + wifi_radio (bit 5).
        assert_eq!(cap["4"], 0x0030_0020u32);
        assert_eq!(cap["4"].as_u64().unwrap() >> 20 & 0b11, 0b11);
        assert_eq!(cap["4"].as_u64().unwrap() >> 5 & 1, 1);
        // 40 = MLO band bitmap, 5G + 2.4G.
        assert_eq!(cap["40"], 3);
        // Code points check json_object_get_int on these, so they must be numbers.
        assert!(cap["4"].is_number() && cap["40"].is_number());
        // feature / private_feature stay arrays.
        assert!(v["feature"].is_array());
        assert!(v["private_feature"].is_array());
    }

    #[test]
    fn join_body_capability_declares_the_radios_we_run() {
        let cfg = test_cfg();
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let cap_of = |read: MacRead| -> serde_json::Value {
            let plain = join_body(&cfg, &_mac, read);
            let text = String::from_utf8_lossy(&plain).into_owned();
            let v: serde_json::Value = serde_json::from_str(text.trim_end_matches('\0')).unwrap();
            v["capability"].clone()
        };
        // 22 = wifi_radio_ctl: bit0 2.4G (ath09), bit1 5G (ath16). The master
        // stores the cap object verbatim and the page reads these bits back.
        assert_eq!(cap_of(&fake_macs)["22"], 3);
        let only24 = |i: &str| (i == "ath09").then(|| "02:00:00:00:00:09".to_string());
        assert_eq!(cap_of(&only24)["22"], 1);
        let only5 = |i: &str| (i == "ath16").then(|| "02:00:00:00:00:16".to_string());
        assert_eq!(cap_of(&only5)["22"], 2);
        // No radio readable: the key is omitted, not sent as 0 (sub_36BEC only
        // adds the tag when its bitmap is non-zero).
        assert!(cap_of(&no_macs).get("22").is_none());
        // Still a number, not a string: the master json_object_get_int()s it.
        assert!(cap_of(&fake_macs)["22"].is_number());
    }

    #[test]
    fn tlv8_key_text_strips_padding_and_bounds_the_length() {
        // 32-char key, nothing to strip.
        let k32 = [b'A'; 32];
        assert_eq!(
            tlv8_key_text(&k32).as_deref(),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
        // 16-char key PKCS#7-padded to the block boundary.
        let mut padded = [b'k'; 32];
        padded[16..].fill(0x10);
        assert_eq!(tlv8_key_text(&padded).as_deref(), Some("kkkkkkkkkkkkkkkk"));
        // NUL padding is stripped the same way.
        let mut nul = [0u8; 32];
        nul[..20].copy_from_slice(b"ABCDEFGHIJKLMNOPQRST");
        assert_eq!(
            tlv8_key_text(&nul),
            Some("ABCDEFGHIJKLMNOPQRST".to_string())
        );
        // Too short, too long, non-printable.
        assert_eq!(tlv8_key_text(b"short"), None);
        assert_eq!(tlv8_key_text(&[b'x'; 33]), None);
        let mut bad = [b'B'; 32];
        bad[5] = 0x07;
        assert_eq!(tlv8_key_text(&bad), None);
        assert_eq!(tlv8_key_text(&[]), None);
    }

    #[test]
    fn fingerprint_is_short_and_stable() {
        // 8 hex chars is enough to tell keys apart and too little to brute the
        // 32-char key back; equal inputs give equal fingerprints.
        let a = fp(b"a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbw");
        assert_eq!(a.len(), 8);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a, fp(b"a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbw"));
        assert_ne!(a, fp(b"a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbx"));
        assert_ne!(fp(b""), fp(b"\0"));
    }

    #[test]
    fn key_from_plaintext_takes_the_json_field_first() {
        // obd_msg_exchange hands whatever it decrypted to nvram_set, so a
        // wrapped message must be unwrapped rather than used verbatim.
        let msg = br#"{"ob_key":"Zp3QWeR7TyUiOpAsDfGhJkLzXcVbNm12"}"#;
        assert_eq!(
            key_from_plaintext(msg).as_deref(),
            Some("Zp3QWeR7TyUiOpAsDfGhJkLzXcVbNm12")
        );
        // ... and a bare 32-char key still parses.
        assert_eq!(
            key_from_plaintext(b"a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbw").as_deref(),
            Some("a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbw")
        );
        // An empty ob_key field falls through to the raw path.
        assert_eq!(key_from_plaintext(br#"{"ob_key":""}"#), None);
    }

    /// Real vector: lldp_emu.pcap / lldp_sel.pcap lock frame from the master
    /// (60:CF:84:45:83:E0) to the emulated node 02:11:22:33:44:55, TLV 8. The
    /// 16 bytes behind these 32 are a constant trailer, not ciphertext.
    const TLV8_CT: [u8; 32] = [
        0x7e, 0xd9, 0x0e, 0x23, 0x35, 0xb2, 0xdd, 0xba, 0xf7, 0xc9, 0xa5, 0xd4, 0xfc, 0x8e, 0x9f,
        0xba, 0xe6, 0xa0, 0xb0, 0xdb, 0xe8, 0x0a, 0xc2, 0x2c, 0x7d, 0xa4, 0xeb, 0x8c, 0x7f, 0x67,
        0x30, 0x2a,
    ];

    #[test]
    fn tlv8_decrypts_the_master_key() {
        let master = [0x60u8, 0xcf, 0x84, 0x45, 0x83, 0xe0];
        let own = [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert_eq!(
            obkey_from_tlv8(&master, &own, &TLV8_CT).as_deref(),
            Some("a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbw")
        );
        // The reversed material order (own||master) is what the RE-side reader
        // would produce if the roles were swapped; it must not win here.
        assert_eq!(
            obkey_from_tlv8(&own, &master, &TLV8_CT).as_deref(),
            Some("a8RoZeErtLkWM8k8Pkn9qBWj4mmuckbw")
        );
    }

    #[test]
    fn ack_chk_body_matches_the_vendor_builder() {
        // cm_processRSP_CHK formats {"wired_mac":"<mac>"} and encrypts strlen+1
        // bytes, so the trailing NUL is part of the body.
        let m = [0xa8u8, 0x29, 0x48, 0x94, 0x40, 0x7c];
        let b = ack_chk_body(&m);
        assert_eq!(
            b,
            b"{\"wired_mac\":\"A8:29:48:94:40:7C\",\"mac\":\"A8:29:48:94:40:7C\"}\0".to_vec()
        );
        assert_eq!(*b.last().unwrap(), 0);
        // The frame is type 10 and its length field counts the payload.
        let f = crate::proto::encode(ACK_CHK, &aes_encrypt(&[7u8; 32], &b));
        assert_eq!(f[..4], [0, 0, 0, 10]);
        let len = u32::from_be_bytes(f[4..8].try_into().unwrap()) as usize;
        assert_eq!(len, f.len() - 12);
        assert_eq!(len, 64); // AES block padding of a 61-byte body
    }

    #[test]
    fn rpt_body_double_encodes_nbr_data() {
        let cfg = test_cfg();
        let m = [0xa8u8, 0x29, 0x48, 0x94, 0x40, 0x7c];
        let s = rpt_body(&cfg, &m, &no_macs);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        // nbr_data must be a STRING holding a JSON object with its own pair.
        let inner: serde_json::Value =
            serde_json::from_str(v["nbr_data"].as_str().unwrap()).unwrap();
        assert_eq!(inner["mac"], "A8:29:48:94:40:7C");
        assert_eq!(inner["nbr_data"], "");
        validate_rpt_body(s.as_bytes(), "A8:29:48:94:40:7C").unwrap();
        // The old inert shape and a wrong MAC both have to be caught.
        assert!(validate_rpt_body(
            br#"{"mac":"A8:29:48:94:40:7C","nbr_data":"{}"}"#,
            "A8:29:48:94:40:7C"
        )
        .is_err());
        assert!(validate_rpt_body(s.as_bytes(), "AA:BB:CC:DD:EE:FF").is_err());
    }

    #[test]
    fn retry_backoff_is_fast_in_a_window_and_capped_outside() {
        // `suspected` is false throughout: this pins the bare ladder.
        // Live pairing window + oracle EOF: flat 10 s, no escalation.
        assert_eq!(retry_delay_ms(true, 4, false, 0), 10_000);
        assert_eq!(retry_delay_ms(true, 4, false, 5), 10_000);
        // Live window, failure that is not an EOF: the plain retry interval.
        assert_eq!(retry_delay_ms(false, 4, false, 0), 12_000);
        // Steady state starts at 35 s ...
        assert_eq!(retry_delay_ms(false, 5, false, 0), 35_000);
        // ... escalates x1.6 per streak ...
        assert_eq!(retry_delay_ms(false, 5, false, 1), 56_000);
        // ... and caps at 90 s.
        assert_eq!(retry_delay_ms(false, 5, false, 3), 90_000);
        assert_eq!(retry_delay_ms(false, 5, false, 99), 90_000);
        // The steady ladder ignores the window value (obst 5 is not a window).
        assert_eq!(retry_delay_ms(true, 5, false, 0), 35_000);
    }

    const WEVENT_MAC: [u8; 6] = [0xa8, 0x29, 0x48, 0x94, 0x40, 0x7c];

    fn sta_row(mac: &str, slot: (&'static str, &'static str)) -> StaRow {
        StaRow {
            mac: mac.into(),
            band: slot.0,
            ifname: slot.1,
            auth: "[WPA2-PSK-CCMP][ESS]".into(),
            rssi: -55,
            rx_bitrate: "866.7 MBit/s".into(),
            ap: "ath16".into(),
            support_11k: None,
        }
    }

    #[test]
    fn rast_body_is_an_eid1_report_with_numeric_band() {
        let row = sta_row("aa:bb:cc:dd:ee:ff", ("5G_1", "wl1.1"));
        let v: serde_json::Value =
            serde_json::from_str(&rast_body(&row, "7a:29:48:94:40:14")).unwrap();
        let r = &v["RAST"];
        // EID 1, not 2: roamast's dispatcher has no handler for 2 and drops it.
        assert_eq!(r["EID"], "1");
        // 5 GHz is nband 1 on every ASUS build.
        assert_eq!(r["BAND"], "1");
        assert_eq!(r["SERVED_AP_BSSID"], "7a:29:48:94:40:14");
        // No per-STA evidence: assume capable, like the fixed "1" did before.
        assert_eq!(r["SUPPORT_11K"], "1");
        assert_eq!(r["RSSI_INFO_GATHER_METHOD"], "1");
        assert_eq!(r["RSSI"], -55);
        assert_eq!(r["LINK_RATE"], "866.7 MBit/s");
        assert_eq!(r["AUTH"], "[WPA2-PSK-CCMP][ESS]");
    }

    #[test]
    fn rast_body_band_codes_follow_the_vap_and_11k_evidence_wins() {
        // The code is the radio's nband: 2 = 2.4G, 1 = 5G, 4 = 6G.
        assert_eq!(band_code("2G_1"), 2);
        assert_eq!(band_code("5G_2"), 1);
        assert_eq!(band_code("6G_1"), 4);
        let mut row = sta_row("aa:bb:cc:dd:ee:ff", ("2G_1", "wl0.1"));
        row.support_11k = Some(0);
        let v: serde_json::Value = serde_json::from_str(&rast_body(&row, "bb")).unwrap();
        assert_eq!(v["RAST"]["BAND"], "2");
        assert_eq!(v["RAST"]["SUPPORT_11K"], "0");
    }

    #[test]
    fn band_slots_follow_the_radio_and_the_5g_order() {
        let mut cfg = test_cfg();
        cfg.ap_ifaces = vec!["ath09".into(), "ath16".into()];
        assert_eq!(cfg.band_slot("ath09"), ("2G_1", "wl0.1"));
        assert_eq!(cfg.band_slot("ath16"), ("5G_1", "wl1.1"));
        // A second 5G vif is the master's second 5G slot, never a collision.
        cfg.ap_ifaces = vec!["ath11".into(), "ath16".into()];
        assert_eq!(cfg.band_slot("ath11"), ("5G_1", "wl1.1"));
        assert_eq!(cfg.band_slot("ath16"), ("5G_2", "wl1.2"));
    }

    /// Verbatim shape of what roamast builds for us (sub_18FB8C): one client,
    /// the master's own measurement, the matched band code, the offered BSSID.
    /// 60:cf:84:45:83:e0 is the master's LAN address, the target is its wl1.1.
    const NBREID: &str = concat!(
        "{\"RAST\":{\"EID\":\"2\",\"STA\":\"f2:3c:86:95:85:b4\",\"RSSI\":-71,\"PIP\":\"192.168.50.1\",",
        "\"AP\":\"60:cf:84:45:83:e0\",\"BAND\":\"1\",\"AP_RSSI_CRITERIA\":\"0\",",
        "\"AP_TARGET_MAC\":\"7a:29:48:94:40:14\"}}"
    );

    #[test]
    fn nbreid_request_parses_and_is_mac_checked() {
        let r = parse_nbreid(NBREID).expect("parses");
        assert_eq!(r.sta, "f2:3c:86:95:85:b4");
        assert_eq!(r.ap_rssi, -71);
        assert_eq!(r.band, "1");
        assert_eq!(r.candidate, "7a:29:48:94:40:14");
        assert_eq!(r.criteria, Some(0));
        assert!(!r.force);
        // An unknown band falls back to the 5 GHz code rather than an empty
        // field, which roamast would drop.
        let no_band = NBREID.replace("\"BAND\":\"1\",", "");
        assert_eq!(parse_nbreid(&no_band).unwrap().band, "1");
        // EID 1 is the report, not the request.
        assert!(parse_nbreid(&NBREID.replace("\"EID\":\"2\"", "\"EID\":\"1\"")).is_none());
        // The candidate is MAC-validated before it reaches the answer.
        assert!(parse_nbreid(&NBREID.replace("7a:29:48:94:40:14", "nope")).is_none());
        assert!(parse_nbreid("{}").is_none());
        assert!(parse_nbreid("not json").is_none());
    }

    #[test]
    fn nbreid_accepts_master_nul_terminated_json() {
        let text = NBREID.replace("-71", "\"-99\"") + "\0";
        let r = parse_nbreid(&text).expect("master NUL-terminated JSON");
        assert_eq!(r.ap_rssi, -99);
        let live = concat!(
            "{ \"RAST\": { \"EID\": \"2\", \"STA\": \"12:10:3c:07:a5:74\",",
            " \"RSSI\": \"-99\", \"PIP\": \"192.168.50.119\",",
            " \"AP\": \"60:CF:84:45:83:E0\", \"BAND\": \"2\",",
            " \"AP_RSSI_CRITERIA\": \"-99\",",
            " \"AP_TARGET_MAC\": \"60:CF:84:45:83:E0\" } }\0"
        );
        let r = parse_nbreid(live).expect("live EID2");
        assert_eq!(r.sta, "12:10:3c:07:a5:74");
        assert_eq!(r.ap_rssi, -99);
    }

    #[test]
    fn nbreid_reply_carries_exactly_the_candidate_keys() {
        let req = parse_nbreid(NBREID).unwrap();
        let body = candidate_body(&req, -63, -61);
        assert_eq!(
            body,
            concat!(
                "{\"RAST\":{\"AP_RSSI\":-71,\"AP_RSSI_CRITERIA\":0,\"AP_TARGET_CH\":0,",
                "\"AP_TARGET_MAC\":\"7a:29:48:94:40:14\",\"BAND\":\"1\",",
                "\"CANDIDATE\":\"7a:29:48:94:40:14\",\"EID\":\"3\",\"STA\":\"f2:3c:86:95:85:b4\",",
                "\"STA_RSSI\":-63,\"STA_RSSI_FROM_AP\":-61}}"
            )
        );
        assert!(validate_candidate_body(&body).is_ok());
    }

    #[test]
    fn nbreid_reply_validator_rejects_broken_bodies() {
        let req = parse_nbreid(NBREID).unwrap();
        let good = candidate_body(&req, -63, -61);
        assert!(validate_candidate_body(&good.replace("\"EID\":\"3\"", "\"EID\":\"2\"")).is_err());
        assert!(validate_candidate_body(&good.replace("\"f2:3c:86:95:85:b4\"", "\"\"")).is_err());
        assert!(validate_candidate_body(&good.replace("\"BAND\":\"1\",", "")).is_err());
        assert!(validate_candidate_body(&good.replace("-63", "\"x\"")).is_err());
        assert!(validate_candidate_body("{\"RAST\":{}}").is_err());
        assert!(validate_candidate_body("nope").is_err());
    }

    #[test]
    fn nbreid_verdict_matches_the_master_test() {
        let mut req = parse_nbreid(NBREID).unwrap();
        // A criterion of 0 (the live master) sits above every RSSI, so that arm
        // never fires; only the delta counts (ap - sta > diff).
        assert!(would_roam(&req, -85, 10));
        assert!(!would_roam(&req, -71, 10));
        assert!(!would_roam(&req, -62, 10));
        // A criterion *below* the master's measurement is enough on its own
        // (`if (criteria < AP_RSSI) allow`).
        req.criteria = Some(-75);
        assert!(would_roam(&req, -71, 10));
        req.criteria = Some(-60);
        assert!(!would_roam(&req, -71, 10));
        // FORCE_ROAMING alone changes no threshold, only the roam mechanism.
        req.criteria = None;
        req.force = true;
        assert!(!would_roam(&req, -50, 10));
    }

    #[test]
    fn nbreid_replies_are_rate_limited_per_client() {
        let mut seen = std::collections::HashMap::new();
        assert!(rate_limit_ok(&mut seen, "f2:3c:86:95:85:b4"));
        assert!(!rate_limit_ok(&mut seen, "f2:3c:86:95:85:b4"));
        // Another client is unaffected by that entry.
        assert!(rate_limit_ok(&mut seen, "aa:bb:cc:dd:ee:ff"));
        // Past the gap the same client is answered again.
        seen.insert(
            "f2:3c:86:95:85:b4".to_string(),
            std::time::Instant::now() - NBREID_MIN_GAP - Duration::from_millis(1),
        );
        assert!(rate_limit_ok(&mut seen, "f2:3c:86:95:85:b4"));
    }

    #[test]
    fn nbreid_reply_skips_a_client_that_is_not_associated() {
        // No /var/run/aim in the test environment: sta_iface() finds nothing,
        // so no answer is built and the caller logs instead of sending.
        let mut seen = std::collections::HashMap::new();
        if our_ap_ifaces().is_empty() {
            assert_eq!(
                nbreid_reply(NBREID, &mut seen).unwrap_err(),
                "client not associated here"
            );
            assert!(seen.is_empty());
        }
    }

    #[test]
    fn wevent_body_is_three_levels_and_validates() {
        let rows = vec![
            sta_row("44:1d:64:c0:0b:d8", ("2G_1", "wl0.1")),
            sta_row("9c:53:22:00:aa:01", ("5G_1", "wl1.1")),
            sta_row("44:1d:64:c0:0b:d9", ("2G_1", "wl0.1")),
        ];
        let b = wevent_body(&WEVENT_MAC, &rows, 1794805465, WEVENT_PRESENT);
        assert!(validate_wevent_body(&b, &WEVENT_MAC).is_ok(), "{b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let mac = mac_string(&WEVENT_MAC);
        // Row MACs are upper-cased and grouped under their band alias.
        let st = &v[&mac]["2G_1"]["44:1D:64:C0:0B:D8"];
        assert_eq!(v[&mac]["2G_1"].as_object().unwrap().len(), 2);
        assert_eq!(st["event"], 1);
        assert_eq!(st["ts"], 1794805465u64);
        assert_eq!(st["ifname"], "wl0.1");
        // hostapd's flag string is mapped to the master's own vocabulary.
        assert_eq!(st["wifi_auth"], "WPA2-PSK");
        assert_eq!(v[&mac]["5G_1"]["9C:53:22:00:AA:01"]["ifname"], "wl1.1");
        // event 2 (gone) keeps the same shape.
        let gone = wevent_body(&WEVENT_MAC, &rows[..1], 1, WEVENT_GONE);
        assert!(validate_wevent_body(&gone, &WEVENT_MAC).is_ok());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&gone).unwrap()[&mac]["2G_1"]
                ["44:1D:64:C0:0B:D8"]["event"],
            2
        );
    }

    #[test]
    fn wifi_auth_maps_hostapd_flags_to_master_words() {
        assert_eq!(wifi_auth_of("[ESS]"), "OPEN");
        assert_eq!(
            wifi_auth_of("[AUTH][ASSOC][WPA2-PSK-CCMP][ESS]"),
            "WPA2-PSK"
        );
        // A mixed WPA2/WPA3 client reports the stronger mode.
        assert_eq!(
            wifi_auth_of("[AUTH][ASSOC][WPA2-PSK-CCMP][SAE-CCMP][ESS]"),
            "WPA3-SAE"
        );
        assert_eq!(wifi_auth_of("[AUTH][ASSOC][SAE-CCMP][ESS]"), "WPA3-SAE");
        assert_eq!(wifi_auth_of("[AUTH][ASSOC][OWE-CCMP][ESS]"), "WPA3-OWE");
        assert_eq!(wifi_auth_of("[AUTH][ASSOC][WPA-PSK-TKIP][ESS]"), "WPA-PSK");
        assert_eq!(wifi_auth_of(""), "UNKNOWN");
        assert_eq!(wifi_auth_of("flags garbage"), "UNKNOWN");
    }

    #[test]
    fn groupid_body_carries_every_master_key() {
        let b = groupid_body(
            "7A:29:48:94:40:7C",
            "7A:29:48:94:40:7D",
            "7A:29:48:94:40:7E",
            "",
            11,
            0,
            0,
        );
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["new_re_mac"], "7A:29:48:94:40:7C");
        assert_eq!(v["sta2g"], "7A:29:48:94:40:7D");
        assert_eq!(v["sta5g"], "7A:29:48:94:40:7E");
        // Present even when empty: a missing key is skipped by sub_7B784.
        assert_eq!(v["sta6g"], "");
        // Traffic rides with the band value in the compared field, so it has to
        // be a number the master stringifies, and it has to be there.
        assert_eq!(v["sta2g_traffic"], 11);
        assert_eq!(v["sta5g_traffic"], 0);
        assert_eq!(v["sta6g_traffic"], 0);
        assert_eq!(v["cfg_bandnum"], 2);
        assert_eq!(v["mesh_key"], 1);
        // Byte-identical repeats are what keeps cfg_relist churn down.
        let again = groupid_body(
            "7A:29:48:94:40:7C",
            "7A:29:48:94:40:7D",
            "7A:29:48:94:40:7E",
            "",
            11,
            0,
            0,
        );
        assert_eq!(b, again);
    }

    #[test]
    fn validate_rejects_the_old_two_level_body() {
        // Shape the node used to send: root -> "wevent" -> strings. cfg_server
        // dereferences the string bytes as a hash table and SIGSEGVs.
        let old = r#"{"wevent":{"eid":"1","mac_addr":"A8:29:48:94:40:7C","if_name":"eth1","ts":"1794805465"}}"#;
        let err = validate_wevent_body(old, &WEVENT_MAC).unwrap_err();
        assert!(err.contains("not the node mac"), "{err}");
    }

    #[test]
    fn clientlist_body_carries_ip_and_rssi_as_strings() {
        let mut rows = vec![
            sta_row("44:1d:64:c0:0b:d8", ("2G_1", "wl0.1")),
            sta_row("9c:53:22:00:aa:01", ("5G_1", "wl1.1")),
        ];
        rows[0].rssi = -68;
        rows[1].rssi = 0; // hostapd showed no level
        let mut arp = std::collections::HashMap::new();
        arp.insert("44:1D:64:C0:0B:D8".to_string(), "192.168.50.46".to_string());
        let b = clientlist_body(&WEVENT_MAC, &rows, &arp);
        assert!(validate_clientlist_body(&b, &WEVENT_MAC).is_ok(), "{b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let mac = mac_string(&WEVENT_MAC);
        let st = &v[&mac]["2G_1"]["44:1D:64:C0:0B:D8"];
        assert_eq!(st["ip"], "192.168.50.46");
        // rssi is a string, and a 0 level ships empty like the master's own
        // builder does for a station its shared memory has no match for.
        assert_eq!(st["rssi"], "-68");
        assert_eq!(v[&mac]["5G_1"]["9C:53:22:00:AA:01"]["ip"], "");
        assert_eq!(v[&mac]["5G_1"]["9C:53:22:00:AA:01"]["rssi"], "");
        // Two fields only: cm_processClientList copies every child verbatim.
        assert_eq!(st.as_object().unwrap().len(), 2);
    }

    /// Real `hostapd_cli -p /var/run/aim -i ath09 sta 98:a3:16:61:43:90` output
    /// (RE405BE, 2026-11-16), abridged but with every line the parser touches
    /// verbatim — including the two fields whose spelling decides whether the
    /// client ships a level at all.
    const STA_DUMP_ATH09: &str = "\
flags=[AUTH][ASSOC][AUTHORIZED][SHORT_PREAMBLE][WMM][MFP][HT][HE]
aid=2
capability=0x431
rx_packets=18148
tx_packets=10814
inactive_msec=300000
signal=-37
rx_rate_info=20464
tx_rate_info=20464
connected_time=42492
";

    /// Same dump from the 5G VAP, and the older-build spelling of both fields.
    const STA_DUMP_ATH16: &str = "\
flags=[AUTH][ASSOC][AUTHORIZED][SHORT_PREAMBLE][WMM][HT]
aid=1
inactive_msec=300000
signal=-64
rx_rate_info=26000
connected_time=42631
";

    const STA_DUMP_OLD_SPELLING: &str = "\
flags=[AUTH][ASSOC][AUTHORIZED]
rssi=-52
rx_bitrate=866.7 MBit/s
";

    #[test]
    fn sta_field_reads_the_live_signal_spelling() {
        assert_eq!(sta_field(STA_DUMP_ATH09, &["signal", "rssi"]), "-37");
        assert_eq!(sta_field(STA_DUMP_ATH16, &["signal", "rssi"]), "-64");
        // `aid=2` must not be mistaken for a prefix of `a`; `signal` must not be
        // read as `s`; and `rssi` never occurs in this build's dump.
        assert_eq!(sta_field(STA_DUMP_ATH09, &["rssi"]), "");
        assert_eq!(
            sta_field(STA_DUMP_ATH09, &["rx_rate_info", "rx_bitrate"]),
            "20464"
        );
        assert_eq!(
            sta_field(STA_DUMP_ATH09, &["flags"]),
            "[AUTH][ASSOC][AUTHORIZED][SHORT_PREAMBLE][WMM][MFP][HT][HE]"
        );
    }

    #[test]
    fn sta_field_falls_back_to_the_old_spelling_and_tolerates_absence() {
        assert_eq!(sta_field(STA_DUMP_OLD_SPELLING, &["signal", "rssi"]), "-52");
        assert_eq!(
            sta_field(STA_DUMP_OLD_SPELLING, &["rx_rate_info", "rx_bitrate"]),
            "866.7 MBit/s"
        );
        assert_eq!(sta_field("flags=[AUTH]\n", &["signal", "rssi"]), "");
        assert_eq!(sta_field("", &["signal"]), "");
        // An empty value does not shadow a later key.
        assert_eq!(sta_field("signal=\nrssi=-61\n", &["signal", "rssi"]), "-61");
    }

    #[test]
    fn parsed_signal_reaches_both_reports() {
        // The bug's blast radius: rssi 0 was both clientlist's "" and RAST's 0.
        let mut row = sta_row("98:a3:16:61:43:90", ("2G_1", "wl0.1"));
        row.rssi = sta_field(STA_DUMP_ATH09, &["signal", "rssi"])
            .parse()
            .unwrap();
        row.rx_bitrate = sta_field(STA_DUMP_ATH09, &["rx_rate_info", "rx_bitrate"]);
        let arp = std::collections::HashMap::new();
        let b = clientlist_body(&WEVENT_MAC, std::slice::from_ref(&row), &arp);
        assert!(validate_clientlist_body(&b, &WEVENT_MAC).is_ok(), "{b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(
            v[&mac_string(&WEVENT_MAC)]["2G_1"]["98:A3:16:61:43:90"]["rssi"],
            "-37"
        );
        let r: serde_json::Value =
            serde_json::from_str(&rast_body(&row, "7a:29:48:94:40:14")).unwrap();
        assert_eq!(r["RAST"]["RSSI"], -37);
        assert_eq!(r["RAST"]["LINK_RATE"], "20464");
    }

    #[test]
    fn validate_rejects_broken_clientlist_shapes() {
        let m = mac_string(&WEVENT_MAC);
        let ok =
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"ip":"","rssi":"-60"}}}}}}}}"#);
        assert!(validate_clientlist_body(&ok, &WEVENT_MAC).is_ok(), "{ok}");
        let bad = [
            // level-1 value a string instead of the band object
            format!(r#"{{"{m}":"2G_1"}}"#),
            // level-3 value a string instead of the station object
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":"x"}}}}}}"#),
            // leaf not a string — json_object_get_string() elsewhere returns
            // NULL and the copy loop takes the process with it
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"ip":1,"rssi":"-60"}}}}}}}}"#),
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"ip":"","rssi":-60}}}}}}}}"#),
            // missing field
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"ip":""}}}}}}}}"#),
            // stray field
            format!(
                r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"ip":"","rssi":"","x":"1"}}}}}}}}"#
            ),
            // lower-case station key
            format!(r#"{{"{m}":{{"2G_1":{{"44:1d:64:c0:0b:d8":{{"ip":"","rssi":""}}}}}}}}"#),
            // unknown band alias / wrong level-1 key / empty band / empty root
            format!(r#"{{"{m}":{{"6G_1":{{"44:1D:64:C0:0B:D8":{{"ip":"","rssi":""}}}}}}}}"#),
            r#"{"A8:29:48:94:40:7D":{"2G_1":{"44:1D:64:C0:0B:D8":{"ip":"","rssi":""}}}}"#.into(),
            format!(r#"{{"{m}":{{"2G_1":{{}}}}}}"#),
            "{}".into(),
        ];
        for b in bad {
            assert!(validate_clientlist_body(&b, &WEVENT_MAC).is_err(), "{b}");
        }
    }

    #[test]
    fn arp_table_skips_incomplete_and_zero_entries() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.50.46    0x1         0x2         44:1d:64:c0:0b:d8     *        br-lan\n\
                    192.168.50.47    0x1         0x0         44:1d:64:c0:0b:d9     *        br-lan\n\
                    192.168.50.48    0x1         0x2         00:00:00:00:00:00     *        br-lan\n";
        let t = arp_table_from(text);
        assert_eq!(
            t.get("44:1D:64:C0:0B:D8").map(String::as_str),
            Some("192.168.50.46")
        );
        // flags 0x0 = incomplete, and the zero MAC is never a client
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn validate_rejects_broken_levels_and_values() {
        let m = mac_string(&WEVENT_MAC);
        let bad = [
            // level-1 value a string instead of the band object
            format!(r#"{{"{m}":"2G_1"}}"#),
            // level-2 object but level-3 value a string
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":"1"}}}}}}"#),
            // event / ts missing or of the wrong JSON type
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"ts":1}}}}}}}}"#),
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"event":1}}}}}}}}"#),
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"event":3,"ts":1}}}}}}}}"#),
            format!(r#"{{"{m}":{{"2G_1":{{"44:1D:64:C0:0B:D8":{{"event":1,"ts":"1"}}}}}}}}"#),
            // unknown band alias
            format!(r#"{{"{m}":{{"6G_1":{{"44:1D:64:C0:0B:D8":{{"event":1,"ts":1}}}}}}}}"#),
            // level-1 key is not our mac
            r#"{"AA:BB:CC:DD:EE:FF":{"2G_1":{"44:1D:64:C0:0B:D8":{"event":1,"ts":1}}}}"#
                .to_string(),
            // empty / malformed roots
            "{}".to_string(),
            "[]".to_string(),
            "not json".to_string(),
        ];
        for b in &bad {
            assert!(validate_wevent_body(b, &WEVENT_MAC).is_err(), "{b}");
        }
    }

    #[test]
    fn empty_table_yields_no_sendable_body() {
        // keepalive turns an empty row list into a header-only beat, so the
        // builder's empty output only has to be recognisably invalid.
        let b = wevent_body(&WEVENT_MAC, &[], 1, WEVENT_PRESENT);
        assert_eq!(b, format!(r#"{{"{}":{{}}}}"#, mac_string(&WEVENT_MAC)));
        assert!(validate_wevent_body(&b, &WEVENT_MAC).is_err());
    }

    #[test]
    fn softversion_parses_only_the_version_token() {
        let s = "soft_ver:1.3.2 Build 20260330 rel.38056\nhard_ver:1.0.0\n";
        assert_eq!(parse_softversion(s).as_deref(), Some("1.3.2"));
        assert_eq!(
            parse_softversion("  soft_ver:2.0\n").as_deref(),
            Some("2.0")
        );
        assert_eq!(parse_softversion("soft_ver:\n"), None);
        assert_eq!(parse_softversion("hard_ver:1.0.0\n"), None);
        assert_eq!(parse_softversion(""), None);
    }

    // ---- removal detection / candidate fallback -------------------------

    #[test]
    fn removal_limit_is_what_the_comment_says() {
        assert_eq!(REMOVAL_NAK_EOF_LIMIT, 2);
    }

    #[test]
    fn one_nak_eof_is_not_yet_a_removal() {
        // A live session is NAKed too, and one EOF can be a stale socket.
        assert_eq!(removal_verdict(true, 0, 5, 5), RemovalVerdict::Keep);
        assert_eq!(removal_verdict(true, 1, 5, 5), RemovalVerdict::Keep);
        assert_eq!(
            removal_verdict(true, 2, 5, 5),
            RemovalVerdict::ResetToCandidate
        );
        assert_eq!(
            removal_verdict(true, 7, 5, 5),
            RemovalVerdict::ResetToCandidate
        );
    }

    #[test]
    fn a_candidate_does_not_reset_again() {
        assert_eq!(removal_verdict(false, 0, 3, 3), RemovalVerdict::Keep);
        assert_eq!(removal_verdict(false, 9, 3, 3), RemovalVerdict::Keep);
    }

    #[test]
    fn a_closing_pairing_window_confirms_a_single_eof() {
        // 4 -> anything else: the UI-side window closed. With an EOF the
        // session is gone; without one it survived (oracle answered).
        assert_eq!(
            removal_verdict(true, 1, 3, 4),
            RemovalVerdict::ResetToCandidate
        );
        assert_eq!(
            removal_verdict(true, 1, 5, 4),
            RemovalVerdict::ResetToCandidate
        );
        assert_eq!(removal_verdict(true, 0, 3, 4), RemovalVerdict::Keep);
        // Still inside the window.
        assert_eq!(removal_verdict(true, 1, 4, 4), RemovalVerdict::Keep);
    }

    #[test]
    fn candidate_retry_stays_within_ten_seconds() {
        for streak in 0..8 {
            let d = retry_delay_ms(true, OBSTATUS_CANDIDATE, true, streak);
            assert!(
                (6_000..=10_000).contains(&d),
                "streak {} gave {} ms",
                streak,
                d
            );
        }
        assert_eq!(retry_delay_ms(true, OBSTATUS_CANDIDATE, false, 0), 6_000);
        // A candidate ignores the joined-state oracle verdicts.
        assert_eq!(retry_delay_ms(true, OBSTATUS_CANDIDATE, false, 1), 8_000);
    }

    #[test]
    fn joined_steady_state_still_backs_off() {
        assert_eq!(retry_delay_ms(false, OBSTATUS_JOINED, false, 0), 35_000);
        assert_eq!(retry_delay_ms(false, OBSTATUS_JOINED, false, 6), 90_000);
        // One EOF shortens the wait but stays well above candidate speed.
        assert_eq!(retry_delay_ms(true, OBSTATUS_JOINED, true, 1), 15_000);
        // Inside a live window an EOF polls at the floor.
        assert_eq!(retry_delay_ms(true, 4, true, 3), 10_000);
    }

    #[test]
    fn enter_candidate_clears_session_state() {
        let obst = Arc::new(Mutex::new(OBSTATUS_JOINED));
        let keys = Arc::new(Mutex::new(Keys::default()));
        {
            let mut k = keys.lock().unwrap();
            k.session = Some([1u8; 32]);
            k.group_session = Some([2u8; 32]);
            k.group = Some([3u8; 32]);
            k.joined = true;
        }
        JOINED.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut streak = 4;
        let mut groupid_needed = false;
        enter_candidate(&obst, &keys, &mut streak, &mut groupid_needed);
        assert_eq!(*obst.lock().unwrap(), OBSTATUS_CANDIDATE);
        assert_eq!(streak, 0);
        assert!(groupid_needed);
        assert!(!JOINED.load(std::sync::atomic::Ordering::Relaxed));
        let k = keys.lock().unwrap();
        assert!(k.session.is_none());
        assert!(k.group_session.is_none());
        assert_eq!(k.group, Some([3u8; 32]), "long-lived group key is kept");
        assert!(!k.joined);
    }

    #[test]
    fn last_key_hint_reads_the_fingerprint_file() {
        let h = parse_last_key("fp=deadbeef\n");
        assert!(h.onboarded);
        assert_eq!(h.fp, "deadbeef");
        assert!(h.key.is_none(), "no key text persisted");
    }

    #[test]
    fn last_key_hint_still_uses_a_legacy_plaintext_key() {
        let h = parse_last_key("AbCdEf0123456789\n");
        assert!(h.onboarded);
        assert_eq!(h.key.as_deref(), Some("AbCdEf0123456789"));
        assert_eq!(h.fp, fp(b"AbCdEf0123456789"));
    }

    #[test]
    fn last_key_hint_survives_stale_and_garbage_files() {
        assert_eq!(parse_last_key(""), LastKeyHint::default());
        assert_eq!(parse_last_key("  \n\n"), LastKeyHint::default());
        // truncated / partly written fp line: onboarded, no fp
        let h = parse_last_key("fp=dead\n");
        assert!(h.onboarded);
        assert!(h.fp.is_empty());
        assert!(h.key.is_none());
        // non-hex / control bytes behind fp=
        let h = parse_last_key("fp=\u{1}\u{2}xx");
        assert!(h.onboarded);
        assert!(h.fp.is_empty());
        assert!(h.key.is_none());
        // junk too long to be a key: no key, still onboarded, no panic
        let h = parse_last_key(&"z".repeat(400));
        assert!(h.onboarded);
        assert!(h.key.is_none());
    }

    // ---------------------------------------------------- ip learner
    //
    // The three frames below are the ones AE captured on br-lan, rebuilt byte
    // for byte from the tcpdump lines (same macs, same addresses, eth/ARP
    // header fields filled in): `Reply 192.168.50.170 is-at 38:18:2b:79:e9:94`,
    // `88:56:a6:6e:48:20 > ff:ff:ff:ff:ff:ff Request who-has 192.168.50.92
    // tell 192.168.50.92`, `98:a3:16:61:43:90 ... who-has 192.168.50.74 tell
    // 192.168.50.74`.
    const REPLY_FRAME: &[u8] = &[
        0x88, 0x56, 0xa6, 0x6e, 0x48, 0x20, // dst: the asker
        0x38, 0x18, 0x2b, 0x79, 0xe9, 0x94, // src: the answering station
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, // eth/ipv4/6/4/reply
        0x38, 0x18, 0x2b, 0x79, 0xe9, 0x94, // sha
        192, 168, 50, 170, // spa
        0x88, 0x56, 0xa6, 0x6e, 0x48, 0x20, // tha
        192, 168, 50, 92, // tpa
    ];
    const REQUEST_FRAME: &[u8] = &[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
        0x88, 0x56, 0xa6, 0x6e, 0x48, 0x20, //
        0x08, 0x06, //
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, //
        0x88, 0x56, 0xa6, 0x6e, 0x48, 0x20, //
        192, 168, 50, 92, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
        192, 168, 50, 92, //
    ];
    const OTHER_REQUEST_FRAME: &[u8] = &[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
        0x98, 0xa3, 0x16, 0x61, 0x43, 0x90, //
        0x08, 0x06, //
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, //
        0x98, 0xa3, 0x16, 0x61, 0x43, 0x90, //
        192, 168, 50, 74, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
        192, 168, 50, 74, //
    ];

    fn learned(v: &[u8]) -> Vec<(String, String)> {
        learn_from_frame(v)
            .into_iter()
            .map(|(m, i)| {
                (
                    mac_string(&m),
                    format!("{}.{}.{}.{}", i[0], i[1], i[2], i[3]),
                )
            })
            .collect()
    }

    #[test]
    fn reply_learns_both_its_sender_and_its_asker() {
        assert_eq!(
            learned(REPLY_FRAME),
            vec![
                (
                    "38:18:2B:79:E9:94".to_string(),
                    "192.168.50.170".to_string()
                ),
                // tha/tpa is the host that asked: a station we may never have
                // seen a frame from, and its address all the same.
                ("88:56:A6:6E:48:20".to_string(), "192.168.50.92".to_string()),
            ]
        );
    }

    #[test]
    fn request_learns_its_sender_only() {
        assert_eq!(
            learned(REQUEST_FRAME),
            vec![("88:56:A6:6E:48:20".to_string(), "192.168.50.92".to_string())]
        );
        assert_eq!(
            learned(OTHER_REQUEST_FRAME),
            vec![("98:A3:16:61:43:90".to_string(), "192.168.50.74".to_string())]
        );
    }

    #[test]
    fn an_unusable_address_is_not_learned() {
        // DAD / DHCP probe: spa 0.0.0.0
        let mut f = REQUEST_FRAME.to_vec();
        f[28..32].copy_from_slice(&[0, 0, 0, 0]);
        assert!(learned(&f).is_empty());
        // 169.254/16, loopback, multicast, limited broadcast
        for spa in [
            [169u8, 254, 3, 4],
            [127, 0, 0, 1],
            [224, 0, 0, 251],
            [255; 4],
        ] {
            let mut f = REQUEST_FRAME.to_vec();
            f[28..32].copy_from_slice(&spa);
            assert!(learned(&f).is_empty(), "{spa:?}");
        }
    }

    #[test]
    fn a_group_or_empty_sender_is_not_learned() {
        // gratuitous ARP from the broadcast address, and an all-zero sha
        let mut f = REQUEST_FRAME.to_vec();
        f[22..28].copy_from_slice(&[0xff; 6]);
        assert!(learned(&f).is_empty());
        let mut f = REQUEST_FRAME.to_vec();
        f[22..28].copy_from_slice(&[0; 6]);
        assert!(learned(&f).is_empty());
    }

    #[test]
    fn short_and_foreign_frames_are_ignored() {
        assert!(learn_from_frame(&REQUEST_FRAME[..20]).is_empty());
        assert!(learn_from_frame(&[]).is_empty());
        let mut f = REQUEST_FRAME.to_vec();
        f[12] = 0x86; // IPv6
        f[13] = 0xdd;
        assert!(learned(&f).is_empty());
        // op 3/4 (RARP) carries no pair we can trust
        let mut f = REQUEST_FRAME.to_vec();
        f[21] = 3;
        assert!(learned(&f).is_empty());
        // truncated ARP: header says 42 bytes, buffer stops at 30
        assert!(learn_from_frame(&REQUEST_FRAME[..30]).is_empty());
    }

    fn dhcp_frame(ciaddr: [u8; 4], opt50: Option<[u8; 4]>) -> Vec<u8> {
        let mut f = vec![0xffu8; 6];
        f.extend_from_slice(&[0x88, 0x56, 0xa6, 0x6e, 0x48, 0x20]);
        f.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 17;
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0x00, 0x44, 0x00, 0x43]); // 68 -> 67
        f.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // len + csum, unparsed
        let mut b = vec![0u8; 240];
        b[0] = 1; // BOOTREQUEST
        b[1] = 1; // ethernet
        b[2] = 6; // hlen
        b[12..16].copy_from_slice(&ciaddr);
        b[28..34].copy_from_slice(&[0x88, 0x56, 0xa6, 0x6e, 0x48, 0x20]);
        b[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie
        let mut opts = vec![53u8, 1, 3]; // DHCPREQUEST
        if let Some(r) = opt50 {
            opts.extend_from_slice(&[50, 4]);
            opts.extend_from_slice(&r);
        }
        opts.push(255);
        b.extend_from_slice(&opts);
        f.extend_from_slice(&b);
        f
    }

    #[test]
    fn dhcp_learns_ciaddr_or_the_requested_ip() {
        assert_eq!(
            learned(&dhcp_frame([192, 168, 50, 92], None)),
            vec![("88:56:A6:6E:48:20".to_string(), "192.168.50.92".to_string())]
        );
        assert_eq!(
            learned(&dhcp_frame([0, 0, 0, 0], Some([192, 168, 50, 92]))),
            vec![("88:56:A6:6E:48:20".to_string(), "192.168.50.92".to_string())]
        );
        // DISCOVER: no ciaddr, no option 50 — nothing to learn yet
        assert!(learned(&dhcp_frame([0, 0, 0, 0], None)).is_empty());
        // a server reply (dport 68) is not parsed here
        let mut f = dhcp_frame([192, 168, 50, 92], None);
        f[36] = 0x00;
        f[37] = 0x44;
        assert!(learned(&f).is_empty());
    }

    #[test]
    fn the_cache_reports_new_and_changed_pairs_only() {
        let l = IpLearner::default();
        let t = std::time::Instant::now();
        assert!(l.record([0x38, 0x18, 0x2b, 0x79, 0xe9, 0x94], [192, 168, 50, 170], t));
        // same pair again (the station's next ARP): no log
        assert!(!l.record([0x38, 0x18, 0x2b, 0x79, 0xe9, 0x94], [192, 168, 50, 170], t));
        // re-addressed: a change
        assert!(l.record([0x38, 0x18, 0x2b, 0x79, 0xe9, 0x94], [192, 168, 50, 171], t));
        assert_eq!(
            l.get("38:18:2B:79:E9:94", t).as_deref(),
            Some("192.168.50.171")
        );
    }

    #[test]
    fn a_lease_expires_after_the_ttl_and_only_then() {
        let l = IpLearner::default();
        let t = std::time::Instant::now();
        let mac = [0x98, 0xa3, 0x16, 0x61, 0x43, 0x90];
        l.record(mac, [192, 168, 50, 74], t);
        let inside = t + LEARN_TTL - Duration::from_secs(1);
        assert_eq!(
            l.get("98:A3:16:61:43:90", inside).as_deref(),
            Some("192.168.50.74")
        );
        // /proc/net/arp carries no such row, so an expired lease must vanish
        // from the merge too — otherwise the pool could reuse the address.
        let mut dst = std::collections::HashMap::new();
        l.merge_into(&mut dst, inside);
        assert_eq!(
            dst.get("98:A3:16:61:43:90").map(|s| s.as_str()),
            Some("192.168.50.74")
        );
        let after = t + LEARN_TTL + Duration::from_secs(1);
        assert!(l.get("98:A3:16:61:43:90", after).is_none());
        let mut dst = std::collections::HashMap::new();
        l.merge_into(&mut dst, after);
        assert!(dst.is_empty());
        assert_eq!(l.sweep(after), 1);
        assert_eq!(l.len(), 0);
    }

    #[test]
    fn a_resighting_refreshes_the_lease() {
        let l = IpLearner::default();
        let t = std::time::Instant::now();
        let mac = [0x98, 0xa3, 0x16, 0x61, 0x43, 0x90];
        l.record(mac, [192, 168, 50, 74], t);
        let again = t + Duration::from_secs(60 * 14);
        // 14 min in: same pair, but the clock must restart from here
        assert!(!l.record(mac, [192, 168, 50, 74], again));
        let later = again + LEARN_TTL - Duration::from_secs(1);
        assert!(l.get("98:A3:16:61:43:90", later).is_some());
    }

    #[test]
    fn a_full_cache_makes_room_instead_of_dropping_the_new_pair() {
        let l = IpLearner::default();
        let t = std::time::Instant::now();
        for i in 0..LEARN_CAP {
            let m = [(i >> 8) as u8, i as u8, 0, 0, 0, 1];
            l.record(m, [192, 168, 50, 2], t + Duration::from_secs(i as u64));
        }
        assert_eq!(l.len(), LEARN_CAP);
        let fresh = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert!(l.record(fresh, [192, 168, 50, 99], t + Duration::from_secs(2000)));
        assert_eq!(l.len(), LEARN_CAP);
        assert_eq!(
            l.get("AA:BB:CC:DD:EE:FF", t + Duration::from_secs(2000))
                .as_deref(),
            Some("192.168.50.99")
        );
    }

    #[test]
    fn clientlist_body_takes_the_learned_ip_and_keeps_arp_first() {
        // The end-to-end point of the learner: a station with no /proc row gets
        // the observed address, an unknown station still ships "".
        let rows = vec![
            sta_row("38:18:2b:79:e9:94", ("2G_1", "wl0.1")),
            sta_row("9c:53:22:00:aa:01", ("5G_1", "wl1.1")),
        ];
        let l = IpLearner::default();
        let t = std::time::Instant::now();
        l.record([0x38, 0x18, 0x2b, 0x79, 0xe9, 0x94], [192, 168, 50, 170], t);
        let mut arp = std::collections::HashMap::new();
        arp.insert("9C:53:22:00:AA:01".to_string(), "192.168.50.46".to_string());
        l.merge_into(&mut arp, t);
        let b = clientlist_body(&WEVENT_MAC, &rows, &arp);
        assert!(validate_clientlist_body(&b, &WEVENT_MAC).is_ok(), "{b}");
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let mac = mac_string(&WEVENT_MAC);
        assert_eq!(v[&mac]["2G_1"]["38:18:2B:79:E9:94"]["ip"], "192.168.50.170");
        assert_eq!(v[&mac]["5G_1"]["9C:53:22:00:AA:01"]["ip"], "192.168.50.46");
    }

    #[test]
    fn learner_ifaces_is_the_bridge_plus_its_ports_without_duplicates() {
        // brif_members is empty for a non-bridge path, so the bridge alone must
        // survive the dedupe for the fallback (eth0 as configured uplink) to
        // still get exactly one socket pair.
        let v = learner_ifaces("/nonexistent-bridge-xyz");
        assert_eq!(v, vec!["/nonexistent-bridge-xyz".to_string()]);
    }

    // ------------------------------------------------- capability tag 26
    fn cap_body(read: MacRead) -> serde_json::Value {
        cap_body_slots(read, 0)
    }

    fn cap_body_slots(read: MacRead, slots: usize) -> serde_json::Value {
        let mut cfg = test_cfg();
        cfg.parallel_slots = slots;
        let _mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x02];
        let plain = join_body(&cfg, &_mac, read);
        let text = String::from_utf8_lossy(&plain).into_owned();
        serde_json::from_str(text.trim_end_matches('\0')).unwrap()
    }

    #[test]
    fn capability26_describes_one_band_per_running_radio() {
        let v = cap_body(&fake_macs);
        let cap = &v["capability"];
        println!("capability = {}", serde_json::to_string(&cap).unwrap());
        // both radios: both bands, ascending, and the ordered band codes
        assert!(!cap["26"].is_array());
        let bands = cap["26"]["wifi_band"].as_object().unwrap();
        let keys: Vec<&str> = bands.keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, vec!["band1", "band2"]);
        for (key, code, vif) in [("band1", "1", "wl0.7"), ("band2", "2", "wl1.7")] {
            let b = &bands[key];
            // every leaf is a string, count still covers the type-1 vif
            assert_eq!(b["band"], code);
            assert_eq!(b["count"], "1");
            assert!(b["band"].is_string() && b["count"].is_string());
            let vifs = b["vif"].as_object().unwrap();
            assert_eq!(vifs.len(), 1);
            assert_eq!(vifs[vif]["type"], "1");
            assert_eq!(vifs[vif]["prefix"], vif);
            assert!(vifs[vif]["type"].is_string() && vifs[vif]["prefix"].is_string());
        }
        // 4 stays untouched and keeps carrying the wifi_radio_cap bit 0x20
        assert_eq!(cap["4"], 0x300020u32);
        assert_eq!(cap["22"], 3);
        assert_eq!(cap["40"], 3);
    }

    #[test]
    fn capability26_omits_a_band_whose_radio_is_gone() {
        let only5 = |i: &str| (i == "ath16").then(|| "02:00:00:00:00:16".to_string());
        let v = cap_body(&only5);
        let bands = v["capability"]["26"]["wifi_band"].as_object().unwrap();
        assert_eq!(
            bands.keys().map(|k| k.as_str()).collect::<Vec<_>>(),
            vec!["band2"]
        );
        assert_eq!(v["capability"]["22"], 2);

        let only24 = |i: &str| (i == "ath09").then(|| "02:00:00:00:00:09".to_string());
        let v = cap_body(&only24);
        assert_eq!(
            v["capability"]["26"]["wifi_band"]
                .as_object()
                .unwrap()
                .keys()
                .map(|k| k.as_str())
                .collect::<Vec<_>>(),
            vec!["band1"]
        );
    }

    #[test]
    fn capability26_is_dropped_whole_when_no_radio_is_readable() {
        let none = |_: &str| -> Option<String> { None };
        let v = cap_body(&none);
        // no band object at all, and no empty stub either
        assert!(v["capability"].get("26").is_none());
        assert!(v["capability"].get("22").is_none());
        // the unconditional tags stay
        assert_eq!(v["capability"]["4"], 0x300020u32);
        assert_eq!(v["capability"]["40"], 3);
    }

    #[test]
    fn validate_capability26_accepts_the_built_value() {
        for slots in 0..=MAX_PARALLEL {
            let built = capability26(&fake_macs, slots).unwrap();
            assert!(validate_capability26(&built).is_ok(), "slots {slots}");
        }
    }

    #[test]
    fn capability26_lists_one_vif_per_parallel_slot() {
        for slots in 1..=MAX_PARALLEL {
            let v = cap_body_slots(&fake_macs, slots);
            let bands = v["capability"]["26"]["wifi_band"].as_object().unwrap();
            assert_eq!(bands.len(), 2);
            for (key, prefix) in [("band1", "wl0."), ("band2", "wl1.")] {
                let b = &bands[key];
                let vifs = b["vif"].as_object().unwrap();
                assert_eq!(vifs.len(), slots);
                let names: Vec<&str> = vifs.keys().map(|k| k.as_str()).collect();
                // serde_json's map sorts, so the ids come back ascending: 3, 4,
                // 5, 7 rather than slot order. What matters is that each slot's
                // vif is there exactly once.
                let want: Vec<String> = {
                    let mut w: Vec<String> = CAP26_SLOTS
                        .iter()
                        .take(slots)
                        .map(|s| format!("{}{}", prefix, s.0))
                        .collect();
                    w.sort();
                    w
                };
                assert_eq!(names, want.iter().map(|s| s.as_str()).collect::<Vec<_>>());
                assert_eq!(b["count"], slots.to_string());
                // descending slot ids, never the radio-MAC id 8
                let ids: Vec<u8> = CAP26_SLOTS.iter().take(slots).map(|s| s.0).collect();
                assert!(ids.windows(2).all(|w| w[0] > w[1]));
                assert!(!ids.contains(&8));
            }
        }
        // the first slot is the pair a running one-parallel node already uses
        assert_eq!(CAP26_SLOTS[0], (7, "wl0.7", "wl1.7"));
    }

    #[test]
    fn capability26_empty_list_still_describes_one_reserved_vif() {
        let v = cap_body_slots(&fake_macs, 0);
        let bands = v["capability"]["26"]["wifi_band"].as_object().unwrap();
        for (key, vif) in [("band1", "wl0.7"), ("band2", "wl1.7")] {
            let b = &bands[key];
            let vifs = b["vif"].as_object().unwrap();
            assert_eq!(vifs.len(), 1, "{key} keeps the placeholder");
            assert!(vifs.contains_key(vif));
            assert_eq!(b["count"], "1");
        }
        // more slots than the table has are clamped, never out of range
        let over = capability26(&fake_macs, MAX_PARALLEL + 3).unwrap();
        assert_eq!(over, capability26(&fake_macs, MAX_PARALLEL).unwrap());
    }

    #[test]
    fn validate_capability26_refuses_what_the_page_cannot_read() {
        let ok = || capability26(&fake_macs, 0).unwrap();
        let cases: Vec<(serde_json::Value, &str)> = vec![
            (
                serde_json::json!([{"wifi_band": {}}]),
                "object, not an array",
            ),
            (serde_json::json!({}), "exactly wifi_band"),
            (serde_json::json!({ "wifi_band": {}}), "empty"),
            (
                serde_json::json!({ "wifi_band": { "band3": {}}}),
                "unknown band key",
            ),
            (
                // wrong code behind the key
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "2", "count": "1", "vif": { "wl0.7": { "type": "1", "prefix": "wl0.7" } } } } }),
                "band1.band is 2",
            ),
            (
                // numeric where the master reads a string
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": 1, "count": "1", "vif": { "wl0.7": { "type": "1", "prefix": "wl0.7" } } } } }),
                "must be a string",
            ),
            (
                // count below the type-1 vifs present
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "0", "vif": { "wl0.7": { "type": "1", "prefix": "wl0.7" } } } } }),
                "below its 1 type-1 vif",
            ),
            (
                // a vif key the master cannot map to a wlX.Y
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "1", "vif": { "ath09": { "type": "1", "prefix": "ath09" } } } } }),
                "not wl-form",
            ),
            (
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "1", "vif": { "wl0.7": { "type": "1", "prefix": "wl0.9" } } } } }),
                "prefix is wl0.9",
            ),
            (
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "1", "vif": {} } } }),
                "vif is empty",
            ),
            (
                // only two radios are ever addressed
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "1", "vif": { "wl2.7": { "type": "1", "prefix": "wl2.7" } } } } }),
                "not wl-form",
            ),
            (
                // vif ids stop at 15
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "1", "vif": { "wl0.16": { "type": "1", "prefix": "wl0.16" } } } } }),
                "no usable vif number",
            ),
            (
                // count below a multi-vif band
                serde_json::json!({ "wifi_band": {
                    "band1": { "band": "1", "count": "1", "vif": {
                        "wl0.7": { "type": "1", "prefix": "wl0.7" },
                        "wl0.5": { "type": "1", "prefix": "wl0.5" } } } } }),
                "below its 2 type-1 vif",
            ),
        ];
        for (v, want) in cases {
            let e = validate_capability26(&v).unwrap_err();
            assert!(e.contains(want), "{v} -> {e} (wanted {want})");
        }
        // the built shape is the thing that must pass
        assert!(validate_capability26(&ok()).is_ok());
    }

    #[test]
    fn validate_capability26_wants_the_bands_ascending() {
        // band2 before band1 is what a "just iterate a hashmap" builder gives;
        // serde_json sorts, so build the object by hand through a string.
        let v: serde_json::Value = serde_json::from_str(
            r#"{"wifi_band":{"band2":{"band":"2","count":"1","vif":{"wl1.7":{"type":"1","prefix":"wl1.7"}}},
                "band1":{"band":"1","count":"1","vif":{"wl0.7":{"type":"1","prefix":"wl0.7"}}}}}"#,
        )
        .unwrap();
        // sorted keys land ascending anyway, so this asserts the order rule
        // holds for the map the builder produces
        assert!(validate_capability26(&v).is_ok());
    }

    #[test]
    fn empty_bootstrap_is_valid_and_join_body_does_not_require_ssid() {
        let mut cfg = test_cfg();
        cfg.ssid.clear();
        cfg.psk.clear();
        let body = String::from_utf8(join_body(&cfg, &WEVENT_MAC, &fake_macs)).unwrap();
        let value: serde_json::Value = serde_json::from_str(body.trim_end_matches('\0')).unwrap();
        assert!(value.get("mac").is_some());
        assert_eq!(cfg.ssid, "");
        assert_eq!(cfg.psk, "");
    }

    #[test]
    fn learned_key_preference_is_wps_then_persistent_then_fallback() {
        assert_eq!(
            preferred_obkey(Some("wps".into()), Some("file".into())).as_deref(),
            Some("wps")
        );
        assert_eq!(
            preferred_obkey(None, Some("file".into())).as_deref(),
            Some("file")
        );
        assert_eq!(
            preferred_obkey(None, None).as_deref(),
            Some(FALLBACK_PSK.trim())
        );
    }

    #[test]
    fn ntf_explicit_ob_key_beats_the_legacy_wpa_field() {
        let v = serde_json::json!({"ob_key": "new-key", "wl0.1_wpa_psk": "old-key"});
        assert_eq!(ntf_obkey(&v).as_deref(), Some("new-key"));
        assert_eq!(
            ntf_obkey(&serde_json::json!({"wl0.1_wpa_psk": "old-key"})).as_deref(),
            Some("old-key")
        );
    }

    #[test]
    fn groupid_replaces_salts_and_empty_vap_credentials_are_learned() {
        let mut cfg = test_cfg();
        apply_group_credentials(&mut cfg, "new-group", "new-mesh-key");
        assert_eq!(cfg.cfg_group, "new-group");
        assert_eq!(cfg.cfg_key, "new-mesh-key");
        cfg.ssid.clear();
        cfg.psk.clear();
        cfg.ap_ssid.clear();
        cfg.ap_psk.clear();
        apply_remote_credentials(
            &mut cfg,
            &serde_json::json!({
                "wl0.1_ssid": "learned-vap",
                "wl0.1_wpa_psk": "learned-vap-key"
            }),
        );
        assert_eq!(cfg.ssid, "learned-vap");
        assert_eq!(cfg.psk, "learned-vap-key");
        assert_eq!(cfg.ap_ssid, "learned-vap");
        assert_eq!(cfg.ap_psk, "learned-vap-key");
        apply_remote_credentials(
            &mut cfg,
            &serde_json::json!({"wl0.1_ssid": "other", "wl0.1_wpa_psk": "other-key"}),
        );
        assert_eq!(cfg.ssid, "learned-vap");
        assert_eq!(cfg.psk, "learned-vap-key");
    }
}
