//! AiMesh cfg wire format: 12-byte header + AES-256-ECB(PKCS#7) payload.
//! Wire types are the indices of the firmware name table + 1 (verified live).

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use rand::RngCore;
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

pub const REQ_KU: u8 = 1;
pub const RES_KU: u8 = 2;
pub const REQ_NC: u8 = 3;
pub const RES_NC: u8 = 4;
pub const REP_OK: u8 = 5;
pub const ACK_OK: u8 = 6;
pub const REQ_CHK: u8 = 8;
pub const RSP_CHK: u8 = 9;
pub const ACK_CHK: u8 = 10;
pub const REQ_NTF: u8 = 13;
pub const RSP_NTF: u8 = 14;
pub const RES_NAK: u8 = 7;
pub const REQ_RPT: u8 = 18;
pub const RSP_RPT: u8 = 19;
pub const REQ_JOIN: u8 = 15;
pub const RSP_JOIN: u8 = 16;
pub const ACK_JOIN: u8 = 17;
pub const REQ_ONBOARDING: u8 = 38;
pub const RSP_ONBOARDING: u8 = 39;
pub const REQ_GROUPID: u8 = 40;
pub const RSP_GROUPID: u8 = 41;
pub const ACK_GROUPID: u8 = 42;
pub const REQ_FWSTATUS: u8 = 34;
pub const REQ_GKEY: u8 = 20;
pub const RSP_GKEY: u8 = 21;
pub const ACK_GKEY: u8 = 22;
pub const REQ_GREKEY: u8 = 23;
pub const RSP_GREKEY: u8 = 24;
pub const REQ_WEVENT: u8 = 25;
pub const RSP_STEER: u8 = 29;
/// Client list upload. Not a WEVENT variant: cm_processREQ_CLIENTLIST
/// (sub_9FF88) is the only path that puts an RE's stations into
/// /tmp/clientlist.json, the file the web UI reads for per-band client rows.
pub const REQ_CLIENTLIST: u8 = 36;
pub const RSP_CLIENTLIST: u8 = 37;
/// Config-changed push. The docs table (§message table) lists 57 here while the
/// dispatcher table indexes 55 — the RE side treats both 19 (RSP_RPT, which
/// cm_notifyConfigChanged builds) and this value alike, so 55 stays.
pub const REQ_CHANGED_CONFIG: u8 = 55;
pub const RSP_CHANGED_CONFIG: u8 = 56;
pub const REQ_STAMON: u8 = 1; // UDP namespace
pub const RSP_STAMON: u8 = 2;
pub const REQ_ACL: u8 = 3;
pub const REQ_STAFILTER: u8 = 4;
pub const REQ_CHKSTA: u8 = 5;
pub const RSP_CHKSTA: u8 = 6;
pub const REQ_WEVENT_UDP: u8 = 7;

pub const MAX_PAYLOAD: usize = 32768;

#[derive(Debug)]
pub struct Frame {
    pub typ: u8,
    pub payload: Vec<u8>,
}

// Firmware CRC: reflected CRC-32 table, init 0, no final XOR (NOT zlib.crc32).
static CRC_TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();

fn crc_table() -> &'static [u32; 256] {
    CRC_TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    })
}

pub fn crc32(data: &[u8]) -> u32 {
    let t = crc_table();
    let mut c = 0u32;
    for &b in data {
        c = t[((b as u32 ^ c) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

pub fn encode(typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&(typ as u32).to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&crc32(payload).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Frame> {
    let mut h = [0u8; 12];
    r.read_exact(&mut h)?;
    let typ = u32::from_be_bytes(h[0..4].try_into().unwrap()) as u8;
    let len = u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payload too long",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Frame { typ, payload })
}

pub fn write_frame<W: Write>(w: &mut W, typ: u8, payload: &[u8]) -> io::Result<()> {
    w.write_all(&encode(typ, payload))
}

fn pkcs7(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    out
}

pub fn aes_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let c = Aes256::new_from_slice(&key[..32]).expect("aes key");
    let mut buf = pkcs7(data);
    for block in buf.chunks_mut(16) {
        c.encrypt_block(block.into());
    }
    buf
}

pub fn aes_decrypt(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let c = Aes256::new_from_slice(&key[..32]).ok()?;
    let mut buf = data.to_vec();
    for block in buf.chunks_mut(16) {
        c.decrypt_block(block.into());
    }
    let pad = *buf.last()? as usize;
    if pad == 0 || pad > 16 || pad > buf.len() {
        return None;
    }
    if buf[buf.len() - pad..].iter().any(|&b| b as usize != pad) {
        return None;
    }
    buf.truncate(buf.len() - pad);
    Some(buf)
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// VSIE id: SHA256(group[i] AND be32(counter)[i%4])[:16] + counter BE.
pub fn vsie(group: &[u8; 16], counter: u32) -> [u8; 20] {
    let cb = counter.to_be_bytes();
    let mut x = [0u8; 16];
    for i in 0..16 {
        x[i] = group[i] & cb[i % 4];
    }
    let h = sha256(&[&x]);
    let mut out = [0u8; 20];
    out[..16].copy_from_slice(&h[..16]);
    out[16..].copy_from_slice(&cb);
    out
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

pub fn parse_rsa_pubkey(pem: &[u8]) -> Option<RsaPublicKey> {
    let end = pem.iter().position(|&b| b == 0).unwrap_or(pem.len());
    let s = std::str::from_utf8(&pem[..end]).ok()?.trim();
    RsaPublicKey::from_public_key_pem(s)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(s))
        .ok()
}

pub fn rsa_encrypt(pubkey: &RsaPublicKey, data: &[u8]) -> Option<Vec<u8>> {
    let mut rng = rand::thread_rng();
    pubkey.encrypt(&mut rng, Pkcs1v15Encrypt, data).ok()
}

pub fn rsa_pub_pem(pubkey: &RsaPublicKey) -> Vec<u8> {
    pubkey
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("pem")
        .as_bytes()
        .to_vec()
}

pub fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

pub fn mac_string(b: &[u8]) -> String {
    b.iter()
        .take(6)
        .map(|x| format!("{:02X}", x))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// Decode a hex string (lower or upper case) into bytes; None on odd length
/// or a non-hex character.
pub fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16)?;
            let lo = (p[1] as char).to_digit(16)?;
            Some(((hi << 4) | lo) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vsie_matches_capture() {
        let g: [u8; 16] = hex::decode("F3A358C32DEFD786DB3E7388E5C16452")
            .unwrap()
            .try_into()
            .unwrap();
        let v = vsie(&g, 0x6af6_ee76);
        assert_eq!(hex_encode(&v), "cfbf2a69d49d328af863bd0e8aebf2e56af6ee76");
    }

    #[test]
    fn decrypts_captured_chksta() {
        let key = hex::decode("b6148114b94a0eed65c148bbc2299ec9e9d4560cf671fc3eb4e5095392f89e2e")
            .unwrap();
        let ct = hex::decode(concat!(
            "5f0018fb38390f82dae7938766b81381543b3bd2ea1e2f9fe719f1bb5b56427e2d2a1fea0dc1",
            "ee791839a2e7885ed7fbdd8cdf147532701b30386ccb4d786a03"
        ))
        .unwrap();
        let pt = aes_decrypt(&key, &ct).unwrap();
        let s = String::from_utf8_lossy(&pt);
        assert!(s.contains("\"EID\": \"1\""));
        assert!(s.contains("\"MODE\": \"2\""));
    }

    #[test]
    fn crc_matches_firmware_vector() {
        assert_eq!(crc32(&[b'A'; 256]), 0x4401_de4b);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn aes_roundtrip() {
        let k = rand_bytes(32);
        let ct = aes_encrypt(&k, b"hello aimesh");
        assert_eq!(aes_decrypt(&k, &ct).unwrap(), b"hello aimesh");
    }
}
