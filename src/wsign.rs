//! wsign — mandatory Ed25519 work-signing.
//!
//! Standing order (2026-10-12, Zackary): EVERY work product produced by Muse
//! or any subagent gets signed. Signing is part of "done"; unsigned work is
//! unfinished work.
//!
//! Scheme (documented, minimal, auditable):
//! - Primitive: Ed25519 (ed25519-dalek). Private key = 32-byte seed, hex,
//!   mode 600 at `$WSIG_KEY` or `~/workspace/keys/WSIG_KEY`. Public key =
//!   32-byte verifying key, hex, published at
//!   `~/workspace/proof-ledger/WSIG_PUBKEY` so anyone (Zackary) can verify.
//! - Detached signature file `<artifact>.sig`, one line:
//!   `wsig1:<key_id>:<sig_hex>` where key_id = first 16 hex of
//!   SHA-256(public key bytes) and sig_hex = Ed25519 signature over the
//!   artifact's exact bytes.
//! - Manifest: `~/workspace/proof-ledger/signatures/manifest.jsonl`, one
//!   JSON object per line: {v, ts, key_id, artifact, sha256, sig, desc}.
//! - This is separate from the envelope authority key (PL_SIG_KEY, HS256);
//!   the secret freeze on that key is untouched.

use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const SIG_VERSION: &str = "wsig1";

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/home/hatch".to_string()))
}

/// Private key path. `$WSIG_KEY` overrides the default. Value never leaves
/// this machine in chat, logs, or git — only the path is documented.
pub fn key_path() -> PathBuf {
    std::env::var("WSIG_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join("workspace/keys/WSIG_KEY"))
}

/// Published verifying key (hex). Anyone may read this.
pub fn pubkey_path() -> PathBuf {
    home().join("workspace/proof-ledger/WSIG_PUBKEY")
}

pub fn manifest_path() -> PathBuf {
    home().join("workspace/proof-ledger/signatures/manifest.jsonl")
}

pub fn key_id(vk: &VerifyingKey) -> String {
    let h = Sha256::digest(vk.as_bytes());
    hex_encode(&h[..8])
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        anyhow::bail!("odd-length hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow::anyhow!(e)))
        .collect()
}

/// Generate a fresh Ed25519 keypair. Refuses to overwrite an existing key —
/// rotation is Zackary's explicit action (secret freeze), never automatic.
pub fn keygen() -> Result<String> {
    let kp = key_path();
    if kp.exists() {
        anyhow::bail!(
            "key already exists at {} — refusing to overwrite (rotation is Zackary's call)",
            kp.display()
        );
    }
    let seed = read_urandom32().context("reading /dev/urandom")?;
    if let Some(p) = kp.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(&kp, hex_encode(&seed))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o600))?;
    }
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    std::fs::write(pubkey_path(), hex_encode(vk.as_bytes()))?;
    Ok(key_id(&vk))
}

#[cfg(unix)]
fn read_urandom32() -> Result<[u8; 32]> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut b = [0u8; 32];
    f.read_exact(&mut b)?;
    Ok(b)
}

#[cfg(not(unix))]
fn read_urandom32() -> Result<[u8; 32]> {
    anyhow::bail!("/dev/urandom keygen is unix-only on this host")
}

fn load_signing_key() -> Result<SigningKey> {
    let kp = key_path();
    let raw = std::fs::read_to_string(&kp)
        .with_context(|| format!("reading key {}", kp.display()))?;
    let bytes = hex_decode(&raw)?;
    if bytes.len() != 32 {
        anyhow::bail!("key {} is {} bytes, want 32", kp.display(), bytes.len());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

fn load_verify_key(path: Option<&str>) -> Result<VerifyingKey> {
    let p = path
        .map(PathBuf::from)
        .unwrap_or_else(pubkey_path);
    let raw = std::fs::read_to_string(&p)
        .with_context(|| format!("reading pubkey {}", p.display()))?;
    let bytes = hex_decode(&raw)?;
    if bytes.len() != 32 {
        anyhow::bail!("pubkey {} is {} bytes, want 32", p.display(), bytes.len());
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&b).map_err(|e| anyhow::anyhow!("bad pubkey: {}", e))
}

pub struct SignRecord {
    pub key_id: String,
    pub sha256: String,
    pub sig_hex: String,
}

/// Sign a file's exact bytes. Writes `<file>.sig`, appends the manifest.
pub fn sign_file(path: &str, desc: &str) -> Result<SignRecord> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading artifact {}", path))?;
    let sk = load_signing_key()?;
    let vk = sk.verifying_key();
    let kid = key_id(&vk);
    let digest = hex_encode(&Sha256::digest(&bytes));
    let sig: Signature = sk.sign(&bytes);
    let sig_hex = hex_encode(&sig.to_bytes());

    let sig_line = format!("{}:{}:{}\n", SIG_VERSION, kid, sig_hex);
    std::fs::write(format!("{}.sig", path), &sig_line)?;

    let mp = manifest_path();
    if let Some(p) = mp.parent() {
        std::fs::create_dir_all(p)?;
    }
    let rec = serde_json::json!({
        "v": SIG_VERSION,
        "ts": crate::time::now_iso(),
        "key_id": kid,
        "artifact": path,
        "sha256": digest,
        "sig": sig_hex,
        "desc": desc,
    });
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&mp)?;
    writeln!(f, "{}", serde_json::to_string(&rec)?)?;

    Ok(SignRecord {
        key_id: kid,
        sha256: digest,
        sig_hex,
    })
}

/// Verify `<file>` against `<file>.sig` (or an explicit sig path).
pub fn verify_file(path: &str, sig_path: Option<&str>, pubkey: Option<&str>) -> Result<()> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading artifact {}", path))?;
    let sp = sig_path
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}.sig", path));
    let line = std::fs::read_to_string(&sp)
        .with_context(|| format!("reading sig {}", sp))?;
    let parts: Vec<&str> = line.trim().split(':').collect();
    if parts.len() != 3 || parts[0] != SIG_VERSION {
        anyhow::bail!("sig {}: bad format (want wsig1:<key_id>:<sig_hex>)", sp);
    }
    let sig_bytes = hex_decode(parts[2])?;
    if sig_bytes.len() != 64 {
        anyhow::bail!("sig {}: {} bytes, want 64", sp, sig_bytes.len());
    }
    let mut b = [0u8; 64];
    b.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&b);
    let vk = load_verify_key(pubkey)?;
    vk.verify(&bytes, &sig)
        .map_err(|e| anyhow::anyhow!("SIGNATURE INVALID for {}: {}", path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("wsign-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn roundtrip_sign_verify() {
        let d = tmpdir();
        let f = d.join("work.txt");
        std::fs::write(&f, b"agent work product").unwrap();
        // exercise crypto directly (no key files touched)
        let seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        let bytes = std::fs::read(&f).unwrap();
        let sig = sk.sign(&bytes);
        assert!(vk.verify(&bytes, &sig).is_ok());
        let mut tampered = bytes.clone();
        tampered[0] ^= 1;
        assert!(vk.verify(&tampered, &sig).is_err());
        let kid = key_id(&vk);
        assert_eq!(kid.len(), 16);
        assert!(kid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sig_line_format() {
        let line = format!("{}:{}:{}\n", SIG_VERSION, "abcdef0123456789", "00".repeat(64));
        let parts: Vec<&str> = line.trim().split(':').collect();
        assert_eq!(parts, vec!["wsig1", "abcdef0123456789", &"00".repeat(64)]);
    }
}
