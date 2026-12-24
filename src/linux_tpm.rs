/// Linux TPM 2.0 backend for P-256/ES256 key operations
///
/// Talks to the TPM directly through the kernel resource manager (`/dev/tpmrm0`)
/// with hand-marshalled TPM 2.0 commands. tpm2-tss / libtss2 is NOT linked, so the
/// prebuilt `.node` loads on any glibc x64 system whether or not it has a TPM.
///
/// ## Key model
///
/// - A deterministic ECC P-256 storage key (SRK) is created under the Owner
///   hierarchy on demand and flushed after use. The same template always yields
///   the same key, so no persistent handle (NV slot) is consumed.
/// - Signing keys are children of the SRK (`TPM2_Create`). The TPM returns a
///   TPM2B_PUBLIC and a TPM2B_PRIVATE whose sensitive area is encrypted by the TPM;
///   both are stored in `<dir>/hwkey-<label>.tpm2` (JSON, mode 0600). The private
///   key never leaves the TPM in plaintext and the blob only loads on this TPM
///   (until the TPM is cleared).
///
/// Storage dir: `$HWKEY_TPM_DIR`, else `$XDG_DATA_HOME/hardware-keys/tpm`,
/// else `~/.local/share/hardware-keys/tpm`.
/// Device: `$HWKEY_TPM_DEVICE` (default `/dev/tpmrm0`), or a swtpm / mssim
/// simulator at `$HWKEY_TPM_SIMULATOR` (`host:port`) for testing.
///
/// Key naming convention: `hwkey-<label>`; backend identifier: `"linux-tpm"`.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use napi::bindgen_prelude::*;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{GeneratedKey, HardwareKeyInfo, SignatureResult};

const KEY_NAME_PREFIX: &str = "hwkey-";
const KEY_FILE_EXT: &str = "tpm2";
const DEFAULT_DEVICE: &str = "/dev/tpmrm0";
const KEY_FILE_VERSION: u64 = 1;

// ---------------------------------------------------------------------------
// TPM 2.0 constants (TCG TPM 2.0 Library Spec, Part 2)
// ---------------------------------------------------------------------------

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_ST_HASHCHECK: u16 = 0x8024;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_SIGN: u32 = 0x0000_015D;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;

const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RS_PW: u32 = 0x4000_0009;

const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;

// TPMA_OBJECT bits
const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const NO_DA: u32 = 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN_ENCRYPT: u32 = 1 << 18;

const SRK_ATTRS: u32 =
    FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | RESTRICTED | DECRYPT;
const SIGNING_KEY_ATTRS: u32 =
    FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | SIGN_ENCRYPT;

// Warning codes the caller should simply retry
const TPM_RC_YIELDED: u32 = 0x908;
const TPM_RC_TESTING: u32 = 0x90A;
const TPM_RC_RETRY: u32 = 0x922;

/// Internal error type: plain `String` so results can cross `spawn_blocking`.
type TpmResult<T> = std::result::Result<T, String>;

pub enum DuplicateLabelPolicy {
    Replace,
    Error,
}

// ---------------------------------------------------------------------------
// Public API (mirrors windows_tpm.rs)
// ---------------------------------------------------------------------------

/// Check that a TPM 2.0 is reachable and responding.
pub fn discover() -> Option<HardwareKeyInfo> {
    let mut tpm = Tpm::open().ok()?;
    tpm.get_random(8).ok()?;

    let description = match simulator_addr() {
        Some(addr) => format!("TPM 2.0 simulator ({})", addr),
        None => format!("Linux TPM 2.0 ({})", device_path()),
    };

    Some(HardwareKeyInfo {
        backend: "linux-tpm".to_string(),
        description,
        algorithms: vec!["ES256".to_string()],
        device_id: "local".to_string(),
    })
}

/// Generate a P-256 signing key under the SRK and persist its wrapped blobs.
///
/// - `label`             – Stored as `hwkey-<label>.tpm2`. A full `hwkey-…` id is also accepted.
/// - `require_biometric` – Not supported on Linux (no platform consent API); returns an error.
/// - `on_duplicate`      – `Error` = get-or-create, `Replace` = delete and re-create.
pub fn generate_key(
    label: &str,
    algorithm: &str,
    require_biometric: bool,
    on_duplicate: DuplicateLabelPolicy,
) -> Result<GeneratedKey> {
    generate_key_inner(label, algorithm, require_biometric, on_duplicate).map_err(Error::from_reason)
}

/// Sign a 32-byte SHA-256 digest. TPM I/O is blocking, so it runs on tokio's
/// blocking pool instead of stalling the async runtime.
pub async fn sign_hash(key_id: &str, hash: &[u8]) -> Result<SignatureResult> {
    let key_id = to_key_id(key_id).map_err(Error::from_reason)?;
    let hash = hash.to_vec();

    let signature = tokio::task::spawn_blocking(move || sign_hash_blocking(&key_id, &hash))
        .await
        .map_err(|e| Error::from_reason(format!("TPM sign task failed: {}", e)))?
        .map_err(Error::from_reason)?;

    Ok(SignatureResult {
        signature: signature.into(),
        algorithm: "ES256".to_string(),
    })
}

/// List all `hwkey-*` keys in the storage dir.
pub fn list_keys() -> Result<Vec<GeneratedKey>> {
    list_keys_inner().map_err(Error::from_reason)
}

/// Delete a key by label or full key_id. The TPM holds no copy of the key,
/// so removing the blob file makes it permanently unusable.
pub fn delete_key(label_or_id: &str) -> Result<()> {
    let key_id = to_key_id(label_or_id).map_err(Error::from_reason)?;
    delete_key_inner(&key_id).map_err(Error::from_reason)
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn generate_key_inner(
    label: &str,
    algorithm: &str,
    require_biometric: bool,
    on_duplicate: DuplicateLabelPolicy,
) -> TpmResult<GeneratedKey> {
    if algorithm != "ES256" {
        return Err("TPM Linux backend only supports ES256 (P-256)".into());
    }
    if require_biometric {
        return Err("requireBiometric is not supported on linux-tpm: \
                    Linux has no platform biometric consent API"
            .into());
    }

    let key_id = to_key_id(label)?;
    let path = key_path(&key_id)?;

    if path.exists() {
        match on_duplicate {
            DuplicateLabelPolicy::Replace => delete_key_inner(&key_id)?,
            // get-or-create: return existing key
            DuplicateLabelPolicy::Error => return load_and_export_key(&key_id),
        }
    }

    let mut tpm = Tpm::open()?;
    let srk = tpm.create_srk()?;
    let created = tpm.create_signing_key(srk);
    tpm.flush(srk);
    let (public, private) = created?;

    let public_jwk = public_to_jwk(&public)?;
    save_key_file(&path, &public, &private)?;

    Ok(GeneratedKey {
        backend: "linux-tpm".to_string(),
        key_id,
        algorithm: "ES256".to_string(),
        public_jwk,
    })
}

fn sign_hash_blocking(key_id: &str, hash: &[u8]) -> TpmResult<Vec<u8>> {
    if hash.len() != 32 {
        return Err(format!(
            "Expected a 32-byte SHA-256 digest, got {} bytes",
            hash.len()
        ));
    }

    let (public, private) = load_key_file(&key_path(key_id)?)?;

    let mut tpm = Tpm::open()?;
    let srk = tpm.create_srk()?;
    let loaded = tpm.load(srk, &private, &public);
    tpm.flush(srk);
    let key = loaded.map_err(|e| format!("{} (key '{}')", e, key_id))?;

    let signed = tpm.sign(key, hash);
    tpm.flush(key);
    let (r, s) = signed?;

    let mut out = vec![0u8; 64];
    left_pad_into(&r, &mut out[..32])?;
    left_pad_into(&s, &mut out[32..])?;
    Ok(out)
}

fn list_keys_inner() -> TpmResult<Vec<GeneratedKey>> {
    let dir = key_dir()?;
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot read key dir '{}': {}", dir.display(), e)),
    };

    let mut keys = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(KEY_FILE_EXT) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.starts_with(KEY_NAME_PREFIX) {
            if let Ok(k) = load_and_export_key(stem) {
                keys.push(k);
            }
        }
    }
    keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    Ok(keys)
}

fn delete_key_inner(key_id: &str) -> TpmResult<()> {
    let path = key_path(key_id)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("Key not found for key_id: '{}'", key_id))
        }
        Err(e) => Err(format!("Failed to delete key '{}': {}", key_id, e)),
    }
}

fn load_and_export_key(key_id: &str) -> TpmResult<GeneratedKey> {
    let (public, _) = load_key_file(&key_path(key_id)?)?;
    Ok(GeneratedKey {
        backend: "linux-tpm".to_string(),
        key_id: key_id.to_string(),
        algorithm: "ES256".to_string(),
        public_jwk: public_to_jwk(&public)?,
    })
}

// ---------------------------------------------------------------------------
// Transport: kernel device or swtpm/mssim TCP simulator
// ---------------------------------------------------------------------------

fn device_path() -> String {
    std::env::var("HWKEY_TPM_DEVICE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DEVICE.to_string())
}

fn simulator_addr() -> Option<String> {
    std::env::var("HWKEY_TPM_SIMULATOR").ok().filter(|s| !s.is_empty())
}

enum Transport {
    Device(File),
    Simulator(TcpStream),
}

impl Transport {
    fn open() -> TpmResult<Self> {
        if let Some(addr) = simulator_addr() {
            let s = TcpStream::connect(&addr)
                .map_err(|e| format!("Cannot connect to TPM simulator at {}: {}", addr, e))?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
            return Ok(Transport::Simulator(s));
        }

        let path = device_path();
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => format!(
                    "TPM device {} not found (no TPM 2.0, disabled in firmware, \
                     or the tpm_tis/tpm_crb driver is not loaded)",
                    path
                ),
                std::io::ErrorKind::PermissionDenied => format!(
                    "Permission denied on {}. Add the user to the 'tss' group \
                     (sudo usermod -aG tss $USER) and log in again",
                    path
                ),
                _ => format!("Cannot open {}: {}", path, e),
            })?;
        Ok(Transport::Device(f))
    }

    fn transmit(&mut self, cmd: &[u8]) -> TpmResult<Vec<u8>> {
        let io = |e: std::io::Error| format!("TPM I/O error: {}", e);
        match self {
            // The kernel TPM driver takes a whole command per write() and
            // returns the whole response in a single read().
            Transport::Device(f) => {
                f.write_all(cmd).map_err(io)?;
                let mut buf = vec![0u8; 4096];
                let n = f.read(&mut buf).map_err(io)?;
                buf.truncate(n);
                Ok(buf)
            }
            // mssim / swtpm socket protocol: TPM_SEND_COMMAND(8), locality, size, cmd
            // -> size, response, ack(u32)
            Transport::Simulator(s) => {
                let mut frame = Vec::with_capacity(cmd.len() + 9);
                frame.extend_from_slice(&8u32.to_be_bytes());
                frame.push(0);
                frame.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
                frame.extend_from_slice(cmd);
                s.write_all(&frame).map_err(io)?;

                let mut len = [0u8; 4];
                s.read_exact(&mut len).map_err(io)?;
                let mut resp = vec![0u8; u32::from_be_bytes(len) as usize];
                s.read_exact(&mut resp).map_err(io)?;
                let mut ack = [0u8; 4];
                s.read_exact(&mut ack).map_err(io)?;
                Ok(resp)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TPM command layer
// ---------------------------------------------------------------------------

struct Tpm {
    transport: Transport,
}

impl Tpm {
    fn open() -> TpmResult<Self> {
        Ok(Self {
            transport: Transport::open()?,
        })
    }

    /// Build, send and check one command. With `with_auth`, a single empty-password
    /// session (TPM_RS_PW) authorizes the first handle. Returns the full response.
    fn execute(
        &mut self,
        cc: u32,
        name: &str,
        handles: &[u32],
        with_auth: bool,
        params: &[u8],
    ) -> TpmResult<Vec<u8>> {
        let mut cmd = Vec::with_capacity(64 + params.len());
        put_u16(&mut cmd, if with_auth { TPM_ST_SESSIONS } else { TPM_ST_NO_SESSIONS });
        put_u32(&mut cmd, 0); // size, patched below
        put_u32(&mut cmd, cc);
        for h in handles {
            put_u32(&mut cmd, *h);
        }
        if with_auth {
            put_u32(&mut cmd, 9); // authorizationSize
            put_u32(&mut cmd, TPM_RS_PW); // sessionHandle
            put_u16(&mut cmd, 0); // nonceCaller (empty)
            cmd.push(0); // sessionAttributes
            put_u16(&mut cmd, 0); // hmac = empty password
        }
        cmd.extend_from_slice(params);
        let size = cmd.len() as u32;
        cmd[2..6].copy_from_slice(&size.to_be_bytes());

        for attempt in 0..5u64 {
            let resp = self.transport.transmit(&cmd)?;
            if resp.len() < 10 {
                return Err(format!("{}: short TPM response ({} bytes)", name, resp.len()));
            }
            let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
            if matches!(rc, TPM_RC_YIELDED | TPM_RC_TESTING | TPM_RC_RETRY) && attempt < 4 {
                std::thread::sleep(Duration::from_millis(50 * (attempt + 1)));
                continue;
            }
            if rc != 0 {
                return Err(describe_rc(name, rc));
            }
            return Ok(resp);
        }
        Err(format!("{}: TPM kept asking to retry", name))
    }

    fn get_random(&mut self, n: u16) -> TpmResult<Vec<u8>> {
        let resp = self.execute(TPM_CC_GET_RANDOM, "TPM2_GetRandom", &[], false, &n.to_be_bytes())?;
        Ok(Reader::new(&resp[10..]).tpm2b()?.to_vec())
    }

    /// Best-effort; with /dev/tpmrm0 the kernel also flushes when the fd closes.
    fn flush(&mut self, handle: u32) {
        let _ = self.execute(
            TPM_CC_FLUSH_CONTEXT,
            "TPM2_FlushContext",
            &[],
            false,
            &handle.to_be_bytes(),
        );
    }

    fn create_srk(&mut self) -> TpmResult<u32> {
        let params = create_params(&srk_template());
        let resp = self.execute(
            TPM_CC_CREATE_PRIMARY,
            "TPM2_CreatePrimary",
            &[TPM_RH_OWNER],
            true,
            &params,
        )?;
        Reader::new(&resp[10..]).u32() // objectHandle
    }

    /// Returns (TPM2B_PUBLIC, TPM2B_PRIVATE), both marshalled with their size prefix.
    fn create_signing_key(&mut self, parent: u32) -> TpmResult<(Vec<u8>, Vec<u8>)> {
        let params = create_params(&signing_key_template());
        let resp = self.execute(TPM_CC_CREATE, "TPM2_Create", &[parent], true, &params)?;
        let mut r = Reader::new(&resp[10..]);
        r.u32()?; // parameterSize
        let private = r.tpm2b_raw()?.to_vec();
        let public = r.tpm2b_raw()?.to_vec();
        Ok((public, private))
    }

    fn load(&mut self, parent: u32, private: &[u8], public: &[u8]) -> TpmResult<u32> {
        let mut params = Vec::with_capacity(private.len() + public.len());
        params.extend_from_slice(private);
        params.extend_from_slice(public);
        let resp = self.execute(TPM_CC_LOAD, "TPM2_Load", &[parent], true, &params)?;
        Reader::new(&resp[10..]).u32() // objectHandle
    }

    /// Returns (r, s) as big-endian byte strings.
    fn sign(&mut self, key: u32, digest: &[u8]) -> TpmResult<(Vec<u8>, Vec<u8>)> {
        let mut p = Vec::with_capacity(48);
        put_tpm2b(&mut p, digest);
        put_u16(&mut p, TPM_ALG_ECDSA); // inScheme
        put_u16(&mut p, TPM_ALG_SHA256);
        put_u16(&mut p, TPM_ST_HASHCHECK); // validation: NULL ticket (digest computed outside TPM)
        put_u32(&mut p, TPM_RH_NULL);
        put_u16(&mut p, 0);

        let resp = self.execute(TPM_CC_SIGN, "TPM2_Sign", &[key], true, &p)?;
        let mut r = Reader::new(&resp[10..]);
        r.u32()?; // parameterSize
        if r.u16()? != TPM_ALG_ECDSA {
            return Err("TPM returned a non-ECDSA signature".into());
        }
        r.u16()?; // hash alg
        let sig_r = r.tpm2b()?.to_vec();
        let sig_s = r.tpm2b()?.to_vec();
        Ok((sig_r, sig_s))
    }
}

fn describe_rc(cmd: &str, rc: u32) -> String {
    let fmt1 = rc & 0x80 != 0;
    let hint = match rc & 0x3F {
        _ if rc == 0x921 => " (TPM is in dictionary-attack lockout)",
        _ if rc == 0x902 => " (TPM is out of object memory)",
        0x0E | 0x22 if fmt1 => {
            " (authorization failed: the owner hierarchy probably has a password set)"
        }
        0x1F if fmt1 => {
            " (integrity check failed: the key blob belongs to another TPM or the TPM was cleared)"
        }
        _ => "",
    };
    format!("{} failed: TPM_RC 0x{:03X}{}", cmd, rc, hint)
}

// ---------------------------------------------------------------------------
// Templates & marshalling
// ---------------------------------------------------------------------------

/// Shared parameter area for TPM2_CreatePrimary / TPM2_Create.
fn create_params(template: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(template.len() + 16);
    // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth = empty, data = empty }
    put_u16(&mut p, 4);
    put_u16(&mut p, 0);
    put_u16(&mut p, 0);
    put_tpm2b(&mut p, template); // inPublic
    put_u16(&mut p, 0); // outsideInfo
    put_u32(&mut p, 0); // creationPCR: empty TPML_PCR_SELECTION
    p
}

/// TPMT_PUBLIC for the ECC P-256 SRK (restricted decrypt, AES-128-CFB).
fn srk_template() -> Vec<u8> {
    let mut t = Vec::with_capacity(32);
    put_u16(&mut t, TPM_ALG_ECC);
    put_u16(&mut t, TPM_ALG_SHA256);
    put_u32(&mut t, SRK_ATTRS);
    put_u16(&mut t, 0); // authPolicy
    put_u16(&mut t, TPM_ALG_AES); // symmetric
    put_u16(&mut t, 128);
    put_u16(&mut t, TPM_ALG_CFB);
    put_u16(&mut t, TPM_ALG_NULL); // scheme
    put_u16(&mut t, TPM_ECC_NIST_P256);
    put_u16(&mut t, TPM_ALG_NULL); // kdf
    put_u16(&mut t, 0); // unique.x
    put_u16(&mut t, 0); // unique.y
    t
}

/// TPMT_PUBLIC for an unrestricted ECDSA-P256-SHA256 signing key.
fn signing_key_template() -> Vec<u8> {
    let mut t = Vec::with_capacity(28);
    put_u16(&mut t, TPM_ALG_ECC);
    put_u16(&mut t, TPM_ALG_SHA256);
    put_u32(&mut t, SIGNING_KEY_ATTRS);
    put_u16(&mut t, 0); // authPolicy
    put_u16(&mut t, TPM_ALG_NULL); // symmetric
    put_u16(&mut t, TPM_ALG_ECDSA); // scheme
    put_u16(&mut t, TPM_ALG_SHA256);
    put_u16(&mut t, TPM_ECC_NIST_P256);
    put_u16(&mut t, TPM_ALG_NULL); // kdf
    put_u16(&mut t, 0); // unique.x
    put_u16(&mut t, 0); // unique.y
    t
}

/// Parse a marshalled TPM2B_PUBLIC and return the ECC point (x, y).
/// Also rejects anything that is not a TPM-bound P-256 signing key.
fn parse_public_point(public: &[u8]) -> TpmResult<(Vec<u8>, Vec<u8>)> {
    let mut outer = Reader::new(public);
    let body = outer.tpm2b()?;
    let mut r = Reader::new(body);

    if r.u16()? != TPM_ALG_ECC {
        return Err("Key is not an ECC key".into());
    }
    r.u16()?; // nameAlg
    let attrs = r.u32()?;
    if attrs & SIGN_ENCRYPT == 0 || attrs & FIXED_TPM == 0 {
        return Err("Key is not a TPM-bound signing key".into());
    }
    r.tpm2b()?; // authPolicy
    if r.u16()? != TPM_ALG_NULL {
        r.u16()?; // keyBits
        r.u16()?; // mode
    }
    if r.u16()? != TPM_ALG_NULL {
        r.u16()?; // scheme hashAlg
    }
    if r.u16()? != TPM_ECC_NIST_P256 {
        return Err("Key is not on curve P-256".into());
    }
    if r.u16()? != TPM_ALG_NULL {
        r.u16()?; // kdf hashAlg
    }
    let x = r.tpm2b()?.to_vec();
    let y = r.tpm2b()?.to_vec();
    Ok((x, y))
}

fn public_to_jwk(public: &[u8]) -> TpmResult<String> {
    let (x, y) = parse_public_point(public)?;
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    left_pad_into(&x, &mut xb)?;
    left_pad_into(&y, &mut yb)?;
    Ok(format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}","alg":"ES256","use":"sig"}}"#,
        URL_SAFE_NO_PAD.encode(xb),
        URL_SAFE_NO_PAD.encode(yb),
    ))
}

/// Copy a big-endian integer into a fixed-size buffer, left-padding with zeros.
fn left_pad_into(src: &[u8], dst: &mut [u8]) -> TpmResult<()> {
    let src = match src.iter().position(|&b| b != 0) {
        Some(i) => &src[i..],
        None => &[],
    };
    if src.len() > dst.len() {
        return Err("EC value too long for P-256".into());
    }
    let off = dst.len() - src.len();
    dst[..off].fill(0);
    dst[off..].copy_from_slice(src);
    Ok(())
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn put_tpm2b(b: &mut Vec<u8>, data: &[u8]) {
    put_u16(b, data.len() as u16);
    b.extend_from_slice(data);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> TpmResult<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return Err("Truncated TPM structure".into());
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u16(&mut self) -> TpmResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> TpmResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// TPM2B contents (without the size prefix).
    fn tpm2b(&mut self) -> TpmResult<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    /// TPM2B including its size prefix, ready to be sent back to the TPM.
    fn tpm2b_raw(&mut self) -> TpmResult<&'a [u8]> {
        let start = self.pos;
        let n = self.u16()? as usize;
        self.take(n)?;
        Ok(&self.buf[start..self.pos])
    }
}

// ---------------------------------------------------------------------------
// Key file storage
// ---------------------------------------------------------------------------

/// Accepts a bare label or a full `hwkey-<label>` id; rejects anything that
/// could escape the storage dir.
fn to_key_id(label_or_id: &str) -> TpmResult<String> {
    let id = if label_or_id.starts_with(KEY_NAME_PREFIX) {
        label_or_id.to_string()
    } else {
        format!("{}{}", KEY_NAME_PREFIX, label_or_id)
    };
    let valid = id.len() > KEY_NAME_PREFIX.len()
        && id.len() <= 200
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(format!(
            "Invalid label '{}': use only A-Z a-z 0-9 . _ -",
            label_or_id
        ));
    }
    Ok(id)
}

fn key_dir() -> TpmResult<PathBuf> {
    if let Ok(d) = std::env::var("HWKEY_TPM_DIR") {
        if !d.is_empty() {
            return Ok(PathBuf::from(d));
        }
    }
    if let Ok(d) = std::env::var("XDG_DATA_HOME") {
        if !d.is_empty() {
            return Ok(PathBuf::from(d).join("hardware-keys").join("tpm"));
        }
    }
    let home = std::env::var("HOME").map_err(|_| "HOME is not set; set HWKEY_TPM_DIR".to_string())?;
    Ok(PathBuf::from(home).join(".local/share/hardware-keys/tpm"))
}

fn key_path(key_id: &str) -> TpmResult<PathBuf> {
    Ok(key_dir()?.join(format!("{}.{}", key_id, KEY_FILE_EXT)))
}

fn save_key_file(path: &Path, public: &[u8], private: &[u8]) -> TpmResult<()> {
    let io = |e: std::io::Error| format!("Write key file '{}' failed: {}", path.display(), e);
    let dir = path.parent().ok_or("Invalid key path")?;
    DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(io)?;

    let doc = serde_json::json!({
        "version": KEY_FILE_VERSION,
        "backend": "linux-tpm",
        "public": STANDARD.encode(public),   // marshalled TPM2B_PUBLIC
        "private": STANDARD.encode(private), // marshalled TPM2B_PRIVATE (TPM-encrypted)
    });

    // Write to a temp file then rename, so a crash never leaves a half-written key.
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("key"),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io)?;
        f.write_all(doc.to_string().as_bytes()).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        io(e)
    })
}

/// Returns (TPM2B_PUBLIC, TPM2B_PRIVATE) as stored.
fn load_key_file(path: &Path) -> TpmResult<(Vec<u8>, Vec<u8>)> {
    let raw = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("TPM key not found: '{}'", path.display())
        } else {
            format!("Read key file '{}' failed: {}", path.display(), e)
        }
    })?;
    let doc: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("Corrupt key file: {}", e))?;

    if doc["version"].as_u64() != Some(KEY_FILE_VERSION) {
        return Err(format!("Unsupported key file version in '{}'", path.display()));
    }

    let field = |name: &str| -> TpmResult<Vec<u8>> {
        let s = doc[name]
            .as_str()
            .ok_or_else(|| format!("Key file missing '{}'", name))?;
        let bytes = STANDARD
            .decode(s)
            .map_err(|e| format!("Bad base64 in '{}': {}", name, e))?;
        // Must be a single, complete TPM2B
        let mut r = Reader::new(&bytes);
        r.tpm2b()?;
        if r.pos != bytes.len() {
            return Err(format!("Malformed '{}' blob", name));
        }
        Ok(bytes)
    };

    let public = field("public")?;
    let private = field("private")?;
    parse_public_point(&public)?;
    Ok((public, private))
}
