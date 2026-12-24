use napi::bindgen_prelude::*;
use napi_derive::napi;

mod yubikey_piv;

#[cfg(target_os = "macos")]
mod secure_enclave;

#[cfg(target_os = "windows")]
mod windows_tpm;

#[cfg(target_os = "linux")]
mod linux_tpm;

/// Discovered hardware key backend
#[napi(object)]
pub struct HardwareKeyInfo {
    /// "yubikey-piv", "secure-enclave", "windows-tpm" or "linux-tpm"
    pub backend: String,
    /// Human-readable description
    pub description: String,
    /// Supported algorithms: "ES256", "RS256", etc.
    pub algorithms: Vec<String>,
    /// For YubiKey: serial number. For Secure Enclave / TPM: "local"
    pub device_id: String,
}

/// Result of key generation
#[napi(object)]
pub struct GeneratedKey {
    /// Backend that holds the key
    pub backend: String,
    /// Key identifier: PIV slot ("9e"), Secure Enclave label,
    /// or "hwkey-<label>" / "hwkey-bio-<label>" for TPM backends
    pub key_id: String,
    /// Algorithm used
    pub algorithm: String,
    /// Public key as JWK JSON string
    pub public_jwk: String,
}

/// Result of a signing operation
#[napi(object)]
pub struct SignatureResult {
    /// Raw signature bytes (r||s for ECDSA, raw for RSA)
    pub signature: Buffer,
    /// Algorithm used
    pub algorithm: String,
}

/// Discover available hardware key backends
#[napi]
pub fn discover() -> Vec<HardwareKeyInfo> {
    let mut backends = Vec::new();

    if let Some(info) = yubikey_piv::discover() {
        backends.push(info);
    }

    #[cfg(target_os = "macos")]
    if let Some(info) = secure_enclave::discover() {
        backends.push(info);
    }

    #[cfg(target_os = "windows")]
    if let Some(info) = windows_tpm::discover() {
        backends.push(info);
    }

    #[cfg(target_os = "linux")]
    if let Some(info) = linux_tpm::discover() {
        backends.push(info);
    }

    backends
}

/// Generate a key on the specified backend.
///
/// # Parameters
/// - `label`              – Required for secure-enclave, windows-tpm and linux-tpm;
///                          ignored for YubiKey (slot is fixed to 9e).
/// - `permanent`          – Secure Enclave only: persist to keychain (`kSecAttrIsPermanent`),
///                          requires the `keychain-access-groups` entitlement.
///                          TPM backends always persist; YubiKey ignores it.
/// - `require_biometric`  – Secure Enclave: Touch ID / Face ID on every sign.
///                          Windows TPM: Windows Hello on every sign.
///                          Linux TPM: not supported (returns an error). YubiKey: ignored.
/// - `replace_if_exists`  – When `true` and the label exists, the old key is deleted
///                          and re-created. When `false`, the existing key is returned
///                          (get-or-create). Ignored for YubiKey.
#[napi]
#[allow(unused_variables)]
pub fn generate_key(
    backend: String,
    algorithm: String,
    label: Option<String>,
    permanent: Option<bool>,
    require_biometric: Option<bool>,
    replace_if_exists: Option<bool>,
) -> Result<GeneratedKey> {
    match backend.as_str() {
        "yubikey-piv" => yubikey_piv::generate_key(&algorithm),

        #[cfg(target_os = "macos")]
        "secure-enclave" => {
            let label = label.ok_or_else(|| {
                Error::from_reason("'label' is required for the secure-enclave backend")
            })?;
            let permanent = permanent.unwrap_or(false);
            let require_biometric = require_biometric.unwrap_or(false);
            let policy = if replace_if_exists.unwrap_or(false) {
                secure_enclave::DuplicateLabelPolicy::Replace
            } else {
                secure_enclave::DuplicateLabelPolicy::Error
            };
            secure_enclave::generate_key(&label, &algorithm, permanent, require_biometric, policy)
        }

        #[cfg(target_os = "windows")]
        "windows-tpm" => {
            let label = label.ok_or_else(|| {
                Error::from_reason("'label' is required for the windows-tpm backend")
            })?;
            let require_biometric = require_biometric.unwrap_or(false);
            let policy = if replace_if_exists.unwrap_or(false) {
                windows_tpm::DuplicateLabelPolicy::Replace
            } else {
                windows_tpm::DuplicateLabelPolicy::Error
            };
            windows_tpm::generate_key(&label, &algorithm, require_biometric, policy)
        }

        #[cfg(target_os = "linux")]
        "linux-tpm" => {
            let label = label.ok_or_else(|| {
                Error::from_reason("'label' is required for the linux-tpm backend")
            })?;
            let require_biometric = require_biometric.unwrap_or(false);
            let policy = if replace_if_exists.unwrap_or(false) {
                linux_tpm::DuplicateLabelPolicy::Replace
            } else {
                linux_tpm::DuplicateLabelPolicy::Error
            };
            linux_tpm::generate_key(&label, &algorithm, require_biometric, policy)
        }

        _ => Err(Error::from_reason(format!("Unknown backend: {}", backend))),
    }
}

/// Sign a hash with a hardware key.
/// For JWT: pass the SHA-256 hash of the `header.payload` string.
#[napi]
pub async fn sign_hash(backend: String, key_id: String, hash: Buffer) -> Result<SignatureResult> {
    match backend.as_str() {
        "yubikey-piv" => yubikey_piv::sign_hash(&key_id, &hash),
        #[cfg(target_os = "macos")]
        "secure-enclave" => secure_enclave::sign_hash(&key_id, &hash),
        #[cfg(target_os = "windows")]
        "windows-tpm" => windows_tpm::sign_hash(&key_id, &hash).await,
        #[cfg(target_os = "linux")]
        "linux-tpm" => linux_tpm::sign_hash(&key_id, &hash).await,
        _ => Err(Error::from_reason(format!("Unknown backend: {}", backend))),
    }
}

/// List existing keys on a backend.
///
/// - `prefix` – Optional keyId prefix filter (ignored for YubiKey).
#[napi]
pub fn list_keys(backend: String, prefix: Option<String>) -> Result<Vec<GeneratedKey>> {
    match backend.as_str() {
        "yubikey-piv" => yubikey_piv::list_keys(),
        #[cfg(target_os = "macos")]
        "secure-enclave" => secure_enclave::list_keys(prefix.as_deref()),
        #[cfg(target_os = "windows")]
        "windows-tpm" => {
            // CNG has no prefix query API; filter here
            let keys = windows_tpm::list_keys()?;
            Ok(filter_by_prefix(keys, prefix.as_deref()))
        }
        #[cfg(target_os = "linux")]
        "linux-tpm" => {
            let keys = linux_tpm::list_keys()?;
            Ok(filter_by_prefix(keys, prefix.as_deref()))
        }
        _ => Err(Error::from_reason(format!("Unknown backend: {}", backend))),
    }
}

/// Delete a key.
///
/// - Secure Enclave: by label; removes from the in-process cache and keychain (if permanent).
/// - Windows TPM: by full keyId (`hwkey-<label>` or `hwkey-bio-<label>`).
/// - Linux TPM: by label or full keyId; removes the key blob file.
/// - YubiKey: no-op — PIV slots cannot be deleted, only overwritten via `generate_key`.
#[napi]
pub fn delete_key(backend: String, label: String) -> Result<()> {
    match backend.as_str() {
        "yubikey-piv" => yubikey_piv::delete_key(&label),
        #[cfg(target_os = "macos")]
        "secure-enclave" => secure_enclave::delete_key(&label),
        #[cfg(target_os = "windows")]
        "windows-tpm" => windows_tpm::delete_key(&label),
        #[cfg(target_os = "linux")]
        "linux-tpm" => linux_tpm::delete_key(&label),
        _ => Err(Error::from_reason(format!("Unknown backend: {}", backend))),
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn filter_by_prefix(keys: Vec<GeneratedKey>, prefix: Option<&str>) -> Vec<GeneratedKey> {
    match prefix {
        Some(p) => keys.into_iter().filter(|k| k.key_id.starts_with(p)).collect(),
        None => keys,
    }
}
