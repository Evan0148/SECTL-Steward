//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) credential encryption boundary.

use steward_core::CredentialProtector;

const ENTROPY_TAG: &[u8] = b"SECTL-Steward-Credential-v1";

/// Encrypts and decrypts local device secrets bound to the current Windows user context via DPAPI.
#[derive(Debug, Default, Clone, Copy)]
pub struct DpapiProtector;

#[cfg(windows)]
impl CredentialProtector for DpapiProtector {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, String> {
        use std::ptr::{null, null_mut};
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY_TAG.len() as u32,
            pbData: ENTROPY_TAG.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // SAFETY: input pointers stay valid across the synchronous Win32 call and `out_blob.pbData` is freed via `LocalFree`.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if let Err(err) = ok {
            return Err(format!("DPAPI CryptProtectData failed: {err}"));
        }
        if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            return Err("DPAPI CryptProtectData returned empty buffer".into());
        }
        let slice = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
        };
        let copied = slice.to_vec();
        unsafe {
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut _));
        }
        let _ = (null::<u8>(), null_mut::<u8>());
        Ok(copied)
    }

    fn unprotect(&self, cipher: &[u8]) -> Result<Vec<u8>, String> {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        if cipher.is_empty() {
            return Err("empty DPAPI ciphertext".into());
        }
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY_TAG.len() as u32,
            pbData: ENTROPY_TAG.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if let Err(err) = ok {
            return Err(format!("DPAPI CryptUnprotectData failed: {err}"));
        }
        if out_blob.pbData.is_null() {
            return Err("DPAPI CryptUnprotectData returned null buffer".into());
        }
        let slice = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
        };
        let mut copied = slice.to_vec();
        unsafe {
            // Scrub decrypted buffer owned by Windows before releasing.
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(HLOCAL(out_blob.pbData as *mut _));
        }
        let _ = &mut copied;
        Ok(copied)
    }
}

#[cfg(not(windows))]
impl CredentialProtector for DpapiProtector {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, String> {
        Ok(plain.to_vec())
    }
    fn unprotect(&self, cipher: &[u8]) -> Result<Vec<u8>, String> {
        Ok(cipher.to_vec())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_tamper_failure() {
        let p = DpapiProtector;
        let secret = br#"{"deviceId":"d1","secret":"s1"}"#;
        let mut cipher = p.protect(secret).unwrap();
        assert_ne!(cipher.as_slice(), secret);
        assert_eq!(p.unprotect(&cipher).unwrap().as_slice(), secret);

        // Corrupt payload and confirm fail-closed behavior.
        let last = cipher.len() - 1;
        cipher[last] ^= 0xFF;
        assert!(p.unprotect(&cipher).is_err());
    }
}
