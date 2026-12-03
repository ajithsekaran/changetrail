use rand::rngs::OsRng;
use rsa::pkcs8::DecodePublicKey;
use rsa::Oaep;
use rsa::RsaPublicKey;
use sha1::{Digest, Sha1};
use sha2::Sha256;

/// Computes the mysql_native_password authentication response.
///
/// H1 = SHA1(password)
/// H2 = SHA1(H1)
/// H3 = SHA1(nonce || H2)   (nonce first, then H2)
/// || in above line indicates byte concatenation theoretically , just for understanding
/// auth_response = H1 XOR H3 (20 bytes)
pub fn mysql_native_password(password: &str, nonce: &[u8]) -> Vec<u8> {
    let mut sha1 = Sha1::new();
    sha1.update(password.as_bytes());
    let h1 = sha1.finalize().to_vec();

    let mut sha1 = Sha1::new();
    sha1.update(&h1);
    let h2 = sha1.finalize().to_vec();

    // Nonce has to go first and then h2
    let mut sha1 = Sha1::new();
    sha1.update(nonce);
    sha1.update(&h2);
    let h3 = sha1.finalize().to_vec();

    h1.iter().zip(h3.iter()).map(|(b1, b2)| b1 ^ b2).collect()
}

/// Computes the caching_sha2_password fast-path authentication response.
///
/// H1 = SHA256(password)
/// H2 = SHA256(H1)
/// H3 = SHA256(H2 || nonce)  (H2 first, then nonce)
/// auth_response = H1 XOR H3 (32 bytes)
pub fn caching_sha2_password(password: &str, nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() || nonce.is_empty() {
        return Vec::new();
    }

    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    let h1 = hasher.finalize().to_vec();

    let mut hasher = Sha256::new();
    hasher.update(&h1);
    let h2 = hasher.finalize().to_vec();

    let mut hasher = Sha256::new();
    hasher.update(&h2);
    hasher.update(nonce);
    let h3 = hasher.finalize().to_vec();

    h1.iter().zip(h3.iter()).map(|(b1, b2)| b1 ^ b2).collect()
}

/// Encrypts password XOR nonce using server's RSA Public Key for `caching_sha2_password` Full Auth.
///
/// # When is this used?
/// When a user connects over unencrypted TCP and their password hash is NOT present in MySQL's
/// in-memory fast auth cache, the server returns `0x01 0x04` (`PERFORM_FULL_AUTHENTICATION`).
///
/// # Algorithm Steps:
/// 1. **Null-Termination (`password\0`)**: Appends `0x00` byte so C++ server reads valid string length.
/// 2. **Nonce Scrambling**: In-place XOR (`*byte ^= nonce[i % nonce.len()]`) with modulo 20 wrap-around.
/// 3. **PEM Key Decoding**: Parses server's PKCS#8/PKCS#1 RSA Public Key PEM string.
/// 4. **RSA-OAEP Encryption**: Encrypts payload with `OsRng` random seed and RSA-OAEP SHA-1 digest padding.
///
/// # Server-Side Decryption Math:
/// - MySQL decrypts RSA block using its secret RSA Private Key.
/// - Unmasks 2-round OAEP Feistel network using `Y ^ H(X) = r` to recover random seed `r` and payload.
/// - Performs second XOR with `nonce`: `(password\0 ^ nonce) ^ nonce = password\0`.
/// - Verifies password and populates in-memory fast auth cache for future connections.
pub fn encrypt_with_rsa_pubkey(
    password: &str,
    nonce: &[u8],
    pem_pubkey: &str,
) -> crate::errors::Result<Vec<u8>> {
    let mut payload: Vec<u8> = password.bytes().chain(std::iter::once(0)).collect();
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= nonce[i % nonce.len()];
    }
    let pubkey = RsaPublicKey::from_public_key_pem(pem_pubkey).map_err(|e| {
        crate::errors::MySqlError::AuthFailed(format!("Invalid RSA public key: {}", e))
    })?;
    let mut rng = OsRng;
    let ciphertext = pubkey
        .encrypt(&mut rng, Oaep::new::<sha1::Sha1>(), &payload)
        .map_err(|e| {
            crate::errors::MySqlError::AuthFailed(format!("RSA encryption failed: {}", e))
        })?;
    Ok(ciphertext)
}

// for (i, byte) in payload.iter_mut().enumerate() {
//     *byte ^= nonce[i % nonce.len()];
// }

// MySQL spec requires scrambling password\0 with the 20-byte connection nonce before encrypting.
// i % nonce.len() uses modulo arithmetic so that if the password is longer than 20 bytes, the nonce safely wraps around.
// *byte ^= ... performs in-place byte-by-byte XOR (^).

// The client must scramble password\0 with the connection nonce,
// encrypt it using the server's RSA Public Key, and send the ciphertext.
