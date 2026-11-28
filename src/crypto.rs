use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub fn command_hash(command: &[String]) -> String {
    hex::encode(Sha256::digest(command.join("\n").as_bytes()))
}

pub fn release_aad(agent_id: &str, path: &str, command_hash: &str, expires_at: i64) -> Vec<u8> {
    format!("{agent_id}\n{path}\n{command_hash}\n{expires_at}").into_bytes()
}

pub fn purpose_key(dek: &[u8; 32], purpose: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, dek);
    let mut out = [0u8; 32];
    hk.expand(purpose.as_bytes(), &mut out).expect("hkdf");
    out
}

fn open(key: &[u8; 32], aad: &[u8], packed: &str) -> Result<Vec<u8>, String> {
    let bytes = URL_SAFE_NO_PAD.decode(packed.trim()).map_err(|err| err.to_string())?;
    if bytes.len() < 13 {
        return Err("ciphertext is short".into());
    }
    let (nonce, ciphertext) = bytes.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|err| err.to_string())?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| "decrypt failed".to_string())
}

pub fn open_release(recipient_secret: &[u8; 32], ephemeral_public: &str, aad: &[u8], packed: &str) -> Result<Vec<u8>, String> {
    let eph = URL_SAFE_NO_PAD.decode(ephemeral_public.trim()).map_err(|err| err.to_string())?;
    let eph: [u8; 32] = eph.try_into().map_err(|_| "ephemeral key is short".to_string())?;
    let secret = StaticSecret::from(*recipient_secret);
    let shared = secret.diffie_hellman(&PublicKey::from(eph));
    let key = purpose_key(shared.as_bytes(), "awesome-release");
    open(&key, aad, packed)
}

pub fn release_keypair() -> ([u8; 32], [u8; 32]) {
    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_hkdf_matches_awesome_core() {
        let recipient = StaticSecret::from([2u8; 32]);
        let ephemeral = StaticSecret::from([3u8; 32]);
        let shared = ephemeral.diffie_hellman(&PublicKey::from(&recipient));
        let key = purpose_key(shared.as_bytes(), "awesome-release");
        assert_eq!(
            hex::encode(key),
            "4d261605891a09b2f03790e35ba4719f0e7c6dc0d4650ab7d4859d73675105f5"
        );
    }
}
