//! The seal key: X-Wing (draft-connolly-cfrg-xwing-kem-11; ML-KEM-768 + X25519) through the x-wing crate.
//!
//! Rules kept here:
//! - Decapsulation uses the crate's rejecting key type: an all-zero X25519 shared secret (a low-order point
//!   in the ciphertext) is refused instead of being hashed into a key.
//! - Encapsulation takes its 64 random bytes from the caller, who reads them from the rng module; the crate's
//!   own randomness feature stays off, so only `rng` reads the operating system's randomness.
//! - A changed ML-KEM ciphertext is not an error here (implicit rejection gives a different key); the wrap's
//!   AEAD tag is what refuses it (exit 4).
//! - Shared secrets come back in wiped-on-drop buffers. The seed passed in is copied by the crate into its
//!   own key type, which it wipes on drop (feature "zeroize"); other copies are best effort.

use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport,
    TryDecapsulate,
};
use zeroize::{Zeroize, Zeroizing};

/// Public (encapsulation) key length in bytes.
pub const PK_LEN: usize = 1216;
/// Ciphertext length in bytes (ML-KEM-768 1,088, then the X25519 ephemeral key 32).
pub const CT_LEN: usize = 1120;
/// Seed (decapsulation key) length in bytes.
pub const SEED_LEN: usize = 32;
/// Encapsulation randomness in bytes (32 for ML-KEM, then 32 for X25519).
pub const ENC_RAND_LEN: usize = 64;
/// Shared secret length in bytes.
pub const SS_LEN: usize = 32;

/// The kem table: a keyset's `kem` line names a row, a sealed header carries its kem_id. A new
/// KEM is a new row with its own id and lengths, not a new keyset version. 1.0 has one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kem {
    /// `xwing-d11` = kem_id 1: X-Wing draft -11, public key 1,216 bytes, ciphertext 1,120 bytes.
    XwingD11,
}

impl Kem {
    /// Every row, for lookups and the table test.
    pub const ALL: [Kem; 1] = [Kem::XwingD11];

    /// The name on the keyset's `kem` line and in `--kem`.
    pub fn name(self) -> &'static str {
        match self {
            Kem::XwingD11 => "xwing-d11",
        }
    }

    /// The kem_id byte of a sealed header.
    pub fn id(self) -> u8 {
        match self {
            Kem::XwingD11 => 1,
        }
    }

    /// Public key length in bytes.
    pub fn pk_len(self) -> usize {
        match self {
            Kem::XwingD11 => PK_LEN,
        }
    }

    /// Ciphertext length in bytes.
    pub fn ct_len(self) -> usize {
        match self {
            Kem::XwingD11 => CT_LEN,
        }
    }

    /// The row with this name.
    pub fn from_name(s: &str) -> Option<Kem> {
        Kem::ALL.into_iter().find(|k| k.name() == s)
    }

    /// The row with this kem_id.
    pub fn from_id(id: u8) -> Option<Kem> {
        Kem::ALL.into_iter().find(|k| k.id() == id)
    }
}

/// Why a KEM step refused.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum KemError {
    /// The public key failed the ML-KEM encapsulation key check (FIPS 203 section 7.2), or its X25519 part is
    /// a low-order point (every shared secret with it would be all zero).
    BadPublicKey,
    /// Decapsulation refused: the X25519 part gave an all-zero shared secret.
    Rejected,
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KemError::BadPublicKey => "the public key is not a valid X-Wing key",
            KemError::Rejected => "the sealed key material was refused (X25519 part)",
        })
    }
}

impl std::error::Error for KemError {}

/// The public key that belongs to `seed`.
pub fn public_key(seed: &[u8; SEED_LEN]) -> [u8; PK_LEN] {
    let dk = DecapsulationKeyRejectNonContrib::from(*seed);
    let mut out = [0u8; PK_LEN];
    out.copy_from_slice(&dk.encapsulation_key().to_bytes());
    out
}

/// Encapsulate to `pk` with the caller's 64 random bytes. Returns the ciphertext and the shared secret.
pub fn encapsulate(
    pk: &[u8; PK_LEN],
    randomness: &Zeroizing<[u8; ENC_RAND_LEN]>,
) -> Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>), KemError> {
    let ek = EncapsulationKey::try_from(&pk[..]).map_err(|_| KemError::BadPublicKey)?;
    if !x25519_part_is_contributory(pk) {
        return Err(KemError::BadPublicKey);
    }
    let (ct, mut ss) = ek.encapsulate_deterministic(&(**randomness).into());
    let mut ct_out = [0u8; CT_LEN];
    ct_out.copy_from_slice(&ct);
    let mut ss_out = Zeroizing::new([0u8; SS_LEN]);
    ss_out.copy_from_slice(&ss);
    ss[..].zeroize();
    Ok((ct_out, ss_out))
}

/// A low-order X25519 point gives an all-zero shared secret with every clamped scalar (clamping makes the
/// scalar a multiple of the cofactor 8), so one fixed, public scalar is enough to find it.
fn x25519_part_is_contributory(pk: &[u8; PK_LEN]) -> bool {
    let mut x = [0u8; 32];
    x.copy_from_slice(&pk[PK_LEN - 32..]);
    let probe = x25519_dalek::StaticSecret::from([9u8; 32]);
    probe.diffie_hellman(&x25519_dalek::PublicKey::from(x)).was_contributory()
}

/// Decapsulate `ct` with the key from `seed`.
pub fn decapsulate(
    seed: &[u8; SEED_LEN],
    ct: &[u8; CT_LEN],
) -> Result<Zeroizing<[u8; SS_LEN]>, KemError> {
    let dk = DecapsulationKeyRejectNonContrib::from(*seed);
    let ct = Ciphertext::from(*ct);
    let mut ss = dk.try_decapsulate(&ct).map_err(|_| KemError::Rejected)?;
    let mut out = Zeroizing::new([0u8; SS_LEN]);
    out.copy_from_slice(&ss);
    ss[..].zeroize();
    Ok(out)
}
