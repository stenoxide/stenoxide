//! Argon2id password-based key derivation.
//!
//! This is the only place where a user-supplied password enters the system. The
//! password is stretched into a 32-byte [`MasterKey`] whose cost parameters are
//! compiled in rather than configurable: a weakened parameter set is
//! indistinguishable from a correct one at the API surface, so exposing it
//! would turn a silent misconfiguration into a silent loss of security.
//!
//! The salt is not random. It is the perceptual hash of the container image, so
//! the same password applied to the same image always yields the same master
//! key — which is what lets extraction work without storing any key material
//! alongside the payload.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::image_io::phash::PHashSalt;

/// Argon2id memory cost, in kibibytes (128 MiB).
const M_COST: u32 = 131_072;

/// Argon2id time cost, in passes over the memory block.
const T_COST: u32 = 4;

/// Argon2id degree of parallelism, in lanes.
const PARALLELISM: u32 = 2;

/// Length of the derived master key, in bytes.
const MASTER_KEY_LEN: usize = 32;

/// The three Argon2id cost parameters, in the form a key file stores them.
///
/// Three bytes rather than the nine the parameters occupy in full: the memory
/// cost is held as its base-two logarithm, which every cost worth choosing is
/// an exact power of, and the other two are small by construction.
///
/// # Why a key file carries this at all
///
/// The alternative is what this crate used to do - compile the cost in and
/// assume every file was written at it. That works until the day the cost has
/// to be raised, at which point every key file already on disk becomes
/// unreadable by a build that knows only the new number. Storing three bytes
/// means an old file opens at the cost it was sealed with and a new one at the
/// current cost, with no version bump and no migration.
///
/// The bytes are bound into the tag of the file they belong to, so lowering
/// them to make a file cheap to attack breaks authentication instead.
#[cfg(feature = "pqc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Profile {
    /// Base-two logarithm of the memory cost in kibibytes.
    log_memory: u8,
    /// Passes over the memory block.
    passes: u8,
    /// Lanes.
    lanes: u8,
}

#[cfg(feature = "pqc")]
impl Argon2Profile {
    /// The profile this project considers secure.
    pub fn default_secure() -> Self {
        Self {
            log_memory: 17,
            passes: 4,
            lanes: 2,
        }
    }

    /// Reads a profile from the three bytes a key file stores.
    ///
    /// Returns `None` for a profile no build would ever have written: a zero
    /// in any field, or a memory cost larger than this crate is willing to
    /// allocate on being handed a file. The ceiling is what keeps a hostile
    /// file from turning an open into an out-of-memory abort.
    pub fn from_bytes(bytes: &[u8; 3]) -> Option<Self> {
        let [log_memory, passes, lanes] = *bytes;

        // 2^22 KiB is 4 GiB. Nothing this project writes comes close, and a
        // file asking for more is hostile rather than merely old.
        if log_memory == 0 || log_memory > 22 || passes == 0 || lanes == 0 {
            return None;
        }

        Some(Self {
            log_memory,
            passes,
            lanes,
        })
    }

    /// The three bytes a key file stores.
    pub fn to_bytes(self) -> [u8; 3] {
        [self.log_memory, self.passes, self.lanes]
    }

    /// A deriver at this profile's cost.
    pub fn deriver(self) -> Argon2Kdf {
        Argon2Kdf {
            m_cost: 1u32 << u32::from(self.log_memory),
            t_cost: u32::from(self.passes),
            parallelism: u32::from(self.lanes),
        }
    }
}

/// Every way password stretching can fail.
#[derive(Debug)]
pub enum KdfError {
    /// The Argon2id implementation rejected the parameters or the inputs.
    Argon2Error(String),
    /// The password was empty. An empty password is never a mistake worth
    /// honouring, so it is refused rather than stretched.
    EmptyPassword,
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KdfError::Argon2Error(message) => {
                write!(f, "argon2id key derivation failed: {message}")
            }
            KdfError::EmptyPassword => write!(f, "the password must not be empty"),
        }
    }
}

impl std::error::Error for KdfError {}

/// A 32-byte key derived from the password and the container's perceptual hash.
///
/// The buffer is wiped when the value is dropped. The type deliberately
/// implements neither [`Clone`] nor [`Copy`] — a copy would be a second live
/// image of the key that no owner is responsible for erasing — nor [`Debug`],
/// which would put key bytes into logs and panic messages.
#[derive(ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl MasterKey {
    /// Takes ownership of already derived key bytes.
    ///
    /// Restricted to the crate: outside code must obtain a master key through
    /// [`KeyDeriver::derive`], the only path that applies the compiled-in cost
    /// parameters.
    pub(crate) fn new(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the key bytes, for use as HKDF input keying material.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Stretching of a password into a master key.
///
/// The trait exists so that tests can substitute a cheap deriver for the
/// production one without the layers above knowing which is in use. It is
/// `Send + Sync` because the pipeline may hold a deriver behind a shared
/// reference while worker threads are running.
pub trait KeyDeriver: Send + Sync {
    /// Derives a master key from `password` and an arbitrary salt.
    ///
    /// The general form, and the only one an implementor has to write. Most of
    /// this crate salts with the container's perceptual hash and reaches for
    /// [`KeyDeriver::derive`] instead; the exception is the passphrase that
    /// protects a private key file, where there is no container and the salt is
    /// read from the file.
    ///
    /// # Errors
    ///
    /// Returns [`KdfError::EmptyPassword`] if `password` has no bytes, and
    /// [`KdfError::Argon2Error`] if the underlying implementation fails.
    fn derive_with_salt(&self, password: &[u8], salt: &[u8]) -> Result<MasterKey, KdfError>;

    /// Derives a master key from `password`, salted with the container hash.
    ///
    /// # Errors
    ///
    /// As [`KeyDeriver::derive_with_salt`].
    fn derive(&self, password: &[u8], salt: &PHashSalt) -> Result<MasterKey, KdfError> {
        self.derive_with_salt(password, salt.as_bytes())
    }

    /// The cost this deriver works at, for the file formats that store it.
    ///
    /// Only a private key file needs this: a container is salted with its own
    /// perceptual hash and read by a build that already knows what cost to use,
    /// whereas a key file outlives the build that wrote it.
    #[cfg(feature = "pqc")]
    fn profile(&self) -> Argon2Profile {
        Argon2Profile::default_secure()
    }
}

/// The production key deriver: Argon2id with compiled-in cost parameters.
///
/// The parameters are held as fields rather than read from the constants at use
/// time only so that `Argon2Kdf::low_cost_for_tests` can exist; no public
/// constructor accepts them.
pub struct Argon2Kdf {
    pub(crate) m_cost: u32,
    pub(crate) t_cost: u32,
    pub(crate) parallelism: u32,
}

impl Argon2Kdf {
    /// Builds a deriver with the parameters this project considers secure:
    /// 128 MiB of memory, 4 passes and 2 lanes.
    pub fn default_secure() -> Self {
        Self {
            m_cost: M_COST,
            t_cost: T_COST,
            parallelism: PARALLELISM,
        }
    }

    /// Builds a deliberately weak deriver so that tests do not spend 128 MiB
    /// and hundreds of milliseconds per derivation.
    ///
    /// Compiled only under `cfg(test)` or the `test-utils` feature, so it
    /// cannot leak into a release build. The feature exists because a
    /// `cfg(test)` item is invisible to the integration tests in `tests/`,
    /// which link the library as an external crate; the crate's dev-dependency
    /// on itself is the only thing that ever enables it.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn low_cost_for_tests() -> Self {
        Self {
            m_cost: 8,
            t_cost: 1,
            parallelism: 1,
        }
    }
}

impl KeyDeriver for Argon2Kdf {
    /// The cost this deriver actually works at, rather than the compiled-in
    /// default: a file sealed by the cheap test deriver must record that it was
    /// cheap, or reopening it would cost what a production file costs.
    #[cfg(feature = "pqc")]
    fn profile(&self) -> Argon2Profile {
        // The memory cost is stored as a logarithm, so a cost that is not a
        // power of two rounds up to the next one. Every cost this crate
        // constructs is a power of two; the rounding exists so that the
        // conversion is total rather than fallible.
        let log_memory = u8::try_from(32 - self.m_cost.saturating_sub(1).leading_zeros())
            .unwrap_or(u8::MAX)
            .max(1);

        Argon2Profile {
            log_memory,
            passes: u8::try_from(self.t_cost).unwrap_or(u8::MAX),
            lanes: u8::try_from(self.parallelism).unwrap_or(u8::MAX),
        }
    }

    fn derive_with_salt(&self, password: &[u8], salt: &[u8]) -> Result<MasterKey, KdfError> {
        if password.is_empty() {
            return Err(KdfError::EmptyPassword);
        }

        // Built here rather than in the constructor because `Params::new` is
        // fallible and the constructor has no error channel; validating at the
        // point of use keeps both of them panic-free.
        let params = Params::new(self.m_cost, self.t_cost, self.parallelism, None)
            .map_err(|err| KdfError::Argon2Error(err.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut bytes = [0u8; MASTER_KEY_LEN];
        let outcome = argon2
            .hash_password_into(password, salt, &mut bytes)
            .map_err(|err| KdfError::Argon2Error(err.to_string()));

        // `bytes` is copied into the key rather than moved, so the local array
        // stays a second image of the material and has to be wiped by hand on
        // both paths.
        let result = outcome.map(|()| MasterKey::new(bytes));
        bytes.zeroize();
        result
    }
}

#[cfg(test)]
mod tests {
    // The crate-wide bans on panicking helpers reach into `cfg(test)` code as
    // well. A test that cannot panic cannot fail, so they are lifted here and
    // only here.
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]

    use super::*;

    /// A salt of the shape the perceptual hash produces.
    fn salt(fill: u8) -> PHashSalt {
        PHashSalt::new([fill; 32])
    }

    /// The same password and the same container always give the same key.
    ///
    /// The property extraction rests on: no key material travels with the
    /// payload, so the receiver has to arrive at the same 32 bytes from the
    /// password and the image alone.
    #[test]
    fn derivation_is_deterministic_in_both_its_inputs() {
        let kdf = Argon2Kdf::low_cost_for_tests();

        let first = kdf.derive(b"passphrase", &salt(1)).expect("must derive");
        let again = kdf.derive(b"passphrase", &salt(1)).expect("must derive");
        let other_password = kdf.derive(b"passphrasf", &salt(1)).expect("must derive");
        let other_salt = kdf.derive(b"passphrase", &salt(2)).expect("must derive");

        assert_eq!(first.as_bytes(), again.as_bytes());
        assert_ne!(first.as_bytes(), other_password.as_bytes());
        assert_ne!(first.as_bytes(), other_salt.as_bytes());
        assert_eq!(first.as_bytes().len(), MASTER_KEY_LEN);
    }

    /// The container salt is the general salt, not a different code path.
    ///
    /// [`KeyDeriver::derive`] is a thin default over
    /// [`KeyDeriver::derive_with_salt`], and this is what holds that down: a
    /// hash used as a salt must stretch to exactly what the same bytes stretch
    /// to when they arrive as a plain slice. If the two ever diverged, a
    /// container written by one and read by the other would be unrecoverable.
    #[test]
    fn the_container_salt_is_the_general_salt() {
        let kdf = Argon2Kdf::low_cost_for_tests();

        let through_hash = kdf.derive(b"passphrase", &salt(3)).expect("must derive");
        let through_slice = kdf
            .derive_with_salt(b"passphrase", &[3u8; 32])
            .expect("must derive");
        let other_salt = kdf
            .derive_with_salt(b"passphrase", &[4u8; 32])
            .expect("must derive");

        assert_eq!(through_hash.as_bytes(), through_slice.as_bytes());
        assert_ne!(through_hash.as_bytes(), other_salt.as_bytes());
    }

    /// An empty password is refused rather than stretched.
    #[test]
    fn an_empty_password_is_refused() {
        let error = Argon2Kdf::low_cost_for_tests()
            .derive(&[], &salt(1))
            .map(|_| ())
            .expect_err("an empty password must never be honoured");

        assert!(matches!(error, KdfError::EmptyPassword), "got: {error:?}");
    }

    /// Parameters the implementation rejects are reported rather than assumed
    /// away.
    ///
    /// The production constructor cannot produce such a set — that is the point
    /// of compiling the cost in — but building `Params` is fallible and the
    /// failure has to have somewhere to go.
    #[test]
    fn parameters_argon2_refuses_are_reported() {
        let broken = Argon2Kdf {
            m_cost: 0,
            t_cost: 0,
            parallelism: 0,
        };

        let error = broken
            .derive(b"passphrase", &salt(1))
            .map(|_| ())
            .expect_err("a memory cost of zero must be refused");

        assert!(matches!(error, KdfError::Argon2Error(_)), "got: {error:?}");
    }

    /// The production parameters are the ones this project considers secure.
    #[test]
    fn the_default_deriver_carries_the_compiled_in_cost() {
        let kdf = Argon2Kdf::default_secure();

        assert_eq!(
            (kdf.m_cost, kdf.t_cost, kdf.parallelism),
            (M_COST, T_COST, PARALLELISM)
        );
    }

    /// Both failures explain themselves.
    #[test]
    fn every_failure_explains_itself() {
        assert!(KdfError::EmptyPassword.to_string().contains("empty"));
        assert!(KdfError::Argon2Error("bad params".to_owned())
            .to_string()
            .contains("bad params"));
    }
}
