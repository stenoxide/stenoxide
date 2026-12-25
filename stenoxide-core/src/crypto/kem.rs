//! X-Wing key encapsulation: recipient keys, identities, and their files.
//!
//! **Experimental.** This module is compiled only behind the `pqc` feature and
//! the file formats it defines are not yet settled; see the crate documentation
//! for what that means for anyone generating a key pair today.
//!
//! # What this buys, beyond not having to agree on a password
//!
//! In the password modes the key and the embedding positions are a function of
//! the pair (perceptual hash of the container, password). Two messages hidden in
//! one image under one password therefore share both: their nonces differ, since
//! each is computed from its message, but comparing the two stego images shows
//! where something was written. The rule against it is in bold in the README,
//! and it is enforced by nothing but the user's memory.
//!
//! Encapsulation removes the coupling instead of restating the rule. The secret
//! is drawn fresh by the sender for every message and does not depend on the
//! container at all, so two messages hidden in two copies of the same image are
//! encrypted under two unrelated keys and no longer share a key stream or a
//! carrier order by construction.
//!
//! # Why a hybrid, and why it is smaller than the scheme it replaced
//!
//! The exchange is [`crate::crypto::xwing`]: ML-KEM-768 and X25519 together,
//! their secrets combined into one. A hybrid stays secure as long as either
//! half does, which matters here because the ciphertext is written into a
//! photograph that may be archived for years before anybody tries to read it.
//!
//! It is also the cheaper of the two. The ciphertext is 1120 bytes against the
//! 1568 an ML-KEM-1024 ciphertext occupied, and in this system every byte of
//! key transport is a byte of capacity spent in positions an adversary holding
//! the public key can compute. The hybrid is smaller *and* binds the ciphertext
//! and the public key into the secret, which the pure lattice scheme did not.
//!
//! # The two files
//!
//! ```text
//! stenoxide-recipient-v2:<base64 of 1220 bytes>   the encapsulation key
//! stenoxide-identity-v2:<base64 of 107 bytes>     the sealed decapsulation key
//! ```
//!
//! The public file is the 1216-byte encapsulation key followed by a four-byte
//! checksum, because Base64 detects no error on its own and a key that lost a
//! character in transit should be refused by name rather than fail as an
//! encapsulation nobody can read.
//!
//! The private file is a seed rather than a key: X-Wing generates from 32 bytes
//! and expands them deterministically, so those 32 bytes are the private key in
//! its entirety.
//!
//! ```text
//! salt(32) || profile(3) || nonce(24) || sealed seed(32) || tag(16)
//! ```
//!
//! # Why the nonce and the cost parameters are in the file
//!
//! Both were once derived rather than stored: the nonce came out of the same
//! expansion as the key, and the Argon2id parameters were compiled in. Each
//! carried a defect. A derived nonce is safe only while the salt is redrawn on
//! every write, which is an invariant nothing enforced; and parameters that
//! live in the binary cannot be raised without making every file already on
//! disk unreadable. Storing them costs 27 bytes and removes both.
//!
//! The three profile bytes are bound into the tag, so a file whose cost was
//! edited downward fails authentication instead of being opened cheaply.
//!
//! # Two passphrases that are not the same passphrase
//!
//! The passphrase that protects a private key file is **local**. It never
//! leaves the machine, it is not shared with anyone, and it is not the password
//! of the symmetric modes: nobody who receives a public key is ever asked for
//! it. Confusing the two is the obvious mistake, so every prompt that reads one
//! says which it is reading.

use std::fmt;

use rand::rngs::SysRng;
use rand::TryRng;
use sha3::{Digest, Sha3_256};

use crate::crypto::aead::{AEADCipher, AEADError, STENOXIDE_IDENTITY_AAD};
use crate::crypto::armor::{decode_labelled, encode_labelled, ArmorError};
use crate::crypto::expand::{
    expand_master_key, expand_shared_secret, DerivedKeys, ExpandError, SharedSecret,
};
use crate::crypto::kdf::{Argon2Profile, KdfError, KeyDeriver};
use crate::crypto::xwing::{
    XWingDecapsulationKey, XWingEncapsulationKey, XWingError, CIPHERTEXT_BYTES,
    ENCAPSULATION_KEY_BYTES, SEED_BYTES,
};

/// Label of a public key file, version included.
pub const RECIPIENT_LABEL: &str = "stenoxide-recipient-v2";

/// Label of a private key file, version included.
pub const IDENTITY_LABEL: &str = "stenoxide-identity-v2";

/// Bytes of a public key file after decoding: the key and its checksum.
pub const RECIPIENT_KEY_BYTES: usize = ENCAPSULATION_KEY_BYTES + CHECKSUM_BYTES;

/// Bytes of an X-Wing ciphertext, which is what a container carries.
pub const KEM_CIPHERTEXT_BYTES: usize = CIPHERTEXT_BYTES;

/// Bytes of the checksum appended to a published key.
///
/// Base64 detects no error of its own, so a key that lost or gained a character
/// in a copy-paste would otherwise arrive as an encapsulation key that parses
/// and encrypts to nobody. Four bytes make that a named refusal instead.
const CHECKSUM_BYTES: usize = 4;

/// Bytes of the random Argon2id salt stored at the head of a private key file.
///
/// Random rather than derived: there is no container here to hash, and two
/// people who choose the same passphrase must still get different key files.
const IDENTITY_SALT_BYTES: usize = 32;

/// Bytes of the stored Argon2id profile: memory, passes, lanes.
const IDENTITY_PROFILE_BYTES: usize = 3;

/// Bytes of the stored XChaCha20 nonce.
const IDENTITY_NONCE_BYTES: usize = 24;

/// Bytes of the Poly1305 tag on the sealed seed.
const TAG_BYTES: usize = 16;

/// Bytes of a private key file after decoding.
const IDENTITY_BLOB_BYTES: usize =
    IDENTITY_SALT_BYTES + IDENTITY_PROFILE_BYTES + IDENTITY_NONCE_BYTES + SEED_BYTES + TAG_BYTES;

/// Bytes of the fingerprint a user compares out of band.
const FINGERPRINT_BYTES: usize = 8;

/// The alphabet a fingerprint is written in.
///
/// Base32 without the letters and digits that are read for one another in a
/// handwritten or spoken comparison, which is the only way a fingerprint is
/// ever used: `0`/`O`, `1`/`I`/`L` and `8`/`B` are all absent.
const FINGERPRINT_ALPHABET: &[u8; 32] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789#@";

/// Symbols between the dashes of a printed fingerprint.
const FINGERPRINT_GROUP: usize = 4;

/// Everything that can go wrong around a key pair.
#[derive(Debug)]
pub enum KemError {
    /// The system random number generator could not be read.
    ///
    /// Fatal rather than papered over, for the same reason it is in the
    /// container generator: every fallback source is one an adversary can
    /// reproduce, and a key pair drawn from a guessable seed is one they hold.
    Entropy(String),
    /// The file is not a key file of the kind that was asked for.
    Armor(ArmorError),
    /// The label was right but the material behind it is not a key.
    ///
    /// A truncated file, a corrupted one, or an encapsulation key the scheme
    /// itself refuses.
    MalformedKey,
    /// The label and the length were right but the checksum does not match.
    ///
    /// Told apart from [`KemError::MalformedKey`] because it means something a
    /// user can act on: the file is a public key that was damaged in transit,
    /// so the copy is bad rather than the key.
    ChecksumMismatch,
    /// The passphrase did not open this private key file.
    ///
    /// Reported separately from every other failure on purpose; see
    /// [`Identity::open`] for why that is not the oracle the extraction path
    /// avoids.
    WrongPassphrase,
    /// Argon2id stretching of the file passphrase failed.
    Kdf(KdfError),
    /// HKDF-SHA3-512 expansion failed.
    Expand(ExpandError),
    /// The cipher refused to seal the private key.
    Aead(AEADError),
}

impl fmt::Display for KemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KemError::Entropy(message) => write!(
                f,
                "could not read the system random number generator, and a key pair must not be \
                 generated without it: {message}"
            ),
            KemError::Armor(err) => write!(f, "{err}"),
            KemError::MalformedKey => write!(f, "the key material is damaged or incomplete"),
            KemError::ChecksumMismatch => write!(
                f,
                "this public key did not survive being copied: its checksum does not match, so \
                 ask for it again rather than encrypt to it"
            ),
            KemError::WrongPassphrase => {
                write!(f, "the passphrase did not unlock this private key file")
            }
            KemError::Kdf(err) => write!(f, "{err}"),
            KemError::Expand(err) => write!(f, "{err}"),
            KemError::Aead(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for KemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KemError::Armor(err) => Some(err),
            KemError::Kdf(err) => Some(err),
            KemError::Expand(err) => Some(err),
            KemError::Aead(err) => Some(err),
            KemError::Entropy(_)
            | KemError::MalformedKey
            | KemError::ChecksumMismatch
            | KemError::WrongPassphrase => None,
        }
    }
}

impl From<ArmorError> for KemError {
    fn from(err: ArmorError) -> Self {
        KemError::Armor(err)
    }
}

impl From<KdfError> for KemError {
    fn from(err: KdfError) -> Self {
        KemError::Kdf(err)
    }
}

impl From<ExpandError> for KemError {
    fn from(err: ExpandError) -> Self {
        KemError::Expand(err)
    }
}

impl From<AEADError> for KemError {
    fn from(err: AEADError) -> Self {
        KemError::Aead(err)
    }
}

impl From<XWingError> for KemError {
    fn from(err: XWingError) -> Self {
        match err {
            XWingError::Entropy(message) => KemError::Entropy(message),
            XWingError::WrongLength | XWingError::MalformedKey => KemError::MalformedKey,
        }
    }
}

/// A recipient's public key: what a sender needs and nothing else.
///
/// Not secret and deliberately [`Clone`]: it is meant to be published, pasted
/// into a profile and sent over any channel at all. What it cannot do is
/// decapsulate, so holding one gives no way to read anything.
#[derive(Clone)]
pub struct RecipientKey(XWingEncapsulationKey);

impl RecipientKey {
    /// Reads a public key file.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Armor`] when the line is not a public key file of
    /// this version, [`KemError::ChecksumMismatch`] when the file was damaged
    /// in transit, and [`KemError::MalformedKey`] when the material behind a
    /// correct label is the wrong length or is refused by the scheme.
    pub fn from_public_file(text: &str) -> Result<Self, KemError> {
        let bytes = decode_labelled(RECIPIENT_LABEL, text)?;

        if bytes.len() != RECIPIENT_KEY_BYTES {
            return Err(KemError::MalformedKey);
        }

        let (key, checksum) = bytes.split_at(ENCAPSULATION_KEY_BYTES);

        // Checked before the key is parsed: a damaged file that still happens
        // to parse is the case this exists to catch, and it must be reported as
        // damage rather than as a key.
        if checksum != checksum_of(key) {
            return Err(KemError::ChecksumMismatch);
        }

        XWingEncapsulationKey::from_bytes(key)
            .map(Self)
            .map_err(KemError::from)
    }

    /// Writes this key as the one line a public key file holds.
    pub fn to_public_file(&self) -> String {
        let key = self.0.to_bytes();

        let mut bytes = Vec::with_capacity(RECIPIENT_KEY_BYTES);
        bytes.extend_from_slice(&key);
        bytes.extend_from_slice(&checksum_of(&key));

        encode_labelled(RECIPIENT_LABEL, &bytes)
    }

    /// The fingerprint of this key, for comparing out of band.
    ///
    /// # Why a fingerprint is the whole of this mode's authenticity
    ///
    /// A key encapsulation establishes a secret with *the key it was given*. It
    /// says nothing about whose key that is. Nothing in a published file is
    /// self-authenticating, and this program has no directory, no signature
    /// chain and no third party to ask - so the one defence against being
    /// handed somebody else's key is the recipient reading their fingerprint
    /// aloud and the sender checking that it is the one they hold.
    ///
    /// Short enough to compare over a telephone, and dashed into groups because
    /// a comparison that is unpleasant to make is one that quietly stops being
    /// made.
    pub fn fingerprint(&self) -> String {
        let digest = Sha3_256::digest(self.to_public_file().as_bytes());

        let mut symbols = String::new();
        let mut accumulator = 0u16;
        let mut bits = 0u32;

        for &byte in digest.iter().take(FINGERPRINT_BYTES) {
            accumulator = (accumulator << 8) | u16::from(byte);
            bits += 8;

            while bits >= 5 {
                bits -= 5;
                let index = usize::from((accumulator >> bits) & 0x1F);

                if !symbols.is_empty()
                    && symbols.len() % (FINGERPRINT_GROUP + 1) == FINGERPRINT_GROUP
                {
                    symbols.push('-');
                }
                symbols.push(char::from(FINGERPRINT_ALPHABET[index]));
            }
        }

        symbols
    }

    /// Draws a fresh secret for this recipient and derives the message keys.
    ///
    /// Returns the ciphertext the recipient decapsulates and the subkeys the
    /// sender encrypts under. The shared secret itself never leaves this
    /// function: it is expanded and wiped before the call returns, so no caller
    /// has to be trusted to look after it.
    ///
    /// # Why the randomness is not the caller's
    ///
    /// The generative container mode holds a seeded generator whose state is
    /// key material of its own — an adversary who reproduces it can redraw the
    /// container and read the carrier bits off it. Drawing the encapsulation
    /// randomness from that same generator would make the message key a
    /// function of the texture seed, so one compromise would yield both. A
    /// separate read of the system generator costs nothing and keeps the two
    /// failures independent: recovering the texture seed then yields the
    /// ciphertext and still not the message.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Entropy`] when the system generator cannot be read,
    /// and [`KemError::Expand`] if HKDF refuses an output length.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, DerivedKeys), KemError> {
        let (ciphertext, shared) = self.0.encapsulate()?;

        let secret = SharedSecret::new(*shared);
        drop(shared);

        let keys = expand_shared_secret(&secret)?;
        drop(secret);

        Ok((ciphertext, keys))
    }
}

/// A recipient's private key, and the only thing that can read what was sent to
/// it.
///
/// Holds an X-Wing decapsulation key, which wipes its own material on drop. The
/// type implements neither [`Clone`] nor [`Debug`], for the reasons every other
/// key type in this crate does not.
pub struct Identity(XWingDecapsulationKey);

// The only field is an `XWingDecapsulationKey`, which wipes its secret material.
impl zeroize::ZeroizeOnDrop for Identity {}

impl Identity {
    /// Draws a fresh key pair from the system random number generator.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Entropy`] when the system generator cannot be read.
    /// There is no fallback, on purpose.
    pub fn generate() -> Result<Self, KemError> {
        XWingDecapsulationKey::generate()
            .map(Self)
            .map_err(KemError::from)
    }

    /// The public half, for publishing.
    pub fn recipient(&self) -> RecipientKey {
        RecipientKey(self.0.encapsulation_key())
    }

    /// The fingerprint of this identity's public half.
    pub fn fingerprint(&self) -> String {
        self.recipient().fingerprint()
    }

    /// Seals this identity under `passphrase` and returns the private key file.
    ///
    /// The passphrase is stretched by Argon2id against a random salt, at the
    /// cost `kdf` reports - which is written into the file rather than compiled
    /// into the reader, so a later release can raise it without making the
    /// files already on disk unreadable. The resulting master key is expanded
    /// exactly as a container's is, and the seed is sealed with
    /// XChaCha20-Poly1305 under the identity associated data, so a key file and
    /// a container ciphertext can never be opened as each other.
    ///
    /// The salt and the nonce are both drawn fresh here, on every call. Two
    /// seals of one identity are therefore different files, and the nonce is
    /// never reused under a key even if the same passphrase and salt somehow
    /// were.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Entropy`] when the salt or the nonce cannot be
    /// drawn, [`KemError::Kdf`] when the passphrase is empty or Argon2id
    /// refuses it, [`KemError::Expand`] on an HKDF failure, and
    /// [`KemError::Aead`] when the cipher refuses.
    pub fn seal(
        &self,
        passphrase: &[u8],
        kdf: &dyn KeyDeriver,
        cipher: &dyn AEADCipher,
    ) -> Result<String, KemError> {
        let mut salt = [0u8; IDENTITY_SALT_BYTES];
        SysRng
            .try_fill_bytes(&mut salt)
            .map_err(|err| KemError::Entropy(err.to_string()))?;

        let mut nonce = [0u8; IDENTITY_NONCE_BYTES];
        SysRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| KemError::Entropy(err.to_string()))?;

        let profile = kdf.profile().to_bytes();
        let keys = Self::file_keys(passphrase, &salt, kdf)?;

        // The cost is bound into the tag, so a file whose profile bytes were
        // edited downward fails to open rather than opening cheaply.
        let aad = identity_aad(&profile);

        let sealed = cipher.encrypt(keys.enc_key(), &nonce, self.0.seed().as_slice(), &aad)?;
        drop(keys);

        let mut blob = Vec::with_capacity(IDENTITY_BLOB_BYTES);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&profile);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&sealed);

        Ok(encode_labelled(IDENTITY_LABEL, &blob))
    }

    /// Reads a private key file and unlocks it with `passphrase`.
    ///
    /// # Why a wrong passphrase is reported as such
    ///
    /// Everything downstream of this call collapses into one sentence, because
    /// distinguishing a wrong key from a container that carries nothing is the
    /// oracle an attacker holding an intercepted image wants. This call is not
    /// downstream of anything: it reads a file the user owns and says whether
    /// its own tag verified. Whoever holds a copy of the file can answer that
    /// question offline, with or without this program, and the answer says
    /// nothing whatever about any container. Folding it into the extraction
    /// sentence would hide nothing and would leave a user who mistyped their
    /// passphrase with no way to tell that from an empty image.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Armor`] when the line is not a private key file of
    /// this version, [`KemError::MalformedKey`] when the material behind a
    /// correct label is the wrong length, [`KemError::WrongPassphrase`] when
    /// the tag does not verify, and [`KemError::Kdf`] or [`KemError::Expand`]
    /// when a derivation step fails.
    pub fn open(text: &str, passphrase: &[u8], cipher: &dyn AEADCipher) -> Result<Self, KemError> {
        let blob = decode_labelled(IDENTITY_LABEL, text)?;

        if blob.len() != IDENTITY_BLOB_BYTES {
            return Err(KemError::MalformedKey);
        }

        let (salt, rest) = blob.split_at(IDENTITY_SALT_BYTES);
        let (profile_bytes, rest) = rest.split_at(IDENTITY_PROFILE_BYTES);
        let (nonce_bytes, sealed) = rest.split_at(IDENTITY_NONCE_BYTES);

        // The cost the file was written at, not the one this build would
        // choose: a file sealed by an older release opens at the parameters it
        // was sealed with, which is the whole reason they are stored.
        let profile = Argon2Profile::from_bytes(
            profile_bytes
                .try_into()
                .map_err(|_| KemError::MalformedKey)?,
        )
        .ok_or(KemError::MalformedKey)?;

        let nonce: &[u8; IDENTITY_NONCE_BYTES] =
            nonce_bytes.try_into().map_err(|_| KemError::MalformedKey)?;

        let keys = Self::file_keys(passphrase, salt, &profile.deriver())?;

        let seed = cipher
            .decrypt(keys.enc_key(), nonce, sealed, &identity_aad(profile_bytes))
            .map_err(|_| KemError::WrongPassphrase)?;
        drop(keys);

        let seed: &[u8; SEED_BYTES] = seed
            .as_slice()
            .try_into()
            // Unreachable: the length was checked before the tag verified it.
            .map_err(|_| KemError::MalformedKey)?;

        Ok(Self(XWingDecapsulationKey::from_seed(seed)))
    }

    /// Recovers the message keys a sender encapsulated to this identity.
    ///
    /// # Why this cannot fail on a wrong ciphertext
    ///
    /// ML-KEM decapsulation is total. Fed a ciphertext that was not
    /// encapsulated to this key it does not report an error: it returns a
    /// pseudorandom secret derived from the key's own rejection value, which is
    /// the implicit-rejection design of FIPS 203. A wrong identity therefore
    /// costs exactly as much work as the right one and surfaces one step later,
    /// as a Poly1305 tag that does not verify — the same failure a wrong
    /// password produces, along the same path and in the same time.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::MalformedKey`] when `ciphertext` is not
    /// [`KEM_CIPHERTEXT_BYTES`] long, and [`KemError::Expand`] if HKDF refuses
    /// an output length.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<DerivedKeys, KemError> {
        let shared = self.0.decapsulate(ciphertext)?;

        let secret = SharedSecret::new(*shared);
        drop(shared);

        let keys = expand_shared_secret(&secret)?;
        drop(secret);

        Ok(keys)
    }

    /// The subkeys a private key file is sealed under.
    ///
    /// A file passphrase is a password like any other and takes the password
    /// path: Argon2id, then the ordinary expansion. It does *not* go through
    /// [`expand_shared_secret`], which exists for secrets a key exchange
    /// established; what keeps this use of the password path apart from a
    /// container's is [`STENOXIDE_IDENTITY_AAD`] on the tag.
    ///
    /// # Errors
    ///
    /// Returns [`KemError::Kdf`] when the passphrase is empty or Argon2id
    /// refuses it, and [`KemError::Expand`] on an HKDF failure.
    fn file_keys(
        passphrase: &[u8],
        salt: &[u8],
        kdf: &dyn KeyDeriver,
    ) -> Result<DerivedKeys, KemError> {
        let master_key = kdf.derive_with_salt(passphrase, salt)?;
        let keys = expand_master_key(&master_key)?;
        drop(master_key);

        Ok(keys)
    }
}

/// The checksum appended to a published key.
///
/// The leading bytes of a hash of the key, which is enough for what it is for:
/// catching a copy that lost or gained characters, not resisting an adversary
/// who can rewrite the whole line. Anybody who can do that can substitute a key
/// of their own, and the fingerprint is what answers them.
fn checksum_of(key: &[u8]) -> [u8; CHECKSUM_BYTES] {
    let digest = Sha3_256::digest(key);

    let mut checksum = [0u8; CHECKSUM_BYTES];
    checksum.copy_from_slice(&digest[..CHECKSUM_BYTES]);
    checksum
}

/// The associated data a private key file is sealed under.
///
/// The constant string that separates key files from containers, with the
/// stored cost parameters appended so that they cannot be edited without the
/// tag noticing.
fn identity_aad(profile: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(STENOXIDE_IDENTITY_AAD.len() + profile.len());
    aad.extend_from_slice(STENOXIDE_IDENTITY_AAD);
    aad.extend_from_slice(profile);
    aad
}

#[cfg(test)]
mod tests {
    // The crate-wide bans on panicking helpers reach into `cfg(test)` code as
    // well. A test that cannot panic cannot fail, so they are lifted here and
    // only here.
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]

    use super::*;

    use crate::crypto::aead::XChaCha20Poly1305Cipher;
    use crate::crypto::kdf::Argon2Kdf;

    /// The passphrase the sealed files below are locked with.
    const PASSPHRASE: &[u8] = b"a local passphrase, not the message password";

    /// The production cipher; nothing here substitutes it.
    fn cipher() -> XChaCha20Poly1305Cipher {
        XChaCha20Poly1305Cipher::new()
    }

    /// The cheap deriver, for the same reason every other suite uses it.
    fn kdf() -> Argon2Kdf {
        Argon2Kdf::low_cost_for_tests()
    }

    /// A sender encapsulates, the recipient decapsulates, and the two agree.
    ///
    /// The whole mode in five lines: the sender holds only the public file, the
    /// recipient only the private one, and neither ever saw the other's.
    #[test]
    fn a_secret_established_by_one_side_is_recovered_by_the_other() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let published = identity.recipient().to_public_file();

        let recipient =
            RecipientKey::from_public_file(&published).expect("our own public file must parse");
        let (ciphertext, sent) = recipient.encapsulate().expect("encapsulation must succeed");

        assert_eq!(ciphertext.len(), KEM_CIPHERTEXT_BYTES);

        let received = identity
            .decapsulate(&ciphertext)
            .expect("decapsulation must succeed");

        assert_eq!(sent.enc_key(), received.enc_key());
        assert_eq!(sent.nonce(), received.nonce());
        assert_eq!(sent.stc_seed(), received.stc_seed());
    }

    /// Every encapsulation to one key draws a different secret.
    ///
    /// The property the whole mode rests on: the key is fresh per message and
    /// owes nothing to the container, so hiding two messages in two copies of
    /// one image is harmless where the password modes would collapse.
    #[test]
    fn two_encapsulations_to_one_recipient_share_nothing() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let recipient = identity.recipient();

        let (first_ct, first) = recipient.encapsulate().expect("encapsulation must succeed");
        let (second_ct, second) = recipient.encapsulate().expect("encapsulation must succeed");

        assert_ne!(first_ct, second_ct);
        assert_ne!(first.enc_key(), second.enc_key());
        assert_ne!(
            first.nonce(),
            second.nonce(),
            "a repeated nonce is the one failure this mode exists to make impossible"
        );
    }

    /// A wrong identity produces a key rather than an error, and the key is
    /// wrong.
    ///
    /// The implicit rejection of FIPS 203, asserted rather than assumed: it is
    /// what keeps a wrong identity from being distinguishable, from a caller's
    /// point of view or from a stopwatch's.
    #[test]
    fn a_wrong_identity_decapsulates_to_the_wrong_key_and_not_to_a_failure() {
        let owner = Identity::generate().expect("the system generator must be readable");
        let stranger = Identity::generate().expect("the system generator must be readable");

        let (ciphertext, sent) = owner
            .recipient()
            .encapsulate()
            .expect("encapsulation must succeed");

        let recovered = stranger
            .decapsulate(&ciphertext)
            .expect("decapsulation must not report a failure, whatever the key");

        assert_ne!(sent.enc_key(), recovered.enc_key());
    }

    /// A ciphertext of the wrong length is refused before any key exists.
    #[test]
    fn a_ciphertext_of_the_wrong_length_is_refused() {
        let identity = Identity::generate().expect("the system generator must be readable");

        for length in [0usize, KEM_CIPHERTEXT_BYTES - 1, KEM_CIPHERTEXT_BYTES + 1] {
            let error = identity
                .decapsulate(&vec![0u8; length])
                .map(|_| ())
                .expect_err("a ciphertext of the wrong length must be refused");

            assert!(matches!(error, KemError::MalformedKey), "got: {error:?}");
        }
    }

    /// A private key file round-trips, and the identity it yields is the one
    /// that was sealed.
    #[test]
    fn a_sealed_identity_is_the_identity_that_was_sealed() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        assert!(file.starts_with(IDENTITY_LABEL));
        assert!(file.ends_with('\n'));

        let reopened =
            Identity::open(&file, PASSPHRASE, &cipher()).expect("unlocking must succeed");

        // The public halves agreeing is the observable form of "the same key":
        // one follows from the seed, and there is no accessor for the seed.
        assert_eq!(
            reopened.recipient().to_public_file(),
            identity.recipient().to_public_file()
        );

        // And it decapsulates what was sent to the original.
        let (ciphertext, sent) = identity
            .recipient()
            .encapsulate()
            .expect("encapsulation must succeed");
        let received = reopened
            .decapsulate(&ciphertext)
            .expect("decapsulation must succeed");
        assert_eq!(sent.enc_key(), received.enc_key());
    }

    /// Two seals of one identity differ, because the salt is drawn per file.
    #[test]
    fn two_seals_of_one_identity_are_not_the_same_file() {
        let identity = Identity::generate().expect("the system generator must be readable");

        let first = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");
        let second = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        assert_ne!(first, second, "the salt must be drawn per file");

        for file in [&first, &second] {
            assert!(Identity::open(file, PASSPHRASE, &cipher()).is_ok());
        }
    }

    /// A wrong passphrase, a damaged file and an empty passphrase each say what
    /// they are.
    #[test]
    fn a_private_key_file_that_will_not_open_says_why() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        let wrong = Identity::open(&file, b"not the passphrase", &cipher())
            .map(|_| ())
            .expect_err("a wrong passphrase must not unlock the file");
        assert!(matches!(wrong, KemError::WrongPassphrase), "got: {wrong:?}");

        let empty = Identity::open(&file, &[], &cipher())
            .map(|_| ())
            .expect_err("an empty passphrase must be refused by the deriver");
        assert!(matches!(empty, KemError::Kdf(_)), "got: {empty:?}");

        // A file of the right shape whose bytes were altered fails the tag, not
        // the length check: the salt and the sealed seed are both covered.
        let mut blob = decode_labelled(IDENTITY_LABEL, &file).expect("our own file must decode");
        blob[0] ^= 0x40;
        let tampered = Identity::open(
            &encode_labelled(IDENTITY_LABEL, &blob),
            PASSPHRASE,
            &cipher(),
        )
        .map(|_| ())
        .expect_err("a tampered file must not unlock");
        assert!(
            matches!(tampered, KemError::WrongPassphrase),
            "got: {tampered:?}"
        );
    }

    /// A file of the wrong kind, or of the wrong length, is refused by name.
    #[test]
    fn the_two_files_are_not_interchangeable() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let public = identity.recipient().to_public_file();
        let private = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        let as_identity = Identity::open(&public, PASSPHRASE, &cipher())
            .map(|_| ())
            .expect_err("a public key is not an identity");
        assert!(
            matches!(as_identity, KemError::Armor(ArmorError::WrongLabel { .. })),
            "got: {as_identity:?}"
        );

        let as_recipient = RecipientKey::from_public_file(&private)
            .map(|_| ())
            .expect_err("an identity file is not a public key");
        assert!(
            matches!(as_recipient, KemError::Armor(ArmorError::WrongLabel { .. })),
            "got: {as_recipient:?}"
        );

        // Right label, wrong length, on both sides.
        let truncated_public = encode_labelled(RECIPIENT_LABEL, &[0u8; 16]);
        assert!(matches!(
            RecipientKey::from_public_file(&truncated_public).map(|_| ()),
            Err(KemError::MalformedKey)
        ));

        let truncated_private = encode_labelled(IDENTITY_LABEL, &[0u8; 16]);
        assert!(matches!(
            Identity::open(&truncated_private, PASSPHRASE, &cipher()).map(|_| ()),
            Err(KemError::MalformedKey)
        ));
    }

    /// A file written by the earlier key scheme is refused by name, not parsed.
    ///
    /// The format label carries its version for exactly this reason: nothing in
    /// the current scheme can make sense of a v1 file's bytes, and a reader
    /// that tried to would be guessing. The refusal is unambiguous, which is
    /// what lets a v1 file be called v1 without a reader deciding it was
    /// something else.
    #[test]
    fn a_file_from_the_earlier_scheme_is_refused_by_label() {
        // The v1 label the earlier scheme wrote, with a plausible body: the
        // point is that the label alone refuses the file before its length or
        // its checksum is ever consulted.
        let public_v1 = "stenoxide-recipient-v1:AAAA";
        let error = RecipientKey::from_public_file(public_v1)
            .map(|_| ())
            .expect_err("a v1 public key must be refused");
        assert!(
            matches!(error, KemError::Armor(ArmorError::WrongLabel { .. })),
            "got: {error:?}"
        );

        let private_v1 = "stenoxide-identity-v1:AAAA";
        let error = Identity::open(private_v1, PASSPHRASE, &cipher())
            .map(|_| ())
            .expect_err("a v1 identity must be refused");
        assert!(
            matches!(error, KemError::Armor(ArmorError::WrongLabel { .. })),
            "got: {error:?}"
        );
    }

    /// A public key file is one pasteable line of the size X-Wing asks
    /// for.
    #[test]
    fn a_public_key_file_is_one_line() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity.recipient().to_public_file();

        assert_eq!(file.matches('\n').count(), 1);
        assert!(file.ends_with('\n'));
        assert!(file.starts_with(RECIPIENT_LABEL));
        assert_eq!(
            decode_labelled(RECIPIENT_LABEL, &file)
                .expect("our own file must decode")
                .len(),
            RECIPIENT_KEY_BYTES
        );
    }

    /// Every failure explains itself, and the chain of causes is wired.
    #[test]
    fn every_failure_explains_itself() {
        let messages = [
            KemError::Entropy("no device".to_owned()).to_string(),
            KemError::MalformedKey.to_string(),
            KemError::WrongPassphrase.to_string(),
            KemError::from(ArmorError::Malformed).to_string(),
            KemError::from(KdfError::EmptyPassword).to_string(),
            KemError::from(ExpandError::HkdfError("too long".to_owned())).to_string(),
            KemError::from(AEADError::AuthenticationFailed).to_string(),
        ];

        for message in &messages {
            assert!(!message.is_empty());
        }
        assert!(messages[0].contains("no device"));
        assert!(messages[2].contains("passphrase"));

        assert!(std::error::Error::source(&KemError::from(ArmorError::Malformed)).is_some());
        assert!(std::error::Error::source(&KemError::MalformedKey).is_none());
        assert!(std::error::Error::source(&KemError::WrongPassphrase).is_none());
        assert!(std::error::Error::source(&KemError::Entropy("x".to_owned())).is_none());
    }

    /// A file records the cost it was sealed at, and opens at that cost.
    ///
    /// The property that lets the parameters be raised later without stranding
    /// the files already on disk: the reader takes them from the file rather
    /// than from whatever this build would have chosen.
    #[test]
    fn a_file_is_opened_at_the_cost_it_was_sealed_at() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        let blob = decode_labelled(IDENTITY_LABEL, &file).expect("our own file must decode");
        let stored = &blob[IDENTITY_SALT_BYTES..IDENTITY_SALT_BYTES + IDENTITY_PROFILE_BYTES];

        assert_eq!(
            stored,
            kdf().profile().to_bytes(),
            "the file must record the cost it was sealed at, not the compiled-in one"
        );

        // And opening it does not consult the production cost: this suite would
        // not finish in reasonable time if it did.
        assert!(Identity::open(&file, PASSPHRASE, &cipher()).is_ok());
    }

    /// A file whose stored cost was edited does not open.
    ///
    /// The reason the three bytes are bound into the tag: lowering them is the
    /// cheap way to attack a stolen key file, and it has to fail before any
    /// stretching happens rather than succeed at a cost the attacker chose.
    #[test]
    fn a_file_whose_cost_was_edited_does_not_open() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        let mut blob = decode_labelled(IDENTITY_LABEL, &file).expect("our own file must decode");
        // A profile the reader accepts, and one Argon2id itself accepts: the
        // failure has to come from the tag rather than from either of them
        // refusing the numbers, or this would pass for the wrong reason.
        blob[IDENTITY_SALT_BYTES + 1] = kdf().profile().to_bytes()[1] + 1;

        let error = Identity::open(
            &encode_labelled(IDENTITY_LABEL, &blob),
            PASSPHRASE,
            &cipher(),
        )
        .map(|_| ())
        .expect_err("a file whose cost was lowered must not open");

        assert!(matches!(error, KemError::WrongPassphrase), "got: {error:?}");
    }

    /// A profile of zeroes, or one asking for more memory than any build
    /// writes, is refused rather than acted on.
    #[test]
    fn an_impossible_cost_is_refused() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity
            .seal(PASSPHRASE, &kdf(), &cipher())
            .expect("sealing must succeed");

        let blob = decode_labelled(IDENTITY_LABEL, &file).expect("our own file must decode");

        // A zero in any field, and a memory cost above the ceiling: neither is
        // a file this project ever wrote.
        for (offset, value) in [(0usize, 0u8), (1, 0), (2, 0), (0, 23)] {
            let mut damaged = blob.clone();
            damaged[IDENTITY_SALT_BYTES + offset] = value;

            let error = Identity::open(
                &encode_labelled(IDENTITY_LABEL, &damaged),
                PASSPHRASE,
                &cipher(),
            )
            .map(|_| ())
            .expect_err("an impossible cost must be refused");

            assert!(matches!(error, KemError::MalformedKey), "got: {error:?}");
        }
    }

    /// A published key carries a checksum, and a damaged copy is named as one.
    ///
    /// Base64 detects nothing by itself, so without this a key that lost a
    /// character in a chat window would be encrypted to and never read.
    #[test]
    fn a_damaged_public_key_is_reported_as_damaged() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let file = identity.recipient().to_public_file();

        let mut blob = decode_labelled(RECIPIENT_LABEL, &file).expect("our own file must decode");
        assert_eq!(blob.len(), RECIPIENT_KEY_BYTES);

        blob[0] ^= 0x40;

        let error = RecipientKey::from_public_file(&encode_labelled(RECIPIENT_LABEL, &blob))
            .map(|_| ())
            .expect_err("a damaged public key must be refused");

        assert!(
            matches!(error, KemError::ChecksumMismatch),
            "got: {error:?}"
        );
        assert!(error.to_string().contains("checksum"));
    }

    /// A fingerprint is stable, short, and different for different keys.
    ///
    /// What a user reads aloud to check they hold the key they think they do:
    /// it has to be the same every time it is printed and different for
    /// everyone else's key, or the comparison means nothing.
    #[test]
    fn a_fingerprint_identifies_one_key_and_no_other() {
        let identity = Identity::generate().expect("the system generator must be readable");
        let other = Identity::generate().expect("the system generator must be readable");

        let fingerprint = identity.fingerprint();

        assert_eq!(fingerprint, identity.fingerprint(), "it must be stable");
        assert_eq!(
            fingerprint,
            identity.recipient().fingerprint(),
            "the identity and its public half must print the same one"
        );
        assert_ne!(fingerprint, other.fingerprint());

        // Short enough to read out, and grouped so that it can be.
        assert!(fingerprint.len() <= 20, "got: {fingerprint}");
        assert!(fingerprint.contains('-'), "got: {fingerprint}");

        // And it survives the round trip through a published file, which is the
        // form the person comparing it actually holds.
        let published = RecipientKey::from_public_file(&identity.recipient().to_public_file())
            .expect("our own public file must parse");
        assert_eq!(published.fingerprint(), fingerprint);
    }
}
