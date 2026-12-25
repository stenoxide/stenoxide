//! Layer 5 — pipeline orchestration.
//!
//! Chains layers 1 to 4 with explicit ownership transfer at every step, so
//! each sensitive buffer is dropped and zeroed at the earliest possible point.
//! The extraction path needs no cost map: STC decoding operates on the
//! syndrome of all pixels rather than on a stored position list.
//!
//! # The ownership chain
//!
//! Every step of [`EmbedPipeline::embed`] carries a comment explaining what it
//! hands over and what the borrow checker guarantees at that point. Two of those
//! guarantees are the reason this layer is written the way it is:
//!
//! - **Nothing sensitive outlives its use.** The password dies with the master
//!   key derivation, the master key with its expansion, the plaintext with its
//!   encryption, the ciphertext and the subkeys with the trellis pass. Each is
//!   moved into a scope that ends at that point rather than kept in a variable
//!   the rest of the function could still read.
//! - **The cost map and the samples cannot disagree.** `CostMap<'img>` holds the
//!   borrow of the image, so `pixels_mut()` does not compile while the map is
//!   alive. Embedding into pixels whose costs were computed from different
//!   samples is exactly the mistake that would steer changes into the wrong
//!   regions, and here it is a compile error rather than a convention.
//!
//! # What travels in the container
//!
//! Nothing but bits. No metadata, no salt, no length prefix outside the frame
//! described in `frame`: the salt is recomputed from the image and the
//! permutation seed is derived from it. The payload is the nonce, computed from
//! the message, followed by the ciphertext, and the only thing the receiver is
//! told is how many of those bytes to decode.

pub mod error;

// Readable inside the crate rather than private to this module: `generate`
// writes containers of its own and there is one function in this workspace that
// turns a sample buffer into a PNG on disk.
pub(crate) mod frame;

// The fragment format that lets one payload span several containers. Private
// to the pipeline: the split is an operation of this layer, and nothing below
// it needs to know a payload was ever cut up.
pub(crate) mod split;

// The threshold format, which trades capacity for the tolerance of a lost
// container. Private for the same reason the fragment format is.
pub(crate) mod threshold;

#[cfg(feature = "pqc")]
pub mod embed_for_recipient;

use std::path::Path;

use zeroize::Zeroizing;

use crate::cost::hill::{CostError, HillCostProvider};
use crate::cost::CostProvider;
use crate::crypto::aead::{
    compress, compress_and_seal, decompress, open_and_decompress, AEADCipher, AEADError,
    CryptoError, XChaCha20Poly1305Cipher, SYNTHETIC_NONCE_BYTES,
};
use crate::crypto::expand::{expand_master_key, DerivedKeys};
use crate::crypto::kdf::{Argon2Kdf, KeyDeriver};
#[cfg(feature = "pqc")]
use crate::crypto::kem::Identity;
use crate::generate::read_generated;
#[cfg(feature = "pqc")]
use crate::generate::{read_generated_for_recipient, read_key_transport};
use crate::image_io::buffer::{CoverSource, ImageBuffer};
use crate::image_io::phash::{
    compute_stable_phash, phash_salt_hypotheses, recover_phash_salt, PHashError, PHashSalt,
};
use crate::image_io::validate::load_and_validate;
use crate::stego::permute::generate_pixel_permutation;
use crate::stego::sizer::{
    compute_capacity, validate_payload_fits, EmbeddingMode, SizerError, MAC_OVERHEAD_BYTES,
};
use crate::stego::stc::{stc_decode_safe, stc_encode_safe, StcConfig};

pub use crate::pipeline::error::{OutputError, PipelineError};

#[cfg(feature = "pqc")]
pub use crate::pipeline::embed_for_recipient::embed_for_recipient;

/// Ciphertext bytes decoded provisionally to tell two salt hypotheses apart.
///
/// The figure comes from [`recover_phash_salt`], which decrypts the head of this
/// prefix with the raw XChaCha20 keystream and looks for a Zstandard frame magic
/// number. Sixty-four bytes is one XChaCha20 block, and nothing shorter would
/// let the discriminator seek past the block the AEAD reserves for its one-time
/// MAC key.
const PROVISIONAL_PREFIX_BYTES: usize = 64;

/// What a piece of a set costs on its way into a container, over its own header
/// and the frame.
///
/// It takes the ordinary path, which compresses it again — Zstandard adds up to
/// eighteen bytes to data it cannot shrink, at the largest size a container
/// admits — and the fit check of that path counts the tag the sizer has already
/// charged.
const PIECE_OVERHEAD_BYTES: usize = 18 + MAC_OVERHEAD_BYTES;

/// What one embedding operation did to the container.
///
/// A measurement of the finished stego image, not a receipt the receiver needs:
/// none of these numbers travels with the payload, and the extraction path
/// recomputes everything it needs from the image itself.
#[derive(Debug)]
pub struct EmbedReport {
    /// Positions whose carrier bit the trellis flipped, across both regions of
    /// the frame.
    pub pixels_modified: usize,
    /// Ciphertext bytes embedded, tag included.
    ///
    /// The compressed and encrypted size, not the length of the message the
    /// caller handed in: the plaintext length is not something the container
    /// carries, and reporting it here would suggest otherwise.
    pub payload_bytes: usize,
    /// Bits embedded per pixel of the container, frame header included.
    ///
    /// The figure the security of the scheme rests on. It is bounded by
    /// [`crate::stego::stc::MAX_BPP`] on each region of the frame, so it can
    /// never reach that ceiling over the image as a whole.
    pub effective_bpp: f32,
    /// Dimensions of the container as `(width, height)`, in pixels.
    pub image_dimensions: (u32, u32),
}

/// What one extraction operation recovered.
#[derive(Debug)]
pub struct ExtractReport {
    /// Ciphertext bytes recovered from the container, tag included.
    ///
    /// Counted before decryption and decompression, so it measures how much of
    /// the container was in use rather than how long the message is — the caller
    /// already holds the plaintext and can measure that itself.
    pub payload_bytes: usize,
}

/// The orchestrator of layers 1 to 4.
///
/// Generic over the three components that have a choice of implementation, so
/// that a test can substitute a cheap key deriver or a stub cost model without
/// any of the code below knowing. The production instantiation is built by
/// [`EmbedPipeline::default_secure`].
pub struct EmbedPipeline<KDF, AEAD, COST> {
    /// Password stretching. Argon2id in production.
    kdf: KDF,
    /// Authenticated encryption. XChaCha20-Poly1305 in production.
    aead: AEAD,
    /// Per-pixel embedding costs. HILL in production.
    cost: COST,
}

impl<KDF, AEAD, COST> EmbedPipeline<KDF, AEAD, COST> {
    /// Assembles a pipeline from its three components.
    ///
    /// Unconstrained on purpose: the bounds belong on the operations, not on
    /// construction, so that a caller can hold a pipeline built from anything
    /// and only meet the requirements when it embeds or extracts.
    pub fn new(kdf: KDF, aead: AEAD, cost: COST) -> Self {
        Self { kdf, aead, cost }
    }
}

impl EmbedPipeline<Argon2Kdf, XChaCha20Poly1305Cipher, HillCostProvider> {
    /// Builds the pipeline this project considers secure: Argon2id at 128 MiB
    /// and four passes, XChaCha20-Poly1305, and the HILL cost model.
    ///
    /// There is no constructor that weakens any of the three. A pipeline whose
    /// components were chosen at run time would look identical at the API
    /// surface to this one and behave nothing like it.
    pub fn default_secure() -> Self {
        Self::new(
            Argon2Kdf::default_secure(),
            XChaCha20Poly1305Cipher::new(),
            HillCostProvider::new(),
        )
    }
}

/// Result of one extraction attempt under a single salt hypothesis.
///
/// A rejection is not an error: with an uncertain hash bit there are two
/// hypotheses, and the first one being wrong is an ordinary step of the
/// protocol, not a failure to report.
enum Attempt {
    /// The payload authenticated and decompressed.
    Recovered {
        /// The recovered message.
        plaintext: Zeroizing<Vec<u8>>,
        /// Ciphertext bytes that were decoded to produce it.
        ciphertext_bytes: usize,
    },
    /// The payload did not authenticate under this hypothesis.
    ///
    /// Carries the provisionally decoded ciphertext prefix, which is what
    /// [`recover_phash_salt`] needs to decide whether the hypothesis or the
    /// password was at fault. The prefix is empty when the length header itself
    /// decoded to nonsense, in which case the discriminator rejects both
    /// hypotheses and the caller moves on to the alternative.
    Rejected(Zeroizing<Vec<u8>>),
}

/// The first pair of containers in a set that derive one perceptual salt, as
/// positions into that set.
///
/// Returns `None` when every salt is distinct, which is the ordinary case.
///
/// Written as a scan over pairs rather than through a hash map: a set is a
/// handful of photographs, the quadratic cost is a few dozen comparisons, and
/// reporting *which two* collide — which is what the caller has to say to be
/// useful — is what a grouping would have to reconstruct afterwards anyway.
fn first_shared_salt(salts: &[PHashSalt]) -> Option<(usize, usize)> {
    for (first, salt) in salts.iter().enumerate() {
        for (offset, other) in salts.iter().enumerate().skip(first + 1) {
            if salt == other {
                return Some((first, offset));
            }
        }
    }

    None
}

impl<KDF, AEAD, COST> EmbedPipeline<KDF, AEAD, COST>
where
    KDF: KeyDeriver,
    AEAD: AEADCipher,
    COST: CostProvider<Error = CostError>,
{
    /// Hides `plaintext` in the container at `image_path` and writes the result
    /// to `output_path`.
    ///
    /// Both secrets are taken by value in a [`Zeroizing`] wrapper: the pipeline
    /// becomes their owner and wipes them at the point in the chain where they
    /// stop being needed, which a borrow could not guarantee.
    ///
    /// # Errors
    ///
    /// Returns a [`PipelineError`] wrapping the error of whichever layer refused
    /// the operation: an unusable container, an unstable perceptual hash, a
    /// smooth image, a payload that does not fit, a failure of the coder, or a
    /// file that could not be written.
    pub fn embed(
        &self,
        image_path: &Path,
        plaintext: Zeroizing<Vec<u8>>,
        password: Zeroizing<Vec<u8>>,
        output_path: &Path,
    ) -> Result<EmbedReport, PipelineError> {
        // Step 1 — the container enters the chain. `load_and_validate` is the
        // only producer of an `ImageBuffer`, so from here on the type itself is
        // the proof that every validation gate ran. The pipeline owns it, and
        // will still own it when it is written back out.
        let mut image_buffer = load_and_validate(image_path)?;
        let image_dimensions = image_buffer.dimensions();
        let pixel_count = image_buffer.pixel_count();

        // Step 2 — the salt is a function of the container. Only a shared borrow
        // is taken, so `image_buffer` is untouched and still owned by us.
        let phash_salt = compute_stable_phash(&image_buffer)?;

        // Step 3 — the password is consumed here and nowhere else. Both it and
        // the salt are dropped as soon as the derivation returns: `Zeroizing`
        // wipes the password bytes and `ZeroizeOnDrop` wipes the salt, so
        // neither survives the statement that used it.
        let master_key = self.kdf.derive(password.as_slice(), &phash_salt)?;
        drop(password);
        drop(phash_salt);

        // Step 4 — the master key is expanded and immediately destroyed. It is
        // passed by reference, so `expand_master_key` never owns key material it
        // did not create and the wipe happens here, at the earliest point the
        // chain allows.
        let derived_keys = expand_master_key(&master_key)?;
        drop(master_key);

        // Step 5 — the message becomes ciphertext. The intermediate compressed
        // buffer lives and dies inside `compress_and_seal`; the plaintext is
        // dropped the moment it returns, which is the last instant it is needed.
        let ciphertext = compress_and_seal(plaintext.as_slice(), &derived_keys, &self.aead)?;
        drop(plaintext);

        // Step 6 — the cost map borrows the image for as long as it lives.
        // INVARIANT: from this line until `drop(cost_map)` the compiler refuses
        // every call to `image_buffer.pixels_mut()`. The samples the map was
        // computed from and the samples the coder will modify are therefore the
        // same samples, and that is checked, not assumed.
        let cost_map = self.cost.compute(&image_buffer)?;

        // Step 7 — capacity is measured and the payload is checked against it
        // before a single position is touched. The frame overhead is charged to
        // the payload here because the sizer measures the container as a whole
        // and knows nothing about the header region.
        let capacity = compute_capacity(&cost_map, EmbeddingMode::Symmetric);
        // The nonce is already charged by the sizer.
        validate_payload_fits(
            ciphertext.len() - SYNTHETIC_NONCE_BYTES + frame::FRAME_OVERHEAD_BYTES,
            &capacity,
        )?;

        // Step 8 — the secret visiting order. It depends only on the seed and on
        // the pixel count, both of which the receiver can reproduce.
        let permutation = generate_pixel_permutation(pixel_count, derived_keys.stc_seed());

        // Step 9 — everything the coder needs is copied out of the image and the
        // map, in embedding order. Both reads are shared borrows and coexist
        // happily; what matters is that they are the *last* reads, because the
        // next statement releases the map's borrow and the one after that takes
        // a unique borrow of the samples.
        let mut cover_symbols = frame::gather_cover_symbols(&image_buffer, &permutation);
        let cost_reordered = frame::reorder_costs(cost_map.costs(), &permutation);

        // The copy above is what makes this drop possible, and the drop is what
        // makes `image_buffer` mutable again.
        drop(cost_map);

        // Step 10 — two trellis passes over disjoint regions of the permuted
        // positions: the length header first, then the ciphertext. See
        // [`frame`] for why the length cannot simply ride inside the payload.
        let length_header = frame::encode_length_header(ciphertext.len()).ok_or_else(|| {
            // Unreachable after the capacity check: a container able to carry a
            // ciphertext this long does not exist. Reported as an oversized
            // payload because that is exactly what it is.
            SizerError::PayloadTooLarge {
                payload: ciphertext.len(),
                available: u32::MAX as usize,
                deficit: ciphertext.len().saturating_sub(u32::MAX as usize),
            }
        })?;

        let stc_config = StcConfig::new(*derived_keys.stc_seed());

        let (header_costs, payload_costs) = frame::split_regions(&cost_reordered);
        let (header_cover, payload_cover) = frame::split_regions_mut(&mut cover_symbols);

        let header_changes =
            stc_encode_safe(header_cover, header_costs, &length_header, &stc_config)?;
        let payload_changes = stc_encode_safe(
            payload_cover,
            payload_costs,
            ciphertext.as_slice(),
            &stc_config,
        )?;

        let payload_bytes = ciphertext.len();

        // The coder has taken everything it needed from them, so the ciphertext
        // and every derived key leave memory here: `Zeroizing` wipes the first,
        // `ZeroizeOnDrop` the other two.
        drop(ciphertext);
        drop(derived_keys);
        drop(stc_config);
        drop(cost_reordered);

        // Step 11 — the stego symbols go back into the carrier bits. This is the
        // unique borrow that the cost map was standing in the way of, and it is
        // the only mutation of the container in the whole crate.
        frame::apply_cover_symbols(&mut image_buffer, &permutation, &cover_symbols);
        drop(permutation);
        drop(cover_symbols);

        frame::write_stego(&image_buffer, output_path)?;

        // Step 12 — the report is pure metadata. `image_buffer` is dropped as
        // this returns and is deliberately not wiped: its contents are the file
        // just written to disk, so there is nothing in it an attacker could not
        // read there instead.
        let embedded_bits = frame::LENGTH_HEADER_BITS + payload_bytes * 8;

        Ok(EmbedReport {
            pixels_modified: header_changes + payload_changes,
            payload_bytes,
            effective_bpp: embedded_bits as f32 / pixel_count.max(1) as f32,
            image_dimensions,
        })
    }

    /// Hides one `plaintext` across several containers, writing one stego image
    /// per pair in `containers`.
    ///
    /// The capacity of a set is the sum of its members rather than the largest
    /// of them, which is what this exists for: a message too long for any one
    /// photograph fits across three.
    ///
    /// # What each container ends up holding
    ///
    /// The message is compressed once, whole, and the compressed bytes are cut
    /// into one fragment per container, in proportion to what each can carry.
    /// Every fragment is then embedded by [`EmbedPipeline::embed`] exactly as a
    /// message of its own would be: its own perceptual salt, its own key, its
    /// own nonce, its own permutation. Nothing is shared between the containers
    /// and no key is centralised, which is what keeps each stego image
    /// indistinguishable from one carrying an unsplit message.
    ///
    /// **All of them are required.** This is fragmentation, not a threshold
    /// scheme: losing one container loses the message.
    ///
    /// # Why the salts are compared first
    ///
    /// Two containers that derive one salt produce one key and one permutation
    /// under one password, so two fragments of a message would be hidden in the
    /// same positions, and comparing the two images would show where. That
    /// would be entirely self-inflicted. The set is therefore refused before
    /// the password is used for anything, and there is no flag to proceed
    /// anyway.
    ///
    /// # Errors
    ///
    /// Returns a [`PipelineError`] when the set is empty or larger than the
    /// fragment header can count, when two of its containers share a perceptual
    /// salt, when the message does not fit across the set, or whatever the
    /// per-container chain refused.
    pub fn embed_set(
        &self,
        containers: &[(impl AsRef<Path>, impl AsRef<Path>)],
        plaintext: Zeroizing<Vec<u8>>,
        password: Zeroizing<Vec<u8>>,
    ) -> Result<Vec<EmbedReport>, PipelineError> {
        if containers.is_empty() || containers.len() > split::MAX_FRAGMENTS {
            return Err(PipelineError::Sizer(SizerError::PayloadTooLarge {
                payload: plaintext.len(),
                available: 0,
                deficit: plaintext.len(),
            }));
        }

        // A single container is the path that already exists, byte for byte. It
        // is not merely an optimisation: a set of one must produce the very same
        // file the unsplit path produces, or an image made before this existed
        // would read differently from one made after.
        if let [(input, output)] = containers {
            return self
                .embed(input.as_ref(), plaintext, password, output.as_ref())
                .map(|report| vec![report]);
        }

        // Step 1 — every container is measured before anything is asked of the
        // message. Each one is loaded, salted and costed exactly as the single
        // path would, so a set holding one unusable photograph is refused here
        // rather than halfway through writing the others.
        let mut allowances = Vec::with_capacity(containers.len());
        let mut salts = Vec::with_capacity(containers.len());

        for (input, _) in containers {
            let image = load_and_validate(input.as_ref())?;
            let salt = compute_stable_phash(&image)?;

            let cost_map = self.cost.compute(&image)?;
            let capacity = compute_capacity(&cost_map, EmbeddingMode::Symmetric);
            drop(cost_map);

            // What is left for a fragment once the frame and the fragment
            // header have been paid for. Saturating: a container too small to
            // pay for its own overhead carries nothing rather than wrapping
            // into an enormous allowance.
            allowances.push(
                capacity
                    .available_bytes()
                    .saturating_sub(frame::FRAME_OVERHEAD_BYTES)
                    .saturating_sub(split::FRAGMENT_HEADER_BYTES)
                    .saturating_sub(PIECE_OVERHEAD_BYTES),
            );
            salts.push(salt);
        }

        // Step 2 — the gate. Compared before the password is stretched, so a
        // user who picked two frames of one burst is told while it still costs
        // them nothing.
        if let Some((first, second)) = first_shared_salt(&salts) {
            return Err(PipelineError::SharedSalt { first, second });
        }
        drop(salts);

        // Step 3 — the message is compressed once, whole. Compressing each
        // fragment separately would lose the ratio that makes a set worth
        // assembling; see the `split` module.
        let compressed = compress(plaintext.as_slice())?;
        drop(plaintext);

        // Step 4 — the set has to have room for the compressed message before
        // any of it is written. The figures quoted are of the set, not of one
        // photograph, because that is the question the user asked.
        let available: usize = allowances.iter().sum();
        if compressed.len() > available {
            return Err(PipelineError::Sizer(SizerError::PayloadTooLarge {
                payload: compressed.len(),
                available,
                deficit: compressed.len() - available,
            }));
        }

        let fragments = split::split_payload_weighted(&compressed, &allowances)
            .map_err(|_| PipelineError::MalformedSet)?;
        drop(compressed);

        // Step 5 — each fragment takes the ordinary path into its own
        // container. The password is cloned per container because each one
        // stretches it against a salt of its own; every copy is a `Zeroizing`
        // and dies with the call it was made for.
        let mut reports = Vec::with_capacity(containers.len());
        for ((input, output), fragment) in containers.iter().zip(fragments) {
            reports.push(self.embed(
                input.as_ref(),
                fragment,
                password.clone(),
                output.as_ref(),
            )?);
        }
        drop(password);

        Ok(reports)
    }

    /// Embeds one message into `containers` so that any `threshold` of them
    /// recover it.
    ///
    /// # What this costs, and what it buys
    ///
    /// [`EmbedPipeline::embed_set`] multiplies capacity and requires every
    /// container. This does neither: every container receives a share of the
    /// **whole** message, so the capacity of the set is that of its *smallest*
    /// member rather than the sum of all of them — splitting six kilobytes
    /// across three photographs costs six kilobytes in each of them.
    ///
    /// In exchange, `n - threshold` of the containers may be lost without losing
    /// the message, and an intercepted container says nothing about it at all —
    /// not even to somebody holding the password — until `threshold` of them are
    /// in hand. See [`crate::pipeline::threshold`] for the scheme.
    ///
    /// Each share then takes the ordinary path into its own container: its own
    /// perceptual salt, its own key, its own nonce, its own permutation. A stego
    /// image belonging to a threshold set is indistinguishable from one carrying
    /// an unsplit message.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineError::MalformedThreshold`] when the parameters are not
    /// a threshold, [`PipelineError::ThresholdPayloadTooLarge`] when the message
    /// does not fit in the most cramped container of the set,
    /// [`PipelineError::SharedSalt`] when two containers derive one salt — for
    /// the reason given on [`EmbedPipeline::embed_set`] — and whatever the
    /// per-container chain refused.
    pub fn embed_threshold(
        &self,
        containers: &[(impl AsRef<Path>, impl AsRef<Path>)],
        threshold: usize,
        plaintext: Zeroizing<Vec<u8>>,
        password: Zeroizing<Vec<u8>>,
    ) -> Result<Vec<EmbedReport>, PipelineError> {
        let total = containers.len();

        // Judged before a single file is opened: the parameters are a typo or
        // they are not, and reading four photographs to say so would be work
        // done for nothing.
        if total == 0
            || total > threshold::MAX_SHARES
            || threshold < threshold::MIN_THRESHOLD
            || threshold > total
        {
            return Err(PipelineError::MalformedThreshold { threshold, total });
        }

        // Step 1 — every container is measured before anything is asked of the
        // message, exactly as `embed_set` does it and for the same reason.
        let mut allowances = Vec::with_capacity(total);
        let mut salts = Vec::with_capacity(total);

        for (input, _) in containers {
            let image = load_and_validate(input.as_ref())?;
            let salt = compute_stable_phash(&image)?;

            let cost_map = self.cost.compute(&image)?;
            let capacity = compute_capacity(&cost_map, EmbeddingMode::Symmetric);
            drop(cost_map);

            allowances.push(
                capacity
                    .available_bytes()
                    .saturating_sub(frame::FRAME_OVERHEAD_BYTES)
                    .saturating_sub(threshold::SHARE_OVERHEAD_BYTES)
                    .saturating_sub(PIECE_OVERHEAD_BYTES),
            );
            salts.push(salt);
        }

        // Step 2 — the shared-salt gate. Two containers of one threshold set
        // that derive one key would hide two shares in the same positions,
        // which is what the fragmented path refuses too.
        if let Some((first, second)) = first_shared_salt(&salts) {
            return Err(PipelineError::SharedSalt { first, second });
        }
        drop(salts);

        let compressed = compress(plaintext.as_slice())?;
        drop(plaintext);

        // Step 3 — the limit is the smallest container, not the sum. The
        // refusal quotes both figures because the difference between them is
        // the thing a user does not expect.
        let smallest = allowances.iter().copied().min().unwrap_or(0);
        if compressed.len() > smallest {
            return Err(PipelineError::ThresholdPayloadTooLarge {
                payload: compressed.len(),
                available: smallest,
                deficit: compressed.len() - smallest,
                fragmented: allowances.iter().sum(),
            });
        }

        let shares = threshold::split_payload_threshold(
            &compressed,
            threshold,
            total,
            &mut threshold::SystemCoefficients,
        )
        .map_err(|_| PipelineError::MalformedThreshold { threshold, total })?;
        drop(compressed);

        let mut reports = Vec::with_capacity(total);
        for ((input, output), share) in containers.iter().zip(shares) {
            reports.push(self.embed(input.as_ref(), share, password.clone(), output.as_ref())?);
        }
        drop(password);

        Ok(reports)
    }

    /// Recovers a message from any `threshold` of the containers it was shared
    /// across.
    ///
    /// The order the paths arrive in does not matter, and more of them than the
    /// threshold is as good as exactly the threshold.
    ///
    /// # Errors
    ///
    /// Returns [`AEADError::AuthenticationFailed`], wrapped in a
    /// [`PipelineError`], for every recoverable failure — a wrong password, a
    /// container carrying nothing, too few shares, a share belonging to another
    /// message. They are one answer on purpose: saying that two more shares
    /// were needed would tell whoever intercepted one how many they are looking
    /// for.
    pub fn extract_threshold(
        &self,
        stego_paths: &[impl AsRef<Path>],
        password: Zeroizing<Vec<u8>>,
    ) -> Result<(Zeroizing<Vec<u8>>, ExtractReport), PipelineError> {
        let rejected =
            || PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed));

        if stego_paths.is_empty() {
            return Err(rejected());
        }

        let mut shares = Vec::with_capacity(stego_paths.len());
        let mut payload_bytes = 0usize;

        for path in stego_paths {
            let (share, report) = self.extract(path.as_ref(), password.clone())?;
            payload_bytes += report.payload_bytes;
            shares.push(share);
        }
        drop(password);

        let compressed = threshold::reconstruct_payload(&shares).map_err(|_| rejected())?;
        drop(shares);

        let plaintext = decompress(compressed.as_slice()).map_err(|_| rejected())?;
        drop(compressed);

        Ok((plaintext, ExtractReport { payload_bytes }))
    }

    /// Recovers a message split across `stego_paths`.
    ///
    /// The order the paths arrive in does not matter: every fragment carries
    /// its own index, so a user may name their files however they like.
    ///
    /// # Errors
    ///
    /// Returns [`AEADError::AuthenticationFailed`], wrapped in a
    /// [`PipelineError`], for every recoverable failure — a wrong password, a
    /// container carrying nothing, a fragment missing, a fragment belonging to
    /// another message, a damaged payload. They are one answer on purpose:
    /// distinguishing them would say how many pieces a set has and which of
    /// them the holder is missing, which is an oracle about the set exactly as
    /// the single sentence of the unsplit path is an oracle about one image.
    pub fn extract_set(
        &self,
        stego_paths: &[impl AsRef<Path>],
        password: Zeroizing<Vec<u8>>,
    ) -> Result<(Zeroizing<Vec<u8>>, ExtractReport), PipelineError> {
        let rejected =
            || PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed));

        if stego_paths.is_empty() {
            return Err(rejected());
        }

        // One image is the path that already exists, unchanged. A stego image
        // made before any of this existed carries no fragment header, and this
        // is the branch that still reads it.
        if let [only] = stego_paths {
            return self.extract(only.as_ref(), password);
        }

        // Every container is read on its own terms: its own salt, its own key,
        // its own permutation. What comes back is a fragment rather than a
        // message, and none of them means anything until all of them are in.
        let mut fragments = Vec::with_capacity(stego_paths.len());
        let mut payload_bytes = 0usize;

        for path in stego_paths {
            let (fragment, report) = self.extract(path.as_ref(), password.clone())?;
            payload_bytes += report.payload_bytes;
            fragments.push(fragment);
        }
        drop(password);

        // The set is judged as a whole, and every way it can fail to be one
        // collapses into the single sentence. How many pieces are missing, and
        // which, is precisely what must not be said.
        //
        // Which of the two splits this is need not be asked of the user: the
        // version tag at the head of every piece answers it, and a set of one
        // kind is refused by the reader of the other. Trying both here is what
        // keeps `extract` a command that takes stego images and nothing else —
        // and a flag naming the scheme would be a fact about the message that
        // the person holding the files should not have to know.
        let compressed = split::reassemble_payload(&fragments)
            .or_else(|_| threshold::reconstruct_payload(&fragments))
            .map_err(|_| rejected())?;
        drop(fragments);

        let plaintext = decompress(compressed.as_slice()).map_err(|_| rejected())?;
        drop(compressed);

        Ok((plaintext, ExtractReport { payload_bytes }))
    }

    /// Recovers the message hidden in the stego image at `stego_path`.
    ///
    /// # Why extraction needs no cost map
    ///
    /// STC decoding operates on the syndrome `H x stego (mod 2)` taken over
    /// *all* the positions of a region. The receiver does not need to know which
    /// pixels were modified, and there is no position list to transmit or store:
    /// it only has to reproduce the permutation, which follows from the same
    /// `stc_seed` derived from the same `MasterKey` derived from the same
    /// password and the same image. That is the whole reason the container
    /// carries no metadata at all — and the reason the expensive half of
    /// embedding, the HILL analysis, has no counterpart here.
    ///
    /// # Why it reads two kinds of container
    ///
    /// A container may have been produced by [`crate::generate`] rather than by
    /// [`EmbedPipeline::embed`], and nothing in the file says which — a marker
    /// would be the one piece of metadata this design does not carry. Both
    /// readings are therefore attempted under one key derivation, and every
    /// failure is the single failure below. The second reading costs a stream
    /// cipher over the container and no second Argon2id pass, because both
    /// constructions derive from the same perceptual hash of the same image.
    ///
    /// # Errors
    ///
    /// Returns a [`PipelineError`] wrapping the error of whichever layer
    /// refused: an unusable file, a hash too unstable to reproduce, a coder
    /// failure, or [`AEADError::AuthenticationFailed`] — which collapses a wrong
    /// password, a wrong image and a damaged payload into one answer on purpose.
    pub fn extract(
        &self,
        stego_path: &Path,
        password: Zeroizing<Vec<u8>>,
    ) -> Result<(Zeroizing<Vec<u8>>, ExtractReport), PipelineError> {
        // Step 1 — the stego image goes through the same gates as a cover. A
        // container that would have been refused for embedding cannot be one
        // this crate produced.
        let stego_image = load_and_validate(stego_path)?;

        // Step 2 — the salt hypotheses. One when every hash bit is stable, two
        // when embedding may have pushed a coefficient across the median. The
        // password is not consumed yet: with `k == 1` it may have to stretch
        // more than once, so it is kept until every hypothesis is spent.
        let hypotheses = phash_salt_hypotheses(&stego_image)?;

        // Steps 3 to 8 under the hypothesis the image itself suggests.
        match self.attempt_extract(&stego_image, &hypotheses.primary, password.as_slice())? {
            Attempt::Recovered {
                plaintext,
                ciphertext_bytes,
            } => {
                drop(password);

                Ok((
                    plaintext,
                    ExtractReport {
                        payload_bytes: ciphertext_bytes,
                    },
                ))
            }
            Attempt::Rejected(prefix) => {
                let Some(alternative) = hypotheses.alternative else {
                    // Every hash bit was stable, so the salt was certainly the
                    // right one and the failure is genuine.
                    drop(password);

                    return Err(PipelineError::Crypto(CryptoError::AEADError(
                        AEADError::AuthenticationFailed,
                    )));
                };

                // `k == 1`. The prefix was decoded under the primary hypothesis,
                // so `recover_phash_salt` can only confirm that hypothesis — and
                // that is precisely the question being asked. A confirmation
                // means the seed was right and the payload really is unusable; a
                // rejection means the uncertain bit measured the other way on
                // the cover, and the alternative deserves a full attempt.
                let verdict = recover_phash_salt(
                    &stego_image,
                    password.as_slice(),
                    &self.kdf,
                    prefix.as_slice(),
                );
                drop(prefix);

                let outcome = match verdict {
                    Ok(confirmed) => {
                        drop(confirmed);
                        drop(password);

                        return Err(PipelineError::Crypto(CryptoError::AEADError(
                            AEADError::AuthenticationFailed,
                        )));
                    }
                    Err(PHashError::RecoveryFailed) => {
                        self.attempt_extract(&stego_image, &alternative, password.as_slice())
                    }
                    Err(err) => Err(PipelineError::PHash(err)),
                };

                drop(password);

                match outcome? {
                    Attempt::Recovered {
                        plaintext,
                        ciphertext_bytes,
                    } => Ok((
                        plaintext,
                        ExtractReport {
                            payload_bytes: ciphertext_bytes,
                        },
                    )),
                    Attempt::Rejected(_) => Err(PipelineError::Crypto(CryptoError::AEADError(
                        AEADError::AuthenticationFailed,
                    ))),
                }
            }
        }
    }

    /// Recovers a message that was encapsulated to `identity`, rather than
    /// hidden under a password.
    ///
    /// **Experimental, and compiled only behind the `pqc` feature.**
    ///
    /// The counterpart of [`crate::generate::generate_container_for_recipient`].
    /// The mode is selected by the caller handing over an identity instead of a
    /// password — never guessed from the container, which carries nothing that
    /// says which mode built it and must not.
    ///
    /// # Why this path is not folded into [`EmbedPipeline::extract`]
    ///
    /// Because trying both would cost the expensive half of both. The password
    /// path pays for Argon2id at 128 MiB before it can look at anything; this
    /// one never touches Argon2id at all. Attempting the asymmetric reading
    /// inside the password path would gain nothing — there is no identity to
    /// try it with — and attempting the password readings here would mean
    /// stretching a password nobody supplied.
    ///
    /// # The oracle, and the clock
    ///
    /// Every failure below is the same failure the password path reports, as
    /// the same value: a wrong identity, a container carrying nothing and a
    /// damaged payload are one answer. Decapsulation cannot fail — FIPS 203
    /// specifies implicit rejection, so a ciphertext that was not encapsulated
    /// to this key yields a pseudorandom secret rather than an error — which is
    /// what keeps a wrong identity from short-circuiting: it does the same work
    /// as the right one and dies at the same Poly1305 tag.
    ///
    /// The two modes are not the same *speed*, and that is deliberate rather
    /// than overlooked. This path costs a decapsulation and one pass over the
    /// container, some tens of milliseconds; the password path costs Argon2id
    /// on top of that. But an observer timing this process already knows which
    /// mode is running, because the mode is an argument on the command line and
    /// not a property of the container. What a clock must not separate is the
    /// outcomes *within* one mode, and here it cannot: success and every kind
    /// of failure run the identical sequence up to a tag comparison.
    ///
    /// A caller that unlocked the identity from a file has also, by then, paid
    /// one Argon2id for the file's passphrase — so the two modes end up within
    /// the same order of magnitude of each other in practice.
    ///
    /// # Errors
    ///
    /// Returns a [`PipelineError`] wrapping [`AEADError::AuthenticationFailed`]
    /// for every recoverable failure, or the error of the layer that refused
    /// the file outright.
    #[cfg(feature = "pqc")]
    pub fn extract_with_identity(
        &self,
        stego_path: &Path,
        identity: &Identity,
        label: Option<&str>,
    ) -> Result<(Zeroizing<Vec<u8>>, ExtractReport), PipelineError> {
        // Two carriers answer to one identity, and nothing on the outside says
        // which is which: a generated container puts the encapsulation at a
        // fixed offset, an embedded one hides it under the trellis like
        // everything else. The generated reading is tried first because it is
        // the cheaper of the two by a wide margin, and a container that is not
        // one fails it in microseconds. Both failures collapse to the same
        // sentence, so the order is invisible from outside.
        if let Ok(recovered) = self.extract_generated_with_identity(stego_path, identity) {
            return Ok(recovered);
        }
        embed_for_recipient::extract_for_recipient(&self.aead, stego_path, identity, label)
    }

    /// The reading of a *generated* container under an identity.
    ///
    /// Split from [`Self::extract_with_identity`] so that the two carriers are
    /// each one function rather than one function with a branch through it.
    ///
    /// # Errors
    ///
    /// As [`Self::extract_with_identity`]: one sentence for every recoverable
    /// failure.
    #[cfg(feature = "pqc")]
    fn extract_generated_with_identity(
        &self,
        stego_path: &Path,
        identity: &Identity,
    ) -> Result<(Zeroizing<Vec<u8>>, ExtractReport), PipelineError> {
        // Step 1 — the same gates a cover goes through, as everywhere else.
        let stego_image = load_and_validate(stego_path)?;

        let rejected =
            || PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed));

        // Step 2 — the encapsulation, read from the head of the carrier. No key
        // is needed to find it, which is the whole reason it is there; see the
        // `generate` module for why that is free in this construction and not
        // in the embedding one.
        let Some(kem_ciphertext) = read_key_transport(&stego_image) else {
            return Err(rejected());
        };

        // Step 3 — the message keys. Total: any container at all produces some
        // key here, and only the tag below decides whether it was the right one.
        let derived_keys = identity
            .decapsulate(&kem_ciphertext)
            .map_err(|_| rejected())?;
        drop(kem_ciphertext);

        // Step 4 — the payload, and the single failure.
        let outcome = read_generated_for_recipient(&stego_image, &derived_keys, &self.aead);
        drop(derived_keys);

        let (plaintext, ciphertext_bytes) = outcome.map_err(|_| rejected())?;

        Ok((
            plaintext,
            ExtractReport {
                payload_bytes: ciphertext_bytes,
            },
        ))
    }

    /// Hides `plaintext` in the container at `image_path` for the holder of
    /// `recipient`, writing the result to `output_path`.
    ///
    /// **Experimental, and compiled only behind the `pqc` feature.**
    ///
    /// The counterpart of [`EmbedPipeline::embed`] for public-key mode: instead
    /// of deriving keys from a password, it generates a fresh shared secret,
    /// encapsulates it to the recipient's public key, and embeds both the KEM
    /// ciphertext and the payload ciphertext using STC.
    ///
    /// The layout uses two permutations:
    /// - **KEM region**: ordered by a public seed `hash(phash || recipient_pk)`,
    ///   so the recipient can extract it without knowing the shared secret.
    /// - **Header+Payload**: ordered by the secret `stc_seed` derived from the
    ///   encapsulated secret, which the recipient obtains after decapsulation.
    ///
    /// # Errors
    ///
    /// Returns a [`PipelineError`] when the system RNG cannot be read, the
    /// compressed payload doesn't fit, no texture candidate passes the container
    /// gates, a cryptographic step fails, or the file cannot be written.
    #[cfg(feature = "pqc")]
    pub fn embed_for_recipient(
        &self,
        image_path: &Path,
        plaintext: Zeroizing<Vec<u8>>,
        recipient: &crate::crypto::kem::RecipientKey,
        label: Option<&str>,
        output_path: &Path,
    ) -> Result<EmbedReport, PipelineError>
    where
        AEAD: AEADCipher,
        COST: CostProvider,
        PipelineError: From<<COST as CostProvider>::Error>,
    {
        embed_for_recipient::embed_for_recipient(
            &self.aead,
            &self.cost,
            image_path,
            plaintext,
            recipient,
            label,
            output_path,
        )
    }

    /// Runs the extraction chain once, under one candidate salt.
    ///
    /// The inverse of steps 3 to 10 of [`EmbedPipeline::embed`], and the unit the
    /// hypothesis search repeats. Everything it derives — master key, subkeys,
    /// permutation — is local and dropped before it returns, so a failed attempt
    /// leaves nothing behind for the next one to trip over.
    ///
    /// # Why two readings, and why one derivation
    ///
    /// A container may have been generated *around* its payload rather than
    /// embedded into — see [`crate::generate`] — and the two are read by
    /// completely different code. Nothing in the file says which it is, and
    /// nothing may: a flag would be the marker this project has gone to some
    /// trouble not to carry, and a distinct error would let an attacker holding
    /// a candidate password learn which construction produced an image.
    ///
    /// So both are tried and both failures are the same failure. It costs
    /// almost nothing because the expensive step is Argon2id and the two
    /// readings derive from the same perceptual hash of the same image: one
    /// derivation serves both, and the second reading is a stream cipher over
    /// the container and nothing else.
    ///
    /// # Errors
    ///
    /// Returns a [`PipelineError`] only for failures that no other hypothesis
    /// could repair. A payload that does not authenticate is reported as
    /// [`Attempt::Rejected`], because with an uncertain hash bit that is a
    /// question about the salt and not yet an error.
    fn attempt_extract(
        &self,
        stego_image: &ImageBuffer,
        salt: &PHashSalt,
        password: &[u8],
    ) -> Result<Attempt, PipelineError> {
        // Steps 3 and 4 — the same derivation the sender ran, in the same order.
        // Both intermediates are wiped as soon as the next value exists.
        let master_key = self.kdf.derive(password, salt)?;
        let derived_keys = expand_master_key(&master_key)?;
        drop(master_key);

        let outcome = match self.decode_trellis(stego_image, &derived_keys)? {
            recovered @ Attempt::Recovered { .. } => recovered,
            // The trellis found nothing. Under these very keys the container
            // may still be one that was generated around its payload, and that
            // reading is what the prefix would otherwise be discarded for.
            Attempt::Rejected(prefix) => {
                match read_generated(stego_image, &derived_keys, &self.aead) {
                    Ok((plaintext, ciphertext_bytes)) => Attempt::Recovered {
                        plaintext,
                        ciphertext_bytes,
                    },
                    // Every way of failing here is the way the trellis reading
                    // already failed, so the attempt ends exactly as it would
                    // have without this second try — prefix included, because
                    // the salt discriminator upstream still wants it.
                    Err(_) => Attempt::Rejected(prefix),
                }
            }
        };

        drop(derived_keys);

        Ok(outcome)
    }

    /// The Syndrome-Trellis reading of a container, under keys already derived.
    ///
    /// Steps 5 to 10 of the inverse chain. Split from [`Self::attempt_extract`]
    /// so that the derivation above it happens once and serves both readings.
    ///
    /// # Errors
    ///
    /// As [`Self::attempt_extract`]: only failures no other hypothesis could
    /// repair.
    fn decode_trellis(
        &self,
        stego_image: &ImageBuffer,
        derived_keys: &DerivedKeys,
    ) -> Result<Attempt, PipelineError> {
        // Step 5 — the visiting order, reproduced rather than transmitted.
        let permutation =
            generate_pixel_permutation(stego_image.pixel_count(), derived_keys.stc_seed());
        let cover_symbols = frame::gather_cover_symbols(stego_image, &permutation);
        drop(permutation);

        let stc_config = StcConfig::new(*derived_keys.stc_seed());
        let (header_region, payload_region) = frame::split_regions(&cover_symbols);

        // Step 6 — the length header. Its region is a constant number of
        // positions, which is what makes this decode possible at all.
        let header = stc_decode_safe(header_region, frame::LENGTH_HEADER_BITS, &stc_config)?;

        // Step 7 — a header decoded under the wrong seed is uniformly random, so
        // the length it announces has to be judged before it is acted on. An
        // implausible one ends the attempt with an empty prefix, which the
        // discriminator upstream reads as "this hypothesis explains nothing".
        let announced = frame::decode_length_header(&header).unwrap_or(0);
        if announced < frame::MIN_CIPHERTEXT_BYTES
            || announced.saturating_mul(8) > stc_config.capacity_bits(payload_region.len())
        {
            return Ok(Attempt::Rejected(Zeroizing::new(Vec::new())));
        }

        // Step 8 — the payload region, decoded to the exact length announced.
        let ciphertext =
            Zeroizing::new(stc_decode_safe(payload_region, announced * 8, &stc_config)?);
        drop(cover_symbols);
        drop(stc_config);

        // Step 9 — authentication, then decompression. Nothing reaches the
        // Zstandard decoder that the Poly1305 tag has not already vouched for.
        let outcome = open_and_decompress(ciphertext.as_slice(), derived_keys, &self.aead);

        match outcome {
            Ok(plaintext) => Ok(Attempt::Recovered {
                plaintext,
                ciphertext_bytes: announced,
            }),
            // Step 10 — the tag rejected the payload. Under a hypothesis that
            // may be wrong this says nothing yet, so the head of the ciphertext
            // is handed back for the discriminator to judge.
            Err(CryptoError::AEADError(_)) => Ok(Attempt::Rejected(Zeroizing::new(
                ciphertext
                    .iter()
                    .copied()
                    .take(PROVISIONAL_PREFIX_BYTES)
                    .collect(),
            ))),
            // Decompression failed *after* the tag verified: the key was right
            // and the data is genuinely broken. No other hypothesis can help.
            Err(err) => Err(PipelineError::Crypto(err)),
        }
    }
}
