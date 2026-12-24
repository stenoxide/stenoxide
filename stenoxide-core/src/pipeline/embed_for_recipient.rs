//! Public-key mode embedding.
//!
//! This module implements the three-region layout for asymmetric mode:
//! ```text
//! [KEM region: ordered by public seed (phash + recipient_pk)]
//! [Header region: ordered by secret seed (stc_seed from KEM)]
//! [Payload region: ordered by secret seed (stc_seed from KEM)]
//! ```
//!
//! The recipient:
//! 1. Calculates the container's perceptual hash.
//! 2. Derives the public position seed: hash(phash || recipient_pk).
//! 3. Permutes with that public seed to extract the KEM ciphertext.
//! 4. Decapsulates and obtains DerivedKeys (which includes the secret stc_seed).
//! 5. Permutes the remainder with the secret stc_seed to extract the header and payload.

use std::path::Path;

use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::cost::CostProvider;
use crate::crypto::aead::{compress_and_encrypt, AEADCipher, AEADError, CryptoError};
use crate::crypto::kem::{RecipientKey, KEM_CIPHERTEXT_BYTES};
use crate::image_io::buffer::CoverSource;
use crate::image_io::phash::{compute_stable_phash, PHashSalt};
use crate::image_io::validate::load_and_validate;
use crate::pipeline::error::PipelineError;
use crate::pipeline::frame;
use crate::pipeline::EmbedReport;
use crate::stego::permute::generate_pixel_permutation;
use crate::stego::sizer::{compute_capacity, validate_payload_fits, EmbeddingMode};
use crate::stego::stc::{stc_encode_safe, StcConfig};

/// Domain separator for the KEM region public seed.
const PUBLIC_SEED_DOMAIN: &[u8] = b"STENOXIDE-v1-pqc-public-seed";

/// KEM ciphertext bits embedded in the public region.
const KEM_REGION_BITS: usize = KEM_CIPHERTEXT_BYTES * 8;

/// Derives the public seed to order the KEM region.
///
/// This seed is publicly recalculable: anyone with the container and the
/// recipient's public key can reproduce it. The KEM region must be
/// ordered by this seed so the recipient can extract it without
/// knowing the encapsulated secret.
fn derive_public_seed(
    phash: &PHashSalt,
    recipient_pk_bytes: &[u8],
    label: Option<&str>,
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(PUBLIC_SEED_DOMAIN);
    hasher.update(phash.as_bytes());
    hasher.update(recipient_pk_bytes);
    if let Some(lbl) = label {
        hasher.update(lbl.as_bytes());
    }

    let hash = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hash[..32]);
    seed
}

/// Hides `plaintext` in the container at `image_path` for the owner of
/// `recipient`, writing the result to `output_path`.
///
/// **Experimental, and compiled only behind the `pqc` feature.**
///
/// The counterpart of [`crate::generate::generate_container_for_recipient`] for
/// embedding mode: instead of generating a synthetic texture, it takes a real
/// container and embeds the payload using STC.
///
/// The written layout is:
/// ```text
/// [KEM ciphertext: ordered by public seed]
/// [Header + Payload: ordered by secret seed derived from KEM]
/// ```
///
/// The KEM region is ordered by `hash(phash || recipient_public_key)`, which
/// anyone can recalculate. The recipient first extracts that region,
/// decapsulates the secret, and with it derives `stc_seed` to extract header+payload.
///
/// # Errors
///
/// Devuelve [`PipelineError`] cuando el generador de sistema no puede leerse,
/// the compressed payload does not fit the requested capacity, no
/// texture candidate passes the container gates, a cryptographic step fails, or
/// el archivo no puede escribirse.
pub fn embed_for_recipient<AEAD, COST>(
    aead: &AEAD,
    cost_provider: &COST,
    image_path: &Path,
    plaintext: Zeroizing<Vec<u8>>,
    recipient: &RecipientKey,
    label: Option<&str>,
    output_path: &Path,
) -> Result<EmbedReport, PipelineError>
where
    AEAD: AEADCipher,
    COST: CostProvider,
    PipelineError: From<<COST as CostProvider>::Error>,
{
    // Step 1 — the container enters the chain
    let mut image_buffer = load_and_validate(image_path)?;
    let image_dimensions = image_buffer.dimensions();
    let pixel_count = image_buffer.pixel_count();

    // Step 2 — the salt is a function of the container
    let phash_salt = compute_stable_phash(&image_buffer)?;

    // Step 3 — encapsulation: generates the fresh shared secret and
    // encapsulates it to the recipient's public key
    let (kem_ciphertext, derived_keys) = recipient.encapsulate().map_err(|_| {
        // KemError::Entropy, KemError::Expand are the only possible errors here
        // Los convertimos a CryptoError para que PipelineError los maneje
        PipelineError::Crypto(CryptoError::AEADError(AEADError::AuthenticationFailed))
    })?;

    // Verify that the KEM ciphertext has the expected size
    if kem_ciphertext.len() != KEM_CIPHERTEXT_BYTES {
        return Err(PipelineError::Crypto(
            crate::crypto::aead::CryptoError::AEADError(
                crate::crypto::aead::AEADError::AuthenticationFailed,
            ),
        ));
    }

    // Step 4 — the message is converting into ciphertext
    let ciphertext = compress_and_encrypt(
        plaintext.as_slice(),
        derived_keys.enc_key(),
        derived_keys.nonce(),
        aead,
    )?;
    drop(plaintext);

    // Step 5 — cost map
    let cost_map = cost_provider.compute(&image_buffer)?;

    // Step 6 — check capacity in asymmetric mode
    let capacity = compute_capacity(&cost_map, EmbeddingMode::AsymmetricPqc);
    validate_payload_fits(ciphertext.len() + frame::FRAME_OVERHEAD_BYTES, &capacity)?;

    // Step 7 — calculate the three position regions:
    // - KEM Region: ordered by public seed
    // - Header Region: ordered by secret seed
    // - Payload Region: ordered by secret seed

    // Public seed for KEM region
    let recipient_pk_bytes = recipient.to_public_file().as_bytes().to_vec();
    let public_seed = derive_public_seed(&phash_salt, &recipient_pk_bytes, label);

    // Positions the KEM region needs, at the same rate as everything else
    let kem_positions_needed =
        (KEM_REGION_BITS as f32 / crate::stego::stc::MAX_BPP).ceil() as usize;

    // Public permutation for KEM region
    let public_permutation = generate_pixel_permutation(pixel_count, &public_seed);

    // Secret permutation for header+payload
    let secret_permutation = generate_pixel_permutation(pixel_count, derived_keys.stc_seed());

    // Step 8 — gather cover symbols and costs in appropriate order

    // KEM Region: first N pixels according to public permutation
    let mut kem_cover: Vec<u8> = public_permutation
        .iter()
        .take(kem_positions_needed)
        .map(|&pos| image_buffer.pixels()[pos])
        .collect();

    let kem_costs: Vec<f32> = public_permutation
        .iter()
        .take(kem_positions_needed)
        .map(|&pos| cost_map.costs()[pos])
        .collect();

    // Header+Payload: remainder according to secret permutation
    let kem_positions: std::collections::HashSet<usize> = public_permutation
        .iter()
        .take(kem_positions_needed)
        .copied()
        .collect();
    let remaining_positions = pixel_count - kem_positions_needed;
    let mut header_payload_cover: Vec<u8> = secret_permutation
        .iter()
        .filter(|pos| !kem_positions.contains(pos))
        .take(remaining_positions)
        .map(|&pos| image_buffer.pixels()[pos])
        .collect();

    let header_payload_costs: Vec<f32> = secret_permutation
        .iter()
        .filter(|pos| !kem_positions.contains(pos))
        .take(remaining_positions)
        .map(|&pos| cost_map.costs()[pos])
        .collect();

    drop(cost_map);

    // Step 9 — encode the three regions with STC

    let kem_stc_config = StcConfig::new(public_seed);
    let secret_stc_config = StcConfig::new(*derived_keys.stc_seed());

    // KEM Region — uses the public seed, because the receiver does not know
    // the secret seed until *after* decapsulating the KEM ciphertext.
    let kem_changes =
        stc_encode_safe(&mut kem_cover, &kem_costs, &kem_ciphertext, &kem_stc_config)?;

    // The length header, then the payload itself
    let length_header = frame::encode_length_header(ciphertext.len()).ok_or_else(|| {
        crate::stego::sizer::SizerError::PayloadTooLarge {
            payload: ciphertext.len(),
            available: u32::MAX as usize,
            deficit: ciphertext.len().saturating_sub(u32::MAX as usize),
        }
    })?;

    let (header_costs, payload_costs) = frame::split_regions(&header_payload_costs);
    let (header_cover, payload_cover) = frame::split_regions_mut(&mut header_payload_cover);

    let header_changes = stc_encode_safe(
        header_cover,
        header_costs,
        &length_header,
        &secret_stc_config,
    )?;

    let payload_changes = stc_encode_safe(
        payload_cover,
        payload_costs,
        ciphertext.as_slice(),
        &secret_stc_config,
    )?;

    let payload_bytes = ciphertext.len();
    drop(ciphertext);
    drop(derived_keys);
    drop(secret_stc_config);

    // Step 10 — apply stego symbols back to the buffer. The symbols are whole
    // samples that the coder has already moved by one level in either
    // direction; writing only their low bit back would turn every change into
    // LSB replacement, which classical steganalysis measures.

    // KEM Region
    for (i, &pos) in public_permutation
        .iter()
        .take(kem_positions_needed)
        .enumerate()
    {
        image_buffer.pixels_mut()[pos] = kem_cover[i];
    }

    // Header+Payload
    for (i, &pos) in secret_permutation
        .iter()
        .filter(|pos| !kem_positions.contains(pos))
        .take(remaining_positions)
        .enumerate()
    {
        image_buffer.pixels_mut()[pos] = header_payload_cover[i];
    }

    frame::write_png(&image_buffer, output_path)?;

    // Step 11 — report
    let embedded_bits = KEM_REGION_BITS + frame::LENGTH_HEADER_BITS + payload_bytes * 8;

    Ok(EmbedReport {
        pixels_modified: kem_changes + header_changes + payload_changes,
        payload_bytes,
        effective_bpp: embedded_bits as f32 / pixel_count.max(1) as f32,
        image_dimensions,
    })
}

/// Extracts `plaintext` from the container at `stego_path` for the owner of `identity`.
/// The same `label` used for embedding must be provided if one was used.
pub fn extract_for_recipient<AEAD>(
    aead: &AEAD,
    stego_path: &std::path::Path,
    identity: &crate::crypto::kem::Identity,
    label: Option<&str>,
) -> Result<
    (zeroize::Zeroizing<Vec<u8>>, crate::pipeline::ExtractReport),
    crate::pipeline::error::PipelineError,
>
where
    AEAD: crate::crypto::aead::AEADCipher,
{
    let stego_image = crate::pipeline::load_and_validate(stego_path)?;
    let rejected = || {
        crate::pipeline::error::PipelineError::Crypto(crate::crypto::aead::CryptoError::AEADError(
            crate::crypto::aead::AEADError::AuthenticationFailed,
        ))
    };

    let phash_salt = crate::pipeline::compute_stable_phash(&stego_image)?;
    let recipient_pk_bytes = identity.recipient().to_public_file().as_bytes().to_vec();
    let public_seed = derive_public_seed(&phash_salt, &recipient_pk_bytes, label);

    let pixel_count = stego_image.dimensions().0 as usize * stego_image.dimensions().1 as usize;
    let kem_positions_needed =
        (KEM_REGION_BITS as f32 / crate::stego::stc::MAX_BPP).ceil() as usize;

    let public_permutation =
        crate::stego::permute::generate_pixel_permutation(pixel_count, &public_seed);

    let kem_cover: Vec<u8> = public_permutation
        .iter()
        .take(kem_positions_needed)
        .map(|&pos| stego_image.pixels()[pos])
        .collect();

    let stc_config_public = crate::stego::stc::StcConfig::new(public_seed);
    let kem_ciphertext_vec =
        crate::stego::stc::stc_decode_safe(&kem_cover, KEM_REGION_BITS, &stc_config_public)
            .map_err(|_| rejected())?;

    if kem_ciphertext_vec.len() != crate::crypto::kem::KEM_CIPHERTEXT_BYTES {
        return Err(rejected());
    }

    let mut kem_ciphertext = [0u8; crate::crypto::kem::KEM_CIPHERTEXT_BYTES];
    kem_ciphertext.copy_from_slice(&kem_ciphertext_vec);

    let derived_keys = identity
        .decapsulate(&kem_ciphertext)
        .map_err(|_| rejected())?;

    let kem_positions_set: std::collections::HashSet<usize> = public_permutation
        .iter()
        .take(kem_positions_needed)
        .copied()
        .collect();
    let secret_permutation =
        crate::stego::permute::generate_pixel_permutation(pixel_count, derived_keys.stc_seed());
    let remaining_positions = pixel_count - kem_positions_needed;
    let header_payload_cover: Vec<u8> = secret_permutation
        .iter()
        .filter(|pos| !kem_positions_set.contains(pos))
        .take(remaining_positions)
        .map(|&pos| stego_image.pixels()[pos])
        .collect();

    let stc_config_secret = crate::stego::stc::StcConfig::new(*derived_keys.stc_seed());
    let (header_region, payload_region) =
        crate::pipeline::frame::split_regions(&header_payload_cover);

    let header = crate::stego::stc::stc_decode_safe(
        header_region,
        crate::pipeline::frame::LENGTH_HEADER_BITS,
        &stc_config_secret,
    )
    .map_err(|_| rejected())?;
    let announced = crate::pipeline::frame::decode_length_header(&header).unwrap_or(0);
    if announced < crate::pipeline::frame::MIN_CIPHERTEXT_BYTES
        || announced.saturating_mul(8) > stc_config_secret.capacity_bits(payload_region.len())
    {
        return Err(rejected());
    }

    let ciphertext = zeroize::Zeroizing::new(
        crate::stego::stc::stc_decode_safe(payload_region, announced * 8, &stc_config_secret)
            .map_err(|_| rejected())?,
    );

    let plaintext = crate::crypto::aead::decrypt_and_decompress(
        ciphertext.as_slice(),
        derived_keys.enc_key(),
        derived_keys.nonce(),
        aead,
    )
    .map_err(|_| rejected())?;

    Ok((
        plaintext,
        crate::pipeline::ExtractReport {
            payload_bytes: announced,
        },
    ))
}
