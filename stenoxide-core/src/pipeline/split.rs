//! Splitting one payload across several containers, and putting it back
//! together.
//!
//! A single container carries a few kilobytes. That is the limit a user meets
//! first and the reason the payload flags serve a key or a short note and
//! little else. This module lifts it: the capacity of a set of containers is
//! the sum of their capacities rather than the largest of them.
//!
//! # What this is, and what it is not
//!
//! Fragmentation. The payload is cut into `n` pieces and **all `n` are
//! required**; losing one container loses the message. That is a deliberate
//! choice of properties rather than an oversight — a scheme that tolerated
//! losses would have to put a share the size of the whole secret in every
//! container, which is a different construction with a different purpose and
//! does not raise the capacity at all.
//!
//! # Where the payload is cut
//!
//! The message is compressed **once, whole**, and the compressed bytes are what
//! gets cut up. The alternative — cutting the plaintext and letting each piece
//! compress on its own — is simpler and costs capacity, which is the one thing
//! this module exists to buy: Zstandard finds far more structure in a whole
//! document than in three separate thirds of it, and here the compression ratio
//! *is* the usable capacity. Each fragment does pass through the ordinary
//! per-container compression afterwards, which over already-compressed bytes is
//! very nearly neutral and costs only a frame header.
//!
//! # What travels in each fragment
//!
//! A fixed-width header, inside the ciphertext and therefore covered by the
//! Poly1305 tag that is already there. Nothing new is authenticated, no
//! associated data is added, and nothing about the split appears outside the
//! encrypted bytes — not in the file, not in its envelope, and above all not in
//! its name.
//!
//! ```text
//! byte:  0        1        2   3      4   5      6 .. 21
//!       [version][total  ][index ]   [set identifier]   [fragment bytes ...]
//! ```
//!
//! | Field | Width | Meaning |
//! |-------|-------|---------|
//! | version | 1 | [`FRAGMENT_FORMAT_VERSION`], or [`LEGACY_FRAGMENT_FORMAT_VERSION`] on a set written by an earlier release. A reader that does not know the value refuses the set. |
//! | total | 1 | How many fragments the message was cut into, `1..=MAX_FRAGMENTS`. |
//! | index | 2 | Which fragment this is, big-endian, `0..total`. |
//! | set identifier | 16 | [`SET_ID_BYTES`] drawn from the system generator, once per split. |
//!
//! The set identifier is what keeps two unrelated messages from being
//! reassembled into one: every fragment of one split carries the same value and
//! no fragment of another does, so a piece that wandered in from a different
//! set is refused rather than spliced in.
//!
//! It says nothing about the message. Somebody with the password can read the
//! header of a single fragment, and an identifier computed from the content
//! would let them confirm a guess at a short message and link two sendings of
//! it. Integrity does not depend on it either: every fragment arrives under its
//! own Poly1305 tag.
//!
//! # The layout of earlier releases
//!
//! Releases up to 4.0.0 wrote version
//! [`LEGACY_FRAGMENT_FORMAT_VERSION`], whose identifier is
//! [`message_digest`] of the compressed message. Those sets are still read, and
//! their reassembly is still checked against it.
//!
//! # Why the header is charged to the payload
//!
//! [`FRAGMENT_HEADER_BYTES`] comes off the capacity of every container in the
//! set. It is twenty bytes against several thousand, but a figure that was
//! announced and then not honoured would be worse than a smaller one.

use rand::rngs::SysRng;
use rand::TryRng;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// Version of the fragment header this crate writes.
///
/// A reader that meets a value it does not know refuses the set outright, and
/// so is a set mixing two versions: the fragments of one message are produced
/// by one program in one operation.
pub(crate) const FRAGMENT_FORMAT_VERSION: u8 = 3;

/// Version written by releases up to 4.0.0, still read.
pub(crate) const LEGACY_FRAGMENT_FORMAT_VERSION: u8 = 1;

/// Bytes of the set identifier carried by every fragment.
///
/// Readable inside the crate rather than private to this module: the threshold
/// scheme reuses this header rather than defining a parallel one of its own.
pub(crate) const SET_ID_BYTES: usize = 16;

/// Bytes of header prefixed to every fragment before it is encrypted.
///
/// One version, one total, two of index, and the set identifier.
pub(crate) const FRAGMENT_HEADER_BYTES: usize = 1 + 1 + 2 + SET_ID_BYTES;

/// Largest number of containers one message may be split across.
///
/// The width of the `total` field is what fixes the ceiling, and the field is
/// one byte because the practical limit is far lower: every fragment costs its
/// own Argon2id derivation, its own HILL analysis and its own file to keep, and
/// a user assembling more than a handful of photographs has a different problem
/// than capacity. Two hundred and fifty-five is well past anything that is
/// going to happen and still leaves the header the size it is.
pub(crate) const MAX_FRAGMENTS: usize = u8::MAX as usize;

/// Domain separator of [`message_digest`].
///
/// The digest of the compressed message is used for nothing else, but naming
/// the purpose costs nothing and keeps the value from ever being mistaken for,
/// or reused as, a key or a salt.
const MESSAGE_DIGEST_DOMAIN: &[u8] = b"STENOXIDE-v1-fragment-set";

/// One piece of a split payload: the header, followed by its share of the
/// compressed message.
///
/// Produced by [`split_payload`] and consumed by [`reassemble_payload`]. The
/// bytes are wiped when the value is dropped: a fragment is part of the
/// plaintext, not of the container.
pub(crate) type Fragment = Zeroizing<Vec<u8>>;

/// Every way a set of fragments can fail to be a message.
///
/// The variants exist so that this module can be tested and reasoned about;
/// they are **not** a vocabulary for a user-facing message. Every one of them
/// reaches the caller as the same single sentence every other extraction
/// failure produces, because saying which of them happened would answer
/// questions about the set that nobody holding an intercepted container is
/// entitled to have answered: how many fragments there are, how many are
/// missing, and which.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SplitError {
    /// A fragment was shorter than its own header.
    Truncated,
    /// A fragment carries a version this crate does not write.
    UnknownVersion,
    /// The fragments disagree about how many of them there are.
    InconsistentTotal,
    /// The fragments do not all belong to one message.
    MixedSets,
    /// An index is missing, repeated, or beyond the total.
    IncompleteSet,
    /// More pieces were asked for than the header can count, or none at all.
    UnsupportedCount,
    /// The system generator could not be read, so nothing was produced.
    Entropy(String),
}

/// A truncated digest of `compressed`, never written in the clear.
///
/// The set identifier of the legacy layouts, and the value a threshold set
/// shares together with its message to check a reconstruction.
pub(crate) fn message_digest(compressed: &[u8]) -> [u8; SET_ID_BYTES] {
    let mut hasher = Sha3_256::new();
    hasher.update(MESSAGE_DIGEST_DOMAIN);
    hasher.update(compressed);

    let digest = hasher.finalize();

    let mut truncated = [0u8; SET_ID_BYTES];
    truncated.copy_from_slice(&digest[..SET_ID_BYTES]);

    truncated
}

/// The identifier of one split, fresh from the system generator.
///
/// # Errors
///
/// Returns [`SplitError::Entropy`] when the generator cannot be read.
fn random_identifier() -> Result<[u8; SET_ID_BYTES], SplitError> {
    let mut identifier = [0u8; SET_ID_BYTES];
    SysRng
        .try_fill_bytes(&mut identifier)
        .map_err(|err| SplitError::Entropy(err.to_string()))?;

    Ok(identifier)
}

/// Cuts `compressed` into `parts` fragments, each carrying its own header.
///
/// The pieces are as even as the length allows: the first `remainder` of them
/// take one byte more than the rest, which keeps the largest fragment within a
/// byte of the smallest and therefore spreads the load across the containers
/// rather than filling the first and trickling into the last.
///
/// A `parts` of one produces a single fragment with a header, which is *not*
/// the same thing as the unsplit path — that one writes no header at all. The
/// caller chooses between them; see [`crate::pipeline`].
///
/// # Why the pipeline does not call this
///
/// It divides evenly, and the containers of a real set rarely can carry equal
/// shares; [`split_payload_weighted`] is what the pipeline uses, and this is
/// the unweighted case it reduces to. Kept because the even split is the
/// property the format is easiest to reason about — every test of the header,
/// the ordering and the refusals is written against it — and because a weighted
/// call with equal allowances must produce exactly what this produces.
///
/// # Errors
///
/// Returns [`SplitError::UnsupportedCount`] when `parts` is zero or above
/// [`MAX_FRAGMENTS`].
#[cfg(test)]
pub(crate) fn split_payload(compressed: &[u8], parts: usize) -> Result<Vec<Fragment>, SplitError> {
    if parts == 0 || parts > MAX_FRAGMENTS {
        return Err(SplitError::UnsupportedCount);
    }

    let identifier = random_identifier()?;

    // Even to within one byte. The remainder is spread over the leading
    // fragments rather than piled onto the last one, which would make that
    // container carry a payload the others' capacity says nothing about.
    let base = compressed.len() / parts;
    let remainder = compressed.len() % parts;

    let mut fragments = Vec::with_capacity(parts);
    let mut offset = 0usize;

    for index in 0..parts {
        let length = base + usize::from(index < remainder);
        let end = offset + length;

        let mut fragment = Zeroizing::new(Vec::with_capacity(FRAGMENT_HEADER_BYTES + length));
        fragment.push(FRAGMENT_FORMAT_VERSION);
        fragment.push(parts as u8);
        fragment.extend_from_slice(&(index as u16).to_be_bytes());
        fragment.extend_from_slice(&identifier);
        fragment.extend_from_slice(&compressed[offset..end]);

        fragments.push(fragment);
        offset = end;
    }

    Ok(fragments)
}

/// Cuts `compressed` into one fragment per entry of `allowances`, giving each
/// a share in proportion to what its container can carry.
///
/// [`split_payload`] divides evenly, which is right when the containers are
/// alike and wrong as soon as they are not: a set of one large photograph and
/// two small ones has plenty of room in total and would be refused, because the
/// even share overflows the small ones while the large one sits half empty.
///
/// The shares are apportioned by largest remainder, so they sum to exactly the
/// length of the message and each one stays within a byte of its exact
/// proportion. A container whose allowance is zero is still given a fragment —
/// an empty one — because dropping it would change the total the headers agree
/// on.
///
/// # Errors
///
/// Returns [`SplitError::UnsupportedCount`] when `allowances` is empty or
/// longer than [`MAX_FRAGMENTS`], and [`SplitError::IncompleteSet`] when every
/// allowance is zero, which is a set with nowhere to put the message.
pub(crate) fn split_payload_weighted(
    compressed: &[u8],
    allowances: &[usize],
) -> Result<Vec<Fragment>, SplitError> {
    let parts = allowances.len();
    if parts == 0 || parts > MAX_FRAGMENTS {
        return Err(SplitError::UnsupportedCount);
    }

    let total_allowance: usize = allowances.iter().sum();
    if total_allowance == 0 {
        return Err(SplitError::IncompleteSet);
    }

    let length = compressed.len();

    // The exact share each container is owed, and the whole part of it. What is
    // left over after handing out the whole parts is distributed one byte at a
    // time to whoever was cut by the most, which is the largest-remainder
    // apportionment and the reason the shares sum exactly.
    let mut shares: Vec<usize> = Vec::with_capacity(parts);
    let mut remainders: Vec<(usize, usize)> = Vec::with_capacity(parts);

    for (index, &allowance) in allowances.iter().enumerate() {
        let exact = length * allowance;
        shares.push(exact / total_allowance);
        remainders.push((exact % total_allowance, index));
    }

    // Ties broken by index so that one message always splits one way.
    remainders.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));

    let mut spare = length - shares.iter().sum::<usize>();
    for &(_, index) in &remainders {
        if spare == 0 {
            break;
        }
        // A container is never given more than it said it could take, so a
        // spare byte skips past one that is already at its allowance.
        if let Some(share) = shares.get_mut(index) {
            if *share < allowances[index] || total_allowance <= length {
                *share += 1;
                spare -= 1;
            }
        }
    }

    // Whatever the apportionment could not place — every container at its
    // allowance already — goes to the roomiest one, which is the only place it
    // can go. The caller has checked that the set has room for the message, so
    // this is a rounding remainder rather than an overflow.
    if spare > 0 {
        let roomiest = allowances
            .iter()
            .enumerate()
            .max_by_key(|(_, &allowance)| allowance)
            .map(|(index, _)| index)
            .unwrap_or(0);

        if let Some(share) = shares.get_mut(roomiest) {
            *share += spare;
        }
    }

    let identifier = random_identifier()?;

    let mut fragments = Vec::with_capacity(parts);
    let mut offset = 0usize;

    for (index, &share) in shares.iter().enumerate() {
        let end = (offset + share).min(length);

        let mut fragment = Zeroizing::new(Vec::with_capacity(FRAGMENT_HEADER_BYTES + share));
        fragment.push(FRAGMENT_FORMAT_VERSION);
        fragment.push(parts as u8);
        fragment.extend_from_slice(&(index as u16).to_be_bytes());
        fragment.extend_from_slice(&identifier);
        fragment.extend_from_slice(&compressed[offset..end]);

        fragments.push(fragment);
        offset = end;
    }

    Ok(fragments)
}

/// One fragment, parsed into the parts the reassembly compares.
struct ParsedFragment<'bytes> {
    /// How many fragments this one claims the message was cut into.
    total: usize,
    /// Which fragment this one claims to be.
    index: usize,
    /// The layout it was written in.
    version: u8,
    /// The message it claims to belong to.
    identifier: [u8; SET_ID_BYTES],
    /// Its share of the compressed message.
    body: &'bytes [u8],
}

/// Reads the header off one fragment.
///
/// # Errors
///
/// Returns [`SplitError::Truncated`] for a fragment shorter than its header and
/// [`SplitError::UnknownVersion`] for one this crate did not write.
fn parse_fragment(fragment: &[u8]) -> Result<ParsedFragment<'_>, SplitError> {
    let header = fragment
        .get(..FRAGMENT_HEADER_BYTES)
        .ok_or(SplitError::Truncated)?;

    let version = header.first().copied().ok_or(SplitError::Truncated)?;
    if version != FRAGMENT_FORMAT_VERSION && version != LEGACY_FRAGMENT_FORMAT_VERSION {
        return Err(SplitError::UnknownVersion);
    }

    let total = usize::from(header.get(1).copied().ok_or(SplitError::Truncated)?);

    let index_bytes: [u8; 2] = header
        .get(2..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SplitError::Truncated)?;
    let index = usize::from(u16::from_be_bytes(index_bytes));

    let identifier: [u8; SET_ID_BYTES] = header
        .get(4..FRAGMENT_HEADER_BYTES)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SplitError::Truncated)?;

    Ok(ParsedFragment {
        total,
        index,
        version,
        identifier,
        body: &fragment[FRAGMENT_HEADER_BYTES..],
    })
}

/// Puts a complete set of fragments back into the compressed message.
///
/// The order the fragments arrive in does not matter: each one says which
/// piece it is, and they are placed by that rather than by position. That is
/// what lets a user pass their stego images in whatever order they happen to
/// name them.
///
/// Every fragment has to agree on the total and on the set identifier, and the
/// indices have to cover `0..total` exactly once. Anything else is refused.
///
/// # Errors
///
/// Returns the [`SplitError`] describing what did not line up. Callers collapse
/// all of them into one sentence; see the type's own documentation for why.
pub(crate) fn reassemble_payload(
    fragments: &[impl AsRef<[u8]>],
) -> Result<Zeroizing<Vec<u8>>, SplitError> {
    let first = fragments.first().ok_or(SplitError::IncompleteSet)?;
    let parsed_first = parse_fragment(first.as_ref())?;

    let total = parsed_first.total;
    let identifier = parsed_first.identifier;
    let version = parsed_first.version;

    if total == 0 || total > MAX_FRAGMENTS {
        return Err(SplitError::InconsistentTotal);
    }
    if fragments.len() != total {
        return Err(SplitError::IncompleteSet);
    }

    // Placed by index rather than appended, which is what makes the argument
    // order irrelevant. `None` marks a slot nothing has claimed yet, so a
    // repeated index is caught by finding one already taken.
    let mut ordered: Vec<Option<&[u8]>> = vec![None; total];

    for fragment in fragments {
        let parsed = parse_fragment(fragment.as_ref())?;

        if parsed.total != total {
            return Err(SplitError::InconsistentTotal);
        }
        if parsed.identifier != identifier || parsed.version != version {
            return Err(SplitError::MixedSets);
        }

        let slot = ordered
            .get_mut(parsed.index)
            .ok_or(SplitError::IncompleteSet)?;
        if slot.is_some() {
            return Err(SplitError::IncompleteSet);
        }

        *slot = Some(parsed.body);
    }

    let mut compressed = Zeroizing::new(Vec::new());
    for slot in ordered {
        // Unreachable: `total` slots were filled by `total` fragments, each
        // into a slot that was empty. Reported rather than unwrapped because
        // nothing in this crate panics.
        let body = slot.ok_or(SplitError::IncompleteSet)?;
        compressed.extend_from_slice(body);
    }

    // A legacy identifier is a digest of the message, so it also checks the
    // reassembly. A random one has nothing to check: each body arrived under
    // its own tag.
    if version == LEGACY_FRAGMENT_FORMAT_VERSION && message_digest(&compressed) != identifier {
        return Err(SplitError::MixedSets);
    }

    Ok(compressed)
}

#[cfg(test)]
mod tests {
    // The crate-wide bans on panicking helpers reach into `cfg(test)` code as
    // well. A test that cannot panic cannot fail, so they are lifted here and
    // only here.
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]

    use super::*;

    /// A compressed message with no structure worth exploiting.
    ///
    /// The content is irrelevant to everything below — this module never looks
    /// inside a fragment body — but a run of distinct bytes makes a misplaced
    /// piece visible in the assertion rather than plausible.
    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    /// What goes in comes out, for every count a user might reach for.
    #[test]
    fn a_message_survives_being_cut_and_put_back() {
        for parts in [1usize, 2, 3, 5, 8, 17] {
            let original = message(1_000);
            let fragments = split_payload(&original, parts).expect("the count is supported");

            assert_eq!(fragments.len(), parts);

            let recovered = reassemble_payload(&fragments).expect("a complete set reassembles");
            assert_eq!(
                recovered.as_slice(),
                original.as_slice(),
                "at {parts} parts"
            );
        }
    }

    /// The order the fragments are passed in does not matter.
    ///
    /// The property the whole header exists for: a user names their files in
    /// whatever order they like, and nothing about the split may depend on it.
    #[test]
    fn the_order_the_fragments_arrive_in_is_irrelevant() {
        let original = message(997);
        let fragments = split_payload(&original, 5).expect("five parts are supported");

        let forwards = reassemble_payload(&fragments).expect("a complete set reassembles");
        assert_eq!(forwards.as_slice(), original.as_slice());

        let mut reversed: Vec<Fragment> = fragments.to_vec();
        reversed.reverse();
        let backwards = reassemble_payload(&reversed).expect("reversed is still complete");
        assert_eq!(backwards.as_slice(), original.as_slice());

        // A shuffle that is neither the original order nor its reverse, so the
        // test cannot pass by symmetry.
        let shuffled: Vec<Fragment> = [2usize, 0, 4, 1, 3]
            .iter()
            .map(|&index| fragments[index].clone())
            .collect();
        let jumbled = reassemble_payload(&shuffled).expect("shuffled is still complete");
        assert_eq!(jumbled.as_slice(), original.as_slice());
    }

    /// The pieces are even to within one byte.
    ///
    /// Not cosmetic: an uneven split would put a payload in one container that
    /// the capacity of the others says nothing about, and the set would be
    /// refused for a reason the user cannot see.
    #[test]
    fn the_pieces_are_as_even_as_the_length_allows() {
        let original = message(1_003);
        let fragments = split_payload(&original, 4).expect("four parts are supported");

        let bodies: Vec<usize> = fragments
            .iter()
            .map(|fragment| fragment.len() - FRAGMENT_HEADER_BYTES)
            .collect();

        let smallest = bodies.iter().copied().min().unwrap_or(0);
        let largest = bodies.iter().copied().max().unwrap_or(0);

        assert!(largest - smallest <= 1, "got: {bodies:?}");
        assert_eq!(bodies.iter().sum::<usize>(), original.len());
    }

    /// Every fragment carries the header the format documents.
    #[test]
    fn the_header_is_the_shape_the_format_describes() {
        let fragments = split_payload(&message(64), 3).expect("three parts are supported");

        for (index, fragment) in fragments.iter().enumerate() {
            assert_eq!(fragment[0], FRAGMENT_FORMAT_VERSION);
            assert_eq!(fragment[1], 3);
            assert_eq!(u16::from_be_bytes([fragment[2], fragment[3]]), index as u16);
            // Every fragment of one message agrees on the identifier.
            assert_eq!(
                &fragment[4..FRAGMENT_HEADER_BYTES],
                &fragments[0][4..FRAGMENT_HEADER_BYTES]
            );
        }
    }

    /// A missing fragment is refused rather than silently truncated.
    #[test]
    fn a_set_with_a_piece_missing_is_refused() {
        let fragments = split_payload(&message(500), 4).expect("four parts are supported");
        let short: Vec<Fragment> = fragments[..3].to_vec();

        assert_eq!(
            reassemble_payload(&short),
            Err(SplitError::IncompleteSet),
            "three quarters of a message is not a message"
        );
    }

    /// A repeated fragment does not stand in for the one that is missing.
    #[test]
    fn a_repeated_piece_does_not_complete_a_set() {
        let fragments = split_payload(&message(500), 3).expect("three parts are supported");
        let duplicated = vec![
            fragments[0].clone(),
            fragments[1].clone(),
            fragments[1].clone(),
        ];

        assert_eq!(
            reassemble_payload(&duplicated),
            Err(SplitError::IncompleteSet)
        );
    }

    /// A piece of another message is refused.
    ///
    /// The reason the identifier is derived from the content: two sets of the
    /// same size have headers that agree in every other field, and without it
    /// the two would reassemble into a message that is neither.
    #[test]
    fn a_piece_of_another_message_is_refused() {
        let ours = split_payload(&message(500), 3).expect("three parts are supported");
        let theirs = split_payload(&message(501), 3).expect("three parts are supported");

        let mixed = vec![ours[0].clone(), ours[1].clone(), theirs[2].clone()];

        assert_eq!(reassemble_payload(&mixed), Err(SplitError::MixedSets));
    }

    /// Fragments that disagree about the total are refused.
    #[test]
    fn fragments_that_disagree_about_the_total_are_refused() {
        let fragments = split_payload(&message(500), 3).expect("three parts are supported");

        let mut tampered = fragments.to_vec();
        tampered[1][1] = 4;

        assert_eq!(
            reassemble_payload(&tampered),
            Err(SplitError::InconsistentTotal)
        );
    }

    /// An index beyond the total is refused rather than indexed with.
    #[test]
    fn an_index_outside_the_set_is_refused() {
        let fragments = split_payload(&message(500), 3).expect("three parts are supported");

        let mut tampered = fragments.to_vec();
        tampered[2][2] = 0;
        tampered[2][3] = 9;

        assert_eq!(
            reassemble_payload(&tampered),
            Err(SplitError::IncompleteSet)
        );
    }

    /// A version this crate does not write is refused.
    #[test]
    fn an_unknown_version_is_refused() {
        let fragments = split_payload(&message(500), 2).expect("two parts are supported");

        let mut tampered = fragments.to_vec();
        tampered[0][0] = FRAGMENT_FORMAT_VERSION.wrapping_add(1);

        assert_eq!(
            reassemble_payload(&tampered),
            Err(SplitError::UnknownVersion)
        );
    }

    /// A fragment shorter than its own header is refused.
    #[test]
    fn a_fragment_shorter_than_its_header_is_refused() {
        let stub: Vec<Vec<u8>> = vec![vec![FRAGMENT_FORMAT_VERSION; FRAGMENT_HEADER_BYTES - 1]];

        assert_eq!(reassemble_payload(&stub), Err(SplitError::Truncated));
    }

    /// Nothing at all is not a message either.
    #[test]
    fn an_empty_set_is_refused() {
        let nothing: Vec<Vec<u8>> = Vec::new();

        assert_eq!(reassemble_payload(&nothing), Err(SplitError::IncompleteSet));
    }

    /// A count the header cannot express is refused before anything is cut.
    #[test]
    fn a_count_the_header_cannot_carry_is_refused() {
        assert_eq!(
            split_payload(&message(10), 0).err(),
            Some(SplitError::UnsupportedCount)
        );
        assert_eq!(
            split_payload(&message(10), MAX_FRAGMENTS + 1).err(),
            Some(SplitError::UnsupportedCount)
        );
        assert!(split_payload(&message(1_000), MAX_FRAGMENTS).is_ok());
    }

    /// A weighted split gives each container a share of what it can carry.
    ///
    /// The case an even split gets wrong: one roomy container and two cramped
    /// ones have room between them, and equal thirds would overflow the small
    /// pair while the large one sat half empty.
    #[test]
    fn a_weighted_split_follows_the_room_each_container_has() {
        let original = message(1_000);
        let allowances = [800usize, 100, 100];

        let fragments = split_payload_weighted(&original, &allowances).expect("the set has room");

        let bodies: Vec<usize> = fragments
            .iter()
            .map(|fragment| fragment.len() - FRAGMENT_HEADER_BYTES)
            .collect();

        assert_eq!(bodies.iter().sum::<usize>(), original.len());
        for (body, allowance) in bodies.iter().zip(allowances.iter()) {
            assert!(
                body <= allowance,
                "a container was given more than it can carry: {bodies:?} against {allowances:?}"
            );
        }
        assert!(
            bodies[0] > bodies[1] && bodies[0] > bodies[2],
            "the roomiest container must carry the most: {bodies:?}"
        );

        let recovered = reassemble_payload(&fragments).expect("a complete set reassembles");
        assert_eq!(recovered.as_slice(), original.as_slice());
    }

    /// The weighted shares sum to the message exactly, whatever the rounding.
    ///
    /// Largest-remainder apportionment exists for this: naive rounding loses or
    /// invents bytes, and either one is a message that does not come back.
    #[test]
    fn the_weighted_shares_account_for_every_byte() {
        for length in [1usize, 7, 100, 999, 1_000, 1_001] {
            for allowances in [
                vec![1usize, 1, 1],
                vec![7usize, 11, 13],
                vec![1usize, 1_000_000],
                vec![500usize, 500, 1],
            ] {
                let original = message(length);
                let fragments =
                    split_payload_weighted(&original, &allowances).expect("the set has room");

                let carried: usize = fragments
                    .iter()
                    .map(|fragment| fragment.len() - FRAGMENT_HEADER_BYTES)
                    .sum();

                assert_eq!(
                    carried, length,
                    "{length} bytes over {allowances:?} lost or invented bytes"
                );

                let recovered = reassemble_payload(&fragments).expect("a complete set reassembles");
                assert_eq!(recovered.as_slice(), original.as_slice());
            }
        }
    }

    /// Equal allowances reduce the weighted split to the even one.
    ///
    /// The claim [`split_payload`] is kept for: the two are one algorithm, and
    /// every property proved against the even split holds of the weighted one
    /// whenever the containers happen to match.
    #[test]
    fn equal_allowances_produce_the_even_split() {
        for length in [0usize, 1, 999, 1_000] {
            for parts in [1usize, 3, 4] {
                let original = message(length);
                let allowances = vec![10_000usize; parts];

                let even = split_payload(&original, parts).expect("the count is supported");
                let weighted =
                    split_payload_weighted(&original, &allowances).expect("the set has room");

                // Everything but the identifier, which is drawn per split.
                let layout = |fragments: &[Fragment]| -> Vec<Vec<u8>> {
                    fragments
                        .iter()
                        .map(|f| [&f[..4], &f[FRAGMENT_HEADER_BYTES..]].concat())
                        .collect()
                };

                assert_eq!(
                    layout(&even),
                    layout(&weighted),
                    "{length} bytes across {parts} equal containers"
                );
            }
        }
    }

    /// A set with nowhere to put anything is refused.
    #[test]
    fn a_weighted_split_with_no_room_anywhere_is_refused() {
        assert_eq!(
            split_payload_weighted(&message(10), &[0, 0, 0]).err(),
            Some(SplitError::IncompleteSet)
        );
        assert_eq!(
            split_payload_weighted(&message(10), &[]).err(),
            Some(SplitError::UnsupportedCount)
        );
    }

    /// A message shorter than the number of pieces still round-trips.
    ///
    /// The edge the even split has to survive: some fragments carry nothing at
    /// all, which is a body of zero bytes rather than a fragment that is absent.
    #[test]
    fn a_message_shorter_than_the_set_still_round_trips() {
        let original = message(2);
        let fragments = split_payload(&original, 5).expect("five parts are supported");

        assert_eq!(fragments.len(), 5);
        assert_eq!(
            fragments
                .iter()
                .filter(|fragment| fragment.len() == FRAGMENT_HEADER_BYTES)
                .count(),
            3,
            "three of the five carry no body"
        );

        let recovered = reassemble_payload(&fragments).expect("a complete set reassembles");
        assert_eq!(recovered.as_slice(), original.as_slice());
    }

    /// Two sendings of one message must not be linkable, and a guess at it must
    /// not be checkable against one fragment.
    #[test]
    fn two_splits_of_one_message_share_no_identifier() {
        let original = message(500);
        let allowances = [1_000usize, 1_000];

        let first = split_payload_weighted(&original, &allowances).expect("the set has room");
        let second = split_payload_weighted(&original, &allowances).expect("the set has room");

        assert_ne!(
            first[0][4..FRAGMENT_HEADER_BYTES],
            second[0][4..FRAGMENT_HEADER_BYTES]
        );
    }

    /// A set written by releases up to 4.0.0, byte for byte, computed outside
    /// this crate from the documented layout.
    #[test]
    fn a_set_written_by_an_earlier_release_still_reassembles() {
        let fragments: [&[u8]; 2] = [
            &[
                0x01, 0x02, 0x00, 0x00, 0x12, 0xb2, 0x63, 0x05, 0xed, 0x9c, 0xe8, 0xf7, 0x84, 0x46,
                0x1f, 0xe5, 0x1a, 0x5a, 0x08, 0x78, 0x6c, 0x65, 0x67, 0x61, 0x63,
            ],
            &[
                0x01, 0x02, 0x00, 0x01, 0x12, 0xb2, 0x63, 0x05, 0xed, 0x9c, 0xe8, 0xf7, 0x84, 0x46,
                0x1f, 0xe5, 0x1a, 0x5a, 0x08, 0x78, 0x79, 0x20, 0x73, 0x65, 0x74,
            ],
        ];

        let recovered = reassemble_payload(&fragments).expect("an earlier set reassembles");
        assert_eq!(recovered.as_slice(), b"legacy set");

        let mut tampered = fragments[1].to_vec();
        tampered[FRAGMENT_HEADER_BYTES] ^= 1;
        assert_eq!(
            reassemble_payload(&[fragments[0], &tampered]),
            Err(SplitError::MixedSets)
        );
    }

    /// A set is written by one program in one operation, in one layout.
    #[test]
    fn a_set_mixing_two_layouts_is_refused() {
        let mut fragments = split_payload(&message(500), 2).expect("two parts are supported");
        fragments[1][0] = LEGACY_FRAGMENT_FORMAT_VERSION;

        assert_eq!(reassemble_payload(&fragments), Err(SplitError::MixedSets));
    }
}
