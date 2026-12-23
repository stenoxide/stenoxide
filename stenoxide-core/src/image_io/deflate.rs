//! The deflate stream of a container: how its samples were compressed, as
//! opposed to which samples they are.
//!
//! # The third layer of the file's fingerprint
//!
//! A PNG gives away the program that wrote it on three levels. Which chunks it
//! carries and how the pixel stream is cut into `IDAT` pieces are the first two,
//! and [`crate::image_io::envelope`] reproduces both. The third is the deflate
//! stream itself, and copying every chunk in the world does not touch it.
//!
//! Two encoders asked for the same nominal compression level do not agree on
//! their output: they break blocks in different places and build their Huffman
//! tables differently. libpng, which sits under most photographic software,
//! compresses with zlib; this crate compresses with what the `png` crate offers,
//! which is `fdeflate` or `flate2`/`miniz_oxide`. Identifying an encoder from
//! its output is an established forensic technique, and it survives a perfect
//! copy of the wrapper.
//!
//! # What is recoverable, and at what price
//!
//! Two things, and this module reads both:
//!
//! - **The zlib header.** The first two bytes of the concatenated `IDAT`
//!   payloads. `CINFO` gives the window size the stream was produced with and
//!   `FLEVEL` the class of compression level. Neither costs a single byte of
//!   decompression.
//! - **The scanline filter types.** Every row of a PNG is prefixed, inside the
//!   compressed stream, with the byte naming the filter applied to it. The
//!   heuristic that picks those bytes belongs to the encoder — libpng's and the
//!   `png` crate's do not coincide — which makes the distribution the more
//!   informative of the two signals. It costs one inflate pass.
//!
//! # What this module is for
//!
//! Measuring, first. [`DeflateProfile::compare`] turns "we think the file still
//! shows" into a number, so that a change to the writer can be judged instead of
//! believed. [`crate::pipeline::frame`] then uses the same profile to configure
//! the encoder, which is what closes as much of the distance as can be closed
//! without reimplementing somebody else's compressor.
//!
//! Reading is best effort and never a gate, for the same reason the rest of the
//! envelope is: this runs on files supplied by whoever sent them, and a stream
//! it cannot make sense of yields an empty profile rather than an error.

use std::fmt;
use std::io::Read;

/// Bytes of the zlib header that opens the pixel stream.
const ZLIB_HEADER_LEN: usize = 2;

/// Compression method a PNG stream must declare: deflate.
const ZLIB_DEFLATE_METHOD: u8 = 8;

/// Filter types the format defines, none, sub, up, average and Paeth.
const FILTER_TYPES: usize = 5;

/// Bytes of a scanline the walk will inflate before giving up.
///
/// The walk is bounded by the row count of the image anyway, but the row count
/// comes out of a header this module did not verify. Sixty-four mebibytes of
/// inflated rows is past the largest container the loader accepts and far short
/// of what a stream built to be inflated forever would produce.
const MAX_INFLATED_BYTES: u64 = 64 * 1024 * 1024;

/// Bytes pulled out of the inflater at a time.
const INFLATE_BUFFER_BYTES: usize = 32 * 1024;

/// The two-byte zlib header of a compressed pixel stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZlibHeader {
    /// Compression method and flags: the low nibble is the method, the high one
    /// the base-2 logarithm of the window size less eight.
    cmf: u8,
    /// Flags: the two high bits are `FLEVEL`, the class of compression level.
    flg: u8,
}

impl ZlibHeader {
    /// Reads the header off the front of a stream, or refuses it.
    ///
    /// Returns `None` for anything that is not a well-formed zlib header: fewer
    /// than two bytes, a compression method other than deflate, a dictionary the
    /// format forbids in a PNG, or a check value that does not hold. A stream
    /// this rejects is one no decoder would accept either, so nothing is lost by
    /// declining to describe it.
    pub fn read(stream: &[u8]) -> Option<Self> {
        let bytes: [u8; ZLIB_HEADER_LEN] = stream.get(..ZLIB_HEADER_LEN)?.try_into().ok()?;
        let (cmf, flg) = (bytes[0], bytes[1]);

        if cmf & 0x0F != ZLIB_DEFLATE_METHOD {
            return None;
        }

        // Bit 5 of FLG announces a preset dictionary, which PNG forbids.
        if flg & 0x20 != 0 {
            return None;
        }

        // The two bytes read as a big-endian integer must be a multiple of 31.
        if (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 {
            return None;
        }

        Some(Self { cmf, flg })
    }

    /// The sliding window the stream was produced with, in bytes.
    ///
    /// `CINFO` is capped at seven by the format, so the largest window is the
    /// thirty-two kibibytes nearly every encoder uses.
    pub fn window_size(self) -> u32 {
        1u32 << ((self.cmf >> 4) + 8)
    }

    /// `FLEVEL`, the class of compression level the stream was produced with.
    ///
    /// Zero is the fastest algorithm, one is fast, two is the default and three
    /// is the slowest. It is a class and not a level: it says which of four
    /// buckets the encoder was in, not which number it was given.
    pub fn level_class(self) -> u8 {
        self.flg >> 6
    }

    /// The two bytes as they appear in the file.
    pub fn bytes(self) -> [u8; ZLIB_HEADER_LEN] {
        [self.cmf, self.flg]
    }
}

impl fmt::Display for ZlibHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}{:02x} (window {} KiB, level class {})",
            self.cmf,
            self.flg,
            self.window_size() / 1024,
            self.level_class()
        )
    }
}

/// How many rows of a container carried each filter type.
///
/// The shape of an encoder's filtering heuristic, in the only form that can be
/// compared between two files of different sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilterHistogram {
    counts: [u64; FILTER_TYPES],
}

impl FilterHistogram {
    /// Rows counted, across every filter type.
    pub fn rows(&self) -> u64 {
        self.counts.iter().sum()
    }

    /// Whether no row was counted at all.
    ///
    /// The case for an interlaced container, for a stream that could not be
    /// inflated, and for an envelope that was chosen rather than observed.
    pub fn is_empty(&self) -> bool {
        self.rows() == 0
    }

    /// Rows that carried filter type `filter`, as a share of the whole.
    ///
    /// Zero for an empty histogram and for a filter type outside the five the
    /// format defines.
    pub fn share(&self, filter: u8) -> f32 {
        let rows = self.rows();
        if rows == 0 {
            return 0.0;
        }

        match self.counts.get(usize::from(filter)) {
            Some(&count) => count as f32 / rows as f32,
            None => 0.0,
        }
    }

    /// The filter type most rows carried, with its share.
    ///
    /// `None` for an empty histogram. Ties go to the lower filter type, which
    /// only matters for a container so small that the answer is meaningless
    /// either way.
    pub fn dominant(&self) -> Option<(u8, f32)> {
        if self.is_empty() {
            return None;
        }

        let (index, _) = self
            .counts
            .iter()
            .enumerate()
            .max_by_key(|&(index, &count)| (count, FILTER_TYPES - index))?;

        Some((index as u8, self.share(index as u8)))
    }

    /// Total variation distance between two filtering heuristics.
    ///
    /// Half the sum of the absolute differences of the shares: `0.0` for two
    /// identical distributions and `1.0` for two that share no filter type at
    /// all. It is a distance between *shapes*, so a container and a stego image
    /// of different sizes compare on equal terms.
    ///
    /// An empty histogram on either side yields `1.0` rather than `0.0`: nothing
    /// was measured, which is the opposite of a perfect match.
    pub fn distance(&self, other: &Self) -> f32 {
        if self.is_empty() || other.is_empty() {
            return 1.0;
        }

        let total: f32 = (0..FILTER_TYPES)
            .map(|filter| {
                let filter = filter as u8;
                (self.share(filter) - other.share(filter)).abs()
            })
            .sum();

        total / 2.0
    }

    /// Records one row.
    fn record(&mut self, filter: u8) -> bool {
        match self.counts.get_mut(usize::from(filter)) {
            Some(count) => {
                *count += 1;
                true
            }
            None => false,
        }
    }
}

impl fmt::Display for FilterHistogram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return write!(f, "no rows measured");
        }

        write!(f, "{} rows,", self.rows())?;
        for (filter, name) in FILTER_NAMES.iter().enumerate() {
            write!(f, " {name} {:.1}%", self.share(filter as u8) * 100.0)?;
        }

        Ok(())
    }
}

/// The filter types, in the order the format numbers them.
const FILTER_NAMES: [&str; FILTER_TYPES] = ["none", "sub", "up", "avg", "paeth"];

/// How a container's pixel stream was compressed.
///
/// Carried by [`crate::image_io::envelope::PngEnvelope`] alongside the chunks
/// and the `IDAT` split, because all three are the same question asked at
/// different depths: what does this file look like to somebody who never
/// decodes it?
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct DeflateProfile {
    /// The zlib header, when the stream had a readable one.
    header: Option<ZlibHeader>,
    /// The filter type of every row, counted.
    filters: FilterHistogram,
}

impl DeflateProfile {
    /// The profile of a container this crate drew itself.
    ///
    /// libpng's own parameters: a thirty-two kibibyte window at the default
    /// level class, and a filtering heuristic left to choose per row. There is
    /// no original to observe, so the most common answer in existence is the
    /// right one to give — the same reasoning that fixes the chunk list and the
    /// `IDAT` split of a synthesised envelope.
    ///
    /// The histogram is left empty on purpose: a generated container has no
    /// observed filtering to imitate, and an invented one would push the writer
    /// towards a fixed filter for no reason at all.
    pub(crate) fn synthesised() -> Self {
        Self {
            // 0x78 0x9C: deflate, 32 KiB window, default level class. The pair
            // libpng emits, and the most common two bytes in any folder of PNGs.
            header: ZlibHeader::read(&[0x78, 0x9C]),
            filters: FilterHistogram::default(),
        }
    }

    /// The zlib header the stream declared, if it declared a valid one.
    pub fn header(&self) -> Option<ZlibHeader> {
        self.header
    }

    /// The filter type of every row the walk could account for.
    pub fn filters(&self) -> &FilterHistogram {
        &self.filters
    }

    /// Measures how far another profile is from this one.
    ///
    /// The direction matters only for reading the result: `cover.compare(stego)`
    /// asks how far the file this crate wrote is from the file it was made out
    /// of.
    pub fn compare(&self, other: &Self) -> ProfileDistance {
        ProfileDistance {
            window_matches: self.header.map(ZlibHeader::window_size)
                == other.header.map(ZlibHeader::window_size),
            level_matches: self.header.map(ZlibHeader::level_class)
                == other.header.map(ZlibHeader::level_class),
            header_matches: self.header == other.header,
            filter_distance: self.filters.distance(&other.filters),
        }
    }
}

/// The measured distance between two pixel streams.
///
/// Deliberately not collapsed into one number. The header is matched or it is
/// not, and the filtering heuristic is a matter of degree; averaging the two
/// would hide which of them a change actually moved.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProfileDistance {
    /// Whether both streams declare the same sliding window.
    window_matches: bool,
    /// Whether both streams declare the same class of compression level.
    level_matches: bool,
    /// Whether both zlib headers are the same two bytes.
    header_matches: bool,
    /// Total variation distance between the two filtering heuristics.
    filter_distance: f32,
}

impl ProfileDistance {
    /// Whether both streams declare the same sliding window.
    pub fn window_matches(&self) -> bool {
        self.window_matches
    }

    /// Whether both streams declare the same class of compression level.
    pub fn level_matches(&self) -> bool {
        self.level_matches
    }

    /// Whether the two zlib headers are byte for byte the same.
    pub fn header_matches(&self) -> bool {
        self.header_matches
    }

    /// Total variation distance between the two filtering heuristics, in
    /// `0.0..=1.0`.
    pub fn filter_distance(&self) -> f32 {
        self.filter_distance
    }
}

impl fmt::Display for ProfileDistance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "zlib header {}, window {}, level class {}, filter distance {:.4}",
            if self.header_matches {
                "matched"
            } else {
                "differs"
            },
            if self.window_matches {
                "matched"
            } else {
                "differs"
            },
            if self.level_matches {
                "matched"
            } else {
                "differs"
            },
            self.filter_distance
        )
    }
}

/// The geometry a filter walk needs, read from `IHDR`.
#[derive(Debug, Clone, Copy)]
struct StreamGeometry {
    /// Bytes of filtered data in one scanline, the filter byte excluded.
    row_bytes: usize,
    /// Rows the image is made of.
    rows: u64,
}

impl StreamGeometry {
    /// Reads the geometry out of the thirteen bytes of an `IHDR` payload.
    ///
    /// Returns `None` for an interlaced image, whose rows are laid out in seven
    /// passes of varying width: the filter bytes are all still there, but a walk
    /// over them would have to reimplement Adam7 to find them, and no container
    /// this crate has ever written is interlaced.
    fn read(ihdr: &[u8]) -> Option<Self> {
        let width = u32::from_be_bytes(ihdr.get(0..4)?.try_into().ok()?);
        let height = u32::from_be_bytes(ihdr.get(4..8)?.try_into().ok()?);
        let bit_depth = u32::from(*ihdr.get(8)?);
        let color_type = *ihdr.get(9)?;
        let interlace = *ihdr.get(12)?;

        if interlace != 0 || width == 0 || height == 0 {
            return None;
        }

        let channels: u32 = match color_type {
            0 | 3 => 1,
            2 => 3,
            4 => 2,
            6 => 4,
            _ => return None,
        };

        if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
            return None;
        }

        // Rows are packed to a byte boundary, which only bites below eight bits
        // per sample; the arithmetic is done in `u64` so that no legal geometry
        // can overflow it.
        let bits = u64::from(width) * u64::from(channels) * u64::from(bit_depth);
        let row_bytes = usize::try_from(bits.div_ceil(8)).ok()?;

        Some(Self {
            row_bytes,
            rows: u64::from(height),
        })
    }
}

/// Reads a stream of concatenated `IDAT` payloads without joining them.
///
/// The payloads are already in memory as slices of the file; copying them into
/// one buffer to inflate would double the cost of reading a container for no
/// reason.
struct ChunkedStream<'file> {
    pieces: &'file [&'file [u8]],
    piece: usize,
    offset: usize,
}

impl<'file> ChunkedStream<'file> {
    /// Starts at the first byte of the first piece.
    fn new(pieces: &'file [&'file [u8]]) -> Self {
        Self {
            pieces,
            piece: 0,
            offset: 0,
        }
    }
}

impl Read for ChunkedStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while let Some(piece) = self.pieces.get(self.piece) {
            let Some(remaining) = piece.get(self.offset..) else {
                self.piece += 1;
                self.offset = 0;
                continue;
            };

            if remaining.is_empty() {
                self.piece += 1;
                self.offset = 0;
                continue;
            }

            let taken = remaining.len().min(out.len());
            if let Some((target, source)) = out.get_mut(..taken).zip(remaining.get(..taken)) {
                target.copy_from_slice(source);
            }
            self.offset += taken;

            return Ok(taken);
        }

        Ok(0)
    }
}

/// Builds the profile of a container from its `IHDR` and its pixel stream.
///
/// `idat` holds the `IDAT` payloads in file order; the zlib stream is their
/// concatenation. Everything about this is best effort: a header that will not
/// parse, a stream that will not inflate and a geometry that cannot be walked
/// all yield whatever was understood before the trouble started.
pub(crate) fn read_profile(ihdr: Option<&[u8]>, idat: &[&[u8]]) -> DeflateProfile {
    let header = idat.first().and_then(|first| ZlibHeader::read(first));

    let filters = ihdr
        .and_then(StreamGeometry::read)
        .map(|geometry| count_filters(geometry, idat))
        .unwrap_or_default();

    DeflateProfile { header, filters }
}

/// Inflates the pixel stream far enough to read the filter byte of every row.
///
/// The rows themselves are pulled through a fixed buffer and thrown away: only
/// the byte in front of each one is of any interest, so the walk costs one
/// inflate pass and thirty-two kibibytes rather than a second copy of the image.
///
/// A stream that ends early, one whose filter byte is not one of the five the
/// format defines, and one that inflates to more than [`MAX_INFLATED_BYTES`] all
/// end the walk and yield what was counted up to that point.
fn count_filters(geometry: StreamGeometry, idat: &[&[u8]]) -> FilterHistogram {
    let mut histogram = FilterHistogram::default();

    let mut inflater = flate2::read::ZlibDecoder::new(ChunkedStream::new(idat));
    let mut buffer = vec![0u8; INFLATE_BUFFER_BYTES];

    // Bytes still to be skipped before the next filter byte is due.
    let mut pending_row = 0usize;
    let mut inflated = 0u64;

    loop {
        let read = match inflater.read(&mut buffer) {
            Ok(0) => return histogram,
            Ok(read) => read,
            Err(_) => return histogram,
        };

        inflated += read as u64;
        if inflated > MAX_INFLATED_BYTES {
            return histogram;
        }

        let mut cursor = 0usize;
        while cursor < read {
            if pending_row > 0 {
                let skipped = pending_row.min(read - cursor);
                cursor += skipped;
                pending_row -= skipped;
                continue;
            }

            let Some(&filter) = buffer.get(cursor) else {
                return histogram;
            };
            cursor += 1;

            if !histogram.record(filter) {
                return histogram;
            }

            if histogram.rows() >= geometry.rows {
                return histogram;
            }

            pending_row = geometry.row_bytes;
        }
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

    use std::io::Write;

    /// An `IHDR` payload for an 8-bit RGB image of the given geometry.
    fn ihdr(width: u32, height: u32, interlace: u8) -> Vec<u8> {
        let mut payload = Vec::with_capacity(13);
        payload.extend_from_slice(&width.to_be_bytes());
        payload.extend_from_slice(&height.to_be_bytes());
        payload.extend_from_slice(&[8, 2, 0, 0, interlace]);

        payload
    }

    /// A zlib stream carrying `rows` scanlines with the given filter bytes.
    fn stream(row_bytes: usize, filters: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        for &filter in filters {
            raw.push(filter);
            raw.extend(std::iter::repeat_n(0x5A, row_bytes));
        }

        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).expect("the fixture must compress");

        encoder.finish().expect("the fixture must compress")
    }

    /// The header is read, checked and interpreted.
    #[test]
    fn the_zlib_header_says_window_and_level() {
        let default = ZlibHeader::read(&[0x78, 0x9C]).expect("0x789c is a valid header");
        assert_eq!(default.window_size(), 32 * 1024);
        assert_eq!(default.level_class(), 2);
        assert_eq!(default.bytes(), [0x78, 0x9C]);
        assert!(default.to_string().contains("32 KiB"));

        // The four level classes at the 32 KiB window every encoder uses.
        for (bytes, class) in [
            ([0x78u8, 0x01u8], 0u8),
            ([0x78, 0x5E], 1),
            ([0x78, 0x9C], 2),
            ([0x78, 0xDA], 3),
        ] {
            let header = ZlibHeader::read(&bytes).expect("a valid header");
            assert_eq!(header.level_class(), class, "{bytes:02x?}");
            assert_eq!(header.window_size(), 32 * 1024);
        }

        // A smaller window is legal and says so.
        let small = ZlibHeader::read(&[0x08, 0x1D]).expect("a 256 byte window is legal");
        assert_eq!(small.window_size(), 256);
    }

    /// Anything that is not a well-formed zlib header is refused.
    #[test]
    fn a_header_that_is_not_one_is_refused() {
        // Too short.
        assert_eq!(ZlibHeader::read(&[0x78]), None);
        // A compression method other than deflate.
        assert_eq!(ZlibHeader::read(&[0x79, 0x9B]), None);
        // A preset dictionary, which PNG forbids.
        assert_eq!(ZlibHeader::read(&[0x78, 0xBB]), None);
        // A check value that does not hold.
        assert_eq!(ZlibHeader::read(&[0x78, 0x9D]), None);
    }

    /// The histogram is a distribution, and the distance is between shapes.
    #[test]
    fn the_filter_distance_compares_shapes_and_not_sizes() {
        let mut wide = FilterHistogram::default();
        let mut narrow = FilterHistogram::default();

        for _ in 0..1000 {
            assert!(wide.record(4));
        }
        for _ in 0..10 {
            assert!(narrow.record(4));
        }

        // A thousand rows and ten rows of the same filter are the same shape.
        assert_eq!(wide.distance(&narrow), 0.0);
        assert_eq!(wide.dominant(), Some((4, 1.0)));
        assert_eq!(wide.rows(), 1000);

        // Disjoint distributions are as far apart as the measure goes.
        let mut other = FilterHistogram::default();
        for _ in 0..7 {
            assert!(other.record(1));
        }
        assert_eq!(wide.distance(&other), 1.0);

        // Half the rows moved: half the distance.
        let mut mixed = FilterHistogram::default();
        for _ in 0..50 {
            assert!(mixed.record(4));
        }
        for _ in 0..50 {
            assert!(mixed.record(1));
        }
        assert!((wide.distance(&mixed) - 0.5).abs() < 1e-6);

        // Nothing measured is the opposite of a perfect match.
        let empty = FilterHistogram::default();
        assert!(empty.is_empty());
        assert_eq!(empty.distance(&wide), 1.0);
        assert_eq!(wide.distance(&empty), 1.0);
        assert_eq!(empty.dominant(), None);
        assert_eq!(empty.share(0), 0.0);
        assert_eq!(wide.share(9), 0.0);
        assert!(empty.to_string().contains("no rows"));
        assert!(wide.to_string().contains("paeth 100.0%"));
    }

    /// The walk finds the filter byte of every row of a real zlib stream.
    #[test]
    fn every_scanline_filter_is_counted() {
        let filters = [0u8, 4, 4, 2, 4, 1, 3, 4];
        let row_bytes = 30usize; // 10 pixels of 8-bit RGB.
        let compressed = stream(row_bytes, &filters);

        let profile = read_profile(Some(&ihdr(10, filters.len() as u32, 0)), &[&compressed]);

        assert_eq!(profile.filters().rows(), filters.len() as u64);
        assert_eq!(profile.filters().dominant(), Some((4, 0.5)));
        assert!(profile.header().is_some());

        // Split across several `IDAT` payloads, the way a real file carries it.
        let (head, tail) = compressed.split_at(compressed.len() / 2);
        let split = read_profile(Some(&ihdr(10, filters.len() as u32, 0)), &[head, tail]);
        assert_eq!(split.filters(), profile.filters());
        assert_eq!(split.header(), profile.header());
    }

    /// A stream the walk cannot follow yields an empty histogram, never an
    /// error and never a panic.
    #[test]
    fn an_unwalkable_stream_yields_nothing() {
        let compressed = stream(30, &[0, 1, 2]);

        // No `IHDR` at all.
        assert!(read_profile(None, &[&compressed]).filters().is_empty());

        // An interlaced image, whose rows this walk does not chase.
        assert!(read_profile(Some(&ihdr(10, 3, 1)), &[&compressed])
            .filters()
            .is_empty());

        // A geometry that is not one.
        assert!(read_profile(Some(&ihdr(0, 3, 0)), &[&compressed])
            .filters()
            .is_empty());
        assert!(read_profile(Some(&[0u8; 4]), &[&compressed])
            .filters()
            .is_empty());

        // A colour type and a bit depth the format does not define.
        let mut bogus = ihdr(10, 3, 0);
        bogus[9] = 7;
        assert!(read_profile(Some(&bogus), &[&compressed])
            .filters()
            .is_empty());
        let mut bogus = ihdr(10, 3, 0);
        bogus[8] = 3;
        assert!(read_profile(Some(&bogus), &[&compressed])
            .filters()
            .is_empty());

        // Bytes that are not a zlib stream.
        let profile = read_profile(Some(&ihdr(10, 3, 0)), &[b"not compressed at all"]);
        assert!(profile.filters().is_empty());
        assert_eq!(profile.header(), None);

        // No pixel stream whatsoever.
        assert_eq!(
            read_profile(Some(&ihdr(10, 3, 0)), &[]),
            DeflateProfile::default()
        );
    }

    /// A filter byte the format does not define ends the walk where it is.
    #[test]
    fn an_impossible_filter_byte_stops_the_walk() {
        let mut raw = Vec::new();
        for filter in [0u8, 1, 9] {
            raw.push(filter);
            raw.extend(std::iter::repeat_n(0u8, 30));
        }

        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).expect("the fixture must compress");
        let compressed = encoder.finish().expect("the fixture must compress");

        let profile = read_profile(Some(&ihdr(10, 3, 0)), &[&compressed]);

        assert_eq!(profile.filters().rows(), 2);
    }

    /// The comparison separates the header from the filtering heuristic.
    #[test]
    fn the_comparison_keeps_its_two_answers_apart() {
        let filters = [4u8, 4, 4, 4];
        let cover = read_profile(Some(&ihdr(10, 4, 0)), &[&stream(30, &filters)]);
        let same = read_profile(Some(&ihdr(10, 4, 0)), &[&stream(30, &filters)]);

        let identical = cover.compare(&same);
        assert!(identical.header_matches());
        assert!(identical.window_matches());
        assert!(identical.level_matches());
        assert_eq!(identical.filter_distance(), 0.0);
        assert!(identical.to_string().contains("matched"));

        // The same header over a different heuristic: one answer moves and the
        // other does not, which is the whole reason they are reported apart.
        let different = read_profile(Some(&ihdr(10, 4, 0)), &[&stream(30, &[1, 1, 1, 1])]);
        let apart = cover.compare(&different);
        assert!(apart.header_matches());
        assert_eq!(apart.filter_distance(), 1.0);
        assert!(apart.to_string().contains("filter distance 1.0000"));

        // And a stream with no header at all differs on every count.
        let headerless = read_profile(Some(&ihdr(10, 4, 0)), &[b"not compressed"]);
        let missing = cover.compare(&headerless);
        assert!(!missing.header_matches());
        assert!(!missing.window_matches());
        assert!(!missing.level_matches());
        assert!(missing.to_string().contains("differs"));
    }

    /// The profile a container drawn by this crate wears is libpng's.
    #[test]
    fn the_synthesised_profile_is_the_common_one() {
        let profile = DeflateProfile::synthesised();
        let header = profile.header().expect("the default profile has a header");

        assert_eq!(header.bytes(), [0x78, 0x9C]);
        assert_eq!(header.window_size(), 32 * 1024);
        assert_eq!(header.level_class(), 2);
        assert!(profile.filters().is_empty());
    }
}
