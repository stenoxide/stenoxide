# stenoxide

Adaptive LSB steganography with cryptographic-grade payload protection.

## What is stenoxide?

`stenoxide` hides an encrypted message inside a lossless image — PNG, TIFF or
lossless WebP. The message
is compressed, encrypted and authenticated before a single pixel is touched, and
the bits are then placed by a Syndrome-Trellis coder that is steered by a HILL
adaptive cost map, so the changes land in the textured regions where a detector
has the hardest time finding them. The keys come from the password and from the
image itself: nothing but the payload bits travels in the container — no header,
no salt, no marker of any kind.

When there is no usable photograph to hide a message in, `stenoxide generate`
builds a container around the message instead. It is a last resort with a
narrow guarantee, and it is described under [Generate](#generate).

## How it works

1. **Container validation.** The image is loaded, checked for size and format,
   screened for the 8x8 grid a prior JPEG round trip leaves behind, and measured
   for perceptual stability. A type-state pattern makes the validated buffer the
   only thing downstream code can receive, so an unvalidated image cannot reach
   the embedding path even by mistake.
2. **Key derivation.** Argon2id stretches the password against a salt derived
   from a perceptual hash of the container, and HKDF-SHA3-512 expands the result
   into an encryption key, the key of the nonce and the seed of the embedding
   permutation. The salt is never stored: the receiver recomputes it from the
   image.
3. **Payload protection.** The message is compressed with Zstandard at level 19
   and encrypted with XChaCha20-Poly1305 under a nonce computed from the message
   itself, which is embedded along with it. Extraction authenticates before it
   decompresses, so nothing unverified ever reaches the decoder.
4. **Adaptive cost map.** HILL assigns every pixel the cost of changing it: low
   in texture and noise, high in smooth gradients and flat areas. This ranks
   positions; it is not a guarantee about the photograph. A picture with large
   smooth areas is accepted, and its changes crowd into what texture is left.
5. **STC embedding.** A Fisher-Yates permutation seeded from the derived key
   fixes a secret visiting order, and Syndrome-Trellis Codes embed the payload
   along it while minimising total distortion under the cost map. The embedding
   rate is capped at 0.02 bits per pixel, a compile-time constant rather than a
   parameter a caller can raise.

## The file envelope

Everything above works on pixels, and a stego image is more than its pixels. A
PNG is a signature followed by a chain of chunks — four bytes of length, four of
type, the data, four of CRC — and of those, only `IDAT` carries the image. The
rest say how to read it, or where it came from, or are simply absent; and *which*
of the three is the case identifies the program that wrote the file almost as
cleanly as a watermark.

Two properties used to give a container away without any steganalysis at all:
the auxiliary chunks that an ordinary export carries (`gAMA`, `sRGB`, `pHYs`,
often `iCCP`) were missing from a re-encoded file, and the whole pixel stream
was packed into a single `IDAT`, where photographic software emits thousands of
pieces of 8192 bytes. A hex viewer was enough to tell the difference.

Both are now taken from the container itself. When the image is loaded, its
envelope is recorded — the technical chunks and the size its pixel stream was
cut into — and the file written back out reproduces them: the same chunks, in
the same order, ahead of the pixels, and an `IDAT` stream split into pieces of
the same size, every one full except the last. A container this tool draws
itself has no original to copy, and is wrapped in the profile an ordinary
exporter would write instead.

Not every chunk is reproduced, and the whitelist is not configurable:

- **Preserved** — the chunks that say how to interpret the samples: `gAMA`,
  `sRGB`, `cHRM`, `pHYs`, `iCCP`, `sBIT`.
- **Dropped, always** — everything that carries provenance or personal data:
  `eXIf`, `tEXt`, `iTXt`, `zTXt`, `tIME`. An EXIF block with GPS coordinates
  does not travel with the stego image, whatever its photographer did with the
  original.
- **Dropped, by default** — any chunk this list does not name, so a chunk type
  that did not exist when the tool was written cannot smuggle data out.

That leaves a residue, and it is acknowledged rather than hidden: an export
whose EXIF and text chunks have gone missing is not quite an ordinary export.
It is the cost of never sending somebody's location, camera or name along with
the message, and there is no flag that trades it back.

**One rule follows from the whitelist, and it is a hard rule: do not use this
tool to re-encode.** When the job is producing copies of an original — convert a
folder to PNG, strip metadata, downscale for the web — the rewrite of the file
is exactly what `embed` does as a side effect, and the file that comes out of it
is no longer a faithful copy. `scan` reports the envelope of a container, so the
residue is visible before you commit to it; but re-encoding is not this tool's
purpose, and nothing it writes should be kept as a general-purpose copy of a
photograph.

`stenoxide scan` reports this per container: how many technical chunks it
carries, how many metadata chunks will be dropped, and how its IDAT stream is
cut. Two photos that are equally usable are not equally good containers, and
that line is how you tell them apart before choosing one.

## Security model

**What it protects.** The payload is encrypted and authenticated, so an attacker
who suspects the image and cannot guess the password learns nothing about the
message and cannot alter it undetected. The embedding is designed to be hard
to detect: adaptive costs, a low fixed rate and a secret permutation keep the
stego image close to the cover. How hard has not been established: no
large-scale evaluation on real photographs backs a claim that no detector can
separate the two.

**What it does not protect.** A compromised endpoint defeats everything here —
the message exists in plaintext on both ends. It hides nothing about the fact
that two parties exchanged an image: network metadata, timing and traffic
analysis are outside its scope. It also assumes the container is never published
elsewhere; an adversary holding the original cover can subtract the two images
and see every changed pixel, which no embedding scheme survives.

**Assumed adversary.** A forensic laboratory running convolutional steganalysis
(SRNet, YeNet and the like) against the stego image alone, without access to the
original cover, and without the password.

> **Read [OPSEC.md](OPSEC.md) before using this for anything that matters.**
> The guarantees above hold under conditions this tool cannot enforce for you,
> and one of them is absolute: **never use the same image and the same password
> for two different messages.** Both hide under the same key in the same
> positions, so somebody holding the two stego images can compare them and see
> that they were modified. There is no warning and no recovery. Releases up to
> 4.0.0 also derived the nonce from that pair: two messages they hid under one
> pair break the encryption itself.

### The experimental public-key mode

Compiled only with the `pqc` feature, and absent from every release binary. It
lets a sender hide a message for the holder of a published key, with no password
agreed beforehand, and it is a **weaker hiding place than the password mode**.

The encapsulation that carries the message key has to be findable by a receiver
who does not yet have that key. Its 1120 bytes are therefore ordered by a seed
computed from the container and the recipient's public key, which is to say by
something a holder of that public key can compute too. And those bytes are
**not** indistinguishable from noise: an X-Wing ciphertext has a fixed bit and a
measurable bias. Without a label, whoever holds the recipient's public key can
tell, with only a few errors in a hundred, that the image carries a message for that key. They
cannot read it. The mode also carries 1096 bytes less than the same container
carries under a password.

The optional label, asked for at the terminal by `embed --label`, enters that
seed, so finding the region takes the label as well as the public key. The
receiver passes `--label` to `extract` and types the same word. It protects
neither confidentiality nor authenticity, both of which rest entirely on the
encapsulation; it only hides *where* those 1120 bytes are. Because their content
is recognisable, a label can be guessed by trying candidates against the image,
with no slow key derivation in the way: a short or common one buys little
against somebody who has the public key.

**Which mode to use.** If you can agree a strong password over a channel you
already trust, use the password mode: it is strictly the better hiding place and
carries more. Use the public-key mode when no such channel exists and getting
the message across at all is worth a container that a well-equipped laboratory
has a better chance of flagging.

## Installation

### CLI

```sh
cargo install stenoxide-cli
```

Prebuilt binaries for Linux (`x86_64`, `aarch64`), Windows (`x86_64`) and macOS
(Apple silicon) are attached to every [GitHub
release](https://github.com/stenoxide/stenoxide/releases) if you would rather
not compile. The Linux ones need glibc 2.31 or later. The `-musl` variants are
statically linked and run on any distribution, somewhat more slowly.

The same release carries native packages, which also install the manual page and
the shell completions:

```sh
sudo apt install ./stenoxide_*.deb                      # Debian, Ubuntu
sudo dnf install ./stenoxide-*.rpm                      # Fedora, RHEL
sudo zypper install --allow-unsigned-rpm ./stenoxide-*.rpm   # openSUSE
sudo apk add --allow-untrusted ./stenoxide_*.apk        # Alpine
sudo pacman -U ./stenoxide-*.pkg.tar.zst                # Arch
```

The packages are not signed and come from no repository, so upgrading means
installing the newer file. `SHA256SUMS` in the release lets you check what you
downloaded.

Tab completion and the manual page are written on demand, as the artifact and
nothing else, so both can be sourced or redirected directly:

```sh
source <(stenoxide completions bash)   # also zsh, fish, powershell, elvish
stenoxide man > stenoxide.1
```

### Library

```sh
cargo add stenoxide-core
```

## Usage

`embed` and `extract` read the password from the terminal with echo disabled.
Neither the password nor the message is ever passed as an argument, so nothing
sensitive reaches the shell history or the process table. Both validate the
container before asking for anything, so an unusable image is refused before you
type a passphrase — and so is a payload path that cannot be read, or a
destination that cannot receive the file.

The paths every subcommand takes have short forms, and a letter means the same
thing wherever it appears: `-i` is the image being read, `-o` is where the result
goes, `-p` is the file to hide, `-f` is `--force`. That is why `generate --input`
abbreviates to `-p` and not to `-i` — it names the file being hidden, not an
image. `-h` is always `--help`, so `--width` and `--height` have no short forms.

### Scan

Whether a photo can be used as a container is not something you can tell by
looking at it, so ask:

```sh
stenoxide scan ./photos
```

The path may be a file, a directory or a glob pattern, and defaults to the
working directory. `--recursive` descends into subdirectories, `--all` also
lists the images that were rejected and why, and `--json` writes a document a
script can parse instead of a listing.

```text
Scanning ./photos ...

    PATH                   SIZE      PAYLOAD* / REASON
  ✓ photos/landscape.png   3840x2160 ~74.2 KB
  ✗ photos/logo.png        400x400   ImageTooSmall
  ✗ photos/portrait.jpg              UnsupportedFormat

  * Estimated payload capacity after encryption overhead
  Summary: 1 valid, 2 invalid (3 scanned)

  Hide a message in one of them:
  stenoxide embed --input <file above> --output stego.png
```

The columns are as wide as the longest value under them, so a long file name
pushes the whole table right rather than losing its own alignment — a path is
never shortened, because a shortened path is not one you can act on. With
`--all` the usable containers come first and the rejections after them, each
group in alphabetical order.

The capacity shown is what the container admits after encryption. The message is
compressed first, so ordinary text usually fits at two or three times that
figure.

The last two lines name the next step with a placeholder rather than with one of
the files listed: which of your photographs to send is not a decision this tool
makes for you. When nothing at all can be used they are replaced by the one
mention of `stenoxide generate`.

A recursive scan of a large folder shows a progress bar with a time estimate
while it works. The estimate is measured in megapixels rather than in files,
because that is what the analysis costs: a folder mixing snapshots with
hundred-megapixel exports would otherwise sit at 90% and then take longer than
the first 90% did. Progress is written to standard error and only when that is a
terminal, so `--json` and redirected output are never touched by it.

### Embed

The message is read from standard input, so it can be piped in:

```sh
echo "secret message" | stenoxide embed --input photo.png --output stego.png
```

Or typed, by running the command on its own. `embed` then says so and waits;
finish the message with a line containing a single dot:

```text
$ stenoxide embed --input photo.png --output stego.png
Password:
Message to hide. It may span as many lines as you need.
Finish with a line containing a single dot:  .
A line you have sent cannot be edited; to revise one first, put the message in
a file and pass it with -p.
Meet me at six.
Bring the other half.
.
Read 38 bytes.
```

There is no line editor here, and the arrow keys will not bring back the line
above — they reach the console's own editor, which recalls your shell history.
That is deliberate: every line editor worth having keeps a history, and a
history is somewhere the message could end up written down. Write it in a file
and pass it with `-p` when you want to revise it first.

Typing it is the more private of the two: a message given to `echo` is a
command line like any other and stays in the shell's history, while nothing
typed here does. End of file — `Ctrl+D`, or `Ctrl+Z` then `Enter` on Windows —
also ends the message, but the dot is what the prompt offers because
PowerShell's line editor keeps `Ctrl+Z` for itself and never delivers it.

The payload does not have to be text. It never did — what is hidden is bytes,
and the pipeline has always compressed and encrypted whatever it was handed —
so `--payload` names a file of any kind and reads it instead of standard input:

```sh
stenoxide embed --input photo.png --output stego.png --payload secret.zip
```

Capacity is the limit to keep in mind. A 3000x3000 container carries about 22 KB
once encrypted, so a text file, a key, a small document or a short archive fit
comfortably; a photograph, an installer or anything already compressed does not.
Text shrinks a great deal before it is measured and binary data usually does
not, which is why the refusal quotes the size of the *compressed* payload rather
than the size of your file. Ask `stenoxide scan` what a container can carry
before choosing one — or split the message across several photographs, as below.

#### Splitting a message across several photographs

Repeat `--input` with a matching `--output` each time, and the capacity of the
set is the sum of its members rather than the largest of them:

```sh
stenoxide embed --input a.png --output a-out.png \
                --input b.png --output b-out.png \
                --input c.png --output c-out.png --payload document.pdf
```

The message is compressed once, whole, and the compressed bytes are shared out
in proportion to what each photograph can carry. Each share is then hidden
exactly as a message of its own would be, under a key derived from its own
container, so a stego image belonging to a set is indistinguishable from one
carrying an unsplit message.

**Every image is required.** This splits a message; it does not duplicate it.
Lose one of the files and the message is gone, with no partial recovery, unless
`--threshold` (below) was asked for. Reading it back needs all of them, in any
order:

```sh
stenoxide extract --input a-out.png --input c-out.png --input b-out.png
```

Nothing is encoded in the file names, deliberately: a folder of `share1.png`,
`share2.png` announces to anyone looking that a message was split, into how many
pieces and in what order. Name the files whatever you like; each one carries its
own place inside its ciphertext.

Two photographs that look alike enough to derive the same key are refused before
the passphrase is asked for, and there is no flag to proceed anyway. Two frames
of one burst are the ordinary way to hit this; `stenoxide scan` warns about the
same pairs. Replace one of them with a different photograph.

#### Needing only some of the photographs

`--threshold N` changes what the set is. Any `N` of the images then recover the
message and the rest may be lost:

```sh
stenoxide embed --input a.png --output a-out.png \
                --input b.png --output b-out.png \
                --input c.png --output c-out.png \
                --threshold 2 --payload notes.txt
```

**This does not multiply capacity — it spends it.** Without the flag the set
holds the sum of its images and every one of them is needed. With it every image
carries a share of the *whole* message, so the limit becomes the **smallest**
image rather than the total: sharing 6 KB across three photographs costs 6 KB in
each of them, and the set holds no more than one image would.

| | `--input` repeated | with `--threshold N` |
|---|---|---|
| capacity of the set | the sum of the images | that of the smallest image |
| images needed | all of them | any `N` |
| images that may be lost | none | the rest |

What it buys is the other half of that trade: a photograph can be lost without
losing the message, and fewer than `N` of them do not yield it. Somebody who has
the password can still read from a single image that it is one of a set, how
many the set has and how many are needed, and how long the compressed message
is. Sets written by releases up to 4.0.0 also carry an identifier computed from
the message, which confirms a guess at a short one.

A payload that would have fitted across the same images when split is refused
here, and the refusal quotes both figures so the difference is visible rather
than mysterious. Reading it back needs no flag at all: `extract` works out which
kind of split it was given.

```sh
stenoxide extract --input c-out.png --input a-out.png
```

Two or more images but fewer than `N` fail with the same sentence every other
failure produces. It never says how many are missing: that would tell whoever
intercepted them how many they are looking for. A single image is the exception:
it cannot be told from an unsplit one before it is read, so with the password
`extract` succeeds and writes that image's fragment, which is not the message.

One `--input` behaves exactly as it always has, byte for byte, and a stego image
made before this existed still reads.

When `--payload` is given, standard input is not read at all, and a path that
does not exist, names a folder, or is empty is refused before the passphrase is
asked for.

`--output` takes the whole path of the file to write, name included. There is no
default: a name derived from the container would record the link between cover
and stego on your disk, which is the one relationship this hides. It is judged
before the passphrase too — a folder, a folder that does not exist, and a file
that is already there are all refused while it still costs you nothing, and
`--force` is what authorises replacing that file. The same applies to
`generate`.

### Generate

Every requirement above assumes a photograph, and some people do not have one:
a camera that only writes JPEG, no comfortable way to move pictures across from
a phone. JPEG and HEIC are refused at the door — they are lossy and leave the
8x8 grid the detector looks for — and converting one to PNG does not remove it.
For that user, `generate` builds a container around the message rather than
hiding the message inside a container:

```sh
stenoxide generate --output container.png --input message.txt
```

The default container is 2000x2000, the smallest and least conspicuous the mode
draws. Capacity grows with the pixel count, so a payload that overflows the
default needs a larger container — raise both sides together, each at least
2000:

```sh
stenoxide generate --output container.png --input big.bin --width 2500 --height 2500
```

The refusal printed when a payload does not fit already names a size that would
hold it, so this is rarely a number you have to work out yourself.

For a split, `generate` is where the set's images come from: there is no
command that draws and distributes in one step, each invocation makes a single
container, and `embed` accepts synthetic pictures like any other. Generate as
many as the set needs and pass them all to one `embed`:

```sh
stenoxide generate --output a.png --width 2500 --height 2500
stenoxide generate --output b.png --width 2500 --height 2500
stenoxide generate --output c.png --width 2500 --height 2500
stenoxide embed --input a.png --input b.png --input c.png \
                --output a-out.png --output b-out.png --output c-out.png \
                --threshold 2 --payload notes.txt
```

Under a threshold, every image carries the whole message, so size each
container for it on its own; in a plain split the capacities add up, and three
default 2000x2000 containers already admit about 24 KB.

It is a different construction, not a convenience. Each sample of the image is
drawn from the texture's own distribution *conditioned* on the ciphertext bit it
carries, so under a password a container holding a message and one holding
nothing are draws from the same distribution: there is nothing for a detector to separate, whatever it
is trained on. That also lifts the rate cap, which exists only because a
photograph's statistics are unknown to the sender — here every sample carries a
bit:

| | embedding into a photograph | generating around the payload |
|---|---|---|
| capacity, 2000x2000 | ~8 KB | **1.45 MB** |
| samples changed | a few thousand | none — nothing is changed |
| optimal detector | not measured | **provably a coin toss** |

**It hides which, not whether.** What it equalises is "generated around a
message" against "generated around nothing". It says nothing about "generated"
against "photographed": the container looks like a synthetic texture, and a
folder full of them is conspicuous in a way no property of any single file is.
Against "which of these hundred carries the message?" it is a complete answer;
against "why do you have this folder?" it is no answer at all. Use a photograph
of your own that has never been published whenever you have one.

`extract` reads both kinds of container without being told which it was given,
and fails identically on both.

### Extract

```sh
stenoxide extract --input stego.png
stenoxide extract --input stego.png --payload-out secret.zip
stenoxide extract --input a-out.png --input b-out.png --payload-out document.pdf
```

The third form reassembles a message that was split across several photographs.
The order the images are given in does not matter, and all of them are needed.
Two or more with a piece missing fail with the same sentence every other failure
produces, without saying how many pieces there are or which one is absent. One
image on its own does not fail: with the password it yields that image's
fragment, which is not the message.

Without `--payload-out`, extraction writes the recovered message to standard
output as raw bytes. With it, the payload goes to the file instead, nothing is
printed, and the exit code is the only thing to check.

The path is yours to choose in full: nothing about the original file name is
hidden with the payload, so the sender has no say in what lands on your disk.
Only the extension is recovered, from the leading bytes of the content against
a fixed table — so `--payload-out recovered` writes `recovered.zip` for an
archive and `recovered.txt` for text, and a directory receives a file named
`payload.<ext>` inside it. An extension you write yourself is always used
exactly as written.

An existing file is never overwritten; `--force` is what authorises it. Every
other failure — wrong password, image carrying nothing, damaged payload, a disk
that filled up mid-write — is reported with the same sentence. Telling them
apart is the oracle an attacker holding an intercepted image is looking for.

## Requirements

The container image has to satisfy four conditions, and `stenoxide scan` checks
all of them for you. Each one exists for a reason, and none of them is a
preference:

| Requirement | Why |
|-------------|-----|
| **Lossless**: PNG, TIFF or lossless WebP | The payload lives in the least significant bits of the samples. A lossy codec rewrites exactly those, so a container saved as JPEG is a destroyed payload rather than a weakened one. WebP and TIFF each have lossy variants that share the extension of their lossless ones, so both are inspected rather than trusted: a lossy WebP and a TIFF whose pixels are JPEG are refused by name, not with a generic "unsupported format". |
| **Never JPEG-compressed**, whatever it is now | Decoding a JPEG and re-saving it losslessly keeps the pixels the codec produced, 8x8 block grid included. A steganalyst already knows the statistics of that grid, so anything added on top of it stands out against a signal they can model. The gate applies to all three formats: a lossless WebP made from a JPEG is refused exactly as its PNG equivalent is. |
| **Between 2000x2000 and 128 megapixels** | The embedding rate is capped at 0.02 bits per pixel, which keeps the changes few. Capacity is therefore a direct function of pixel count: four megapixels buy about 8 KB. Below the minimum there is no useful payload left to carry without raising the rate, and the rate is not negotiable. The upper bound is memory: the analysis costs about sixteen bytes per pixel at its peak, so a larger image is refused rather than left to exhaust the machine. |
| **Natural texture**: foliage, fabric, stone, grass | A change can only hide where there is already detail to hide it in. Smooth regions — sky, walls, skin, plain backgrounds — offer nothing to hide behind. A picture that is flat all over is refused because it does not hash reproducibly; one that is only mostly smooth or blurred is **not** refused, so judge that yourself. |

One more condition the tool cannot check: **the container must not exist
anywhere else.** An adversary who finds the original subtracts the two images
and sees every changed pixel at once. See [OPSEC.md](OPSEC.md), which explains
each of these in full.

**Which of the three formats to use is a question about your cover story, not
about capacity.** All three carry the same payload for the same pixel count, and
none is technically better than the others. What differs is how ordinary the
file looks where it claims to come from: hardly anybody photographs in PNG — it
is a screenshot and export format — so a 4000x3000 PNG sitting in a phone's
gallery is already slightly out of place. TIFF is what scanning and professional
photography produce; lossless WebP is what the web produces. A container whose
format fits its story is a better container, for the same reason a file whose
chunks match its supposed exporter is.

The stego image is always written in the format of the container it came from,
and there is no flag to change that. Accepting a WebP and returning a PNG would
change the extension and the signature of the file, which is a far coarser
signal than any of the ones this tool works to remove.

If nothing you own satisfies all of them, [Generate](#generate) is the way
through, with the limitation described there.

## Crates

| Crate | Description |
|-------|-------------|
| [stenoxide-core](stenoxide-core/) | Core library: validation, cryptography, cost analysis and embedding |
| [stenoxide-cli](stenoxide-cli/) | Command-line interface, installed as `stenoxide` |

## Development

```sh
# Run the test suite
cargo test --workspace

# Run tests with coverage
cargo llvm-cov --workspace --lcov --output-path lcov.info
cargo llvm-cov report --html
```

Coverage is a merge requirement: the line coverage of the workspace must stay at
or above 90%, and CI runs `cargo llvm-cov --workspace --fail-under-lines 90` on
every pull request. `cargo llvm-cov` is installed with
`cargo install cargo-llvm-cov --locked`.

## License

Apache-2.0. See [LICENSE](LICENSE).
