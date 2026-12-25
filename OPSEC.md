# Operational Security Guide

This document describes the conditions under which stenoxide provides its
intended security guarantees, and the conditions under which it does not.
Reading it before using the tool in any sensitive context is not optional.

## What stenoxide guarantees

**A strong password makes the payload unreadable.** The message is encrypted
with XChaCha20-Poly1305 under a key that Argon2id derives from your password at
128 MiB of memory and four passes. Recovering the message without the password
is computationally infeasible, and no amount of hardware changes that — what
hardware buys an attacker is guesses per second against your password, not a way
around the cipher.

**A good container makes the embedding harder to find.** The payload is placed by
a Syndrome-Trellis coder steered by a HILL cost map, at a rate capped at 0.02
bits per pixel, in an order nobody without the key can reproduce. A forensic
laboratory running modern CNN steganalysis against the stego image alone,
without the original cover and without the password, is the adversary this is
designed against. How much difficulty it really has has not been established by
a large-scale measurement, so do not stake more than you can afford on it.

**A failure tells the attacker nothing.** Extraction reports a wrong password,
an image that never carried a payload, and a payload damaged in transit with the
same sentence. An attacker who intercepts an image cannot use the tool to learn
whether it is a container at all.

## What stenoxide does not guarantee

**Not invisibility against every detector.** No steganographic system can
promise that, and one that did would be lying. What stenoxide claims is a
specific, testable resistance against a specific class of detector — not a
proof that no analysis will ever succeed.

**Nothing, if the endpoint is compromised.** A keylogger reads your password as
you type it. A memory dump taken while the process runs contains the plaintext.
Physical access to an unlocked device makes all of it moot. The message exists
in clear at both ends of the exchange, and stenoxide protects neither end.

**Nothing against traffic analysis.** stenoxide hides the content of a message.
It does not hide that you sent an image, to whom, when, how large it was, or how
often you do it. Where that metadata is itself the incriminating fact, this tool
does not help.

**Nothing against coercion.** A password can be demanded. stenoxide has no
duress password, no decoy volume, and no plausible-deniability mode; it is not
built to survive an adversary who can compel you.

---

## The one rule you must never break

> ### One image + one password = one message.
> ### Never reuse the combination.

**Why.** The encryption key and the positions the payload is hidden in are
derived from the container image and your password, and from nothing else —
that is what lets the recipient recompute everything from the image alone. Two
messages under one pair therefore land in the same places. Somebody holding both
stego images can lay one over the other: where they differ is where something
was written, and the fact of the hiding is out.

The nonce is computed from the message itself and travels inside the payload, so
two different messages do not share a keystream. **Releases up to 4.0.0 derived
the nonce from the image and password as well.** For messages hidden with those,
reusing a pair is far worse: an attacker who holds both images recovers the
relationship between the two messages without touching the key, and both fall.

### "The same image" does not mean "the same file"

This is the part of the rule that catches people, and the rule as stated above
does not say it.

What enters the derivation is not the image. It is a 64-bit **perceptual hash**
of it — a summary of what the picture looks like, computed over a 32x32
thumbnail, which the recipient recomputes from the image they received in order
to arrive at the same salt. A perceptual hash is built to give one value to
pictures that look alike. That is not a limitation of this one: it is the entire
purpose of the construction, and it is what lets a stego image still hash to
what its cover hashed to, without which extraction could not work at all.

So two files can differ in every way a computer measures — different pixels,
different file sizes, different checksums — and still be **one container** as
far as the key is concerned. It happens with the pictures people actually own:

- Two frames of the same burst, taken a fraction of a second apart.
- Two exports of one raw file, at different settings.
- A crop, a resize or a slight recolour of a photograph.
- The same scene shot twice from a tripod that did not move between them.

None of this is you breaking the rule. Each of them is you doing what the rule
appears to ask — reaching for another photograph — and landing on the same key
anyway.

### What this forbids, concretely

- **Sending two messages hidden in the same holiday photo with the same
  password.** The clearest form of the mistake and the easiest one to make.
- **Reusing a stego image as the container for a new message.** The perceptual
  hash is designed to survive embedding — that is what makes extraction work —
  so a stego image hashes to the same value its cover did. It is the same
  container as far as the key derivation is concerned.
- **Using the same password with edited versions of the same picture.** Cropped,
  resized, slightly recoloured. The hash is *perceptual*: it is built to be
  unchanged by edits that leave the picture looking the same, which is exactly
  what makes this dangerous rather than safe.
- **Using the same password with two pictures of the same thing.** The case
  above at least looks like one file; this one does not look like a mistake at
  all. Two frames of a burst are two files, taken separately, that a person
  would call two different photographs — and the hash reads them as one.
- **Re-sending "the same message" after a failed delivery, using the same pair.**
  If anything about the message changed — a corrected typo, a new timestamp — it
  is a second message.

### What the tool can tell you, and what it cannot

**No history is kept, and none will be.** stenoxide does not remember what you
have embedded before, and it is not supposed to: a file listing the containers
you have used would be exactly the evidence the rest of the design exists to
avoid leaving. Nothing can warn you that the image and password you are about to
use repeat something you sent last year.

**What it can do is compare the images you show it at once.** `stenoxide scan`
computes the hash of every container it accepts, and when two of them come out
equal it names them together:

    Scanning ./photos ...

      ✓ ./photos/beach-01.png  4000x3000  ~46.9 KB
      ✓ ./photos/beach-02.png  4000x3000  ~46.9 KB
      ✓ ./photos/garden.png    3000x2000  ~23.4 KB

      * Estimated payload capacity after encryption overhead
      Summary: 3 valid, 0 invalid (3 scanned)

      WARNING: these images are one container as far as the key is concerned.

        ./photos/beach-01.png
        ./photos/beach-02.png

      The key is derived from what the image looks like and from your password,
      so hiding a message in two of these under one password puts both in the
      same places, and anyone holding the two images can then see that they
      carry one. Give each image its own password, or use only one image from
      each group.

Read it as a list of sets, one per blank-separated block: every file inside a
block is the same container as every other file in that block. The files are
still perfectly usable — the summary still counts them as valid, and each still
reports a capacity — and a scan that finds no such pair prints nothing at all,
which is what makes the warning worth reading on the day it appears. Under
`--json` the same grouping is the `salt_collisions` key, an array of arrays of
paths, present only when there is something in it.

Two limits are worth knowing. It compares only the files you gave it, so run it
with `--recursive` when copies of your photographs live in more than one folder,
and remember that a collision with an image elsewhere on the disk — or with one
you sent last month — is still yours to avoid. And it is a warning about the
present scan, not about your history.

**And there is still no recovery.** Once two messages have gone out under one
pair, the damage is done and nothing can undo it.

### How to stay on the right side of it

Change the image, and change it enough that it is a different *picture* and not
another version of the same one. A photograph of a different subject is a
different container, a different salt, a different key and a different nonce,
and it costs you nothing. Another frame of the shot you already used may be
none of those things.

When the two candidates are at all alike, run `stenoxide scan` over both before
you choose: that is what the warning above is for, and it settles in a second a
question you cannot answer by eye. Changing the password instead also works —
and it is the only remedy when you have already sent one of the pair.

---

## Choosing a container image

Run `stenoxide scan` over your candidates before you commit to one. It applies
the same gates the embedding path applies and tells you which images are usable
and how much each can carry — and, when two of the candidates turn out to be one
container, it says so; see the rule above for why that matters.

**A good container:**

- A photograph taken with your own camera, **never published anywhere**.
- At least 2000x2000 pixels. Larger is better: capacity scales with pixel count,
  and a lower rate is harder to detect.
- Natural texture — foliage, fabric, wood, stone, sand, fur, grass, gravel. The
  more the frame is filled with fine irregular detail, the more places there are
  to hide a change.
- PNG that has never been through a JPEG.

**A bad container** — stenoxide refuses some of these, not all:

- **Anything that was ever a JPEG.** Converting a JPEG to PNG does not undo the
  compression; the 8x8 block grid survives it and is refused.
- **Large smooth areas.** Sky, walls, plain backgrounds, skin, studio
  backdrops, shallow depth-of-field blur. A change in a smooth region has
  nothing to hide behind. **Do not expect the tool to refuse these.** A
  photograph that is mostly blurred is accepted, and the whole message is then
  packed into the sharp part, at a far higher density than usual.
- **Any image downloaded from the internet.** This one is not about texture and
  stenoxide cannot detect it. If the adversary can find the original, they
  subtract the two images and every changed pixel is visible at once. No
  embedding scheme survives that. It applies equally to a photo you published
  yourself.
- Screenshots, AI-generated images, renders, vector graphics saved as PNG,
  scanned documents. Synthetic content has statistics of its own that a detector
  models more easily than a photograph's — and worse, the generator that made it
  is usually public, so an adversary can draw from the same source without limit
  and knows the distribution you were hiding in. That is the strongest position
  a steganalyst can occupy and a photograph never grants it.

  This says nothing against `stenoxide generate`, and the difference is worth
  being precise about. Taking a synthetic image and *embedding* into it is the
  case above and stays discouraged. Generating a container *around* the payload
  is a different construction, and the fact that the adversary holds the
  generator does not help them: the samples are drawn conditioned on the bits
  they carry, so the two hypotheses are one distribution. See below.
- Anything below 2000x2000.

### Why these restrictions exist

They look arbitrary from the outside, and a refusal is easier to accept once you
know what it is protecting. Each one comes from a different part of the system.

**Why lossless, and why PNG.** The message is carried in the least significant
bit of individual samples. A lossy codec works by discarding precisely the
detail the eye does not notice — which is the same detail the payload is written
into. Saving a stego image as JPEG does not degrade the message, it deletes it:
the bits are re-derived from quantised frequency coefficients and none of the
original least significant bits survive. This is also why the transport matters
so much; a messaging app that "optimises" your photo has destroyed the payload
before the recipient sees it. PNG is simply the lossless format everything can
read.

**Why a PNG that was once a JPEG is still refused.** Converting a JPEG to PNG
makes the file lossless from that moment on, which is why it feels like it
should be enough. It is not, because the conversion preserves the pixels the
JPEG decoder produced, and those carry the codec's fingerprint: JPEG quantises
the image in independent 8x8 blocks, so the reconstruction error does not agree
across a block edge and the decoded image has a faint step at every eighth row
and column that the original scene never had.

That matters because steganalysis is a comparison against an expected
distribution. An image with a known 8x8 structure is one whose statistics an
analyst can model precisely — and once they can model the container, anything
added on top of it is a deviation from a known baseline rather than noise among
noise. A clean photograph gives them nothing to subtract. stenoxide measures
this directly and refuses anything showing the grid.

**Why 2000x2000.** This is the one that follows from arithmetic rather than
from statistics. The embedding rate is capped at 0.02 bits per pixel — a
compile-time constant, not a setting — because detection accuracy against modern
detectors climbs steeply with the rate, and everything else the system does buys
invisibility only in the low-rate regime.

With the rate fixed, capacity is a straight function of pixel count. Four
megapixels at 0.02 bpp is about eighty thousand bits gross; after the share the
Syndrome-Trellis coder spends on the code itself and the authentication tag, a
2000x2000 container carries roughly 8 KB of encrypted payload. Halve the sides
and you have a quarter of that. Below the minimum there is no useful message
left to send, and the only way to send one anyway would be to raise the rate —
which is exactly the trade the cap exists to refuse.

**And why there is an upper bound of 128 megapixels.** This one is not about
security at all, it is about not wedging your machine. Analysing a container
costs roughly sixteen bytes per pixel at its peak — the decoded samples, three
floating-point planes of the cost model live at once, and the flood fill's visit
map — so the working set is a straight multiple of the pixel count. A
32767x32767 PNG is a perfectly legal file and asks for some sixteen gibibytes to
analyse, which on an ordinary machine means paging to disk for as long as you
are willing to wait. Such an image is now refused from its header, in
milliseconds, rather than attempted. The limit is far above any camera: a
100-megapixel medium-format back produces a quarter of it.

Between those two bounds, larger is strictly better: more capacity, and the same
message spread thinner.

**Why texture.** Two independent parts of the system want it, for different
reasons.

The cost model asks where a change would be least visible, and the answer is
always: where there is already something going on. A modified pixel in dense
foliage disappears among a thousand neighbours that disagree with each other. A
modified pixel in a clear sky is the only thing in its neighbourhood that is not
where it should be, and both a detector and an eye find it immediately.

The second reason is less obvious and is the one that actually fires. The
encryption key is salted with a perceptual hash of the container, and that hash
is never stored — the recipient recomputes it from the image they received. For
that to work, the hash has to come out identical before and after embedding. It
is built from 64 frequency coefficients compared against their own median, and a
smooth image concentrates nearly all its energy in a handful of low frequencies,
leaving the rest piled up around a near-zero median. Coefficients sitting that
close to the boundary can be pushed across it by the smallest change, and if one
flips, the salt changes, the key changes, and the message is unrecoverable — by
anyone, including you. So an image that is flat all over is refused before
anything is embedded, rather than producing a stego image that silently cannot
be read back. This check is about reading the message back, not about hiding it:
a photograph with large smooth areas can pass it.

**Why some PNGs are refused for their pixel layout.** 8-bit RGB and RGBA,
16-bit RGB, and 8-bit grayscale are accepted; the rarer layouts a PNG can carry,
such as grayscale-with-alpha, are not. There is nothing wrong with them — they
are simply layouts the embedder was not written against, and accepting one it
handled incorrectly would be worse than refusing it. Re-saving as ordinary RGB
resolves it, and costs nothing as long as you do it losslessly.

**Why the container must not exist anywhere else.** This is the only restriction
stenoxide cannot check, and the most important. Every gate above is about making
the stego image hard to distinguish from *a plausible cover*. None of that
survives an adversary holding the actual cover: subtracting the two images
reveals every changed pixel directly, with no statistics involved. A published
photograph, a stock image, anything from a search result — the comparison is
available to anyone who thinks to look, and no embedding scheme survives it.

## When you have no container at all

Everything above assumes a photograph, and the assumption fails for real people:
a laptop with no easy way to take pictures off a phone, a camera that only ever
writes JPEG or HEIC. Both formats are refused at the door — they are lossy and
leave the 8x8 grid — and converting one to PNG does not remove it. For that
situation there is `stenoxide generate`, which builds a container around the
message instead of hiding the message in a container.

**Read this section before using it.** It is the only mode whose guarantee is
narrower than it sounds.

### What it does guarantee, and it is a strong claim

Every sample of the image is drawn from the texture's own distribution
*conditioned* on the ciphertext bit it has to carry. Because the two parities
carry equal mass, mixing them over a uniform bit reproduces the unconditioned
distribution exactly, so a container generated around a message and a container
generated around nothing are draws from **one** distribution. There is no
statistic that separates them, no detector that beats a coin toss, and no future
model that changes it — not because the difference is well hidden but because
there is no difference. **This is the password mode.** Built for a recipient's
public key, the head of the container holds a key encapsulation that is not
uniformly random, and it can be told from a container built around nothing.

That also lifts the rate cap, which exists only because the sender does not know
a photograph's statistics. Here the sender *is* the distribution, so every sample
carries a bit: a generated container holds about 1.45 MB where an image of the
same size admits about 8 KB by embedding.

And the rule at the top of this document holds by itself. Every generation is a
new container with a different perceptual hash, so the salt, the key and the
nonce differ whether you remember to change anything or not.

### What it does not guarantee, and this is the part that matters

**It hides which, not whether.** The hypotheses it equalises are "generated
around a message" and "generated around nothing". It says nothing whatever about
"generated" against "photographed". The container looks like a synthetic stone
texture, because the perceptual hash demands energy at a scale that cannot be
concealed, and a folder of such images is a thing nobody has an obvious reason
to own.

Against the question "which of these hundred images carries the message?" it is
a complete answer. Against the question "why do you have this folder?" it is no
answer at all — and that second question is the one an adversary looking at your
disk will actually ask. The strongest analysis of the file is irrelevant when
the file's existence is the evidence.

### So where it stands against the alternatives

- **An unpublished photograph of your own is still better**, and by a wide
  margin, because it is unremarkable. Use one whenever you have one.
- **Against embedding into a generated image, this is better, not worse.** They
  sound alike and they are not: generating a picture and then embedding into it
  is the weaker construction on every axis — a fraction of the capacity, and a
  container an adversary holding the generator can model. Generating *around*
  the payload is what makes the two hypotheses identical. If you were going to
  do the first, do this instead.
- **Against sending nothing, it is a real option.** It is a last resort and it
  is a working one.

### Using it without giving it away

- **The container needs a reason to exist in that conversation**, exactly as a
  photograph does. This is where the mode is weakest, and it is entirely on you.
- **Do not keep a folder of them.** One image that arrives once is a very
  different thing from a hundred sitting on a disk.
- **The transport rules do not change.** Send it as an uncompressed file. A
  channel that re-encodes destroys a generated container as thoroughly as any
  other.
- **Nothing tells the recipient which mode you used.** `extract` reads both
  kinds without being told and fails identically on both, so an intercepted
  image plus a candidate password reveals neither the message nor the
  construction.

## Choosing a password

- At least 16 random characters, or a passphrase of six words or more drawn at
  random. Not a sentence you composed — a sequence you generated.
- **Never reused across operations.** This is a separate rule from the one
  above: that one is about reusing a password *with the same image*, this one is
  about a compromise of one message leading to the next.
- Never typed into a system you do not fully control.
- Never sent through the same channel as the image. An adversary reading that
  channel would have both halves.

## Transmitting the image

The transport matters as much as the cryptography, and it is where this tool is
most often defeated by accident.

- **Send it as an uncompressed file attachment.** Signal's "send as file",
  Telegram's "send without compression", an email attachment, a cloud drive
  link. The payload survives only if every byte does.
- **Never through anything that re-encodes images.** WhatsApp photos, Instagram,
  Twitter/X, Facebook, and most messaging apps' default photo path all recompress
  what you send. The payload is destroyed — not weakened, destroyed — and you
  will not be told.
- **Behave consistently with your own history.** Suddenly sending a
  high-resolution PNG to someone you have only ever sent ordinary photos to is a
  behavioural anomaly, and it is far more visible than anything a detector could
  find in the file. The pattern of your communication is analysed long before
  its content is.
- **The image needs a plausible reason to exist in that conversation.** A
  photograph of your garden sent to a family member is unremarkable. The same
  photograph sent to a stranger, or to a contact you never send pictures to, is
  the thing that draws attention.
- **A payload extracted to a file is plaintext on the recipient's disk, and it
  is theirs to look after.** `--payload-out` writes the recovered bytes in
  clear. The file is created `0600` on Unix, so only its owner can read it; on
  Windows there is no equivalent and it inherits the permissions of the
  directory it is written into, which in a shared or cloud-synchronised folder
  can mean far more than its owner. From that moment it is an ordinary file:
  the search index reads it, the automatic backup copies it, the wastebasket
  keeps it after it is deleted, and the filesystem may hold fragments of it
  after that. Extract into a directory you control — ideally on an encrypted
  volume — and delete it deliberately when you are done with it.
- **The name of that file is chosen by whoever extracts, not by whoever sent
  it**, and that is deliberate. Nothing but the bytes is hidden: no file name,
  no extension, no metadata of any kind. The name people give their own files
  is descriptive because they chose it for themselves, and restoring it
  automatically would materialise it on the recipient's disk, in their journal,
  their index and their backup. Choosing a name that says nothing is a
  protection you have because the tool does not take it away.

## Splitting a message across several photographs

Repeating `--input` spreads one message over several containers, so its capacity
becomes the sum of the photographs rather than the largest of them. It changes
your exposure in two directions at once, and both are worth stating plainly.

**What it improves.** No single image holds the message. An adversary who
intercepts one of them has a fragment of ciphertext that authenticates under no
key they can reach and reveals nothing about the rest — not the message, not its
length, not how many other pieces exist. What was previously one file to seize
is now several, and taking all of them is a different problem from taking one.
**That holds against somebody without the password.** With it, one image yields
how many pieces there are, which one this is, and its fragment — a piece of the
compressed message, which may well show part of the text. The identifier beside
it is random and says nothing about the message. In sets written by releases up
to 4.0.0 it was computed from the message, and confirms a guess at a short one.

**Do not run the same split twice on the same photographs.** The identifier is
drawn afresh each time, so the second run writes different files even for the
same message and password, and comparing the two shows where something was
written. This is true of a threshold as well, and it is one more reason to use a
photograph once.

**What it costs, and this is the part people do not think about.** Three
photographs sent to one person on one day are a pattern. The cover story that
carried a single picture comfortably has to carry a burst of them, and the
behavioural anomaly the transport section warns about is exactly what a set
produces. Nothing inside the files gives the split away — each one is
indistinguishable from a container carrying an unsplit message, and nothing is
encoded in the file names — but the *shape of the traffic* is outside what the
program can do anything about. Spread the images across time, or across
channels, or accept that the pattern is visible and decide whether it is
explainable.

**Every piece is required.** This is fragmentation, not redundancy: lose one
file and the message is gone for good, unless you asked for `--threshold`, which
spends capacity so that some images may be lost. If the images travel by a route
that sometimes loses things, a plain split multiplies that risk by the number of
pieces.

**Two photographs that look alike are refused, and you should not try to get
around it.** The key is derived from what the image looks like, so two frames of
one burst can produce the same key and hide their fragments in the same
positions, which comparing them would reveal. The program refuses the set before
asking for your passphrase rather than letting you cause it. Replace one of the
photographs; `stenoxide scan` names the pairs it would refuse.

## What this system cannot protect against

Explicitly outside the scope of stenoxide. None of these is a defect; each is a
threat that no steganography tool addresses, and pretending otherwise would be
the more dangerous error.

- **A keylogger, or any malware on the machine where you type the password.**
- **A memory capture taken while stenoxide is running.** Sensitive buffers are
  wiped as early as the design allows, but a process image taken mid-run
  contains what it was working on.
- **Physical access to an unlocked device**, or a device whose disk is not
  encrypted at rest.
- **A compromised recipient.** Everything you send is in clear at their end, and
  their operational discipline is now yours.
- **Traffic analysis and metadata.** Who, when, how often, how large.
- **The adversary holding the original cover image.** Publishing your container
  anywhere, before or after, defeats the embedding completely.
- **Coercion, legal compulsion, or surveillance of the room you are in.**
- **A future cryptanalytic break, or a detector better than today's.** What is
  undetectable now is not guaranteed to stay so; an image sent today can be
  analysed with the tools of ten years from now.

## If you get one thing wrong, make it not this

In order of how much damage the mistake does:

1. **Reusing an image-and-password pair.** Lets anybody holding both images see
   that they were modified — and two pictures of the same thing count as one
   image, which is how this is usually done by accident.
2. **Using a container that exists anywhere else.** Makes the embedding visible
   to anyone who finds the original.
3. **Sending it through a channel that recompresses.** Destroys the payload.
4. **A weak password.** Turns an infeasible attack into an expensive one.

Neither of the first two is caught for you in general: the tool has no memory of
what you sent before, and it cannot know what else exists in the world. The one
part of them it does catch is two look-alike containers inside a single scan,
which is a reason to run `scan` and not a reason to stop thinking about either
rule.

## The public-key mode hides less well than the password mode

`embed --recipient` writes the key encapsulation into a region whose positions
are derived from the container and the recipient's public key. Anybody holding
that public key can recompute them and read the bytes stored there, and those
bytes are **not** indistinguishable from random: an X-Wing ciphertext always
has one particular bit at zero and its lattice part has a measurable bias. So a
holder of the public key can tell, with only a few errors in a hundred, that an image carries a
message for that key. Nothing is decrypted by this. But if the question "was
anything sent?" matters to you, do not use this mode: prefer the password mode.

`--label` mixes a word of your choosing into that derivation, so finding the
region takes the label too. It is not a password, and confidentiality and
authenticity do not depend on it. It does not restore undetectability against a
determined holder of the public key either: the recognisable bytes let them test
candidate labels against the image, and no slow derivation stands in the way. A
long random label resists that; a memorable word does not.

A capacity note that follows from the above: a container carries 1096 bytes less
under `--recipient` than `scan` reports for it. The refusal for an oversized
payload says so, and `embed` warns before it asks for anything.
