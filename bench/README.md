# Static musl binary against the glibc build

Question: does linking the Linux binary statically against musl make it slower?

Criterion, fixed before the first measurement: the musl build is accepted if its
median wall time is at most 1.10 times that of the glibc build for every
operation (`generate`, `embed`, `extract`, `scan`) on both `x86_64` and
`aarch64`.

Both binaries are built from the same commit on the same runner, and their runs
are interleaved, alternating which goes first.
