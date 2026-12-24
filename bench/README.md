# Static musl binary against the glibc build

Question: does linking the Linux binary statically against musl make it slower?

Criterion, fixed before the first measurement: the musl build is accepted if its
median wall time is at most 1.10 times that of the glibc build for every
operation (`generate`, `embed`, `extract`, `scan`) on both `x86_64` and
`aarch64`.

Both binaries are built from the same commit on the same runner, and their runs
are interleaved, alternating which goes first.

## Result

Rejected: the musl build exceeds the limit on `x86_64`, with mimalloc too.

Median wall time relative to the glibc build of the runner, four builds
interleaved, 16 repetitions on GitHub's four-CPU runners:

| Operation | Arch | glibc of Debian 11 | musl | musl with mimalloc |
|---|---|---|---|---|
| generate | x86_64 | 0.98 | 1.08 | 1.24 |
| embed | x86_64 | 1.01 | 1.11 | 1.02 |
| extract | x86_64 | 1.00 | 1.22 | 1.03 |
| scan | x86_64 | 1.00 | 1.29 | 1.15 |
| generate | aarch64 | 0.93 | 1.03 | 0.90 |
| embed | aarch64 | 1.00 | 1.00 | 0.92 |
| extract | aarch64 | 1.00 | 0.96 | 0.83 |
| scan | aarch64 | 0.99 | 1.10 | 0.94 |

`generate` draws a new container on every run, so its wall time spreads far more
than that of the others; its ratios carry the least weight.

Raw samples are in `results/`: `gnu-musl-*` is a first run of 10 repetitions
with two builds, `four-builds-*` is the run tabulated above.
