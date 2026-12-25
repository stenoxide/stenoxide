# Workflows

Two workflows govern everything that leaves this repository. Work lands on
`main` through pull requests; `main` is promoted to `stable` when it has
accumulated enough to release. `stable` is the published line, and nothing
reaches crates.io without passing through a pull request into it.

The two merges are not the same merge, and the rulesets allow one method each.
A pull request into `main` is **squashed**: a branch is one change, and the
squash is what records the commits it replaced. The promotion into `stable` is
a **merge commit**: those squashes are already the changelog, and squashing them
a second time would flatten a release into a single commit and put every entry
behind one hash. The merge commit itself contributes nothing — its subject is
not a Conventional Commit, so `changes.sh` passes over it and reads the commits
it brought across.

## Pull request title (`pr-title.yml`)

Runs on every pull request targeting `main` or `stable`, and again whenever the
title is edited. A title that is not a Conventional Commit is **rewritten, not
rejected**: the workflow derives the right prefix from the changes the pull
request carries and edits the title in place, leaving a note in the run summary.
Its own edit fires `edited` once more, the title validates, and the check
settles green.

Repairing is only defensible because the title decides nothing. This repository
squashes with the list of replaced commits in the body (see below), and the
release job reads that list in preference to the subject — the title is
documentation. The prefix comes from the same list, so a repaired title cannot
describe the release wrongly.

Pull requests from forks are rejected rather than repaired: their token is
read-only, so there is nothing else the workflow can do.

It is a workflow of its own rather than a job inside CI because it has to react
to `edited`, and that event fires on every change to the title or the body.
Folding it into CI would retest the whole workspace each time someone reworded a
paragraph — and gating the test job on the event type instead would be worse,
since a skipped required check reads as a passing one and an edit could turn a
red run green.

### A repository setting this depends on

*Settings → General → Pull Requests → Default commit message* for squash merging
must stay at a value that includes the commit details. The API name is
`squash_merge_commit_message`, and it must be `COMMIT_MESSAGES`:

```sh
gh api repos/OWNER/REPO --jq .squash_merge_commit_message
```

Set to `PR_BODY` or `BLANK` instead, a squashed merge lands with no record of the
commits it replaced. The version would then be computed from the pull request
title alone, the changelog would shrink to one line per merge, and rewriting a
title would stop being a cosmetic act.

## CI (`ci.yml`)

Runs on every pull request targeting `main` or `stable`. It is the gate: if any
step fails, the check fails and the merge is blocked. Both branches share one
job, so both report the same status check name, but the target decides how far
it goes.

| Step | What it guarantees | `main` | `stable` |
|------|--------------------|:------:|:--------:|
| `cargo clippy --workspace -- -D warnings` | No lint warning survives. | yes | yes |
| `cargo clippy --workspace --all-targets --features pqc -- -D warnings` | The same, with the public-key mode compiled in. | yes | yes |
| `cargo test --workspace` | The unit and integration suites pass. | no | yes |
| `cargo test --workspace --features pqc` | The same, with the public-key mode compiled in. | no | yes |
| `cargo llvm-cov --fail-under-lines 90` | Line coverage of the workspace stays at or above 90%. | no | yes |
| `cargo audit` | No dependency carries a known advisory. | no | yes |
| `cargo publish --workspace --dry-run` | Both crates package cleanly and would upload. | no | yes |

Only clippy runs on the way into `main`, and that is a budget decision. The
suite, the coverage run and the `cargo install cargo-llvm-cov` that precedes it
took roughly fifteen minutes of Actions time per pull request, against the 2,000
free minutes a month the repository gets. Nothing is published from `main`, and
every commit that reaches `stable` passes through this same job with all of it
switched on, so the checks are not lost — they move to the merge where the
answer decides something. Run `cargo test` locally while you work; treat a green
`main` check as "it lints", not "it is proven".

The last two are release concerns rather than correctness ones, and they are
skipped on `main` for a second reason: an advisory or a packaging defect matters
at the moment something is published. A pull request into `stable` runs them,
and that is the merge that publishes.

The publish check runs once for the whole workspace instead of once per crate.
Packaging `stenoxide-cli` alone makes cargo look up `stenoxide-core` on
crates.io, which fails whenever the version being released is not on the
registry yet — that is, on every release. `--workspace` resolves the dependency
against the sibling crate packaged in the same run.

## Release (`release.yml`)

Runs when a pull request into `stable` is *merged* (a closed-but-not-merged
pull request does nothing). It performs, in order:

1. **Version.** Computed from the commit subjects since the last tag.
2. **Changelog.** A new section is prepended to `CHANGELOG.md`.
3. **Commit.** `chore: release vX.Y.Z [skip ci]`, pushed to `stable`.
4. **Build.** The release binaries and Linux packages, in parallel, from that
   commit.
5. **GitHub Release.** Created with those assets and their checksums attached
   and this version's changelog section as the body. **This is what creates the tag**,
   on the release commit.
6. **crates.io.** `cargo publish --workspace`, which orders the two crates by
   their dependency graph and waits for the registry to index `stenoxide-core`
   before uploading `stenoxide-cli`.

Every stage depends on the previous one. A failure anywhere stops the rest, so
a failed build never produces a half-populated release.

### Why the tag is created last

Nothing between steps 3 and 5 refers to `vX.Y.Z`; the build, the release and
the publication all check out the release commit by its sha, which the release
job hands down as an output.

Tagging in step 3, as this used to, published the version number before there
was anything to download under it. For as long as the three builds took, the
repository carried a tag whose release did not exist — and when a build failed,
it carried it permanently, with the number burnt: the next run recomputed the
same version, found the tag, and stood down as though there were nothing to
release. Creating the tag alongside the artefacts makes it mean what a reader
assumes it means, and leaves a failed run's version free to be released again
once the failure is fixed.

That retry is why the changelog step replaces any section already written for
the version being released instead of adding a second one.

## Versioning

`scripts/changes.sh` lists the Conventional Commit changes since the last tag,
oldest first, one per line, each classified as breaking, feat, fix or other and
carrying the hash and author of the commit it was read from.
`scripts/next-version.sh` walks that list and applies one bump per change:

| Change | Bump |
|--------|------|
| `!` before the colon, or a `BREAKING CHANGE:` footer | major |
| `feat` | minor |
| scoped `(deps)` / `(deps-dev)`, or `bump <pkg> from <a> to <b>` | none |
| everything else | patch |

Dependency bumps are listed in the changelog under *Dependencies* and move
nothing. They arrive generated and in bulk, and a resolver stepping a crate from
`0.25.1` to `0.25.2` is not a change a caller can observe. A merge carrying
nothing else leaves the version where it is, and the release job stands down —
no tag, no build, no publication — rather than failing on a tag that exists.

**Bumps accumulate.** The release is not collapsed into the single highest bump
present. From `1.2.3`, the sequence `fix, fix, fix, feat, fix, breaking, fix,
feat, fix` walks through

    1.2.4  1.2.5  1.2.6  1.3.0  1.3.1  2.0.0  2.0.1  2.1.0  2.1.1

and releases `2.1.1`. Order is what makes this different from counting each
type: the three patches at the front are absorbed by the minor that follows
them, and everything before the breaking change is absorbed by it.

With no tag in the repository the version already written in `Cargo.toml` is
used unchanged; that is how the first release picks its own number.

### Squashed merges

A squash writes the pull request title as the subject and the subjects of the
commits it replaced into the body, as a `*` list. Where that list exists it is
authoritative and the title is discarded — the title summarises the very lines
below it, and reading both would count the same work twice. Where it does not,
the title is all there is, which is why CI rejects a pull request whose title is
not a Conventional Commit.

A `BREAKING CHANGE:` footer applies to its whole commit and is emitted after
that commit's other changes, so the major bump absorbs them and one breaking
commit moves the version once.

The changelog is built from the same list that produced the version, so the two
can never disagree.

### What a changelog entry looks like

`scripts/changelog.sh` renders the list into the section that becomes both the
`CHANGELOG.md` entry and the body of the GitHub Release:

```markdown
### Features
- **cli**: read the payload from a file — [@ada](https://github.com/ada) ([`0794b7d`](…/commit/0794b7d…))
- comprehensive test suite with 90% coverage requirement — [@ada](https://github.com/ada) ([`7738f65`](…))
```

Three things happen to a commit subject on the way in:

- **The type is dropped.** It is already the heading the entry sits under.
- **The scope is kept only when it names part of the program.** A scope
  matching `prompt`, `prompt-9`, `prompt-12` and so on is dropped: it records
  which step of the process produced the change, which means something to
  whoever ran the work and nothing to whoever is reading the release.
- **The commit is attributed and linked.** The GitHub handle, linked to its
  profile, then the abbreviated hash linking to the commit. A line contributed
  by a squash carries the hash and author of the squash itself — the commits it
  replaced are not on the branch, so a link to one would resolve to nothing.

#### Why the handle and not the name in the commit

`user.name` is whatever the machine that made the commit had configured. It
identifies nobody in particular, it links nowhere, and one person can appear
under two spellings in a single release. The handle is an account: it resolves
to a profile, and it is the name the same person is called by everywhere else in
the project.

It costs one `gh api repos/…/commits/{sha}` per commit, cached by sha so a
squash of twenty commits makes one request rather than twenty, and the release
job passes `GITHUB_TOKEN` for it. The lookup is never fatal: an unlinked email
address, a missing token or no network leaves the entry crediting the name
recorded in the commit, and the release still goes out.

### Overriding the version by hand

The calculated version never lowers a deliberate one. If the version in the
root `Cargo.toml` is **greater** than what the commits imply, the manual value
wins and is released as written. To ship `1.0.0` out of a series of `fix:`
commits, set `version = "1.0.0"` in the root `[workspace.package]` and merge.

### Where the version lives

Three places, all of them written by the workflow:

| Location | How |
|----------|-----|
| `Cargo.toml`, `[workspace.package] version` | Rewritten by the release job. |
| `stenoxide-cli/Cargo.toml`, the `version` in the `stenoxide-core` dependency | Rewritten to the same number. |
| `Cargo.lock` | Regenerated with `cargo update --workspace`. |

Both member crates inherit the number through `version.workspace = true`, so
the root manifest is the only one to edit by hand. The dependency requirement
is the one that cannot be inherited: `path` is stripped when the crate is
packaged, and what remains is the registry requirement `^X.Y.Z`. Left at an old
number, a major release would publish `stenoxide-core 2.0.0` and then a
`stenoxide-cli` asking for `^1.0.0`, which the registry refuses.

That synchronisation runs on every release, including the ones where the
version did not change — a hand-written bump in `Cargo.toml` is precisely the
case where the dependency requirement is most likely to have been forgotten.

## Secrets

| Secret | Used by | Purpose |
|--------|---------|---------|
| `CRATES_IO_TOKEN` | `release.yml` | Publishing both crates to crates.io. |
| `GITHUB_TOKEN` | `release.yml` | Pushing the release commit, and creating the tag and the GitHub Release. Provided automatically. |

`CRATES_IO_TOKEN` must be created on crates.io with publish scope for
`stenoxide-core` and `stenoxide-cli`, then added under
*Settings → Secrets and variables → Actions*. Verify with `gh secret list`.

## Branch protection

Both branches are gated by a ruleset kept in this repository, under
[`.github/rulesets/`](../rulesets/), and applied with:

```sh
gh api --method POST repos/OWNER/REPO/rulesets --input .github/rulesets/NAME.json
```

To update an existing ruleset, `PUT` to `…/rulesets/{id}` with the same file;
`gh api repos/OWNER/REPO/rulesets` lists the ids. Verify what is live with:

```sh
gh api repos/OWNER/REPO/rules/branches/NAME
```

`main` applies cleanly this way. `stable` does not: it needs one actor the file
cannot carry, and is created from the web interface instead — see
[The one bypass](#the-one-bypass-and-why-it-cannot-be-applied-from-the-file).

### `stable`

`stable` publishes, so the gate in front of it is the one that has to hold: a
merge into it uploads binaries to a GitHub Release and two crates to crates.io,
neither of which can be taken back.
[`.github/rulesets/stable.json`](../rulesets/stable.json) enforces:

| Rule | Why |
|------|-----|
| Pull request required, merge commit only | Nothing reaches the published line without a merge the release job can read. A merge commit is what carries the squashes on `main` across intact, one changelog line and one link each; a squash here would collapse the whole release into one commit. |
| **Test and validate** must pass | Clippy, the tests, the coverage floor, `cargo audit` and the packaging dry run — the full job, which only a `stable` target gets. |
| **Pull request title** must pass | The title is the fallback subject a squash lands with. |
| Branch must be up to date | The checks ran against what will actually be on `stable`. |
| No force push, no deletion | The tags and the published history stay where they are. |

Approvals are not required. A repository this size would only be gating on its
own author, and a rule that has to be bypassed on every merge protects nothing.
The checks are what the rule is for.

#### The one bypass, and why it cannot be applied from the file

GitHub Actions has to be a bypass actor. The release job pushes the version
commit to `stable` with `GITHUB_TOKEN`, and every rule above applies to direct
pushes as much as to merges — without the bypass the first release fails on its
own protection.

That actor is the one thing this file cannot carry. Declared as
`{"actor_type": "Integration", "actor_id": 15368}`, the API answers

```
422  Actor GitHub Actions integration must be part of the ruleset source or
     owner organization
```

because `gh api orgs/OWNER/installations` lists no apps: GitHub Actions is
first-party and never appears there. The web interface offers it regardless, so
**`stable` is created in two steps** — import the file, then add the actor:

1. *Settings → Rules → Rulesets → New ruleset → Import a ruleset*, and select
   `.github/rulesets/stable.json`.
2. In the new ruleset, *Bypass list → Add bypass → GitHub Actions*, and save.

Applying step 1 without step 2 leaves `stable` protected against its own release
job, and every release from then on fails at the push. Check both before
trusting it:

```sh
gh api repos/OWNER/REPO/rules/branches/stable --jq '[.[].type]'
gh api repos/OWNER/REPO/rulesets/ID --jq '.bypass_actors'
```

An empty first result means the branch has no protection at all — which is the
state `stable` was in from the day the file was written until it was noticed,
and what let a squash reach it in the first place. See "Why the numbers jump" in
[`CHANGELOG.md`](../../CHANGELOG.md) for what that cost.

The rules are a ruleset rather than a classic branch protection rule for the
same actor: classic protection can exempt administrators, which is both broader
than needed and does not cover a bot, while a ruleset can name GitHub Actions
specifically and leave everyone else fully gated.

### `main`

`main` collects work and publishes nothing, and everything on it is re-checked
in full by the pull request that promotes it to `stable`. What it still owes is
that nothing lands red: a pull request into `main` cannot be merged until both
checks are green. [`.github/rulesets/main.json`](../rulesets/main.json)
enforces:

| Rule | Why |
|------|-----|
| Pull request required, squash only | A branch lands as one commit carrying the list of the commits it replaced — the unit the release later reads. |
| **Test and validate** must pass | Clippy. The tests, the coverage floor and the release steps are all skipped for a `main` target, so this gate says the branch lints — the proof arrives at the promotion to `stable`. |
| **Pull request title** must pass | The title is the fallback subject a squash lands with, and what the next promotion to `stable` reads. |
| No force push, no deletion | The history a merged pull request was checked against stays where it is. |

The branch is not required to be up to date, deliberately: forcing a rebase
whenever something else lands first buys nothing on a branch whose content is
verified again on the way to `stable`.

Restricting the merge method is why the pull request rule is here at all —
`allowed_merge_methods` lives inside that rule and nowhere else, so squash-only
and pull-request-required are one decision, not two. The repository-wide setting
under *Settings → General* cannot do it: it applies to every branch, and the two
branches here need different methods.

#### Why an owner can still push straight to `main`

The two are not separable as cleanly as they look. Both rules that gate a merge
gate a push as well: the pull request rule refuses one on its face, and a
required status check is evaluated against whatever updates the ref, so even
without it a freshly written commit — which carries no checks at all — is
refused outright:

```
remote: - 2 of 2 required status checks are expected.
```

No rule mode distinguishes the two cases. The API's `bypass_mode` offers
`pull_request`, which exempts an actor *on pull requests only* — precisely the
wrong way round — and `always`. So organisation owners are exempt `always`, and
the asymmetry is one of friction rather than of rule: a direct push goes
through and is recorded as a bypass, while on a pull request the merge box
shows the gate and getting past a red check takes a deliberate bypass instead
of the ordinary merge button.

For everyone else — collaborators, forks, Dependabot — the gate is absolute.

## Platforms built

| Target | Runner | Assets |
|--------|--------|--------|
| `x86_64-unknown-linux-gnu` | `ubuntu-latest` | `stenoxide-linux-x86_64`, tarball, `.deb`, `.rpm`, Arch package |
| `x86_64-unknown-linux-musl` | `ubuntu-latest` | `stenoxide-linux-x86_64-musl`, `.apk` |
| `aarch64-unknown-linux-gnu` | `ubuntu-24.04-arm` | `stenoxide-linux-aarch64` and the same set |
| `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | `stenoxide-linux-aarch64-musl`, `.apk` |
| `x86_64-pc-windows-msvc` | `windows-latest` | `stenoxide-windows-x86_64.exe` |
| `aarch64-apple-darwin` | `macos-latest` | `stenoxide-macos-arm64` |

All are built from the release commit — the same commit the tag is put on once
they succeed — so the assets attached to a GitHub Release are exactly the source
that was tagged and published. `SHA256SUMS` lists every one of them.

The Linux assets come from `packages.yml`, which the release calls and which
also runs on its own for pull requests touching the packaging or the manifests.
It builds both binaries with `packaging/build.sh`, packages them with
`packaging/package.sh` and installs each package in a clean container with
`packaging/smoke-test.sh`. The three scripts run locally as they do in CI and
need only Docker and `curl`.

The glibc build is made on Debian 11 so that it needs no more than glibc 2.31.
The static one is not used everywhere because it is measurably slower on
`x86_64`.
