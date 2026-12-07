# Contributing to b-spartan

Contributions can include bug reports, feature proposals, documentation, tests, and code changes.
For larger changes, open an issue describing the problem and proposed approach before starting work.

The project contains four component members and a BLAKE3 application member at an early stage
of development.
Core field, layout, packed claim, provisional transcript and bounded codec contracts are implemented;
PCS has checked candidate geometry, fail-closed admission, native commitment/opening components
and bounded component bytes. Protocol supplies ring, canonical Boolean frontend and fail-closed
caller-policy components; testing runs component controls, independent frontend and policy
checks, and explicit fixture maintenance.
Composed protocol operations and runtime profile approval remain pending. Keep changes
focused, explain their purpose, and include enough context for review.

## Getting started

1. Install Rust through [rustup](https://rustup.rs/).
2. Fork the repository if you do not have write access, then clone your fork. Use the clone URL
   provided by the repository host.
3. From the repository root, build the project:

   ```sh
   cargo build
   ```

Rustup selects the toolchain specified in [rust-toolchain.toml](rust-toolchain.toml) when you run
Cargo in this repository. The configuration pins Rust `1.98.1` and includes Rustfmt, Clippy, and
Rust source components. Use that toolchain for development and validation.

The virtual workspace configuration is in [Cargo.toml](Cargo.toml); its default member is
the `b-spartan` protocol library. Testing owns the prover-gated `b1_fixturegen` maintenance
binary; `b-spartan-blake3` supplies the witness checker called by the
[`blake3_prove` example](examples/blake3_prove.rs), which owns command handling and output.
The full proof CLI remains pending. Use `cargo build --locked`
with the checked-in root lockfile. Core's public field contract is in
[crates/core/src/field.rs](crates/core/src/field.rs); layout and claim contracts are documented in
[crates/core/README.md](crates/core/README.md).

## Contribution workflow

Use a feature branch and submit changes through a pull request.

1. Start from the repository's default branch, or the integration branch specified by a maintainer.
2. Choose a short, descriptive branch name in kebab-case, such as `docs-contribution-guide`.
3. Make a focused change, adding relevant tests and updating documentation for behavior changes.
4. Fetch changes from the upstream repository and rebase your own feature branch onto the current
   base branch before submitting it for review. Coordinate with collaborators before rewriting
   commits they are using.
5. Open a pull request against the same base branch. Explain the problem, the resulting behavior,
   and how you validated the change. Link any related issue and call out limitations or breaking
   changes.

Keep commits organized into coherent changes. Squash typo fixes and other fixup commits into the
change they belong to, while preserving logically separate steps that help reviewers.

### Commit messages

Use a short, descriptive message with a change type and an optional scope:

```text
type(optional-scope): description
```

Common types include `feat`, `fix`, `docs`, `test`, `refactor`, `build`, and `chore`. For example:

```text
docs(contributing): explain local checks
test: add regression coverage for invalid input
refactor: simplify error handling
```

Choose a scope only when it identifies a useful part of the change. The description should explain
what changed without requiring the reader to inspect the diff.

## Code style and documentation

Read and follow the [Rust conventions](.agents/skills/RUST-RULES.md) when writing,
refactoring, or reviewing Rust. Keep the detailed rules in that document.

- Keep documentation lines within 100 characters where practical. Long URLs and code examples may
  exceed this guideline when wrapping would make them harder to use.
- Keep documentation and permitted Rust comments accurate when changing architecture, behavior,
  or public interfaces.

## Local checks

Run the complete [pre-PR checks](.agents/skills/RUST-RULES.md#before-a-pr) from the repository
root before opening a pull request. That section owns the commands, prerequisites, feature
coverage and validation reporting requirements. S1 checks and tool provisioning are
documented in [scripts/README.md](scripts/README.md). Core's field suite supplies behavior
coverage; empty scaffold suites do not establish protocol correctness.

With Cargo's default target directory, generated documentation is at
`target/doc/b_spartan/index.html`.

## Versioning

Use [Semantic Versioning](https://semver.org/) for release versions. The package is currently at
`0.1.0`, so its interfaces are in initial development and may change. Identify breaking changes
explicitly in the PR and changelog, and explain any steps users need to take to adapt.

## Changelog

Add a concise, past-tense bullet under `Unreleased` in [CHANGELOG.md](CHANGELOG.md) when a change
affects users. This includes new features, bug fixes, behavior changes, deprecations, and breaking
changes. Describe the result users will notice, and link the PR when its number is available.

Prefix breaking changes with `[BREAKING]` and explain the impact. Internal refactors and small
maintenance changes with no user-visible effect do not need an entry. Keep unreleased entries under
`Unreleased` until a release is prepared.

## Reporting bugs

Open an issue with enough information to reproduce the problem:

- A short summary and relevant background.
- Reproduction steps or a minimal example, including the command and input used.
- The expected result and what actually happened.
- The revision tested, operating system, and Rust toolchain version (`rustc --version`).
- Relevant error messages or logs, and any investigation or workarounds already tried.

For a feature proposal, describe the use case, desired behavior, and alternatives considered.

## Pre-PR checklist

- [ ] The branch starts from the appropriate base and has a descriptive kebab-case name.
- [ ] The branch is updated with the latest base-branch changes.
- [ ] Commits are logically grouped and follow the message convention.
- [ ] The PR explains the change, its purpose, and any related issue.
- [ ] The [test requirements](.agents/skills/RUST-RULES.md#tests) are satisfied.
- [ ] The [pre-PR checks and reporting](.agents/skills/RUST-RULES.md#before-a-pr) are complete.
- [ ] Documentation and permitted Rust comments reflect the change.
- [ ] User-visible changes have an `Unreleased` changelog entry.
- [ ] Breaking changes and any required migration steps are clearly identified.
