# Releasing

Use `Link Messenger <dev@linkmessenger.me>` for Git authors, committers and
taggers. Publish through the Link Messenger account. Review source, history and
the packaged crate for personal names, paths and credentials.

1. Update the version in `Cargo.toml` (the runtime `VERSION` and User-Agent
   follow it) and date the changelog.
2. Run the release checks:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo package --list
cargo publish --dry-run
```

3. Install the packaged crate in a clean consumer project and verify its API:
   create a new binary crate, add
   `link-console-sdk = { path = "<extracted target/package/link-console-sdk-X.Y.Z>" }`
   and build an example that constructs a `Client` and a `LoginClient`.
4. Commit the reviewed changes on a release branch and publish them to `main`.
   Create an annotated version tag (`git tag -a vX.Y.Z -m "vX.Y.Z"`) on the
   reviewed commit. Existing tags are never moved.
5. Upload the reviewed crate with `cargo publish`. Use the Link Messenger
   crates.io account's scoped token (publish-update for `link-console-sdk`),
   supplied through `CARGO_REGISTRY_TOKEN` in the publishing process. Do not put
   credentials in source, shell history or repository files.
6. Verify the release on crates.io and docs.rs, then build it from the registry
   in a clean consumer project.

crates.io versions are immutable: never overwrite or reuse a version. Fix a bad
release with a new patch version (and `cargo yank` the bad one if needed).
