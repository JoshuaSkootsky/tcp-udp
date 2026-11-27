# Fuzz targets

Coverage-guided fuzzing for the wire decoders (`Packet::deserialize`,
`EncryptedMessage::deserialize`, `padfile::parse`).

## Run

```bash
cargo install cargo-fuzz
rustup toolchain install nightly
cargo +nightly fuzz run decode
```

The target builds on stable (`cargo build --manifest-path fuzz/Cargo.toml`),
but `cargo fuzz` itself needs nightly for sanitizer instrumentation.

Corpus and artifacts are gitignored. Seed the corpus with the golden wire
vectors from `src/lib.rs` if you want faster coverage of the valid paths.
