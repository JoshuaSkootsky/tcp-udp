# Fuzz targets

Coverage-guided fuzzing for every wire decoder:

- `Packet::deserialize`
- `EncryptedMessage::deserialize`
- `padfile::parse`
- `SessionRequest::deserialize` / `SessionResponse::deserialize`
- `bundle::verify` (header and length checks before the signature gate)

## Run

```bash
cargo install cargo-fuzz
rustup toolchain install nightly --component miri
cargo +nightly fuzz run decode
```

The target builds on stable (`cargo build --manifest-path fuzz/Cargo.toml`),
but `cargo fuzz` itself needs nightly for sanitizer instrumentation.

## Seed the corpus

The generator writes structurally valid messages for each decoder, so the
fuzzer starts at field boundaries instead of rediscovering the magic bytes:

```bash
python3 fuzz/seeds/generate.py fuzz/corpus/decode
cargo +nightly fuzz run decode
```

To add a provisioned demo bundle, run `provision` and copy `bundle.otp` into
`fuzz/corpus/decode/`. It is ~1 MiB and random per provisioning, so it is not
checked in.

Corpus and artifacts are gitignored. The nightly GitHub Actions workflow runs
`decode` for five minutes with this seed corpus; crash artifacts are uploaded
on failure.
