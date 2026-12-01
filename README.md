# tcp-udp

A small Rust datagram toolkit and demo with a one-time-pad confidentiality
layer, AES-256-GCM integrity, a code-based KEM handshake, and an SLH-DSA
signed trust bundle.

There is exactly one wire format and one size cap:

```text
Packet = [id: u16 BE][payload]
MAX_DATAGRAM_SIZE = 1200
```

## What this is

* **OTP profile (default).** Plaintext is bucketed to 64/256/1024 bytes, XORed
  with pad material, then sealed with AES-256-GCM. The pad is the
  information-theoretic confidentiality layer; the AEAD provides
  computational integrity. The AEAD tag is verified **before** the pad is
  claimed or consumed, so a forged frame burns zero pad.
* **AEAD-only profile.** Same framing and handshake without a pad. This is a
  convenience mode, not information-theoretically secure.
* **Code-based KEM only.** Session keys come from Classic McEliece
  `mceliece6960119f` either directly or mixed through KMAC256. There is no
  lattice assumption in the critical path.
* **Signed out-of-band bundle.** The KEM public key, both pad commitments,
  epoch, and expiry are signed with SLH-DSA (FIPS 205). Verification happens
  before the manifest is parsed; a bundle that fails the signature check or
  the caller's epoch/expiry policy is never used.

## Architecture

```text
provision  ->  bundle.otp (SLH-DSA-signed manifest)
               anchor.vk   (pinned verifying key)
               kem.pk/sk   (Classic McEliece)
               pad_ab/ba   (committed pads)
                    |
                    v
client  -- SessionRequest (KEM ciphertext) -->  server
client  <-- SessionResponse (confirmation)  --  server
                    |
                    v
client  -- OTP-required data frame --------  server
client  <-- OTP-required echo frame -------  server
```

* `src/bundle.rs`: signed manifest format, verification, epoch/expiry policy.
* `src/kem.rs`: `Kem` trait and the Classic McEliece backend.
* `src/kmac.rs`: SP 800-185 KMAC256 over cSHAKE256 (NIST vector tested).
* `src/handshake.rs`: two-datagram handshake, transcript binding, replay cache.
* `src/otp.rs`: `Session`, bucketing, nonce derivation, replay window.
* `src/pad.rs`, `src/padfile.rs`, `src/ledger.rs`: burn-once pad, committed pad
  file, burned-range ledger with atomic persistence.
* `src/entropy.rs`: OS/hwrng mix with health tests and HKDF conditioning.
* `src/main.rs`, `src/client.rs`: UDP demo; `src/bin/provision.rs`: demo setup.

### Handshake

The initiator encapsulates to the responder key pinned in the signed bundle and
sends a `SessionRequest`. The responder decapsulates, derives keys, and returns
a `SessionResponse` carrying a confirmation tag. Because Classic McEliece uses
implicit rejection (a bad ciphertext yields a pseudorandom secret rather than an
error), the confirmation tag is the actual authentication check.

KMAC256 is keyed by the KEM shared secret and absorbs a length-prefixed
transcript containing the version, algorithm id, profile, pinned public-key
fingerprint, both pad ids, both nonces, the timestamp, and the KEM ciphertext.
Direction keys and the confirmation tag use separate customization strings.

## Threat model and failure limits

| Layer | Assumption | If the assumption fails |
| --- | --- | --- |
| Pad XOR | Pad is never reused; pad stays secret | Reused ranges lose confidentiality |
| AES-256-GCM | AES-GCM is secure | Forged frames; integrity loss. Pad confidentiality survives, but an attacker can force pad burn |
| Classic McEliece | Code-based hardness | Integrity and availability loss: an attacker can force pad burn. **Not** a confidentiality break |
| KMAC256 | Keccak is secure | Session key recovery, hence integrity loss; pad confidentiality survives |
| SLH-DSA bundle | Hash-based signatures and a pinned anchor key | Total compromise: an attacker can substitute their KEM key and pad commitments |
| Entropy source | hwrng/OS entropy is unpredictable | Pad/key predictability; confidentiality and integrity loss |
| Ledger | Local storage integrity | Rollback or tail truncation can replay spent ranges |

The important asymmetry: a KEM break costs integrity and availability, not OTP
confidentiality. Recovery from any integrity failure is a fresh signed bundle
and a fresh pad pair.

### Accepted limitations

* **No forward secrecy against KEM key compromise.** Recorded handshakes can be
  decapsulated with the long-term Classic McEliece secret key. The pad remains
  the confidentiality layer for payloads; the AEAD-only profile has no such
  hedge.
* **Replay cache is in-memory and per-process.** A restarted responder may accept
  an old request inside the clock-skew window, but the fresh responder nonce
  still produces a fresh session key. Durable replay protection must live above
  the handshake.
* **Timestamps are anti-DoS filters.** They need only loose clock agreement and
  are not authentication.
* **Ledger rollback needs a hardware monotonic counter.** Truncation of final
  frames is indistinguishable from "nothing more was sent" without an
  end-of-stream marker or frame-count binding; neither is implemented.
* **Bundle freshness is caller policy.** A signature proves authenticity, not
  freshness. `verify` takes a persisted `min_epoch` and optional expiry and
  fails closed.

### Post-quantum status (late 2026)

* Classic McEliece was standardized in ISO/IEC 18033-2 Amd 2 (June 2026), but
  BSI's September 2026 guidance advises against new deployments pending a
  TR-02102-1 revision (Goppa distinguisher/key-recovery work, ePrint 2026/1630;
  the cost model is disputed). This repository keeps it behind the `Kem` trait
  so the backend can be swapped without touching the wire transcript.
* HQC was selected in March 2025 for FIPS 207; no draft was available as of
  November 2026. It is the intended second backend. Its ~4.5 KB ciphertext
  would need datagram reassembly, which is why it is not in the critical path
  yet.
* SLH-DSA is final (FIPS 205). The `slh-dsa` crate is active but unaudited;
  treat that as dependency risk, not a reason to skip verification. SHAKE-128s
  is the demo/anchor set; SHAKE-128f exists for fast tests.

## Demo

Provision a directory once. Signing with SHAKE-128s is a provisioning
operation, so use `--release`:

```bash
cargo run --release --bin provision -- demo 65536
```

Start the responder:

```bash
cargo run --bin tcp-udp -- demo
```

In another terminal, start the initiator:

```bash
cargo run --bin client -- demo
```

The client prints replies from the server. Each run resumes from the persisted
ledger high-water mark, so restarting does not reuse pad material. The demo
keeps both roles on one machine and uses separate per-role ledger files; in a
real deployment the anchor key, KEM secret key, pads, and ledgers live on
separate hosts with appropriate file permissions.

`provision` writes:

| File | Contents |
| --- | --- |
| `anchor.vk` | Pinned SLH-DSA verifying key |
| `anchor.sk` | SLH-DSA signing key (provisioning only) |
| `kem.pk` / `kem.sk` | Classic McEliece keypair |
| `pad_ab.otp` / `pad_ba.otp` | Committed pad files, one per direction |
| `bundle.otp` | Signed manifest |
| `epoch` | Rollback floor, advanced on every accepted bundle |

## Bundle file format

```text
[4]  "OTPB"
[1]  file version
[2]  signature algorithm id
[32] signer verifying-key fingerprint (SHA-256)
[4]  manifest length
[manifest]
[4]  signature length
[signature]
```

Manifest:

```text
[1]  manifest version
[1]  profile
[2]  KEM algorithm id
[4]  public-key length
[public key]
[pad A->B reference: id 16, direction 1, total_len 8, commitment 32]
[pad B->A reference: id 16, direction 1, total_len 8, commitment 32]
[8]  epoch
[8]  expires_at (0 = no expiry)
```

## Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

The SHAKE-128s signing test is ignored in debug because signing takes minutes:

```bash
cargo test --release -- --ignored
```

The decoder fuzz target covers the datagram codec, pad files, both handshake
messages, and the bundle verifier:

```bash
cargo fuzz run decode   # requires nightly and cargo-fuzz
```

## License

See the repository for license information.
