# tcp-udp

A small Rust datagram toolkit and demo with a one-time-pad confidentiality
layer, AES-256-GCM integrity, a code-based KEM handshake, and an SLH-DSA
signed trust bundle.

There is exactly one wire format and one size cap:

```text
Packet = [id: u16 BE][payload]
MAX_DATAGRAM_SIZE = 1200
```

## Status

This is a research/demo baseline, not a deployable OTP system yet. The
cryptographic composition is implemented and tested. The ledger now requires a
monotonic counter and is the only path to pad bytes, so a caller can no longer
consume pad without a durable retire. What is still missing is a real
TPM/secure-element counter implementation: the repository ships only the
explicitly insecure file-backed fallback used by the demo and tests. A file
counter survives crashes but not an attacker with write access, and that is
the one failure mode that turns an information-theoretic guarantee into total
confidentiality loss.

## What this is

* **OTP profile (default).** Plaintext is bucketed to 64/256/1024 bytes, XORed
  with pad material, then sealed with AES-256-GCM. The pad is the
  information-theoretic confidentiality layer; the AEAD provides
  computational integrity. The AEAD tag is verified **before** the pad is
  claimed or consumed, so a forged frame burns zero pad.
* **AEAD-only profile.** Same framing and handshake without a pad. This is a
  convenience mode, not information-theoretically secure.
* **Code-based KEM only.** Session keys come from Classic McEliece
  `mceliece6960119f` mixed through KMAC256. There is no lattice assumption in
  the confidentiality path.
* **Signed out-of-band bundle.** The KEM public key, both pad commitments,
  epoch, and expiry are signed with SLH-DSA (FIPS 205). Verification happens
  before the manifest is parsed; a bundle that fails the signature check or
  the caller's epoch/expiry policy is never used.

## Pad provenance: the condition behind the security claim

**The pads are generated locally from the OS CSPRNG (or the health-tested
`EntropySource` via `paddgen`), delivered out of band, and never derived from
or transported under the KEM key.** For each pad, the signed bundle carries
only an id, direction, length, and SHA-256 commitment; the handshake binds
those ids but moves no pad bytes. That
independence is the entire reason a KEM compromise costs integrity and
availability rather than confidentiality: an attacker who recovers the KEM
shared secret can decrypt the AEAD layer and forge frames, but the result is
still pad-XORed plaintext, and the pad is not in the KEM transcript.

If a deployment instead derives the pads from the KEM output, wraps them under
a KEM-derived key, or ships them inside the bundle, this asymmetry is void.
The manifest commitment would become decorative and the design would reduce to
ordinary KEM-then-AEAD with extra steps. Treat the out-of-band pad delivery as
a hard protocol requirement, not an implementation detail.

## Architecture

```text
provision  ->  bundle.otp (SLH-DSA-signed manifest)
               anchor.vk   (pinned verifying key)
               kem.pk/sk   (Classic McEliece)
               pad_ab/ba   (generated locally, delivered out of band)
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
| Pad XOR | Pad is never reused; pad stays secret and independent of the KEM | Reused ranges lose confidentiality; pad compromise is total for those ranges |
| AES-256-GCM | AES-GCM is secure | Forged frames; integrity loss. Pad confidentiality survives, but an attacker can force pad burn |
| Classic McEliece | Code-based hardness | Integrity and availability loss: an attacker can force pad burn. **Not** a confidentiality break |
| KMAC256 | Keccak is secure | Session key recovery, hence integrity loss; pad confidentiality survives |
| SLH-DSA bundle | Hash-based signatures and a pinned anchor key | Total compromise: an attacker can substitute their KEM key and pad commitments |
| Entropy source | hwrng/OS entropy is unpredictable | Pad/key predictability; confidentiality and integrity loss |
| Ledger | Local storage integrity | Rollback or tail truncation can replay spent ranges; **total confidentiality loss for the replayed ranges** |

The important asymmetry: a KEM break costs integrity and availability, not OTP
confidentiality, **provided the pads remain independent of the KEM**. Recovery
from any integrity failure is a fresh signed bundle and a fresh pad pair.

### The pad ledger is the catastrophic failure mode

OTP fails information-theoretically, not gracefully. Reusing a pad range gives
an observer `C1 xor C2 = P1 xor P2`, which is immediate and crib-draggable.
Ledger durability is therefore not a caller convenience; it is the security
property.

#### What the current code guarantees

`Session` owns a `PadSource`, which owns the `Pad` and its `Ledger`.
`Pad::take` and `Pad::take_at` are crate-private, so there is no public API
that consumes pad without a durable claim:

* **Send:** exhaustion check -> `PadSource::retire` -> ledger claim (counter +
  fsync) -> pad `take` -> XOR/AEAD -> return frame.
* **Receive:** AEAD verify -> replay window -> `PadSource::retire_at` -> ledger
  claim (counter + fsync) -> pad `take_at` -> XOR -> return plaintext.

The ordering is therefore **persist before release** on both sides:

* A crash after the claim but before the frame is returned or the plaintext is
  released **burns pad** and fails closed. It never reuses material.
* A forged frame burns zero pad because AEAD verification happens before the
  claim.
* A restarted session advances the pad cursor to the ledger's high-water mark
  and still consults the recorded ranges, so the demo can resume without
  replaying spent material.

`Ledger::claim` refines this further:

1. It rejects overlap before touching the counter.
2. It increments the dedicated `MonotonicCounter`, verifies that the value
   advanced by exactly one, and only then records the range.
3. It persists the range set with the counter value, using a temp file, fsync,
   rename, and parent-directory fsync. Directory-sync failure is propagated;
   the claim is not reported as successful.

`Ledger::new` requires the stored counter to equal the counter's current value
and the stored pad id/direction to match the requested ledger. A restored older
ledger, a deleted ledger with an advanced counter, a swapped ledger, and a
crash between counter increment and ledger persist all fail closed. The ledger
format is v2; older v1 files are refused and the pad must be re-provisioned.

#### What it does not yet guarantee

These are the reasons the project is not deployable yet, in priority order:

1. **No hardware counter implementation, and the file is not authenticated.**
   The API now requires a `MonotonicCounter` and the ledger consults it on
   every claim and open, but this repository ships only `FileCounter`. A file
   can be rolled back with the ledger, a VM snapshot, or a filesystem backup,
   and the forgotten ranges can then be replayed. Worse, because the ledger
   file uses an unkeyed checksum, a writer who can recompute it can forge a
   ledger carrying the current counter value with ranges omitted. The counter
   detects rollback, not arbitrary tampering. **A TPM/secure-element counter
   plus sealed or authenticated ledger storage is the remaining production
   blocker.** The demo and tests use the explicitly named
   `Ledger::new_insecure_file_counter`.
2. **Tail truncation is undetectable.** Dropping the final frames leaves no
   hole and no overlap, so "nothing more was sent" and "the last frames were
   deleted" look identical. An end-of-stream marker or a frame count bound into
   the authenticated header is needed; neither is implemented.
3. **No multi-writer locking.** Each `Ledger` rewrites the whole file and there
   is no lock. Exactly one process may own a ledger path. The demo uses
   separate per-role files; a real deployment must enforce this.
4. **A crash during a claim requires re-provisioning.** If the counter advances
   but the ledger write does not land, the next open sees a mismatch and
   refuses to continue. That is deliberate: availability is sacrificed to
   avoid reuse. Operators need a recovery procedure that retires the pad pair
   and issues a new signed bundle.

#### Exhaustion and expiry

* Exhaustion is a protocol event, checked before any claim or consumption.
  `OtpError::Exhausted { needed, remaining }` tells the caller to re-provision.
  Because plaintext is bucketed, a request consumes the smallest bucket
  (64/256/1024 bytes) that fits, so the budget is data-independent but not
  exact.
* Fail closed at zero; never top up an existing pad. Re-provisioning means new
  pad ids, a new bundle, and a higher epoch.
* Bundle expiry is enforced when the bundle is loaded. A long-running responder
  that loads once does not re-check expiry per handshake; it must re-verify or
  enforce its own deadline.

### Other limitations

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
* **Source-address filtering is not an authenticator.** The demo rejects data
  frames from any address other than the handshake peer. That is a confusion
  and lazy-DoS filter only: it is spoofable, breaks under NAT rebinding and
  roaming, and does not bind the AEAD to a session. A session id in the AEAD
  associated data is the planned fix.
* **No revocation.** The epoch floor handles rollback, not a compromised anchor
  key. A root anchor certifying short-lived bundle-signing keys (or an
  equivalent rotation chain) is needed; today a compromised anchor means
  re-provisioning every device by hand.
* **No hybrid KEM.** The current backend is a single code-based KEM. A
  X25519 + ML-KEM hybrid would add a classical fallback and hedge
  implementation risk; it would put a lattice assumption on the
  integrity/availability path, which is acceptable only because the pad
  remains independent. This is a design decision to make before more code
  depends on the current shape.
* **Bundle allocation is bounded by input, not by an absolute cap.** Handshake
  decoders check exact lengths and the 1200-byte datagram cap before
  allocating. The bundle verifier checks lengths and trailing bytes and only
  allocates the signing message after those bounds checks, so allocation is
  proportional to the input; there is no fixed maximum bundle size. Callers
  reading an untrusted file should cap the read, and an explicit cap belongs in
  the hardening pass.

## Roadmap

The revised order reflects failure cost, not novelty:

1. **Ledger hardening (in progress).** Already landed: the counter-gated ledger,
   `PadSource` as the only pad-consumption path, exact counter-advance checks,
   pad id/direction validation, propagated directory-fsync failures, and
   rollback/interrupted-claim/deletion tests. Remaining: a real TPM/secure
   element counter implementation, an end-of-stream/truncation marker, and a
   single-writer lock or ownership check.
2. **CI with teeth.** ASan/Miri, KATs against official ACVP vectors (SLH-DSA and
   the KEM), a fuzz corpus seeded from provisioned demo bundles, and a nightly
   fuzz job with a time budget. Constant-time and zeroization review belongs
   here.
3. **Hybrid KEM and revocation.** X25519 + ML-KEM behind the `Kem` trait, and a
   root-to-short-lived-signer chain for bundle rotation. Both are shape
   decisions best made before more code depends on the current interfaces.
4. **HQC.** Whenever FIPS 207 lands. The `Kem` trait and transcript are already
   the seam; its ~4.5 KB ciphertext will need datagram reassembly.

### Post-quantum status (late 2026)

* Classic McEliece was standardized in ISO/IEC 18033-2 Amd 2 (June 2026), but
  BSI's September 2026 guidance advises against new deployments pending a
  TR-02102-1 revision (Goppa distinguisher/key-recovery work, ePrint 2026/1630;
  the cost model is disputed). The shipping backend is therefore standardized
  but under active deployment caution, and the Rust implementation is
  unaudited.
* HQC was selected in March 2025 for FIPS 207; no draft was available as of
  November 2026. It is the intended second backend.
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
ledger high-water mark, so restarting does not reuse pad material **provided the
ledger and counter files were not rolled back together**. The demo uses
`Ledger::new_insecure_file_counter`; it is exercising the composition, not the
production counter. The demo also keeps both roles on one machine and uses
separate per-role ledger and counter files; in a real deployment the anchor
key, KEM secret key, pads, and ledgers live on separate hosts with appropriate
file permissions. The source-address check in the demo is not authentication.

`provision` writes:

| File | Contents |
| --- | --- |
| `anchor.vk` | Pinned SLH-DSA verifying key |
| `anchor.sk` | SLH-DSA signing key (provisioning only) |
| `kem.pk` / `kem.sk` | Classic McEliece keypair |
| `pad_ab.otp` / `pad_ba.otp` | Committed pad files, one per direction |
| `bundle.otp` | Signed manifest |
| `epoch` | Rollback floor, advanced on every accepted bundle |
| `server_*.ledger` / `client_*.ledger` | Burned ranges, one file per role/direction |
| `*.ledger.counter` | Demo-only file counter paired with each ledger |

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

Current coverage includes a NIST KMAC256 sample vector, a Classic McEliece KAT,
self-consistency tests for SLH-DSA, and ledger tests for rollback, deletion,
interrupted claims, counter failure, pad/direction swaps, and empty/overflowing
ranges. Official ACVP vectors for SLH-DSA and the KEM, plus a seeded corpus and
nightly fuzz run, are roadmap item 2.

## License

See the repository for license information.
