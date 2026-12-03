# tcp-udp

A small Rust datagram toolkit and demo with a one-time-pad confidentiality
layer, AES-256-GCM integrity, a code-based KEM handshake, and an SLH-DSA
signed trust bundle.

There is exactly one wire format and one size cap:

```text
Packet = [id: u16 BE][payload]
MAX_DATAGRAM_SIZE = 1200
```

## The problem this solves

Every mainstream confidential channel — TLS with AES-GCM, QUIC, anything
built on a KEM — gives you *computational* confidentiality: your traffic is
secret unless someone breaks the algorithm, or records it today and breaks
it tomorrow ("harvest now, decrypt later"). For almost all traffic that is
the right trade. For a small volume of messages that must stay secret for
decades — emergency coordination, negotiating a replacement channel after
you suspect your cryptography, material whose disclosure outlives the
algorithms protecting it — you may want confidentiality that does not rest
on any computational assumption at all.

The one-time pad gives exactly that. If the key material is truly random,
used once, and kept secret, the ciphertext says nothing about the plaintext
— now, and after any future cryptanalytic or quantum advance. Nobody ships
OTP channels because of the math; the obstacle is the **operating
discipline**:

* key material must be distributed out of band, and both sides must account
  for every byte consumed;
* reusing one range is catastrophic and silent: an observer who obtains two
  frames under the same pad bytes gets `C1 xor C2 = P1 xor P2`, which is
  immediate and crib-draggable;
* a crash, a storage rollback, or a forged frame must never cause reuse.

This project is that discipline, packaged: a metered pad budget behind a
durable, counter-gated burn ledger; AEAD verification **before** any pad is
touched, so forgeries burn nothing; a post-quantum trust root that pins the
peer and commits to the pads **without ever transporting them**; and one
small datagram format. It is for a low-volume, high-assurance channel
between two peers who can exchange pad files out of band. It is not a bulk
transport, not a TCP replacement, and one frame carries at most 1024 bytes
of plaintext — a deliberate cap that bounds a frame's pad cost and keeps a
datagram unfragmented.

## The idea in one line

SLH-DSA-SHAKE-128s signs a bundle (FIPS 205) that commits to out-of-band
pads and pins the responder's Classic McEliece key -> a two-datagram
handshake encapsulates to that key, with the KEM beside the pads and never
carrying them -> each frame is XORed with one-time pad material and sealed
with AES-256-GCM -> the pad ledger decides whether the pad stays one-time.

**The load-bearing fact: the KEM does not carry the pads.** It authenticates
parties who already have them. If pads were derived from, or shipped under,
the KEM secret, every "a KEM break costs integrity, not confidentiality"
claim in this document would be false, and the design would collapse to
ordinary KEM-then-AEAD with extra steps. See "Pad provenance" below.

### The three invariants

Everything else in this document hangs off these; each is enforced in code,
not by convention:

1. **The KEM never carries pad material.** Pads are generated locally,
   delivered out of band, and the manifest commits to them as
   `{id, direction, length, SHA-256 commitment}` only. Enforced by
   visibility: outside the crate, a pad exists only as a parsed, committed
   pad file, and a KEM public key only comes from keygen or a verified
   bundle — the manifest cannot carry arbitrary bytes.
2. **One pad, one direction, one use.** Direction is bound into the pad-file
   commitment (a pad accepted for A→B cannot be replayed as the B→A pad —
   that would be a two-time pad), the bundle epoch is bound in as well (a pad
   pair cannot be carried into a different signed bundle), and use-exactly-
   once is enforced by the counter-gated ledger, not by convention.
3. **The KEM's contract is liveness and session binding.** It is
   *insufficient alone for authenticity*: the handshake mixes a provisioned
   auth secret with the KEM secret before deriving session keys, and every
   frame's AEAD associated data binds the session id, direction, pad id,
   offset, and sequence. A KEM break is not forgery; it costs liveness and
   availability.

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
  with pad material, then sealed with AES-256-GCM. This is a true one-time
  pad, not a stream cipher keyed with one-time material: every plaintext byte
  is XORed with pre-shared random bytes that are used exactly once, and the
  ledger is what makes "exactly once" true. The bucket tail is zero-padded
  and masked too, so the wire reveals the bucket, never the exact length.
  The pad is the information-theoretic confidentiality layer; the AEAD
  provides computational integrity. The AEAD tag is verified **before** the
  pad is claimed or consumed, so a forged frame burns zero pad.
* **AEAD-only profile.** Same framing and handshake without a pad. This is a
  convenience mode, not information-theoretically secure.
* **Code-based KEM only.** Session keys come from Classic McEliece
  `mceliece6960119f` mixed with a provisioned auth secret through KMAC256,
  so neither a KEM break nor auth-secret compromise alone yields a session
  key. There is no lattice assumption in the confidentiality path.
* **Signed out-of-band bundle.** The KEM public key, both pad commitments,
  epoch, and expiry are signed with SLH-DSA (FIPS 205). Verification happens
  before the manifest is parsed; a bundle that fails the signature check or
  the caller's epoch/expiry policy is never used.

## Pad provenance: the condition behind the security claim

**Does the KEM carry the pads, or merely authenticate parties who already
have them? It never carries them.** The pads are generated locally from the
OS CSPRNG (or the health-tested `EntropySource` via `paddgen`), delivered
out of band, and never derived from or transported under the KEM key. For
each pad, the signed bundle carries only an id, direction, length, and
SHA-256 commitment; the handshake binds those ids but moves no pad bytes;
session keys encrypt the already-XORed frame and never touch pad material.
That independence is the entire reason a KEM compromise costs integrity and
availability rather than confidentiality: an attacker who recovers the KEM
shared secret can decrypt the AEAD layer and forge frames, but the result is
still pad-XORed plaintext, and the pad is not in the KEM transcript.

If a deployment instead derives the pads from the KEM output, wraps them under
a KEM-derived key, or ships them inside the bundle, this asymmetry is void.
The manifest commitment would become decorative and the design would reduce to
ordinary KEM-then-AEAD with extra steps. Treat the out-of-band pad delivery as
a hard protocol requirement, not an implementation detail.

A note on bundle replay, since it is the obvious question: the **epoch is
inside the SLH-DSA-signed manifest tail**, so the rollback floor a caller
enforces compares against a signed, unforgeable epoch — an attacker cannot
mint an "older" bundle that still verifies. An old signed bundle replayed
with its own old pads is internally consistent and therefore refused *only*
by that floor, which is why callers must persist the highest epoch they have
accepted. And because the pad-file commitment binds the same signed epoch, a
pad pair cannot be lifted out of one bundle generation and used with another.

## Architecture

```text
provision  ->  bundle.otp (SLH-DSA-signed manifest)
               anchor.vk   (pinned verifying key)
               auth.secret (provisioning secret, mixed into every handshake)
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
* `src/pad.rs`, `src/padfile.rs`, `src/ledger.rs`, `src/padsource.rs`:
  burn-once pad, committed pad file, counter-gated burned-range ledger, and
  the durable pad-consumption path.
* `src/entropy.rs`: OS/hwrng mix with health tests and HKDF conditioning.
* `src/main.rs`, `src/client.rs`: UDP demo; `src/bin/provision.rs`: demo setup.

### Handshake

The initiator encapsulates to the responder key pinned in the signed bundle and
sends a `SessionRequest`. The responder decapsulates, derives keys, and returns
a `SessionResponse` carrying a confirmation tag. Because Classic McEliece uses
implicit rejection (a bad ciphertext yields a pseudorandom secret rather than an
error), the confirmation tag is the actual authentication check.

KMAC256 is keyed by the **provisioned auth secret** (a 32-byte secret
distributed out of band alongside the pads, never a pad slice) and absorbs
the KEM shared secret plus a length-prefixed transcript containing the
version, algorithm id, profile, pinned public-key fingerprint, both pad ids,
both nonces, the timestamp, and the KEM ciphertext. Direction keys, the
session id, and the confirmation tag use separate customization strings.
Neither the KEM secret nor the auth secret alone yields the session keys:
a KEM break is not forgery by itself. Every frame's AEAD associated data
binds the session id, direction, pad id, offset, sequence, and lengths, so
frames cannot be moved between handshakes or directions.

## Threat model and failure limits

| Layer | Assumption | If the assumption fails |
| --- | --- | --- |
| Pad XOR | Pad is never reused; pad stays secret and independent of the KEM | Reused ranges lose confidentiality; pad compromise is total for those ranges |
| AES-256-GCM | AES-GCM is secure | Forged frames; integrity loss. Pad confidentiality survives, but an attacker can force pad burn |
| GCM nonce uniqueness | Nonce = HKDF(nonce_key, session_id ‖ counter), never random, never caller-supplied; counter is the ledger-unique pad offset (OTP) or a u64 seq (AEAD-only) | A repeated nonce under one key is keystream reuse plus effectively universal forgery. Structurally prevented: distinct handshakes cannot share a session id, offsets never repeat within a pad, and neither counter can wrap within a pad |
| Classic McEliece | Code-based hardness (contested; see "KEM status") | Liveness and availability loss: an attacker can force pad burn. **Not** a confidentiality break, and not forgery by itself while the auth secret holds |
| Provisioned auth secret | The 32-byte out-of-band secret stays secret | With the KEM secret too: forgery and forced pad burn. Alone: nothing without the session secret |
| KMAC256 | Keccak is secure | Session key recovery, hence integrity loss; pad confidentiality survives |
| SLH-DSA bundle | Hash-based signatures and a pinned anchor key | Total compromise: an attacker can substitute their KEM key, auth secret, and pad commitments |
| Entropy source | hwrng/OS entropy is unpredictable | Pad/key predictability; confidentiality and integrity loss |
| Ledger | Local storage integrity | Rollback or tail truncation can replay spent ranges; **total confidentiality loss for the replayed ranges** |

The important asymmetry: a KEM break costs integrity and availability, not OTP
confidentiality, **provided the pads remain independent of the KEM**. Recovery
from any integrity failure is a fresh signed bundle and a fresh pad pair.

### What is defended, and what proves it

| Threat | Status | Evidence |
| --- | --- | --- |
| Malleability (bit-flip, header steering) | **Defended** — the GCM tag covers ciphertext and every header field | `forged_frame_burns_zero_pad`, `tampered_header_fails_auth`, `tampered_offset_fails_auth`, `flipped_ciphertext_byte_fails_authentication` |
| Replay of a valid frame | **Defended** three-deep: spent-range fast path, 64-entry window, ledger overlap | `replay_is_rejected_and_burns_nothing`, `replay_window_rejects_frames_older_than_the_window` |
| Reordering | **Bounded** — accepted within 64 frames of the highest seen; further delay rejected; total ordering deliberately not provided | `reordered_frames_are_accepted_within_the_window` |
| Rewind (ledger / snapshot restore) | **Defended within a trust domain** — a third verdict category, named honestly: a rollback the counter can see (pad restored, counter live) is refused, and because the counter advances **per claim**, the floor never lags the pad — the undetectable rollback window is zero frames; a **coordinated** rollback of pad *and* counter together is indistinguishable from a legitimate earlier state and **no local mechanism can detect it**. That is the boundary of what a file-backed floor can claim, and it is why the counter must live outside the pad's restore domain — different volume, excluded from the pad's backup job, or hardware — and why the TPM floor is the upgrade path. Today's demo keeps pads, ledgers, and counters in one directory: **partial rollback only, from day one**, stated rather than discovered | `rollback_to_an_older_ledger_is_refused`, `interrupted_claim_with_counter_ahead_is_refused`, `deleted_ledger_with_an_advanced_counter_is_refused` |
| Length leakage | **Bounded** — buckets (64/256/1024) hide the exact length; coarse size and direction remain | `buckets_hide_plaintext_length` |
| Supply exhaustion | **Defended** — fail-closed before any claim; budget and quote visible in advance | `exhaustion_refuses_before_touching_the_ledger`, `budget_and_quote_agree_by_exactly_one_frame` |
| Concurrent double-claim | **Unrepresentable** — `PadSource` is `Send` but not `Sync`, so threads must serialize through a lock; a lock is provably sufficient | `concurrent_claims_land_exactly_at_capacity` |
| Timing / traffic analysis | **Not defended** — send cadence and direction are observable by design; shape protection belongs above this layer | — (documented, no test can prove a negative) |
| Single-asset compromise (pad alone, AEAD alone, ledger alone) | **Survivable by construction** — each alone yields no plaintext; the system has two independent single points of failure rather than one, and the operational threat model is *prevent the conjunction*: pad transport and pad-at-rest are the two operations that matter, which is why the two assets live in different trust domains | `wrong_pad_fails_auth` (AEAD holds, wrong pad), `forged_frame_burns_zero_pad` (pad intact, forgery refused) |
| Conjunction compromise (pad **and** AEAD master) | **Not defended** — total, retroactive, and covers recorded traffic. By design: layered defense makes the attacker's job a conjunction; no layer claims to cover the case where every other layer also falls | — |

### Malleability: what the pad does not do

A one-time pad gives confidentiality and *nothing else*. Raw OTP ciphertext is
perfectly malleable: flip a ciphertext bit and the plaintext flips,
undetectably, and an attacker who knows the message format can steer it. That
is why the frame layer is **pad-then-AEAD** (placement 2), not pad alone:

* AES-256-GCM is the encrypt-then-MAC: the tag authenticates the ciphertext
  **and** the associated data — `session_id ‖ direction ‖ pad_id ‖ offset ‖
  seq ‖ lengths` — so a flipped bit, a steered header, or a moved frame fails
  the tag before any pad is touched.
* The AEAD key derives from the handshake master (provisioned auth secret +
  KEM secret + transcript) and is **independent of the pad stream**. The
  confidentiality layer and the integrity layer share no key material.
* The sequence number is bound into the tag, so tampering with it is a tag
  failure, not an application bug; *duplicating* a valid frame passes the tag
  by design and is rejected by the acceptance policy below.

The malleability tests are on the books: `forged_frame_burns_zero_pad`,
`tampered_header_fails_auth`, `tampered_offset_fails_auth`,
`flipped_ciphertext_byte_fails_authentication`.

### The composition is hybrid — and harvest-now-decrypt-later is what it answers

Pad-then-AEAD means an attacker must defeat **both** layers to read a
plaintext: an AEAD break yields only `plaintext ⊕ pad` (plus the frame's own
already-consumed pad tail, which is one-time and helps no other frame), and
knowing the pad alone still leaves raw AES-256-GCM. So the two-sided property
is:

* **Confidentiality holds if *either* layer holds.** It is bounded by the
  pad — information-theoretic, conditional on pad secrecy and uniqueness —
  even under total AEAD compromise. A frame recorded today stays secret even
  if every computational assumption in the handshake falls in twenty years.
  **Harvest now, decrypt later survives the layer that is breakable and dies
  on the layer that isn't — that, stated plainly, is the reason the pad
  exists at all.** The AEAD is there so the pad's guarantee is not squandered
  on forgeries, not so the pad can be skipped.
* **Authentication holds only if the AEAD master holds.** It is
  computational, full stop. Nothing here is information-theoretically
  authenticated, and no document should say so.

Two consequences follow, and both are reasons D1 matters rather than reasons
to relax:

* **Exhaustion is rationing the long-horizon guarantee.** Fail-closed at zero
  remains correct, but the pad budget is not a cost center: it is the shelf
  life of the only property that survives a decade-scale patient adversary.
  The budget and quote exist so operators can see that shelf life shrinking.
* **Pad rewind is not merely hedge damage.** Under an intact AEAD, reuse
  weakens things confusingly; under a broken AEAD it is the classic
  two-time-pad, `C1 ⊕ C2 = P1 ⊕ P2`. Rewind also collapses the independence
  from the other direction: it makes the pad do double duty, which is why
  D1 is a confidentiality property, not hygiene. And one thing the pad does
  *not* cover: GCM nonce reuse permits forgery **regardless of what the
  plaintexts are** — the pad makes nothing about authenticity safe. That is
  why the nonce is a pure function of session and frame position, never
  random (`HKDF(nonce_key, session_id ‖ counter)`), why distinct handshakes
  cannot share a session id, and why the counters cannot wrap within a pad.

### Reference acceptance policy

Ordering policy belongs to the application — here is the blessed reference
policy so nobody has to invent one:

1. **Send:** strictly increasing `seq`. `Session::seal` enforces it and
   returns `OtpError::Replay` on reuse.
2. **Receive:** accept any frame whose `seq` is within 64 of the highest seen;
   the sliding window handles reordering. A duplicate inside the window, or a
   frame more than 64 behind, returns `OtpError::Replay` from
   `Session::open`.
3. **Duplicates** are rejected twice more: the spent-range fast path (a
   retired offset is a replay regardless of the tag) and the ledger overlap
   check.
4. **Total ordering** is the application's job, if it wants it: the window
   deliberately does not provide it, because strict sequencing on datagrams
   converts one loss into a head-of-line block.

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
* **Receive:** spent-range check (cheap, in-memory; a retired range is a
  replay no matter what the tag says, and rejecting it costs no AES-GCM
  work) -> AEAD verify -> replay window (a fixed 64-entry bitmap, not a
  growable structure) -> `PadSource::retire_at` -> ledger claim (counter +
  fsync) -> pad `take_at` -> XOR -> return plaintext.

Two accepted tradeoffs on that path, written down rather than discovered:

* **The spent-range check is a state oracle.** A frame naming an
  already-retired offset is answered `Replay` before any AEAD work, so an
  active prober can learn how far pad consumption has progressed. Low
  severity — offsets are public in every frame header on the wire, so the
  information is available to any eavesdropper anyway — and it is the price
  of rejecting known-spent ranges without paying for an AES-GCM invocation.
* **The window bounds reordering, not ordering.** A frame delayed by more
  than 64 frames is rejected; within the window, order is the application's
  problem. That is an explicit availability/latency tradeoff, chosen over
  strict sequencing, which would convert one lost datagram into a
  head-of-line block for the whole stream.

The ordering is therefore **persist before release** on both sides:

* A crash after the claim but before the frame is returned or the plaintext is
  released **burns pad** and fails closed. It never reuses material.
* A forged frame burns zero pad because AEAD verification happens before the
  claim.
* A restarted session advances the pad cursor to the ledger's high-water mark
  and still consults the recorded ranges, so the demo can resume without
  replaying spent material.

#### Crash discipline, as a procedure

The dangerous window in a naive pad tool is **consume-then-record**: burn pad,
then write the ledger, then crash in between — the ledger is behind the pad
and you reuse. This design has no such window because the order is
**claim-ahead**: the durable claim (counter advance + fsync) happens *before*
any pad byte is read, and claims are never un-made. A crash therefore leaves
the system in the safe state, and recovery is mechanical:

1. **Claim** `[offset, offset+len)` — counter advance, ledger write, fsync,
   fsync of the parent directory. Nothing is consumed yet.
2. **Consume** — pad bytes are read and zeroized in place.
3. **Crash at any point:** if it happened before step 1, nothing was spent
   and nothing was recorded. If it happened after step 1, the range is
   *retired but unconsumed* — burned, never reused.
4. **Recovery scan on the next open** — `PadSource::new` burns the pad through
   the ledger's high-water mark, so every dangling claim from step 1 is
   treated as spent. The operator loses pad bytes and keeps the guarantee;
   the alternative order would have kept the bytes and lost the guarantee.

The fault-injection tests are on the books:
`crash_between_persist_and_use_burns_the_range` (persist happened, use did
not, the range is burned on resume) and
`interrupted_claim_with_counter_ahead_is_refused` (the counter advanced but
the ledger write did not land: fail closed, re-provision).

There is deliberately no **confirm** step after consume. A two-phase
claim/confirm protocol would let the tool *un-burn* over-claimed ranges and
recover the availability cost — and would introduce exactly the
"un-retire" operation the pad model forbids, because a confirm that arrives
for a range the ledger no longer remembers is indistinguishable from a
rollback. Burning a few pad bytes on a crash is the cheap side of that
trade. And the worst case is bounded and small: **claim granularity is per
frame**, so a crash between claim and consume burns at most one bucket —
64, 256, or 1024 bytes — never more.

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

#### Exhaustion, budget visibility, and the pad model

* Exhaustion is a protocol event, checked before any claim or consumption.
  `OtpError::Exhausted { needed, remaining }` tells the caller to re-provision
  — the error carries both numbers, so a caller can print "needed 240 bytes,
  96 remain" instead of a bare variant. Because plaintext is bucketed, a
  request consumes the smallest bucket (64/256/1024 bytes) that fits, so the
  budget is data-independent but not exact.
* The budget is queryable **before** failure, not only at it:
  `Session::budget()` returns a consistent single-read snapshot (remaining
  bytes and frames, high-water, claimed-range count, counter mode and value),
  and `Session::quote(len)` returns the advisory cost of one seal — which
  bucket, whether the budget covers it, and the shortfall if not. Both are
  snapshots, not reservations: any `seal`/`open` invalidates them, and
  `is_exhausted()` is a convenience, never a gate — branching on it before
  sending is a check-then-send TOCTOU. The error is the contract.
* **Send is fact; receive is inference, labelled as such.** `budget()`
  reports *your* send budget for that direction as fact. What you can receive
  is the peer's budget, which you cannot observe; since both peers hold the
  same pad files, a caller may report `total_len - high_water` of its
  receive-direction pad as an **upper bound** on the peer's remaining budget —
  the peer may have burned more that never arrived — and any display must say
  "expected", not "remaining".
* **Counts, not rates — a frozen-format decision.** The ledger records a
  monotonic claim sequence and no wall-clock timestamps, so budget reporting
  presents counts ("58 frames sendable"), never rates or forecasts. A rate
  extrapolated from a clock an attacker can restore alongside the ledger is
  false comfort, and adding timestamps after the format freeze would be a
  compatibility break. Decided now, deliberately, in the safe direction.
  One deliberate wall-clock exception exists and is named as such: the
  bundle's `expires_at` is a calendar date, because expiry is a statement
  about *operator intent on a clock*, not about consumption — it is checked
  against the wall clock at bundle load and never enters the ledger or any
  budget arithmetic.
* **What the pad budget is computed against — an asserted fact, with the
  code location that proves it.** The pad is consumed **only by
  application data frames**, each capped at `OTP_MAX_PLAINTEXT = 1024`
  bytes (`bucket_len` returns `None` above the cap and `seal` refuses with
  `TooLarge`; `oversized_plaintext_is_refused`). Nothing else touches the
  budget: the bundle — including its 29,792-byte SLH-DSA signature — is a
  provisioning artifact verified from disk at load and never enters the
  frame path (`bundle::verify`), and the 194-byte handshake ciphertext
  travels as a raw datagram, not through `Session::seal`. So the
  exhaustion arithmetic, the quote, and the drill numbers are computed
  against application messages of at most 1024 bytes, and no provisioning
  artifact of any size can distort them: a signature-sized message is
  structurally unsealable, not merely discouraged.
* Fail closed at zero; never top up an existing pad. Re-provisioning means new
  pad ids, a new bundle, and a higher epoch.
* **Topping up is an identity event, deliberately.** A new generation means
  new pad ids, new commitments, a higher epoch — and a fresh out-of-band
  compare, exactly the flow that closed the MITM window the first time. There
  is deliberately no signed generation-addition message that would extend
  identity in place: it would let a stolen anchor silently extend a
  compromised position, and it would remove the humans from the loop at
  precisely the moment their comparison is the only thing standing between
  the deployment and a substituted pad pair. Rotation is annoying by
  design; the annoyance is the authentication. And the re-provisioning drill
  has one number that decides whether the utility survives a real peer:
  **time-to-service** — from "pad exhausted" to "fresh pad compared and in
  service." That is the MTTR of the security property; measure it in the
  drill, because a pad pair that takes a week to rotate is a channel that
  goes dark for a week no matter how strong its guarantees are. Run the
  drill against the **separated layout** — counter on a different volume or
  excluded from the pad's backup job — because measuring it against the
  demo's shared directory records the ceiling as if it were inherent. And
  make the second person's confusion the primary deliverable: if the
  "type the code from the *peer's* machine" instruction or the refusal case
  is not understood without coaching, the ceremony is the thing to change —
  cheaper to learn at drill time than from a peer who quietly clicked
  through. Time-to-service, misread rate, and time-to-convince-a-peer (they
  have to agree to re-provision, and that is usually the real latency) are
  the three numbers the drill exists to produce.
* Bundle expiry is enforced when the bundle is loaded. A long-running responder
  that loads once does not re-check expiry per handshake; it must re-verify or
  enforce its own deadline.
* **Length and metadata: content is hidden, shape is not fully.** Plaintext is
  padded to its bucket (64/256/1024), so an observer learns the bucket, not
  the exact length. What remains observable by design: message *timing* (when
  you send is metadata no cipher strips), coarse size, and the direction of
  travel. Extending the counts-not-rates rule one step: nothing user-facing
  is derived from timing or rates, and callers who need traffic-shape
  protection must add it above this layer — a fixed cadence sender, for
  instance — because no amount of pad makes sends indistinguishable.

#### The pad model, in six sentences

Pads are per-direction and non-interchangeable: the A→B and B→A pads are
independent random strings, and a pad accepted for one direction cannot be
used for the other — the commitment binds the direction. A pad is a byte
string consumed exactly once, in offset order, by the sender; the receiver
retires the same offsets as frames arrive. The high-water mark is monotone:
it records the furthest offset durably consumed and never moves backwards.
Ranges are retired, never un-retired — a claimed range cannot be handed out
again by anyone, including after a crash or a restart. The ledger is
authoritative over the pad files: on load, a session burns to the ledger's
high-water mark regardless of what a fresh-looking pad would allow. And the
counter is a floor the ledger may lag but never lead: a lag is an
interrupted claim, repaired by burn-forward; a lead is unreachable by the
claim ordering, means tampering, and fails closed.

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
* **No hybrid KEM (a recorded non-decision).** No X25519/ML-KEM hybrid is
  used, because a KEM break here costs forgery and liveness, not
  confidentiality — hybridisation would buy a property this architecture
  does not need. The provisioned auth secret already provides the "neither
  input alone" property on the integrity path. This is a *threat-model*
  argument; a peer that requires BSI conformance has a *compliance*
  requirement (BSI's McEliece recommendation has been hybrid-only since
  2020), and that peer needs a different deployment, not a configuration
  change. The two arguments are kept separate in the "KEM status" section.
* **Bundle allocation is bounded by input, not by an absolute cap.** Handshake
  decoders check exact lengths and the 1200-byte datagram cap before
  allocating. The bundle verifier checks lengths and trailing bytes and only
  allocates the signing message after those bounds checks, so allocation is
  proportional to the input; there is no fixed maximum bundle size. Callers
  reading an untrusted file should cap the read, and an explicit cap belongs in
  the hardening pass.

## Roadmap

The order reflects failure cost and reversibility, not novelty:

1. **Ledger hardening: the counter-floor design.** Landed so far: the
   counter-gated ledger, `PadSource` as the only pad-consumption path, exact
   counter-advance checks, pad id/direction validation, propagated
   directory-fsync failures, rollback/interrupted-claim/deletion tests, and
   the fault-injection test `crash_between_persist_and_use_burns_the_range`.
   The design to implement against real hardware is fixed before any
   secure element is chosen:

   > **The counter is a floor; the ledger is detail that may lag it, never
   > lead it.** A lag is an interrupted claim (the counter advanced, the
   > ledger write did not land) and is repaired by burn-forward. A lead —
   > the ledger claiming claims the counter has not durably made — is
   > unreachable by the claim ordering (counter first, ledger second), so
   > it means tampering with the root of monotonicity, and it is **refused,
   > never repaired**. A repair path that accepted a lead would convert the
   > floor into `max(ledger, counter)` — the restorable ledger would gain
   > the power to push the floor around, which is a different ceiling than
   > the one this design ships. *(Corrected for the per-claim era: the
   > earlier "ledger may be ahead, never behind" was block-era reasoning,
   > where a coarse counter lagged fine-grained ledger detail. Under
   > per-claim advance the directions invert.)*

   **Advance granularity: per claim, decided now.** The counter advances
   before **every** claim — one **atomic commit** per frame, never a bare
   write. The ceiling claim is split by backend, because one backend's
   proof must not cover the other's:

   * **File-backed (asserted, with locations):** the advance is a full
     `write_atomic_sync` — temp file, fsync, rename, directory fsync.
     `rename(2)` is atomic only within a filesystem, so the temp file is
     created **in the target's own directory**
     (`fsutil::temp_path_for`: `{path}.tmp`), pinning both to one mount —
     a temp on another mount would make every commit fail with `EXDEV`
     and the system would fail closed while looking like a working
     counter. `temp_file_shares_the_targets_directory` asserts it.
     Rename atomicity then means the counter file always holds the old
     value or the new value, never a mix, so a torn value reading back
     as an earlier state cannot occur on this path. The corruption case
     that *can* occur — a garbage or truncated counter file — is refused
     by `FileCounter::new` on wrong length, asserted by
     `corrupt_counter_file_is_refused`.
   * **Hardware (unverified until a backend exists):** a TPM NV write's
     atomicity is the **vendor's guarantee, not POSIX's**, and it must be
     cited from the vendor's specification when a concrete backend
     lands — the same third-verdict standard as everywhere else. No
     hardware backend ships today, so this half of the ceiling is
     honestly marked unverified rather than covered by the file-backed
     argument.

   The reason is a correction to an earlier draft of this paragraph, which
   claimed block-reservation batching ("advance the counter by N on
   exhaustion") costs at most N *wasted* ranges after a rollback. That was
   wrong, and the error matters: with batched advance the floor lags the pad
   by up to N−1 frames, and a restore inside that lag leaves the floor at
   `k×N`, the restored ledger at `k×N+j`, the truth at `k×N+m` — the free
   region starts at `j`, so `(j, m)` is **silent reuse**, indistinguishable
   from the coordinated-rollback case already documented as undetectable.
   An operator would believe the stale-snapshot test caught something it
   could not see. The undetectable rollback window is therefore **zero
   frames, by design**, and the cost is one atomic commit per frame
   — acceptable because this channel is low-volume by premise (a 64 KiB
   pad is 64 frames). Hardware endurance math: at one atomic commit
   per frame and
   a typical ~10^5-write counter lifetime, one NV index covers ~10^5 frames
   per generation; outliving that means a new index plus a new pad
   generation, which the rotation flow already requires anyway. Any future
   deployment that truly needs batching must state its window in this
   document and must have a stale-snapshot test that rolls back *past* the
   window — otherwise the test passes by accident.

   Everything at or below the counter floor is treated as burned on open,
   regardless of what a restored ledger file claims. Still the only
   catastrophic failure mode.

   The startup rule and its two policy decisions, made now rather than at
   implementation time:

   ```text
   on startup:
     floor = counter_read()
     if ledger.high_water < floor:      # behind the floor: stale snapshot
        burn_forward(ledger, floor)     # decision 1a
        warn(gap = floor - ledger.high_water, lifetime_burn_forwards += 1)
   ```

   * **1a — burn forward, loudly.** Availability is kept, the gap is burned,
     and a *lifetime burn-forward counter* is maintained. A nonzero count is
     the signal that someone restored a snapshot; it makes the rollback
     visible instead of silent. Refusing to start is the safer alternative
     and remains available as a configuration, but burn-forward is the
     default because it fails in the safe direction while keeping the
     channel alive.
   * **1b — the counter is optional, and the mode is named and emitted.**
     Devices with a secure element run floor mode; devices without one run
     the file-backed counter and are *vulnerable to rollback* — the README
     says so in exactly those words, and the binary prints its mode at
     startup so an operator always knows which guarantee they have.
     Leaving this implicit would mean users do not know which mode they are
     in; making it mandatory would kill the deployment story.
   * **1c — the floor has a stated ceiling: partial rollback only, unless
     the counter lives outside the pad's restore domain.** A file-backed
     floor detects a rollback of the *pad* while the counter stays live; a
     **coordinated** rollback of pad and counter together is
     indistinguishable from a legitimate earlier state, and no local
     mechanism can detect it. D1's stale-snapshot test must therefore be
     written for the case it can prove, and the deployment requirement that
     follows is operational, not cryptographic: the counter must not be
     restorable from the same snapshot as the pad — separate volume,
     excluded from the pad's backup job, or hardware. The defense table
     carries this as "defended within a trust domain," the third verdict
     category.

   **Acceptance tests, specified before implementation:**

   * **(a) Partial rollback, caught — with an explicit restore set.** Build a
     real directory copy with filesystem operations, consume further, then
     restore **the ledger and pad files only, holding the counter forward**
     (the counter is on a different volume, or is explicitly preserved from
     the live state). Restart and assert the floor catches it,
     burn-forward-loud fires, and `burned_by_counter_floor` is populated
     and read by the snapshot. The restore set must be stated file by
     file, because "restore the directory" in the demo layout sweeps the
     counter along and quietly turns this into test (b) wearing test (a)'s
     name — it would be configured to expect a detection that cannot occur.
     No in-memory simulation: the bug class lives in the
     copy-and-restore path. With a zero-frame advance window there is no
     "inside the lag" case at all, so the test is exactly this binary.
   * **(b) Coordinated rollback — asserts the *absence* of detection, from
     the same fixture.** Restore ledger, pad, **and counter** together and
     assert the system **accepts** the state. Same fixture, different
     restore set, opposite assertion — the pair only means anything
     together. This test will look wrong to everyone who reads it later,
     which is why it carries a comment explaining that it pins the model's
     boundary, not a failure: the day someone changes the floor and this
     test fails, the model changed, and that must be loud rather than
     silent.
   * **(c) Counter-write durability — two failpoints, not one scenario.**
     Inject at both write sites, because a single-scenario crash test can
     pass on scheduling luck and prove nothing about the ordering
     invariant. **"Advance lands, ledger write does not"** is the safe
     direction: floor ahead of ledger, burn-forward on restart, remaining
     drops, `burned_by_counter_floor` nonzero, the floor-gap warning — assert
     those observables. **"Ledger lands, advance does not"** is the forbidden
     direction — ledger behind pad — and must be *unreachable*, not
     merely unobserved: the counter write precedes the ledger write inside
     `claim`, and a failed counter write returns before the ledger is
     persisted, so the ledger can never record an advance the counter did
     not durably make. The test makes that mechanical rather than
     observational: inject a failure at the counter-write site and assert
     the ledger file is **byte-for-byte unchanged** afterward. An
     absence-of-evidence test — waiting for the bad ordering to happen —
     passes by not failing; a failpoint asserting the ledger was never
     touched fails loudly the day someone reorders the writes.

   * **(d) Direction discipline — the dangerous direction is refused, not
     repaired.** Forge the ledger's stored counter *forward* (ledger claims
     claims the counter has not durably made) and assert startup **refuses**
     rather than repairing. The claim ordering — counter first, ledger
     second, both durable — makes a lead unreachable, so observing one
     means tampering with the root of monotonicity; a repair path that
     accepted it would convert the floor into `max(ledger, counter)` and
     hand the restorable ledger the power to push the floor around.
     Bonus property worth naming in the test comment: for the file-backed
     counter, this same check detects rollback of the *counter file alone*
     — the ledger disagrees with it, and the disagreement is the signal.

   **Two semantics, written down so the implementation does not guess:**

   * **Budget attribution.** `burned_by_counter_floor` is a *diagnostic* —
     how much of the high-water came from burning rather than use — with
     burn folded into `high_water` for the remaining calculation. Then
     `remaining` decreases as it should, and the snapshot can say *why* it
     dropped: a burn and a send are different events with different
     operator responses, and a bare number cannot tell them apart.
   * **Burn-forward is idempotent, one-directional, and its warning's
     statefulness is stated so nobody adds a durable warned-bit.** Crash
     mid-burn, restart, re-burn to the same point: no un-retire (there is
     no such operation). Burn-forward moves the **ledger** up to the
     floor — it never advances the counter to match a higher ledger; that
     direction is refused per test (d). The warning is a **process-local
     flag** — it fires once per startup
     that observes a floor gap, and because burn-forward repairs the gap,
     it does not recur on later startups unless rollbacks recur. The
     durable artifact is the **lifetime burn-forward counter** (1a), which
     stays nonzero until re-provision resets the generation: that counter,
     not the warning, is what makes a past rollback visible in the
     artifact. This is the recovery scan the ledger already performs,
     restated as a requirement.
2. **Doc surgery.** Done: the security-category claim is removed from the
   argument position (provenance only), the 2^99–2^742 estimate spread
   replaces it, algorithmic and implementation risk are separated, and the
   hybrid non-decision is restated against BSI's hybrid-only posture.
3. **Canonicalization and format freeze.** The KMAC master input is
   length-prefixed per field, the GCM nonce is derived as
   `HKDF(nonce_key, session_id ‖ counter)`, and the epoch sits inside the
   SLH-DSA-signed manifest tail — all deliberately done before any KAT
   pinning. **As of the first published KAT, pad-file format v2, ledger
   format v2, and the KMAC/nonce derivations are frozen.** Both file formats
   already carry a version byte that the parser *checks* (not a name in a
   filename), so a future preimage change fails as `BadVersion` at the
   right layer instead of a subtle incompatibility. One consequence,
   accepted out loud: the big-endian length framing in the KMAC input is
   now a compatibility commitment, not a stylistic choice — prefix-freeness
   was the requirement, but after freezing, endianness is permanent.
4. **KEM decision gate.** Documented implementation lineage (which crate,
   which version, which compiler — `classic-mceliece-rust` 3.1.0 is pure
   Rust and KAT-tested, not the stale PQClean/PQCrypto lineage the
   submitters themselves call stale), and timing tests on the release
   binaries that actually ship — decapsulation is the secret-dependent
   operation, and there is now a remote-timing attack class against it.
   The harness criterion is decided before the harness exists, because
   this is where timing work usually dies:
   * **Not in PR CI.** Shared runners have no timing stability; a gating
     timing test there is a flake generator. PR CI gets build-and-smoke
     only.
   * **Nightly on a pinned machine, gating, with a committed baseline.**
     Fail on |t| > 10 sustained across N runs; any waiver must name the
     compiler version and target.
   * **The artifact is the report, not the pass.** The committed baseline
     records implementation, version, compiler, date, and t-statistic —
     that answers the lineage question permanently.
   * **Stated honestly: a detector, not a proof.** Passing dudect does not
     establish constant-timeness; it fails to detect a leak of this shape
     at this sample size. Binary-level testing is a mitigation, which is
     the Classic McEliece team's own position.
5. **KATs, split by what actually exists.** CAVP validates Approved
   algorithms only: SLH-DSA (FIPS 205) has official ACVP vectors — use them.
   Classic McEliece is not an Approved algorithm, so no ACVP coverage exists
   or will; the equivalents are the submission's round-4 KAT files and
   cross-implementation agreement — output comparison against `libmceliece`
   on encaps/decaps for each supported set, which catches
   PQClean-lineage divergence directly and is a stronger signal than a
   static KAT. ASan and constant-time/zeroization review ride along here.
6. **KEM conformance suite.** The cheap thing that keeps the HQC option
   genuinely open is not a backend — it is the trait conformance suite any
   backend must pass: transcript binding, session-id agreement,
   mismatched-auth-secret rejection, KAT agreement, and the
   implicit-rejection behavior. Written now against Classic McEliece, so
   "add HQC" really is a configuration change — and so the `Kem` seam is
   proven to be one *before* it is needed under a deadline, not during one.
   Highest value, lowest cost, most likely to be skipped; hence on the list
   by name.
7. **HQC: the written deprecation contingency.** Promoted from "eventual
   second backend" because there is now a national advisory with a date on
   it. The migration trigger, not KEM diversity, is the justification. Its
   ~4.5 KB ciphertext will need datagram reassembly; the `Kem` trait and
   transcript are already the seam. Whether the second backend ships at all
   is explicitly **not decided yet** — it is downstream of the format freeze
   and the conformance suite, and the trigger list already says when it
   becomes urgent.
8. **Revocation — deferred by decision.** A root anchor certifying
   short-lived bundle-signing keys, so a compromised anchor does not mean
   re-provisioning every device by hand. The epoch floor handles rollback
   only. Granularity is not being decided now: it is downstream of the
   format freeze and the conformance suite, and deciding it with less
   information than those provide would be deciding it badly.

### Explicitly not built, so nobody re-litigates it later

* **Reservation / two-phase send.** `quote` is advisory; `seal` is the
  authority. Reservations buy nothing for a single-process caller and add a
  new failure mode (a claimed-but-unused budget that must expire).
* **A long-lived serve daemon.** One exchange, then exit: keeps crash and
  rollback reasoning local instead of spreading it across a supervisor.
* **A pad shell.** An interactive prompt burns pads at typing speed and
  destroys the economics; the CLI verbs are `status`, `quote`, and `verify`,
  built on `Session::budget` / `Session::quote`, which now exist.
* **Backend flags in the CLI.** The KEM is chosen by the signed bundle, not
  by a command-line switch — a flag would let an operator silently select
  an unverified backend.

### KEM status (late 2026)

This is the paragraph a reviewer will check first, so it is written to be
checkable.

Classic McEliece is **not a NIST standard and is not on a NIST track.** NIST
IR 8545 (March 2025) selected HQC as the only fourth-round KEM and states
that Classic McEliece is no longer under consideration for standardization in
the current NIST process — while expressing continued confidence in its
security and identifying its fit for "applications in which a public key can
be transferred once and then used for several encapsulations," which is
exactly this project's provisioning shape. Classic McEliece was subsequently
specified in **ISO/IEC 18033-2:2006/Amd 2:2026** (published 5 June 2026,
Clause 13; the amendment excludes `mceliece348864`), and NIST has said it may
consider a standard based on the ISO specification.

This project does **not** describe that as a conservative choice, and it
does **not** advertise a security category. Categories are claims about a
reference computation, and the honest summary of the 2026 structural work on
binary Goppa codes — building on the Ghoshal–Ishai–Jain–Sun Holdout/Hermite
distinguisher — is not a number but a spread:

> Published estimates for structural key recovery against the parameter sets
> BSI recommends span roughly 2^99 to 2^742 gate operations. No key has been
> recovered for any real parameter set; the cost models are contested, with
> memory and communication charges dominating the disagreement; the Classic
> McEliece team disputes the counts. The breadth of the spread is itself the
> finding.

For provenance only: this project runs `mceliece6960119f`, which the round-4
submission's table maps to NIST Category 5, and does not use
`mceliece460896` — the set whose Category 3 claim NIST assessed as Category
2. The spread above, not the category, is what a reviewer should weigh,
and **on 29 September 2026 BSI advised that Classic McEliece should no
longer be used in new developments**, while recording that the published
results do not yet enable a practical attack on its recommended parameter
sets.

Two different risks point at this component, and they must not be
conflated:

* **Algorithmic risk (the advisory).** Key-recovery confidence, per the
  estimates above. Mitigation: the backend sits behind the `Kem` trait, the
  migration trigger below is written in advance, and nothing confidential
  depends on the KEM at all.
* **Implementation risk.** Secret-dependent timing in decapsulation — an
  implementation property of `classic-mceliece-rust`, unrelated to the
  advisory. Mitigation: dudect/TIMECOP-style testing of the shipped release
  binaries (roadmap item 4), a pure-Rust implementation with documented
  lineage, and constant-time comparison via `subtle` where secrets are
  compared.

**Consequently this project treats the KEM as a liveness and session-binding
mechanism, not a confidentiality mechanism.** Because pad material never
transits the KEM, none of the above degrades confidentiality; the exposed
properties are forgery and liveness. The backend sits behind the `Kem` trait
so that replacing it is a configuration change, and the handshake mixes a
provisioned auth secret with the KEM secret so a KEM break alone is not even
forgery.

**Migration trigger.** We will move the default backend to HQC when (a) NIST
publishes an HQC standard (FIPS 207), or (b) a demonstrated key recovery for
our parameter set is published. Until then, Classic McEliece remains the
default because it is the best fit for provision-once, encapsulate-many — and
it is behind a trait precisely so that this paragraph stays cheap to keep.

Trigger (b) from the previous revision — "any peer requires BSI conformance" —
is withdrawn as a *backend* trigger, because it does not name one. BSI has
never recommended standalone Classic McEliece: since 2020, TR-02102-1's
recommendation has been **limited to hybrid use**, and the 2026 advisory
stops new deployments outright while pointing at FrodoKEM, ML-KEM, and HQC.
A BSI-conformant peer therefore needs a hybrid today (classical + PQ) and an
HQC-or-lattice KEM after the advisory — which is not a configuration change
to this system but a different deployment shape. The honest statement, kept
with the hybrid non-decision: **no hybrid exists here because a KEM break
costs forgery and liveness, not confidentiality — hybridisation would buy a
property this threat model does not need. A peer requiring BSI conformance is
not served by switching backends; it needs a deployment this project does
not currently provide, and that is a compliance argument, not a security
one.** The two are recorded separately so neither annexes the other.

Other primitives:

* **HQC** is the migration target above; code-based, selected by NIST in
  March 2025, standard pending.
* **SLH-DSA** is final (FIPS 205). The `slh-dsa` crate is active but
  unaudited; treat that as dependency risk, not a reason to skip
  verification. SHAKE-256s is the anchor set — composite security is the
  minimum across components, and a Cat 1 signature would have governed the
  whole suite; SHAKE-128f remains for fast tests.

### Advisory context (December 2026)

On 2 December 2026 the NSA published advisory PP-26-4956, "Immediate Actions
to Push Toward Post-Quantum," pressing National Security Systems to
accelerate PQC adoption, with harvest-now-decrypt-later named explicitly.
Two facts to hold apart when reading coverage of it:

* **The trigger was a lattice result, not a classical break.** The disclosure
  behind it (Anthropic's) concerns the math behind ML-KEM and ML-DSA, is
  described by its authors as no practical break, and the NSA/CISA/ONCD joint
  statement says the advances "do not present an immediate and widespread
  threat." Read the advisory as a migration directive, not as evidence that
  any deployed algorithm fell this week.
* **Our inventory answers action #1 unusually cleanly.** There is no
  classical public-key cryptography anywhere in this design: the KEM is
  Classic McEliece (code-based — neither the excluded classical curves nor
  the newly-scrutinized lattices, though it carries its own documented BSI
  caution), the trust root is SLH-DSA (hash-based, FIPS 205 — not ML-DSA),
  and everything else is symmetric (AES-256-GCM, SHA-2, SHA-3, KMAC256). The
  identity flow is hash-based peer comparison and depends on no PKI. The
  suite line in the identity block exists so an operator can verify that
  claim at runtime rather than trust this paragraph.
* **Secure and non-conformant are different claims, and we state which one
  we are.** This system is **not CNSA 2.0-conformant**: CNSA 2.0 permits
  ML-KEM-1024 and ML-DSA-87 as general-purpose algorithms, and a code-based
  KEM with hash-based signatures sits outside that list. **Composite
  security is the minimum across components**, and the signature was the
  binding constraint — a Cat 1 signature (SHAKE-128s) silently governed the
  whole suite, so the anchor now signs with **SHAKE-256s (Category 5)**.
  The component levels are:

  | Component | Level |
  | --- | --- |
  | KEM (Classic McEliece `mceliece6960119f`) | Cat 5 (per round-4 submission table; contested estimates — see KEM status) |
  | Anchor signature (SLH-DSA-SHAKE-256s) | Cat 5 |
  | AEAD (AES-256-GCM) | ~Cat 5 symmetric |
  | Pad XOR | information-theoretic |

  So the composite suite is **Category 5 across the board**, and "outside
  the list, inside the argument" is now literally true rather than
  aspirationally true: the deviation from CNSA 2.0 is *which algorithms*,
  not *what security level*. Hash-based signatures are where "go up a
  category" costs bytes and nothing else — no structure to re-argue, no new
  hardness assumption, no conformance question that gets worse — which is
  why it was the first thing fixed. The migration path if conformance
  becomes a requirement is deliberately cheap: the manifest carries the KEM
  and signature algorithm ids as parser-checked fields, both backends sit
  behind their traits, and the conformance suite (roadmap item 6) is what
  proves a swap is a configuration change. What must never happen is a
  compliance review reading silence as an oversight.

**The one instruction that genuinely lands on us is pad transport.** The pad
bytes are the confidentiality layer; a pad delivery recorded today over a
classical-ECDH channel is a future total compromise — the exact
harvest-now pattern the advisory names, applied to the one asset whose
recorded disclosure is unrecoverable. Deliver pads physically, or over a
post-quantum-protected channel (TLS 1.3 with the ML-KEM hybrid of
RFC 10024 where available). The commitment catches *tampering* in transit;
only the transport protects the *confidentiality* of the pad itself.

The NSA now explicitly permits hybrid key exchange for availability reasons.
This design's non-hybrid posture is unchanged and un-reopened: our KEM is not
confidentiality-load-bearing, so hybridisation would still buy a property
the architecture does not need — and the advisory's endorsement of hybrids
is a deployment-speed argument, which is a different kind of argument from
ours.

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

**The identity step is a verb, not an accessor — and the ceremony rule is
specific.** Both binaries print an identity block at startup — a
sixteen-character **verification code** in four groups (a substituted bundle
matches it by chance with probability 2^-64, and offline grinding for a
matching malicious bundle costs 2^64 hash evaluations; the code's preimage
includes the algorithm ids and expiry, so a suite downgrade cannot hide
behind a stable code), then the verification state, the anchor fingerprint,
KEM key fingerprint, both pad ids and commitments, the epoch, the algorithm
suite with parameter sets, and the counter mode.

`provision` requires the operator to **type the code shown on the *peer's*
machine** — not this one. Transcribing the local screen verifies nothing but
copying ability; the ceremony only does work when it forces the operator to
look at the other side. On a mismatch, the typed code differs from the local
code, which is exactly the substitution signal: refuse to send, re-provision
both sides from a trusted source, compare again. Copy-paste defeats the
ritual — read the peer's screen aloud. (When stdin is not a terminal the
ceremony is skipped for automation, but the skip is *visible in the
artifact*: `identity.state` records `unverified` until a human comparison
succeeds, every startup prints `UNVERIFIED`, and the initiator warns loudly
before the first frame — because a warning in a log line does not survive to
the consumer, but a state field in the artifact does.)

The SLH-DSA signature makes the software refuse a tampered bundle, but a
signature cannot tell you that you were handed the attacker's *legitimate*
bundle in the first place; only comparison with the peer can. Pad exchange
is where real OTP deployments get owned, and this print-compare-refuse flow
is the mitigation. The counter-mode line is the roadmap's "emit your
rollback guarantee at startup" policy made visible: the demo prints
`file-backed (DEGRADED)` until the D1 floor lands.

`provision` writes:

| File | Contents |
| --- | --- |
| `anchor.vk` | Pinned SLH-DSA verifying key |
| `anchor.sk` | Not written by default. The signing seed must not persist beside the pads: pass `--keep-signing-key <path>` to retain it outside the runtime directory |
| `auth.secret` | 32-byte provisioning secret mixed into every handshake |
| `kem.pk` / `kem.sk` | Classic McEliece keypair |
| `pad_ab.otp` / `pad_ba.otp` | Committed pad files, one per direction |
| `bundle.otp` | Signed manifest |
| `epoch` | Rollback floor, advanced on every accepted bundle |
| `server_*.ledger` / `client_*.ledger` | Burned ranges, one file per role/direction |
| `*.ledger.counter` | Demo-only file counter paired with each ledger |

## Pad file format

Exactly as the parser reads it (all integers big-endian; header is 78 bytes):

```text
[4]         magic "OTP1"
[1]         format version (2)  -- parser-checked; version-1 files are refused
[16]        pad_id
[1]         direction (0=AtoB, 1=BtoA)
[8]         total_len
[8]         created_at (unix seconds)
[8]         epoch (bundle generation this pad belongs to)
[32]        commitment
[total_len] body
```

The commitment is `SHA-256("tcp-udp padfile commitment v2" || epoch ||
pad_id || direction || total_len || created_at || body)`, recomputed on
parse **from the file's own fields** — never from separately-trusted data.
Direction is bound so a pad cannot be replayed as the opposite direction's
pad (that would be a two-time pad); epoch is bound so a pad pair cannot be
carried into a different signed bundle. The bundle verifier additionally
checks the file's epoch against the manifest's *signed* epoch. The format
version is a field the parser rejects on mismatch, not a name in a
filename; as of the first published KAT this layout is frozen (see the
roadmap).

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

## Glossary

### Cryptographic primitives

* **KEM — Key Encapsulation Mechanism.** A public-key operation whose only job
  is to give two parties a shared secret: one side holds a keypair, the other
  takes the public key and produces `(ciphertext, shared_secret)`; the
  keypair holder decapsulates the ciphertext and recovers the same secret.
  A KEM does not encrypt your data — its output must feed a symmetric
  cipher. The distinction that matters here: is the KEM a *transport for the
  pads*, or a *handshake beside them*? In this project it is strictly the
  latter, which is why a KEM break costs integrity and availability rather
  than confidentiality.
* **Classic McEliece.** The KEM actually shipping here
  (`mceliece6960119f`). Code-based: security rests on decoding random binary
  Goppa codes, an assumption with four decades of study and no lattice
  structure. Its ~1 MiB public key lives in the out-of-band bundle; its
  194-byte ciphertext fits one datagram. ISO-standardized in June 2026, but
  under an active BSI advisory against new deployments, with published
  key-recovery estimates spanning 2^99–2^742 across cost models (see the
  "KEM status" section) — which is why, here, it is a liveness and
  session-binding mechanism and never a confidentiality one.
* **ISD — Information-Set Decoding.** The generic attack on
  syndrome-decoding: guess an error-free information set, solve, repeat.
  Classic McEliece historically set its parameters against ISD; the 2026
  structural line of work is interesting precisely because it claims costs
  *below* ISD, conditionally.
* **ML-KEM.** FIPS 203, the standardized *lattice* KEM (formerly
  CRYSTALS-Kyber), and the mainstream PQC choice. **Not used here.** It would
  appear only in a planned hybrid (roadmap item 3), and only on the
  integrity/availability path — the confidentiality path deliberately avoids
  lattice assumptions.
* **HQC — Hamming Quasi-Cyclic.** A second *code-based* KEM, selected in 2025
  as NIST's backup to ML-KEM in case lattices fall. The intended future second
  backend here; blocked on the FIPS 207 draft, and its ~4.5 KB ciphertext
  would need datagram reassembly.
* **SLH-DSA — Stateless Hash-Based Digital Signature Algorithm.** FIPS 205.
  Hash-based signatures whose security rests on hash functions, not number
  theory, so they are believed quantum-resistant. "Stateless" is the point:
  unlike XMSS/LMS, signing does not advance secret state you could lose or
  reuse. The trade is size and speed — kilobyte signatures, slow signing,
  fast verification, which suits a rarely-signed, often-verified trust root.
* **SHAKE-128s.** A *parameter set* of SLH-DSA, not a separate algorithm.
  SHAKE is the extendable-output SHA-3 family; 128 is the security target;
  `s` means small signatures at slow signing speed (`f` is fast signing with
  bigger signatures). This project signs bundles with SHAKE-256s — composite
  security is the minimum across components, so the anchor carries the same
  category as the KEM — and keeps
  SHAKE-128f for fast tests.
* **X25519.** Classical (non-post-quantum) Diffie–Hellman on Curve25519.
  "Hybrid key agreement" means running X25519 *and* a PQC KEM and combining
  both outputs, so an attacker must break both. The standard hedge when a PQC
  primitive is newer than its track record.
* **FIPS 203 / 205 / 207.** US federal standards: 203 = ML-KEM, 205 = SLH-DSA
  (final), 207 = the HQC standard (draft pending). Cited here as the
  catalog entries for each algorithm's status.
* **NIST security category.** A coarse comparison scale, not a bit count:
  Category 1/3/5 means "as hard as brute-forcing an AES-128/192/256 key."
  Advertising a category is a claim about the *reference computation*, and
  NIST has overruled submitters on it before (`mceliece460896` was claimed
  Category 3, assessed 2) — so this project cites the category of the set it
  runs **for provenance only**, never as a security argument; the honest
  summary of current estimates is the spread, not the category.
* **PQC — Post-Quantum Cryptography.** Crypto designed to resist quantum
  computers. Shor's algorithm breaks RSA and elliptic curves; Grover's merely
  halves symmetric strength, which is why AES-256 needs no replacement, only
  256-bit keys.
* **AEAD — Authenticated Encryption with Associated Data.** Encryption that
  also authenticates, and can bind unencrypted context (headers, ids,
  sequence numbers) into the tag so it cannot be tampered with. AES-256-GCM
  here. The associated-data field is where peer/session binding *belongs* —
  which is why source-address filtering is the wrong mechanism for it.
* **KAT / ACVP.** Known Answer Test: fixed input, fixed expected output, so
  you can prove an implementation matches the standard rather than merely
  agreeing with itself. Official KATs are published through ACVP, NIST's
  machine-readable validation protocol.

### This project's terms

* **OTP — One-Time Pad.** Used here in the strict sense: plaintext bytes are
  XORed with pre-shared random bytes consumed exactly once. The guarantee is
  information-theoretic, conditioned entirely on never reusing a byte —
  which is why the ledger, not the cipher, is the load-bearing component.
  This is *not* a stream cipher keyed with one-time key material; that would
  be computational, not information-theoretic, and the threat model would
  have to say so.
* **Pad.** The pre-shared random key material, one file per direction
  (A→B and B→A), delivered out of band. Never derived from or shipped under
  the KEM.
* **Pad file / commitment.** The `OTP1` on-disk format: header plus body,
  with a SHA-256 commitment over id, direction, length, creation time, and
  body. The signed bundle carries the commitment only — never the body.
* **Bundle.** The SLH-DSA-signed manifest: responder KEM public key, both pad
  commitments, epoch, expiry. The trust root both peers load once, out of
  band.
* **Ledger / high-water mark.** The durable record of burned pad ranges. The
  high-water mark is the furthest offset durably consumed; resuming "from the
  high-water mark" means starting there rather than at zero, so spent
  material is never replayed.
* **PadSource.** The only public path to pad bytes: it owns a pad plus its
  ledger, and durably claims a range before handing anything out.
* **Bucketing.** Plaintext is padded up to 64/256/1024 bytes before XOR, so
  the wire reveals the bucket, not the exact length, and one frame's pad cost
  is bounded and predictable.
* **Provisioned auth secret.** A 32-byte secret distributed out of band
  alongside the pads — a separate file, never a slice of pad material. The
  handshake keys its KMAC with it, so a KEM break alone is not forgery.
* **Session id.** A public 16-byte value derived per handshake and bound
  into every frame's AEAD associated data **and nonce derivation**, so
  frames cannot be replayed across handshakes and two sessions sharing a
  key (a caller error) still get disjoint GCM nonce spaces. Not a secret.
* **Budget / quote.** `Session::budget()` is a single-read snapshot of the
  pad budget; `Session::quote(len)` is the advisory cost of one send. Both
  are views, not reservations: the `OtpError::Exhausted` error is the
  contract. Send budget is fact; receive headroom is an upper-bound
  inference from the shared pad files, and must be labelled as such.
* **Epoch / rollback floor.** A monotonic number in the bundle, signed; each
  peer persists the highest epoch it has accepted and refuses older bundles.
  The pad-file commitment also binds the epoch, so pads cannot travel between
  bundle generations.

### Testing and infrastructure

* **DoS — Denial of Service.** Here mostly "an attacker who cannot read your
  traffic can still force you to burn pad or refuse handshakes"; the design
  goal is that DoS costs availability, never confidentiality.
* **ASan / Miri.** Memory-correctness nets: AddressSanitizer (compiler
  instrumentation) and Miri (the Rust interpreter that detects undefined
  behavior). Necessary but not sufficient for crypto, where the interesting
  leaks are usually timing, not memory.
* **Constant-time / secret-dependent branching.** Code whose runtime and
  memory access pattern do not depend on secret data, so timing cannot leak
  it. Secret comparisons here go through `subtle`'s constant-time equality.
* **Zeroization.** Wiping secrets from memory after use (`zeroize`), so they
  do not linger in freed pages, swap, or crash dumps. Pad bytes are zeroized
  as they are consumed; keys are zeroized on drop.
* **Nightly.** Rust's unstable toolchain channel. `cargo-fuzz` needs it for
  sanitizer instrumentation, which is why "the fuzz target builds on stable"
  and "the fuzzer runs in CI" are different claims.
* **CI — Continuous Integration.** The GitHub Actions workflows: stable tests
  and clippy, a Miri job, and a nightly fuzz job with a seeded corpus.
* **NAT rebinding.** A peer reappearing from a new address or port mid-flow
  because a NAT box rewrote it — the reason address-based peer filtering is
  fragile and cryptographic binding is required instead.
* **TPM — Trusted Platform Module.** A chip that can hold keys and run a
  monotonic counter that software cannot roll back. The production fix for
  ledger rollback; the file-backed counter here is the explicitly insecure
  stand-in.
* **Fuzz corpus.** Seed inputs the fuzzer mutates from. Seeded with
  structurally valid messages for every decoder (`fuzz/seeds/generate.py`),
  so the fuzzer starts at field boundaries instead of rediscovering magic
  bytes.

## License

See the repository for license information.
