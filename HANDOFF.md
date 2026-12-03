# Handoff — state of work

This is the canonical handoff for the tcp-udp OTP channel. It supersedes
any out-of-band notes: **every item marked Done below names its evidence**
(commit and test), and any item without evidence is Open. The hygiene rule
that produced two disputed items is now structural — a Done claim without
a commit hash or test name is a bug in this document, and a stale item must
be deleted in the same commit that closes it, not left for the next reader
to re-litigate.

## Disputed items, resolved against the code

1. **"Counter write needs fsync on the directory after rename" — Done.**
   `fsutil::write_atomic_sync` performs temp file → fsync → rename →
   parent-directory fsync and **propagates** a directory-sync failure
   rather than ignoring it; `directory_sync_failure_is_propagated` asserts
   the propagation. Landed in commit `84644d8` (feat(ledger):
   counter-gated claims and a single pad-consumption path). There is no
   open work item for this anywhere in the repo — grep finds zero matches
   for the phrase — so if an out-of-band note still lists it, delete it
   there.

2. **"The signing seed must be unreachable from provision — only intent
   was expressed" — was a real gap, now Done.** `provision` wrote
   `anchor.sk` into the same directory the runtime reads, with only a doc
   comment ("provisioning only") expressing the intent. Possession of the
   signing key mints future bundle generations, so leaving it beside the
   pads made one exfiltration event yield both the confidentiality asset
   and the trust asset. Corrected: provision does **not** persist the
   signing key by default — the anchor's fingerprint is the durable
   identity — and `--keep-signing-key <path>` writes it to an
   operator-chosen path while **refusing paths inside the provisioned
   directory**. Enforced by
   `tests/provision_signing_seed.rs::signing_seed_is_unreachable_from_the_provisioned_directory`
   (release-only, like the SLH-DSA KATs).

3. **The unverified-state and suite-line preimage questions — Done.** The
   verification state deliberately stays out of the `identity_code`
   preimage (the code identifies *artifacts*; verification status is
   local, and folding it in would change the code when a human compares).
   The algorithm ids and expiry deliberately **are** in the preimage, so a
   suite downgrade cannot hide behind a stable code.

## Verified current state

- 161 tests + doctests + 2 release-only KATs green; clippy `-D warnings`
  clean; Miri green on decoders, ledger, and PadSource; fuzz target builds
  on stable with a generated seed corpus.
- The D1 floor design is fully specified in the README roadmap: per-claim
  atomic advance (zero-frame rollback window), startup floor rule with
  burn-forward-loud and a lifetime counter, degraded mode emitted at
  startup, the trust-domain ceiling, two restore-set fixtures, and
  failpoint-not-observation crash tests. The advance path uses
  `write_atomic_sync` (file) or a hardware-atomic NV write (TPM); a torn
  counter value cannot read back as an earlier state, and a corrupt
  counter file fails closed (`corrupt_counter_file_is_refused`).
- Composite suite is Category 5 across components (SHAKE-256s anchor);
  not CNSA 2.0-conformant, stated with the migration path.

## Open, in order

1. **D1 implementation.** The diff will be reviewed against exactly five
   things, in reading order: `burned_by_counter_floor` folded into
   `high_water` so `remaining` drops and the snapshot names the cause;
   the restore-set split visible as two named fixtures from one source
   (restore ledger + pad with the counter held forward → assert
   detection; restore all three → assert acceptance, with the
   why-comment); the crash failpoint injected at the counter-write site
   asserting the ledger is byte-for-byte unchanged; burn-forward
   idempotent and one-directional — a ledger that *leads* the counter is
   refused as tampering, never repaired; and the ceiling sentence
   backend-split (file: same-directory temp, rename atomicity; hardware:
   vendor guarantee, unverified until a backend cites it) in the same
   commit as the mechanism.
2. **The re-provisioning drill**, with a second person booked now
   (schedule-bound, unlike D1): time-to-service, misread rate,
   time-to-convince-a-peer, run against the separated layout, with the
   second person's confusion as the primary deliverable.
3. **KATs and conformance**: ACVP vectors for SLH-DSA; submission KATs
   plus a `libmceliece` cross-check for Classic McEliece; the `Kem`
   conformance suite.

## Not built, deliberately

Reservations/two-phase send, a serve daemon, a pad shell, backend CLI
flags, the wordlist, signed-generation-addition, and hybrid key exchange.
Reasons are recorded in the README next to each; do not re-litigate them
without new information.
