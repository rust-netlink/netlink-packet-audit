# Remaining audit release work

No open API decisions remain after the 1.0.0 API cleanups. The items below
are release follow-ups.

## Verification and release

- Remove the crate-level `#![allow(uncommon_codepoints)]` from `src/lib.rs`
  after the rustc nightly false positive for ASCII fields in packed zerocopy
  structs is fixed. Nightly 1.103.0 (2026-12-23) still reports the false
  positive for every ASCII field.
- Publish `netlink-packet-audit` 1.0.0 and verify the updated `netlink-sys`
  and `audit` dependents against the published crate.
