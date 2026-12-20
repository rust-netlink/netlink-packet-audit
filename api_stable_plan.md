# API stability plan

The straightforward API and correctness cleanups are implemented. The items
below record resolved and remaining API decisions before the final `1.0.0`
release.

## API decisions

4. **Narrow the `RuleSyscalls` iteration API**

   `RuleSyscallsIter` is still re-exported from the crate root and remains
   part of the public API. The mutable-reference `IntoIterator` implementation
   does not mutate the bitmask. Consider hiding the concrete iterator type
   from the root API, removing the mutable-reference iterator, and adding
   `TryFrom<&[u8]>` for `RuleSyscalls` in addition to the existing
   `from_slice` constructor.

5. **Preserve non-UTF-8 rule string fields (resolved)**

   Known string fields keep valid UTF-8 in their regular `String` variants and
   preserve invalid UTF-8 bytes in corresponding `*Raw` variants. This keeps
   the common API ergonomic while permitting byte-exact round trips.

## Release tasks

- Bump `Cargo.toml` from `0.7.1` to the intended release version.
- Add a `rust-version` matching the released netlink dependency policy.
- Update `netlink-sys` and `audit` dependents for the new value types and
  module paths.
- Remove `#![allow(uncommon_codepoints)]` from `src/lib.rs` after the rustc
  nightly false positive is fixed.
- Update `CHANGELOG` with the API breaks and new tests.

## Capture notes

`nlmon` cannot capture `NETLINK_AUDIT` traffic. New audit captures should use
an `AF_NETLINK` socket with `NETLINK_AUDIT`, as documented in `README.md`.
The unknown-string regression tests extend that capture with synthetic field
kinds because current kernels reject unknown rule field kinds. The typed
rule-field test was captured on `dev` with this temporary rule:

```text
auditctl -a always,exit -F arch=b64 -F exit=-13 -F perm=rwxa \
    -F success=0 -k netlink-audit-test
```
