# API stability plan

The straightforward API and correctness cleanups are implemented. The items
below record the remaining API decisions and one resolved decision before the
final `1.0.0` release.

## API decisions

1. **Use `netlink_packet_core::DefaultMessage` for opaque audit messages**

   `netlink-packet-core` 1.0.0-rc2 does not yet include `DefaultMessage`, so
   this crate currently keeps a local copy. Core main has the matching type,
   and `src/default.rs` already has TODOs for the migration.

   Before final 1.0.0, release core with `DefaultMessage`, remove
   `src/default.rs`, and re-export the core type. This avoids two incompatible
   opaque message types across `netlink-packet-audit`,
   `netlink-packet-route`, and generic netlink code.

2. **Preserve unknown string-valued audit rule fields** (resolved)

   The kernel rule wire format does not record whether an unknown field value
   is numeric or a string length. If a rule contains exactly one unknown
   field, the unclaimed bytes in the shared string buffer can only belong to
   that field, so `RuleField::Unknown(RuleUnknownField)` stores the raw value
   and those exact bytes while keeping later string fields aligned.
   `RuleFields` carries the rule payload and `RuleFieldEntry` preserves each
   field's comparison flags separately. `RuleMessage` remains an alias for
   compatibility.

   If multiple unknown fields could own the string data, or the field value
   does not match the unclaimed byte count, `RuleMessage` keeps the complete
   payload opaque. `RuleMessage::is_opaque` and `RuleMessage::raw` expose the
   fallback, and `Emitable` re-emits it unchanged. Regression tests cover both
   the single unknown string field and the ambiguous multi-field fallback.

3. **Decide the scope of `AuditEventType` and `AuditMessage::Event`**

   `AuditEventType` currently covers audit message types 1300 through 1399.
   Records in other kernel ranges, such as LSM 1400+, anomaly 1700+, and
   integrity 1800+ records, are currently kept as raw
   `AuditMessage::Other(DefaultMessage)` values.

   If typed access to those records is required for 1.0, expand the enum and
   event range now. If raw preservation is intentional, document the boundary
   in the crate-level API docs.

4. **Type the remaining fixed-domain rule fields**

   `RuleField::Arch`, `RuleField::SaddrFam`, and `RuleField::Filetype` still
   use raw `u32` values. Changing these variant payloads is API-breaking, so
   decide before final 1.0.0 whether to add architecture, address-family, or
   file-type newtypes or enums. Raw values remain a valid choice if callers
   are expected to supply platform-specific constants.

5. **Narrow the `RuleSyscalls` iteration API**

   `RuleSyscallsIter` is still re-exported from the crate root and remains
   part of the public API. The mutable-reference `IntoIterator` implementation
   does not mutate the bitmask. Consider hiding the concrete iterator type
   from the root API, removing the mutable-reference iterator, and adding
   `TryFrom<&[u8]>` for `RuleSyscalls` in addition to the existing
   `from_slice` constructor.

6. **Decide whether rule path fields may contain non-UTF-8 bytes**

   Rule string fields are now parsed with strict UTF-8 instead of lossy
   conversion. This prevents silent corruption, but invalid UTF-8 paths or
   labels still fail decoding. If byte-exact path handling is required, switch
   the path-like rule fields to raw bytes or a dedicated path type before the
   final 1.0.0 release.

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
