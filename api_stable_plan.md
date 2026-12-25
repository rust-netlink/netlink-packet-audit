# API stability plan

The straightforward API and correctness cleanups are implemented. The items
below record resolved and remaining API decisions before the final `1.0.0`
release.

## API decisions

4. **Preserve non-UTF-8 rule string fields (resolved)**

   Known string fields keep valid UTF-8 in their regular `String` variants and
   preserve invalid UTF-8 bytes in corresponding `*Raw` variants. This keeps
   the common API ergonomic while permitting byte-exact round trips.

## Release tasks

Remaining release follow-ups are tracked in [`TODO.md`](TODO.md).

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

The syscall-iteration test was captured on `dev` with:

```text
auditctl -a always,exit -F arch=b64 -S openat -S close -S personality \
    -F key=netlink-audit-syscalls
```
