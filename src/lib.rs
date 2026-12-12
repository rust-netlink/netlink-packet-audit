// SPDX-License-Identifier: MIT

// Rust 1.102 nightly reports `uncommon_codepoints` for ASCII fields in the
// packed zerocopy structs. Keep the release check usable until the compiler
// regression is fixed.
#![allow(uncommon_codepoints)]

mod default;
pub mod event;
mod message;
pub mod rules;
pub mod status;

// TODO: remove this re-export and use `netlink_packet_core::DefaultMessage`
// once netlink-packet-core 1.0.0-rc3 (or later) provides it.
pub use self::default::DefaultMessage;
pub use self::event::AuditEventType;
pub use self::message::AuditMessage;
pub use self::rules::{
    AuditFieldCompare, AuditPermissions, RuleAction, RuleField, RuleFieldEntry,
    RuleFieldFlags, RuleFields, RuleFilter, RuleFlags, RuleMessage,
    RuleSyscalls, RuleSyscallsIter, RuleUnknownField,
};
pub use self::status::{
    AuditFailureAction, AuditFeatureBitmap, AuditState, AuditStatus,
    StatusMessage,
};

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
