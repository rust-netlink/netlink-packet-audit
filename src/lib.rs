// SPDX-License-Identifier: MIT

//! Linux audit netlink message parsing.
//!
//! [`AuditMessage::Event`] represents textual kernel-to-user audit records in
//! Linux message-type range `1300..=2099`. Known UAPI record types use named
//! [`AuditEventType`] variants; unassigned types in that range use
//! [`AuditEventType::Unknown`]. The binary `AUDIT_REPLACE` probe uses
//! [`AuditMessage::Replace`]. Messages outside the range use their dedicated
//! [`AuditMessage`] variants where supported; otherwise they are preserved as
//! [`AuditMessage::Other`].

// Rust 1.102 nightly reports `uncommon_codepoints` for ASCII fields in the
// packed zerocopy structs. Keep the release check usable until the compiler
// regression is fixed.
#![allow(uncommon_codepoints)]

pub mod event;
mod message;
pub mod rules;
pub mod status;

pub use self::event::AuditEventType;
pub use self::message::AuditMessage;
pub use self::rules::{
    AuditAddressFamily, AuditArch, AuditFieldCompare, AuditFileType,
    AuditPermissions, RuleAction, RuleField, RuleFieldEntry, RuleFieldFlags,
    RuleFields, RuleFilter, RuleFlags, RuleMessage, RuleSyscalls,
    RuleUnknownField,
};
pub use self::status::{
    AuditFailureAction, AuditFeatureBitmap, AuditState, AuditStatus,
    StatusMessage,
};
pub use netlink_packet_core::DefaultMessage;

#[cfg(all(test, not(target_endian = "big")))]
mod tests;
