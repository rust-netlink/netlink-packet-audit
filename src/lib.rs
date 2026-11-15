// SPDX-License-Identifier: MIT

mod default;
mod event;
mod message;
mod rules;
mod status;

// TODO: remove this re-export and use `netlink_packet_core::DefaultMessage`
// once netlink-packet-core 1.0.0-rc3 (or later) provides it.
pub use self::default::DefaultMessage;
pub use self::event::AuditEventType;
pub use self::message::AuditMessage;
pub use self::rules::{
    RuleAction, RuleField, RuleFieldFlags, RuleFlags, RuleMessage,
    RuleMessageBuffer, RuleSyscalls, RuleSyscallsIter,
};
pub use self::status::{
    AuditFeatureBitmap, AuditStatus, StatusMessage, StatusMessageBuffer,
};

#[cfg(test)]
mod tests;
