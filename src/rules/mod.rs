// SPDX-License-Identifier: MIT

mod action;
mod address_family;
mod arch;
mod buffer;
mod field;
mod file_type;
mod flags;
mod rule;
mod syscalls;

#[cfg(test)]
mod tests;

pub use self::action::RuleAction;
pub use self::address_family::AuditAddressFamily;
pub use self::arch::AuditArch;
pub use self::field::{
    AuditFieldCompare, AuditPermissions, RuleField, RuleFieldFlags,
    RuleUnknownField,
};
pub use self::file_type::AuditFileType;
pub use self::flags::{RuleFilter, RuleFlags};
pub use self::rule::{RuleFieldEntry, RuleFields, RuleMessage};
pub use self::syscalls::RuleSyscalls;
// Keep the iterator type nameable for `IntoIterator`, but hide it from the
// documented API since callers should use the iterator traits.
#[doc(hidden)]
pub use self::syscalls::RuleSyscallsIter;
