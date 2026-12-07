// SPDX-License-Identifier: MIT

const AUDIT_FILTER_USER: u32 = 0;
const AUDIT_FILTER_TASK: u32 = 1;
const AUDIT_FILTER_ENTRY: u32 = 2;
const AUDIT_FILTER_WATCH: u32 = 3;
const AUDIT_FILTER_EXIT: u32 = 4;
const AUDIT_FILTER_EXCLUDE: u32 = 5;
const AUDIT_FILTER_FS: u32 = 6;
const AUDIT_FILTER_URING_EXIT: u32 = 7;
const AUDIT_NR_FILTERS: u32 = 8;
const AUDIT_FILTER_PREPEND: u32 = 16;
const AUDIT_FILTER_UNSET: u32 = 128;

/// The audit filter list a rule belongs to.
#[derive(Copy, Debug, PartialEq, Eq, Clone, Hash, Default)]
#[non_exhaustive]
pub enum RuleFilter {
    /// Apply rule to user-generated messages.
    #[default]
    User,
    /// Apply rule at task creation, not syscall.
    Task,
    /// Apply rule at syscall entry.
    Entry,
    /// Apply rule to file system watches.
    Watch,
    /// Apply rule at syscall exit.
    Exit,
    /// Apply rule before record creation.
    Exclude,
    /// Apply rule at `__audit_inode_child`.
    Fs,
    /// Apply rule at io_uring operation exit.
    UringExit,
    /// A filter value this crate does not know.
    Unknown(u32),
}

#[allow(non_upper_case_globals)]
impl RuleFilter {
    /// Number of audit filter lists.
    pub const COUNT: u32 = AUDIT_NR_FILTERS;
}

impl From<u32> for RuleFilter {
    fn from(value: u32) -> Self {
        match value {
            AUDIT_FILTER_USER => Self::User,
            AUDIT_FILTER_TASK => Self::Task,
            AUDIT_FILTER_ENTRY => Self::Entry,
            AUDIT_FILTER_WATCH => Self::Watch,
            AUDIT_FILTER_EXIT => Self::Exit,
            AUDIT_FILTER_EXCLUDE => Self::Exclude,
            AUDIT_FILTER_FS => Self::Fs,
            AUDIT_FILTER_URING_EXIT => Self::UringExit,
            value => Self::Unknown(value),
        }
    }
}

impl From<RuleFilter> for u32 {
    fn from(value: RuleFilter) -> Self {
        match value {
            RuleFilter::User => AUDIT_FILTER_USER,
            RuleFilter::Task => AUDIT_FILTER_TASK,
            RuleFilter::Entry => AUDIT_FILTER_ENTRY,
            RuleFilter::Watch => AUDIT_FILTER_WATCH,
            RuleFilter::Exit => AUDIT_FILTER_EXIT,
            RuleFilter::Exclude => AUDIT_FILTER_EXCLUDE,
            RuleFilter::Fs => AUDIT_FILTER_FS,
            RuleFilter::UringExit => AUDIT_FILTER_URING_EXIT,
            RuleFilter::Unknown(value) => value,
        }
    }
}

/// Flags attached to an audit rule.
///
/// The kernel wire field contains a [`RuleFilter`] selector and an optional
/// prepend bit. Representing the whole field as a bitset incorrectly makes
/// filter selectors and the filter count combinable with each other.
#[derive(Copy, Debug, PartialEq, Eq, Clone, Hash, Default)]
#[non_exhaustive]
pub struct RuleFlags {
    pub filter: RuleFilter,
    pub prepend: bool,
}

impl RuleFlags {
    pub const fn new(filter: RuleFilter, prepend: bool) -> Self {
        Self { filter, prepend }
    }

    pub fn bits(self) -> u32 {
        u32::from(self.filter)
            | if self.prepend {
                AUDIT_FILTER_PREPEND
            } else {
                0
            }
    }

    pub fn from_bits_retain(bits: u32) -> Self {
        Self {
            filter: RuleFilter::from(bits & !AUDIT_FILTER_PREPEND),
            prepend: bits & AUDIT_FILTER_PREPEND != 0,
        }
    }
}

impl From<u32> for RuleFlags {
    fn from(value: u32) -> Self {
        Self::from_bits_retain(value)
    }
}

impl From<RuleFlags> for u32 {
    fn from(value: RuleFlags) -> Self {
        value.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_values_round_trip() {
        let filters = [
            (RuleFilter::User, 0),
            (RuleFilter::Task, 1),
            (RuleFilter::Entry, 2),
            (RuleFilter::Watch, 3),
            (RuleFilter::Exit, 4),
            (RuleFilter::Exclude, 5),
            (RuleFilter::Fs, 6),
            (RuleFilter::UringExit, 7),
            (RuleFilter::Unknown(AUDIT_FILTER_UNSET), 128),
            (RuleFilter::Unknown(99), 99),
        ];
        for (filter, raw) in filters {
            assert_eq!(u32::from(filter), raw);
            assert_eq!(RuleFilter::from(raw), filter);
        }
        assert_eq!(RuleFilter::COUNT, 8);
    }

    #[test]
    fn flags_combine_filter_and_prepend() {
        let flags = RuleFlags::new(RuleFilter::Exit, true);
        assert_eq!(flags.bits(), 0x14);
        assert_eq!(RuleFlags::from(0x14), flags);
        assert_eq!(
            RuleFlags::from_bits_retain(0x14),
            RuleFlags::new(RuleFilter::Exit, true)
        );

        let unknown = RuleFlags::new(RuleFilter::Unknown(99), true);
        assert_eq!(unknown.bits(), 0x73);
        assert_eq!(RuleFlags::from(0x73), unknown);
    }
}
