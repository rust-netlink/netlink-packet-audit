// SPDX-License-Identifier: MIT

const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;

/// A Linux file type used by audit rules.
///
/// The kernel compares this value with `mode & S_IFMT`. Values outside the
/// standard `S_IF*` constants are preserved in [`AuditFileType::Other`].
#[derive(Copy, Debug, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum AuditFileType {
    Socket,
    Symlink,
    Regular,
    Block,
    Directory,
    Character,
    Fifo,
    Other(u32),
}

impl AuditFileType {
    /// Return the raw file type value.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Socket => S_IFSOCK,
            Self::Symlink => S_IFLNK,
            Self::Regular => S_IFREG,
            Self::Block => S_IFBLK,
            Self::Directory => S_IFDIR,
            Self::Character => S_IFCHR,
            Self::Fifo => S_IFIFO,
            Self::Other(value) => value,
        }
    }
}

impl From<u32> for AuditFileType {
    fn from(value: u32) -> Self {
        match value {
            S_IFSOCK => Self::Socket,
            S_IFLNK => Self::Symlink,
            S_IFREG => Self::Regular,
            S_IFBLK => Self::Block,
            S_IFDIR => Self::Directory,
            S_IFCHR => Self::Character,
            S_IFIFO => Self::Fifo,
            value => Self::Other(value),
        }
    }
}

impl From<AuditFileType> for u32 {
    fn from(value: AuditFileType) -> Self {
        value.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::AuditFileType;

    #[test]
    fn known_values_round_trip() {
        for (value, file_type) in [
            (0o140000, AuditFileType::Socket),
            (0o120000, AuditFileType::Symlink),
            (0o100000, AuditFileType::Regular),
            (0o060000, AuditFileType::Block),
            (0o040000, AuditFileType::Directory),
            (0o020000, AuditFileType::Character),
            (0o010000, AuditFileType::Fifo),
        ] {
            assert_eq!(AuditFileType::from(value), file_type);
            assert_eq!(file_type.bits(), value);
            assert_eq!(u32::from(file_type), value);
        }
    }

    #[test]
    fn other_values_are_preserved() {
        for value in [0, 0x3000, 19] {
            let file_type = AuditFileType::from(value);
            assert_eq!(file_type, AuditFileType::Other(value));
            assert_eq!(file_type.bits(), value);
            assert_eq!(u32::from(file_type), value);
        }
    }
}
