// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::DecodeError;

use crate::rules::{AuditAddressFamily, AuditArch, AuditFileType};

pub(crate) const MAX_FIELDS: usize = 64;

const AUDIT_PID: u32 = 0;
const AUDIT_UID: u32 = 1;
const AUDIT_EUID: u32 = 2;
const AUDIT_SUID: u32 = 3;
const AUDIT_FSUID: u32 = 4;
const AUDIT_GID: u32 = 5;
const AUDIT_EGID: u32 = 6;
const AUDIT_SGID: u32 = 7;
const AUDIT_FSGID: u32 = 8;
const AUDIT_LOGINUID: u32 = 9;
const AUDIT_PERS: u32 = 10;
const AUDIT_ARCH: u32 = 11;
const AUDIT_MSGTYPE: u32 = 12;
const AUDIT_SUBJ_USER: u32 = 13;
const AUDIT_SUBJ_ROLE: u32 = 14;
const AUDIT_SUBJ_TYPE: u32 = 15;
const AUDIT_SUBJ_SEN: u32 = 16;
const AUDIT_SUBJ_CLR: u32 = 17;
const AUDIT_PPID: u32 = 18;
const AUDIT_OBJ_USER: u32 = 19;
const AUDIT_OBJ_ROLE: u32 = 20;
const AUDIT_OBJ_TYPE: u32 = 21;
const AUDIT_OBJ_LEV_LOW: u32 = 22;
const AUDIT_OBJ_LEV_HIGH: u32 = 23;
const AUDIT_LOGINUID_SET: u32 = 24;
const AUDIT_SESSIONID: u32 = 25;
const AUDIT_FSTYPE: u32 = 26;
const AUDIT_DEVMAJOR: u32 = 100;
const AUDIT_DEVMINOR: u32 = 101;
const AUDIT_INODE: u32 = 102;
const AUDIT_EXIT: u32 = 103;
const AUDIT_SUCCESS: u32 = 104;
const AUDIT_WATCH: u32 = 105;
const AUDIT_PERM: u32 = 106;
const AUDIT_DIR: u32 = 107;
const AUDIT_FILETYPE: u32 = 108;
const AUDIT_OBJ_UID: u32 = 109;
const AUDIT_OBJ_GID: u32 = 110;
const AUDIT_FIELD_COMPARE: u32 = 111;
const AUDIT_EXE: u32 = 112;
const AUDIT_SADDR_FAM: u32 = 113;
const AUDIT_ARG0: u32 = 200;
const AUDIT_ARG1: u32 = 201;
const AUDIT_ARG2: u32 = 202;
const AUDIT_ARG3: u32 = 203;
const AUDIT_FILTERKEY: u32 = 210;

const AUDIT_BIT_MASK: u32 = 0x0800_0000;
const AUDIT_LESS_THAN: u32 = 0x1000_0000;
const AUDIT_GREATER_THAN: u32 = 0x2000_0000;
const AUDIT_NOT_EQUAL: u32 = 0x3000_0000;
const AUDIT_EQUAL: u32 = 0x4000_0000;
const AUDIT_BIT_TEST: u32 = AUDIT_BIT_MASK | AUDIT_EQUAL;
const AUDIT_LESS_THAN_OR_EQUAL: u32 = AUDIT_LESS_THAN | AUDIT_EQUAL;
const AUDIT_GREATER_THAN_OR_EQUAL: u32 = AUDIT_GREATER_THAN | AUDIT_EQUAL;

const AUDIT_PERM_EXEC: u32 = 1;
const AUDIT_PERM_WRITE: u32 = 2;
const AUDIT_PERM_READ: u32 = 4;
const AUDIT_PERM_ATTR: u32 = 8;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct AuditPermissions: u32 {
        const Execute = AUDIT_PERM_EXEC;
        const Write = AUDIT_PERM_WRITE;
        const Read = AUDIT_PERM_READ;
        const Attribute = AUDIT_PERM_ATTR;
        const _ = !0;
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum AuditFieldCompare {
    UidToObjUid,
    GidToObjGid,
    EuidToObjUid,
    EgidToObjGid,
    AuidToObjUid,
    SuidToObjUid,
    SgidToObjGid,
    FsuidToObjUid,
    FsgidToObjGid,
    UidToAuid,
    UidToEuid,
    UidToFsuid,
    UidToSuid,
    AuidToFsuid,
    AuidToSuid,
    AuidToEuid,
    EuidToSuid,
    EuidToFsuid,
    SuidToFsuid,
    GidToEgid,
    GidToFsgid,
    GidToSgid,
    EgidToFsgid,
    EgidToSgid,
    SgidToFsgid,
    Unknown(u32),
}

impl From<u32> for AuditFieldCompare {
    fn from(value: u32) -> Self {
        match value {
            1 => Self::UidToObjUid,
            2 => Self::GidToObjGid,
            3 => Self::EuidToObjUid,
            4 => Self::EgidToObjGid,
            5 => Self::AuidToObjUid,
            6 => Self::SuidToObjUid,
            7 => Self::SgidToObjGid,
            8 => Self::FsuidToObjUid,
            9 => Self::FsgidToObjGid,
            10 => Self::UidToAuid,
            11 => Self::UidToEuid,
            12 => Self::UidToFsuid,
            13 => Self::UidToSuid,
            14 => Self::AuidToFsuid,
            15 => Self::AuidToSuid,
            16 => Self::AuidToEuid,
            17 => Self::EuidToSuid,
            18 => Self::EuidToFsuid,
            19 => Self::SuidToFsuid,
            20 => Self::GidToEgid,
            21 => Self::GidToFsgid,
            22 => Self::GidToSgid,
            23 => Self::EgidToFsgid,
            24 => Self::EgidToSgid,
            25 => Self::SgidToFsgid,
            value => Self::Unknown(value),
        }
    }
}

impl From<AuditFieldCompare> for u32 {
    fn from(value: AuditFieldCompare) -> Self {
        match value {
            AuditFieldCompare::UidToObjUid => 1,
            AuditFieldCompare::GidToObjGid => 2,
            AuditFieldCompare::EuidToObjUid => 3,
            AuditFieldCompare::EgidToObjGid => 4,
            AuditFieldCompare::AuidToObjUid => 5,
            AuditFieldCompare::SuidToObjUid => 6,
            AuditFieldCompare::SgidToObjGid => 7,
            AuditFieldCompare::FsuidToObjUid => 8,
            AuditFieldCompare::FsgidToObjGid => 9,
            AuditFieldCompare::UidToAuid => 10,
            AuditFieldCompare::UidToEuid => 11,
            AuditFieldCompare::UidToFsuid => 12,
            AuditFieldCompare::UidToSuid => 13,
            AuditFieldCompare::AuidToFsuid => 14,
            AuditFieldCompare::AuidToSuid => 15,
            AuditFieldCompare::AuidToEuid => 16,
            AuditFieldCompare::EuidToSuid => 17,
            AuditFieldCompare::EuidToFsuid => 18,
            AuditFieldCompare::SuidToFsuid => 19,
            AuditFieldCompare::GidToEgid => 20,
            AuditFieldCompare::GidToFsgid => 21,
            AuditFieldCompare::GidToSgid => 22,
            AuditFieldCompare::EgidToFsgid => 23,
            AuditFieldCompare::EgidToSgid => 24,
            AuditFieldCompare::SgidToFsgid => 25,
            AuditFieldCompare::Unknown(value) => value,
        }
    }
}

/// Audit rule field.
///
/// String fields use their normal `String` variant when the wire bytes are
/// valid UTF-8. The corresponding `*Raw` variant preserves the original bytes
/// when UTF-8 decoding fails.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum RuleField {
    Pid(u32),
    Uid(u32),
    Euid(u32),
    Suid(u32),
    Fsuid(u32),
    Gid(u32),
    Egid(u32),
    Sgid(u32),
    Fsgid(u32),
    Loginuid(u32),
    Pers(u32),
    Arch(AuditArch),
    Msgtype(u32),
    Ppid(u32),
    LoginuidSet(bool),
    Sessionid(u32),
    Fstype(u32),
    Devmajor(u32),
    Devminor(u32),
    Inode(u32),
    Exit(i32),
    Success(bool),
    Perm(AuditPermissions),
    Filetype(AuditFileType),
    ObjUid(u32),
    ObjGid(u32),
    FieldCompare(AuditFieldCompare),
    Exe(String),
    ExeRaw(Vec<u8>),
    SaddrFam(AuditAddressFamily),
    Arg0(u32),
    Arg1(u32),
    Arg2(u32),
    Arg3(u32),

    Watch(String),
    WatchRaw(Vec<u8>),
    Dir(String),
    DirRaw(Vec<u8>),
    Filterkey(String),
    FilterkeyRaw(Vec<u8>),

    SubjUser(String),
    SubjUserRaw(Vec<u8>),
    SubjRole(String),
    SubjRoleRaw(Vec<u8>),
    SubjType(String),
    SubjTypeRaw(Vec<u8>),
    SubjSen(String),
    SubjSenRaw(Vec<u8>),
    SubjClr(String),
    SubjClrRaw(Vec<u8>),

    ObjUser(String),
    ObjUserRaw(Vec<u8>),
    ObjRole(String),
    ObjRoleRaw(Vec<u8>),
    ObjType(String),
    ObjTypeRaw(Vec<u8>),
    ObjLevLow(String),
    ObjLevLowRaw(Vec<u8>),
    ObjLevHigh(String),
    ObjLevHighRaw(Vec<u8>),

    /// An unknown rule field.
    ///
    /// The kernel wire format does not encode whether an unknown field
    /// value is numeric or a string length. If the rule string buffer makes
    /// the field's byte extent unambiguous, those bytes are preserved in
    /// [`RuleUnknownField::buffer`]. Otherwise
    /// [`RuleMessage::is_opaque`](crate::rules::RuleMessage::is_opaque)
    /// is used instead of guessing.
    Unknown(RuleUnknownField),
}

/// An unknown audit rule field.
///
/// The kernel rule format stores a field kind, a raw `u32` value, and
/// optionally bytes in the rule's shared string buffer. The raw value is a
/// numeric comparison value or, for string-valued fields, the string length.
/// This type preserves that wire representation without assuming the
/// semantics of an unknown field kind.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct RuleUnknownField {
    kind: u32,
    wire_value: u32,
    buffer: Option<Vec<u8>>,
}

impl RuleUnknownField {
    /// Create an unknown field from its raw wire representation.
    ///
    /// When `buffer` is `Some`, `wire_value` must match the buffer length for
    /// a valid kernel rule. Use [`RuleUnknownField::numeric`] or
    /// [`RuleUnknownField::string_bytes`] to avoid constructing an
    /// inconsistent value.
    pub fn new(kind: u32, wire_value: u32, buffer: Option<Vec<u8>>) -> Self {
        Self {
            kind,
            wire_value,
            buffer,
        }
    }

    /// Create a numeric unknown field.
    pub fn numeric(kind: u32, value: u32) -> Self {
        Self::new(kind, value, None)
    }

    /// Create a string-valued unknown field from its exact bytes.
    pub fn string_bytes(kind: u32, buffer: Vec<u8>) -> Option<Self> {
        let wire_value = u32::try_from(buffer.len()).ok()?;
        Some(Self::new(kind, wire_value, Some(buffer)))
    }

    /// Return the raw field kind.
    pub fn kind(&self) -> u32 {
        self.kind
    }

    /// Return the raw `values[i]` entry from the kernel rule.
    pub fn wire_value(&self) -> u32 {
        self.wire_value
    }

    /// Return the string bytes owned by this field, if any.
    ///
    /// `None` means the field has no bytes in the rule string buffer.
    pub fn buffer(&self) -> Option<&[u8]> {
        self.buffer.as_deref()
    }

    /// Interpret the field as a numeric value.
    ///
    /// Returns `None` when the field owns bytes in the rule string buffer.
    /// The caller is responsible for knowing whether the field kind is
    /// numeric.
    pub fn as_u32(&self) -> Option<u32> {
        if self.buffer.is_none() {
            Some(self.wire_value)
        } else {
            None
        }
    }

    /// Interpret the field as an OS string.
    ///
    /// Returns `None` when the field owns no string-buffer bytes. This is
    /// only available on Unix because other platforms cannot represent
    /// arbitrary audit string bytes as a `std::ffi::OsStr` losslessly.
    #[cfg(unix)]
    pub fn as_os_str(&self) -> Option<&std::ffi::OsStr> {
        use std::os::unix::ffi::OsStrExt;
        self.buffer.as_deref().map(std::ffi::OsStr::from_bytes)
    }
}

impl RuleField {
    pub(crate) fn kind(&self) -> u32 {
        use self::RuleField::*;
        match self {
            Pid(_) => AUDIT_PID,
            Uid(_) => AUDIT_UID,
            Euid(_) => AUDIT_EUID,
            Suid(_) => AUDIT_SUID,
            Fsuid(_) => AUDIT_FSUID,
            Gid(_) => AUDIT_GID,
            Egid(_) => AUDIT_EGID,
            Sgid(_) => AUDIT_SGID,
            Fsgid(_) => AUDIT_FSGID,
            Loginuid(_) => AUDIT_LOGINUID,
            Pers(_) => AUDIT_PERS,
            Arch(_) => AUDIT_ARCH,
            Msgtype(_) => AUDIT_MSGTYPE,
            Ppid(_) => AUDIT_PPID,
            LoginuidSet(_) => AUDIT_LOGINUID_SET,
            Sessionid(_) => AUDIT_SESSIONID,
            Fstype(_) => AUDIT_FSTYPE,
            Devmajor(_) => AUDIT_DEVMAJOR,
            Devminor(_) => AUDIT_DEVMINOR,
            Inode(_) => AUDIT_INODE,
            Exit(_) => AUDIT_EXIT,
            Success(_) => AUDIT_SUCCESS,
            Perm(_) => AUDIT_PERM,
            Filetype(_) => AUDIT_FILETYPE,
            ObjUid(_) => AUDIT_OBJ_UID,
            ObjGid(_) => AUDIT_OBJ_GID,
            FieldCompare(_) => AUDIT_FIELD_COMPARE,
            Exe(_) | ExeRaw(_) => AUDIT_EXE,
            SaddrFam(_) => AUDIT_SADDR_FAM,
            Arg0(_) => AUDIT_ARG0,
            Arg1(_) => AUDIT_ARG1,
            Arg2(_) => AUDIT_ARG2,
            Arg3(_) => AUDIT_ARG3,
            Watch(_) | WatchRaw(_) => AUDIT_WATCH,
            Dir(_) | DirRaw(_) => AUDIT_DIR,
            Filterkey(_) | FilterkeyRaw(_) => AUDIT_FILTERKEY,
            SubjUser(_) | SubjUserRaw(_) => AUDIT_SUBJ_USER,
            SubjRole(_) | SubjRoleRaw(_) => AUDIT_SUBJ_ROLE,
            SubjType(_) | SubjTypeRaw(_) => AUDIT_SUBJ_TYPE,
            SubjSen(_) | SubjSenRaw(_) => AUDIT_SUBJ_SEN,
            SubjClr(_) | SubjClrRaw(_) => AUDIT_SUBJ_CLR,
            ObjUser(_) | ObjUserRaw(_) => AUDIT_OBJ_USER,
            ObjRole(_) | ObjRoleRaw(_) => AUDIT_OBJ_ROLE,
            ObjType(_) | ObjTypeRaw(_) => AUDIT_OBJ_TYPE,
            ObjLevLow(_) | ObjLevLowRaw(_) => AUDIT_OBJ_LEV_LOW,
            ObjLevHigh(_) | ObjLevHighRaw(_) => AUDIT_OBJ_LEV_HIGH,
            Unknown(field) => field.kind(),
        }
    }

    pub(crate) fn value(&self) -> u32 {
        use self::RuleField::*;
        match self {
            Pid(value) | Uid(value) | Euid(value) | Suid(value)
            | Fsuid(value) | Gid(value) | Egid(value) | Sgid(value)
            | Fsgid(value) | Loginuid(value) | Pers(value) | Msgtype(value)
            | Ppid(value) | Sessionid(value) | Fstype(value)
            | Devmajor(value) | Devminor(value) | Inode(value)
            | ObjUid(value) | ObjGid(value) | Arg0(value) | Arg1(value)
            | Arg2(value) | Arg3(value) => *value,
            Arch(value) => u32::from(*value),
            Filetype(value) => u32::from(*value),
            SaddrFam(value) => u32::from(*value),
            LoginuidSet(value) => u32::from(*value),
            Exit(value) => *value as u32,
            Success(value) => u32::from(*value),
            Perm(value) => value.bits(),
            FieldCompare(value) => (*value).into(),
            Watch(_) | WatchRaw(_) | Dir(_) | DirRaw(_) | Filterkey(_)
            | FilterkeyRaw(_) | SubjUser(_) | SubjUserRaw(_) | SubjRole(_)
            | SubjRoleRaw(_) | SubjType(_) | SubjTypeRaw(_) | SubjSen(_)
            | SubjSenRaw(_) | SubjClr(_) | SubjClrRaw(_) | ObjUser(_)
            | ObjUserRaw(_) | ObjRole(_) | ObjRoleRaw(_) | ObjType(_)
            | ObjTypeRaw(_) | ObjLevLow(_) | ObjLevLowRaw(_)
            | ObjLevHigh(_) | ObjLevHighRaw(_) | Exe(_) | ExeRaw(_) => 0,
            Unknown(field) => field.wire_value(),
        }
    }

    pub(crate) fn string_bytes(&self) -> Option<&[u8]> {
        use self::RuleField::*;
        match self {
            Watch(value) | Dir(value) | Filterkey(value) | SubjUser(value)
            | SubjRole(value) | SubjType(value) | SubjSen(value)
            | SubjClr(value) | ObjUser(value) | ObjRole(value)
            | ObjType(value) | ObjLevLow(value) | ObjLevHigh(value)
            | Exe(value) => Some(value.as_bytes()),
            WatchRaw(value) | DirRaw(value) | FilterkeyRaw(value)
            | SubjUserRaw(value) | SubjRoleRaw(value) | SubjTypeRaw(value)
            | SubjSenRaw(value) | SubjClrRaw(value) | ObjUserRaw(value)
            | ObjRoleRaw(value) | ObjTypeRaw(value) | ObjLevLowRaw(value)
            | ObjLevHighRaw(value) | ExeRaw(value) => Some(value),
            Unknown(field) => field.buffer(),
            _ => None,
        }
    }

    /// Return whether `value` can be re-emitted exactly by the typed field.
    pub(crate) fn is_lossless_value(kind: u32, value: u32) -> bool {
        match kind {
            AUDIT_LOGINUID_SET | AUDIT_SUCCESS => value <= 1,
            _ => true,
        }
    }

    pub(crate) fn is_string_kind(kind: u32) -> bool {
        matches!(
            kind,
            AUDIT_WATCH
                | AUDIT_DIR
                | AUDIT_FILTERKEY
                | AUDIT_SUBJ_USER
                | AUDIT_SUBJ_ROLE
                | AUDIT_SUBJ_TYPE
                | AUDIT_SUBJ_SEN
                | AUDIT_SUBJ_CLR
                | AUDIT_OBJ_USER
                | AUDIT_OBJ_ROLE
                | AUDIT_OBJ_TYPE
                | AUDIT_OBJ_LEV_LOW
                | AUDIT_OBJ_LEV_HIGH
                | AUDIT_EXE
        )
    }

    pub(crate) fn from_kind(
        kind: u32,
        value: u32,
        bytes: &[u8],
    ) -> Result<Self, DecodeError> {
        use self::RuleField::*;

        macro_rules! string_field {
            ($string:ident, $raw:ident) => {
                match std::str::from_utf8(bytes) {
                    Ok(string) => $string(string.to_owned()),
                    Err(_) => $raw(bytes.to_vec()),
                }
            };
        }

        Ok(match kind {
            AUDIT_PID => Pid(value),
            AUDIT_UID => Uid(value),
            AUDIT_EUID => Euid(value),
            AUDIT_SUID => Suid(value),
            AUDIT_FSUID => Fsuid(value),
            AUDIT_GID => Gid(value),
            AUDIT_EGID => Egid(value),
            AUDIT_SGID => Sgid(value),
            AUDIT_FSGID => Fsgid(value),
            AUDIT_LOGINUID => Loginuid(value),
            AUDIT_PERS => Pers(value),
            AUDIT_ARCH => Arch(value.into()),
            AUDIT_MSGTYPE => Msgtype(value),
            AUDIT_PPID => Ppid(value),
            AUDIT_LOGINUID_SET => LoginuidSet(value != 0),
            AUDIT_SESSIONID => Sessionid(value),
            AUDIT_FSTYPE => Fstype(value),
            AUDIT_DEVMAJOR => Devmajor(value),
            AUDIT_DEVMINOR => Devminor(value),
            AUDIT_INODE => Inode(value),
            AUDIT_EXIT => Exit(value as i32),
            AUDIT_SUCCESS => Success(value != 0),
            AUDIT_PERM => Perm(AuditPermissions::from_bits_retain(value)),
            AUDIT_FILETYPE => Filetype(value.into()),
            AUDIT_OBJ_UID => ObjUid(value),
            AUDIT_OBJ_GID => ObjGid(value),
            AUDIT_FIELD_COMPARE => FieldCompare(value.into()),
            AUDIT_EXE => string_field!(Exe, ExeRaw),
            AUDIT_SADDR_FAM => SaddrFam(value.into()),
            AUDIT_ARG0 => Arg0(value),
            AUDIT_ARG1 => Arg1(value),
            AUDIT_ARG2 => Arg2(value),
            AUDIT_ARG3 => Arg3(value),
            AUDIT_WATCH => string_field!(Watch, WatchRaw),
            AUDIT_DIR => string_field!(Dir, DirRaw),
            AUDIT_FILTERKEY => string_field!(Filterkey, FilterkeyRaw),
            AUDIT_SUBJ_USER => string_field!(SubjUser, SubjUserRaw),
            AUDIT_SUBJ_ROLE => string_field!(SubjRole, SubjRoleRaw),
            AUDIT_SUBJ_TYPE => string_field!(SubjType, SubjTypeRaw),
            AUDIT_SUBJ_SEN => string_field!(SubjSen, SubjSenRaw),
            AUDIT_SUBJ_CLR => string_field!(SubjClr, SubjClrRaw),
            AUDIT_OBJ_USER => string_field!(ObjUser, ObjUserRaw),
            AUDIT_OBJ_ROLE => string_field!(ObjRole, ObjRoleRaw),
            AUDIT_OBJ_TYPE => string_field!(ObjType, ObjTypeRaw),
            AUDIT_OBJ_LEV_LOW => string_field!(ObjLevLow, ObjLevLowRaw),
            AUDIT_OBJ_LEV_HIGH => {
                string_field!(ObjLevHigh, ObjLevHighRaw)
            }
            _ => Unknown(RuleUnknownField::numeric(kind, value)),
        })
    }
}

#[derive(Copy, Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum RuleFieldFlags {
    BitMask,
    BitTest,
    LessThan,
    GreaterThan,
    NotEqual,
    Equal,
    LessThanOrEqual,
    GreaterThanOrEqual,
    None,
    Unknown(u32),
}

impl From<u32> for RuleFieldFlags {
    fn from(value: u32) -> Self {
        use self::RuleFieldFlags::*;
        match value {
            AUDIT_BIT_MASK => BitMask,
            AUDIT_BIT_TEST => BitTest,
            AUDIT_LESS_THAN => LessThan,
            AUDIT_GREATER_THAN => GreaterThan,
            AUDIT_NOT_EQUAL => NotEqual,
            AUDIT_EQUAL => Equal,
            AUDIT_LESS_THAN_OR_EQUAL => LessThanOrEqual,
            AUDIT_GREATER_THAN_OR_EQUAL => GreaterThanOrEqual,
            0 => None,
            _ => Unknown(value),
        }
    }
}

impl From<RuleFieldFlags> for u32 {
    fn from(value: RuleFieldFlags) -> Self {
        use self::RuleFieldFlags::*;
        match value {
            BitMask => AUDIT_BIT_MASK,
            BitTest => AUDIT_BIT_TEST,
            LessThan => AUDIT_LESS_THAN,
            GreaterThan => AUDIT_GREATER_THAN,
            NotEqual => AUDIT_NOT_EQUAL,
            Equal => AUDIT_EQUAL,
            LessThanOrEqual => AUDIT_LESS_THAN_OR_EQUAL,
            GreaterThanOrEqual => AUDIT_GREATER_THAN_OR_EQUAL,
            None => 0,
            Unknown(value) => value,
        }
    }
}
