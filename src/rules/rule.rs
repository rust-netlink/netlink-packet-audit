// SPDX-License-Identifier: MIT

use netlink_packet_core::{EmitWriter, Emitable, EncodeError};
use zerocopy::IntoBytes;

use crate::rules::{
    buffer::RuleMessageBuffer, field::MAX_FIELDS, syscalls::BITMASK_SIZE,
    RuleAction, RuleField, RuleFieldFlags, RuleFlags, RuleSyscalls,
};

/// A decoded audit rule field and its comparison operator.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct RuleFieldEntry {
    pub field: RuleField,
    pub flags: RuleFieldFlags,
}

impl RuleFieldEntry {
    pub fn new(field: RuleField, flags: RuleFieldFlags) -> Self {
        Self { field, flags }
    }
}

impl From<(RuleField, RuleFieldFlags)> for RuleFieldEntry {
    fn from((field, flags): (RuleField, RuleFieldFlags)) -> Self {
        Self::new(field, flags)
    }
}

impl From<RuleFieldEntry> for (RuleField, RuleFieldFlags) {
    fn from(entry: RuleFieldEntry) -> Self {
        (entry.field, entry.flags)
    }
}

/// An audit rule message.
///
/// If the kernel wire data cannot be represented safely as typed fields,
/// including noncanonical values that a typed boolean field cannot preserve,
/// the complete payload is kept as an opaque fallback. In that case
/// [`RuleMessage::is_opaque`] returns `true`, `fields` is empty, and
/// [`Emitable`] re-emits [`RuleMessage::raw`] unchanged.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct RuleFields {
    pub flags: RuleFlags,
    pub action: RuleAction,
    pub fields: Vec<RuleFieldEntry>,
    pub syscalls: RuleSyscalls,
    pub(crate) raw: Option<Vec<u8>>,
}

/// Backwards-compatible name for the audit rule payload.
pub type RuleMessage = RuleFields;

impl Default for RuleFields {
    fn default() -> Self {
        RuleFields::new()
    }
}

impl RuleFields {
    pub fn new() -> Self {
        RuleFields {
            flags: RuleFlags::default(),
            action: RuleAction::from(0),
            fields: Vec::with_capacity(MAX_FIELDS),
            syscalls: RuleSyscalls::new_zeroed(),
            raw: None,
        }
    }

    /// Create an opaque rule message from a raw audit rule payload.
    ///
    /// The payload must contain the complete audit rule data, including
    /// any bytes after the string buffer. It is emitted unchanged.
    pub fn from_raw(raw: Vec<u8>) -> Self {
        let mut rule = Self::new();
        rule.raw = Some(raw);
        rule
    }

    /// Return `true` when this rule is kept as an opaque raw payload.
    ///
    /// The kernel wire format does not identify whether an unknown field
    /// is numeric or string-valued. When the string data cannot be assigned
    /// to exactly one unknown field, this crate preserves the complete rule
    /// payload instead of guessing.
    pub fn is_opaque(&self) -> bool {
        self.raw.is_some()
    }

    /// Return the complete raw audit rule payload for an opaque rule.
    pub fn raw(&self) -> Option<&[u8]> {
        self.raw.as_deref()
    }

    pub(crate) fn into_opaque(mut self, raw: Vec<u8>) -> Self {
        self.fields.clear();
        self.raw = Some(raw);
        self
    }
}

impl Emitable for RuleFields {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if let Some(raw) = &self.raw {
            out.extend_from_slice(raw);
            return Ok(());
        }

        let mut syscalls = [0u32; BITMASK_SIZE];
        syscalls.copy_from_slice(&self.syscalls.0);

        let mut fields = [0u32; MAX_FIELDS];
        let mut values = [0u32; MAX_FIELDS];
        let mut field_flags = [0u32; MAX_FIELDS];
        let mut strings = Vec::new();

        let field_count = self.fields.len();
        if field_count > MAX_FIELDS {
            return Err(EncodeError::too_large(format!(
                "audit rule has {field_count} fields, maximum is {MAX_FIELDS}"
            )));
        }

        for (index, entry) in self.fields.iter().enumerate() {
            fields[index] = entry.field.kind();
            field_flags[index] = entry.flags.into();
            if let Some(string) = entry.field.string_bytes() {
                values[index] = u32::try_from(string.len()).map_err(|_| {
                    EncodeError::too_large(
                        "audit rule string field is too long",
                    )
                })?;
                strings.extend_from_slice(string);
            } else {
                values[index] = entry.field.value();
            }
        }

        let buflen = u32::try_from(strings.len()).map_err(|_| {
            EncodeError::too_large("audit rule string buffer is too long")
        })?;
        let raw = RuleMessageBuffer {
            flags: self.flags.into(),
            action: self.action.into(),
            field_count: field_count as u32,
            syscalls,
            fields,
            values,
            field_flags,
            buflen,
        };
        out.extend_from_slice(raw.as_bytes());
        out.extend_from_slice(&strings);
        Ok(())
    }
}
