// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, EncodeError};
use zerocopy::IntoBytes;

use crate::rules::{
    buffer::RuleMessageBuffer, field::MAX_FIELDS, syscalls::BITMASK_SIZE,
    RuleAction, RuleField, RuleFieldFlags, RuleFlags, RuleSyscalls,
};

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct RuleMessage {
    pub flags: RuleFlags,
    pub action: RuleAction,
    pub fields: Vec<(RuleField, RuleFieldFlags)>,
    pub syscalls: RuleSyscalls,
}

impl Default for RuleMessage {
    fn default() -> Self {
        RuleMessage::new()
    }
}

impl RuleMessage {
    pub fn new() -> Self {
        RuleMessage {
            flags: RuleFlags::default(),
            action: RuleAction::from(0),
            fields: Vec::with_capacity(MAX_FIELDS),
            syscalls: RuleSyscalls::new_zeroed(),
        }
    }
}

impl Emitable for RuleMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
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

        for (index, (field, flags)) in self.fields.iter().enumerate() {
            fields[index] = field.kind();
            field_flags[index] = (*flags).into();
            if let Some(string) = field.string() {
                values[index] = u32::try_from(string.len()).map_err(|_| {
                    EncodeError::too_large(
                        "audit rule string field is too long",
                    )
                })?;
                strings.extend_from_slice(string.as_bytes());
            } else {
                values[index] = field.value();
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
