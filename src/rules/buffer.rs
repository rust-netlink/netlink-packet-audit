// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{DecodeError, DecodeErrorKind, Parseable};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::rules::{
    field::MAX_FIELDS, syscalls::BITMASK_SIZE, RuleField, RuleFieldEntry,
    RuleFieldFlags, RuleFields, RuleSyscalls, RuleUnknownField,
};

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[non_exhaustive]
#[repr(C, packed)]
pub(crate) struct RuleMessageBuffer {
    pub(crate) flags: u32,
    pub(crate) action: u32,
    pub(crate) field_count: u32,
    pub(crate) syscalls: [u32; BITMASK_SIZE],
    pub(crate) fields: [u32; MAX_FIELDS],
    pub(crate) values: [u32; MAX_FIELDS],
    pub(crate) field_flags: [u32; MAX_FIELDS],
    pub(crate) buflen: u32,
}

pub(crate) const RULE_BUF_MIN_LEN: usize = size_of::<RuleMessageBuffer>();

impl Parseable<[u8]> for RuleFields {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let (raw, rest) =
            RuleMessageBuffer::ref_from_prefix(buf).map_err(|_| {
                DecodeError::buffer_too_small(buf.len(), RULE_BUF_MIN_LEN)
            })?;

        let field_count = raw.field_count as usize;
        if field_count > MAX_FIELDS {
            return Err(format!(
                "invalid rule message field count: {field_count} > \
                {MAX_FIELDS}"
            )
            .into());
        }

        let buflen = raw.buflen as usize;
        if rest.len() < buflen {
            return Err(format!(
                "buffer length is {}, but it should be {} (header) + {} \
                (length field)",
                buf.len(),
                RULE_BUF_MIN_LEN,
                buflen
            )
            .into());
        }

        let syscalls = raw.syscalls;
        let fields = raw.fields;
        let values = raw.values;
        let field_flags = raw.field_flags;
        let strings = &rest[..buflen];

        let mut rule = RuleFields::new();
        rule.flags = raw.flags.into();
        rule.action = raw.action.into();
        rule.syscalls = RuleSyscalls(syscalls.to_vec());

        // String fields are stored back-to-back in one buffer, and the
        // kernel rule format does not mark which field kinds are strings.
        // The kernel fills this layout in audit_krule_to_data() and consumes
        // it in audit_data_to_entry()/audit_unpack_string(). For known string
        // fields the length in `values` is exact. Any remaining bytes can
        // only belong to unknown string fields.
        let mut unknown_count = 0;
        let mut unknown_index = None;
        let mut known_string_bytes = 0u64;
        for index in 0..field_count {
            let kind = fields[index];
            let value = values[index];
            if RuleField::is_string_kind(kind) {
                known_string_bytes += u64::from(value);
            } else if matches!(
                RuleField::from_kind(kind, value, String::new())?,
                RuleField::Unknown(_)
            ) {
                unknown_count += 1;
                unknown_index = Some(index);
            }
        }

        let buflen_u64 = buflen as u64;
        if known_string_bytes > buflen_u64 {
            return Err(format!(
                "audit rule known string fields need {known_string_bytes} \
                bytes, but string buffer is only {buflen} bytes"
            )
            .into());
        }
        let unclaimed_string_bytes = buflen_u64 - known_string_bytes;

        if unclaimed_string_bytes > 0 {
            if unknown_count == 0 {
                // Preserve trailing unclaimed data rather than silently
                // dropping it during a decode/emit round trip.
                return Ok(rule.into_opaque(buf.to_vec()));
            }
            if unknown_count > 1 {
                // Multiple unknown fields could own the remaining string
                // bytes. There is no reliable way to split them.
                return Ok(rule.into_opaque(buf.to_vec()));
            }

            let unknown_index = unknown_index.expect("one unknown field");
            if u64::from(values[unknown_index]) != unclaimed_string_bytes {
                // If the only unknown field's value does not match the
                // unclaimed bytes, the payload cannot be decoded safely.
                return Ok(rule.into_opaque(buf.to_vec()));
            }
        }

        let unknown_string_index =
            if unknown_count == 1 && unclaimed_string_bytes > 0 {
                unknown_index
            } else {
                None
            };

        let mut offset = 0usize;
        for index in 0..field_count {
            let kind = fields[index];
            let value = values[index];
            let flags = RuleFieldFlags::from(field_flags[index]);
            let field = if Some(index) == unknown_string_index {
                let str_end = offset
                    .checked_add(unclaimed_string_bytes as usize)
                    .ok_or_else(|| {
                        DecodeError::from(
                            "audit rule string buffer offset overflow",
                        )
                    })?;
                let data = strings
                    .get(offset..str_end)
                    .ok_or_else(|| {
                        DecodeError::from(format!(
                            "failed to decode field. type={kind} (value \
                            should be a string?)"
                        ))
                    })?
                    .to_vec();
                offset = str_end;
                RuleField::Unknown(
                    RuleUnknownField::string_bytes(kind, data).ok_or_else(
                        || {
                            DecodeError::from(
                                "audit rule unknown string field is too long",
                            )
                        },
                    )?,
                )
            } else if RuleField::is_string_kind(kind) {
                let str_end =
                    offset.checked_add(value as usize).ok_or_else(|| {
                        DecodeError::from(
                            "audit rule string buffer offset overflow",
                        )
                    })?;
                let string = strings.get(offset..str_end).ok_or_else(|| {
                    DecodeError::from(format!(
                        "failed to decode field. type={kind} (value should \
                        be a string?)"
                    ))
                })?;
                offset = str_end;
                let string =
                    String::from_utf8(string.to_vec()).map_err(|error| {
                        DecodeError::new(
                            DecodeErrorKind::InvalidUtf8,
                            format!(
                                "failed to decode field type={kind} \
                                string as UTF-8: {error}"
                            ),
                        )
                    })?;
                RuleField::from_kind(kind, value, string)?
            } else {
                RuleField::from_kind(kind, value, String::new())?
            };
            rule.fields.push(RuleFieldEntry::new(field, flags));
        }
        Ok(rule)
    }
}
