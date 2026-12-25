// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_i32, parse_string, DecodeError, DefaultMessage, EmitWriter, Emitable,
    EncodeError, ErrorContext, NetlinkDeserializable, NetlinkHeader,
    NetlinkMessagePayload, Parseable, ParseableParametrized,
};

use crate::{
    event::{is_event_message_type, AuditEventType, AUDIT_REPLACE},
    rules::RuleMessage,
    StatusMessage,
};

const AUDIT_GET: u16 = 1000;
const AUDIT_SET: u16 = 1001;
const AUDIT_ADD_RULE: u16 = 1011;
const AUDIT_DEL_RULE: u16 = 1012;
const AUDIT_LIST_RULES: u16 = 1013;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum AuditMessage {
    GetStatus(Option<StatusMessage>),
    SetStatus(StatusMessage),
    AddRule(RuleMessage),
    DelRule(RuleMessage),
    ListRules(Option<RuleMessage>),
    /// A kernel-to-user audit event record.
    ///
    /// The kernel reserves audit message types `1300..=2099` for records sent
    /// to user space. Known textual message types use named
    /// [`AuditEventType`] variants, while unassigned types in this range use
    /// [`AuditEventType::Unknown`]. The event data is the textual audit record
    /// payload. The binary `AUDIT_REPLACE` record is represented by
    /// [`AuditMessage::Replace`] instead.
    Event {
        event_type: AuditEventType,
        data: String,
    },
    /// Kernel auditd replacement probe.
    ///
    /// The kernel sends `AUDIT_REPLACE` with the caller's `pid_t` encoded as
    /// a native-endian 32-bit integer, not as a textual audit record.
    Replace(i32),
    /// All other messages are preserved as opaque messages.
    ///
    /// This includes user-space and audit-daemon message ranges, unsupported
    /// audit control messages, and unrecognized message types outside the
    /// kernel event range.
    Other(DefaultMessage),
}

impl AuditMessage {
    pub fn is_event(&self) -> bool {
        matches!(self, AuditMessage::Event { .. })
    }

    pub fn is_get_status(&self) -> bool {
        matches!(self, AuditMessage::GetStatus(_))
    }

    pub fn is_set_status(&self) -> bool {
        matches!(self, AuditMessage::SetStatus(_))
    }

    pub fn is_add_rule(&self) -> bool {
        matches!(self, AuditMessage::AddRule(_))
    }

    pub fn is_del_rule(&self) -> bool {
        matches!(self, AuditMessage::DelRule(_))
    }

    pub fn is_list_rules(&self) -> bool {
        matches!(self, AuditMessage::ListRules(_))
    }

    pub fn is_replace(&self) -> bool {
        matches!(self, AuditMessage::Replace(_))
    }

    pub fn message_type(&self) -> u16 {
        use self::AuditMessage::*;

        match self {
            GetStatus(_) => AUDIT_GET,
            SetStatus(_) => AUDIT_SET,
            ListRules(_) => AUDIT_LIST_RULES,
            AddRule(_) => AUDIT_ADD_RULE,
            DelRule(_) => AUDIT_DEL_RULE,
            Event { event_type, .. } => (*event_type).into(),
            Replace(_) => AUDIT_REPLACE,
            Other(message) => message.message_type(),
        }
    }
}

impl Emitable for AuditMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::AuditMessage::*;

        match self {
            GetStatus(Some(ref msg)) => msg.emit_nested(out),
            SetStatus(ref msg) => msg.emit_nested(out),
            AddRule(ref msg) => msg.emit_nested(out),
            DelRule(ref msg) => msg.emit_nested(out),
            ListRules(Some(ref msg)) => msg.emit_nested(out),
            ListRules(None) | GetStatus(None) => Ok(()),
            Event { data, .. } => {
                out.extend_from_slice(data.as_bytes());
                Ok(())
            }
            Replace(pid) => {
                out.extend_from_slice(&pid.to_ne_bytes());
                Ok(())
            }
            Other(message) => message.emit_nested(out),
        }
    }
}

impl ParseableParametrized<[u8], u16> for AuditMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        use self::AuditMessage::*;

        let message = match message_type {
            AUDIT_GET if buf.is_empty() => GetStatus(None),
            AUDIT_GET => GetStatus(Some(
                StatusMessage::parse(buf)
                    .context("failed to parse AUDIT_GET message")?,
            )),
            AUDIT_SET => SetStatus(
                StatusMessage::parse_audit_set(buf)
                    .context("failed to parse AUDIT_SET message")?,
            ),
            AUDIT_ADD_RULE => AddRule(
                RuleMessage::parse(buf)
                    .context("failed to parse AUDIT_ADD_RULE message")?,
            ),
            AUDIT_DEL_RULE => DelRule(
                RuleMessage::parse(buf)
                    .context("failed to parse AUDIT_DEL_RULE message")?,
            ),
            AUDIT_LIST_RULES if buf.is_empty() => ListRules(None),
            AUDIT_LIST_RULES => ListRules(Some(
                RuleMessage::parse(buf)
                    .context("failed to parse AUDIT_LIST_RULES message")?,
            )),
            AUDIT_REPLACE => Replace(
                parse_i32(buf)
                    .context("failed to parse AUDIT_REPLACE message")?,
            ),
            i if is_event_message_type(i) => {
                let data = parse_string(buf).context(
                    "failed to parse audit event data as a valid string",
                )?;
                Event {
                    event_type: i.into(),
                    data,
                }
            }
            i => Other(DefaultMessage::new(i, buf.to_vec())),
        };
        Ok(message)
    }
}

impl NetlinkMessagePayload for AuditMessage {
    fn message_type(&self) -> u16 {
        self.message_type()
    }
}

impl NetlinkDeserializable for AuditMessage {
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        AuditMessage::parse_with_param(payload, header.message_type)
    }
}
