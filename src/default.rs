// SPDX-License-Identifier: MIT

// TODO: remove this local `DefaultMessage` and re-export
// `netlink_packet_core::DefaultMessage` once netlink-packet-core 1.0.0-rc3
// (or later) is released with an equivalent type.

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, NetlinkDeserializable,
    NetlinkHeader, NetlinkMessagePayload,
};

/// An opaque netlink message whose type is unknown to this crate.
///
/// The raw message type and payload are preserved so the message can be
/// inspected or emitted unchanged.
///
/// TODO: replace with `netlink_packet_core::DefaultMessage` once it is
/// available in a netlink-packet-core release.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct DefaultMessage {
    message_type: u16,
    payload: Vec<u8>,
}

impl DefaultMessage {
    /// Create an opaque message from its raw message type and payload.
    pub fn new(message_type: u16, payload: Vec<u8>) -> Self {
        Self {
            message_type,
            payload,
        }
    }

    /// Return the raw netlink message type.
    pub fn message_type(&self) -> u16 {
        self.message_type
    }

    /// Return the raw message payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl Emitable for DefaultMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_bytes(out, &self.payload);
        Ok(())
    }
}

impl NetlinkMessagePayload for DefaultMessage {
    fn message_type(&self) -> u16 {
        self.message_type
    }
}

impl NetlinkDeserializable for DefaultMessage {
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        Ok(Self::new(header.message_type, payload.to_vec()))
    }
}

impl From<DefaultMessage>
    for netlink_packet_core::NetlinkPayload<DefaultMessage>
{
    fn from(message: DefaultMessage) -> Self {
        netlink_packet_core::NetlinkPayload::InnerMessage(message)
    }
}
