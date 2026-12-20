// SPDX-License-Identifier: MIT

const AF_UNSPEC: u32 = 0;
const AF_UNIX: u32 = 1;
const AF_INET: u32 = 2;
const AF_AX25: u32 = 3;
const AF_IPX: u32 = 4;
const AF_APPLETALK: u32 = 5;
const AF_NETROM: u32 = 6;
const AF_BRIDGE: u32 = 7;
const AF_ATMPVC: u32 = 8;
const AF_X25: u32 = 9;
const AF_INET6: u32 = 10;
const AF_ROSE: u32 = 11;
const AF_DECNET: u32 = 12;
const AF_NETBEUI: u32 = 13;
const AF_SECURITY: u32 = 14;
const AF_KEY: u32 = 15;
const AF_NETLINK: u32 = 16;
const AF_PACKET: u32 = 17;
const AF_ASH: u32 = 18;
const AF_ECONET: u32 = 19;
const AF_ATMSVC: u32 = 20;
const AF_RDS: u32 = 21;
const AF_SNA: u32 = 22;
const AF_IRDA: u32 = 23;
const AF_PPPOX: u32 = 24;
const AF_WANPIPE: u32 = 25;
const AF_LLC: u32 = 26;
const AF_IB: u32 = 27;
const AF_MPLS: u32 = 28;
const AF_CAN: u32 = 29;
const AF_TIPC: u32 = 30;
const AF_BLUETOOTH: u32 = 31;
const AF_IUCV: u32 = 32;
const AF_RXRPC: u32 = 33;
const AF_ISDN: u32 = 34;
const AF_PHONET: u32 = 35;
const AF_IEEE802154: u32 = 36;
const AF_CAIF: u32 = 37;
const AF_ALG: u32 = 38;
const AF_NFC: u32 = 39;
const AF_VSOCK: u32 = 40;
const AF_KCM: u32 = 41;
const AF_QIPCRTR: u32 = 42;
const AF_SMC: u32 = 43;
const AF_XDP: u32 = 44;
const AF_MCTP: u32 = 45;

/// A Linux audit address family.
///
/// Audit rules compare this value with the address family in a captured
/// `sockaddr`. The values are the Linux kernel's `AF_*` constants, which are
/// part of the Linux ABI. Unknown values are preserved in
/// [`AuditAddressFamily::Other`].
#[derive(Copy, Debug, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum AuditAddressFamily {
    Unspec,
    Unix,
    Inet,
    Ax25,
    Ipx,
    Appletalk,
    Netrom,
    Bridge,
    Atmpvc,
    X25,
    Inet6,
    Rose,
    Decnet,
    Netbeui,
    Security,
    Key,
    Netlink,
    Packet,
    Ash,
    Econet,
    Atmsvc,
    Rds,
    Sna,
    Irda,
    Pppox,
    Wanpipe,
    Llc,
    Ib,
    Mpls,
    Can,
    Tipc,
    Bluetooth,
    Iucv,
    Rxrpc,
    Isdn,
    Phonet,
    Ieee802154,
    Caif,
    Alg,
    Nfc,
    Vsock,
    Kcm,
    Qipcrtr,
    Smc,
    Xdp,
    Mctp,
    Other(u32),
}

#[allow(non_upper_case_globals)]
impl AuditAddressFamily {
    /// Alias for [`AuditAddressFamily::Unix`].
    pub const Local: Self = Self::Unix;

    /// Alias for [`AuditAddressFamily::Netlink`].
    pub const Route: Self = Self::Netlink;

    /// Return the raw Linux address-family value.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Unspec => AF_UNSPEC,
            Self::Unix => AF_UNIX,
            Self::Inet => AF_INET,
            Self::Ax25 => AF_AX25,
            Self::Ipx => AF_IPX,
            Self::Appletalk => AF_APPLETALK,
            Self::Netrom => AF_NETROM,
            Self::Bridge => AF_BRIDGE,
            Self::Atmpvc => AF_ATMPVC,
            Self::X25 => AF_X25,
            Self::Inet6 => AF_INET6,
            Self::Rose => AF_ROSE,
            Self::Decnet => AF_DECNET,
            Self::Netbeui => AF_NETBEUI,
            Self::Security => AF_SECURITY,
            Self::Key => AF_KEY,
            Self::Netlink => AF_NETLINK,
            Self::Packet => AF_PACKET,
            Self::Ash => AF_ASH,
            Self::Econet => AF_ECONET,
            Self::Atmsvc => AF_ATMSVC,
            Self::Rds => AF_RDS,
            Self::Sna => AF_SNA,
            Self::Irda => AF_IRDA,
            Self::Pppox => AF_PPPOX,
            Self::Wanpipe => AF_WANPIPE,
            Self::Llc => AF_LLC,
            Self::Ib => AF_IB,
            Self::Mpls => AF_MPLS,
            Self::Can => AF_CAN,
            Self::Tipc => AF_TIPC,
            Self::Bluetooth => AF_BLUETOOTH,
            Self::Iucv => AF_IUCV,
            Self::Rxrpc => AF_RXRPC,
            Self::Isdn => AF_ISDN,
            Self::Phonet => AF_PHONET,
            Self::Ieee802154 => AF_IEEE802154,
            Self::Caif => AF_CAIF,
            Self::Alg => AF_ALG,
            Self::Nfc => AF_NFC,
            Self::Vsock => AF_VSOCK,
            Self::Kcm => AF_KCM,
            Self::Qipcrtr => AF_QIPCRTR,
            Self::Smc => AF_SMC,
            Self::Xdp => AF_XDP,
            Self::Mctp => AF_MCTP,
            Self::Other(value) => value,
        }
    }
}

impl From<u32> for AuditAddressFamily {
    fn from(value: u32) -> Self {
        match value {
            AF_UNSPEC => Self::Unspec,
            AF_UNIX => Self::Unix,
            AF_INET => Self::Inet,
            AF_AX25 => Self::Ax25,
            AF_IPX => Self::Ipx,
            AF_APPLETALK => Self::Appletalk,
            AF_NETROM => Self::Netrom,
            AF_BRIDGE => Self::Bridge,
            AF_ATMPVC => Self::Atmpvc,
            AF_X25 => Self::X25,
            AF_INET6 => Self::Inet6,
            AF_ROSE => Self::Rose,
            AF_DECNET => Self::Decnet,
            AF_NETBEUI => Self::Netbeui,
            AF_SECURITY => Self::Security,
            AF_KEY => Self::Key,
            AF_NETLINK => Self::Netlink,
            AF_PACKET => Self::Packet,
            AF_ASH => Self::Ash,
            AF_ECONET => Self::Econet,
            AF_ATMSVC => Self::Atmsvc,
            AF_RDS => Self::Rds,
            AF_SNA => Self::Sna,
            AF_IRDA => Self::Irda,
            AF_PPPOX => Self::Pppox,
            AF_WANPIPE => Self::Wanpipe,
            AF_LLC => Self::Llc,
            AF_IB => Self::Ib,
            AF_MPLS => Self::Mpls,
            AF_CAN => Self::Can,
            AF_TIPC => Self::Tipc,
            AF_BLUETOOTH => Self::Bluetooth,
            AF_IUCV => Self::Iucv,
            AF_RXRPC => Self::Rxrpc,
            AF_ISDN => Self::Isdn,
            AF_PHONET => Self::Phonet,
            AF_IEEE802154 => Self::Ieee802154,
            AF_CAIF => Self::Caif,
            AF_ALG => Self::Alg,
            AF_NFC => Self::Nfc,
            AF_VSOCK => Self::Vsock,
            AF_KCM => Self::Kcm,
            AF_QIPCRTR => Self::Qipcrtr,
            AF_SMC => Self::Smc,
            AF_XDP => Self::Xdp,
            AF_MCTP => Self::Mctp,
            value => Self::Other(value),
        }
    }
}

impl From<AuditAddressFamily> for u32 {
    fn from(value: AuditAddressFamily) -> Self {
        value.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::AuditAddressFamily;

    #[test]
    fn known_values_round_trip() {
        for (value, family) in [
            (0, AuditAddressFamily::Unspec),
            (1, AuditAddressFamily::Unix),
            (2, AuditAddressFamily::Inet),
            (10, AuditAddressFamily::Inet6),
            (16, AuditAddressFamily::Netlink),
            (45, AuditAddressFamily::Mctp),
        ] {
            assert_eq!(AuditAddressFamily::from(value), family);
            assert_eq!(family.bits(), value);
            assert_eq!(u32::from(family), value);
        }
    }

    #[test]
    fn aliases_share_the_canonical_variant() {
        assert_eq!(AuditAddressFamily::Local, AuditAddressFamily::Unix);
        assert_eq!(AuditAddressFamily::Route, AuditAddressFamily::Netlink);
    }

    #[test]
    fn unknown_values_are_preserved() {
        let family = AuditAddressFamily::from(1234);
        assert_eq!(family, AuditAddressFamily::Other(1234));
        assert_eq!(family.bits(), 1234);
        assert_eq!(u32::from(family), 1234);
    }
}
