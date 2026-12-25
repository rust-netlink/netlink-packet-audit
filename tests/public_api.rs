// SPDX-License-Identifier: MIT

use netlink_packet_audit::{
    event::AuditEventType,
    rules::{
        AuditAddressFamily, AuditArch, AuditFieldCompare, AuditFileType,
        AuditPermissions, RuleAction, RuleField, RuleFieldEntry,
        RuleFieldFlags, RuleFields, RuleFilter, RuleFlags, RuleMessage,
        RuleSyscalls, RuleUnknownField,
    },
    status::{
        AuditFailureAction, AuditFeatureBitmap, AuditState, AuditStatus,
        StatusMessage,
    },
    AuditMessage, DefaultMessage,
};
use netlink_packet_core::Parseable;

#[test]
fn public_module_paths_are_available() {
    let mut rule = RuleFields::new();
    rule.flags = RuleFlags::new(RuleFilter::Exit, false);
    rule.action = RuleAction::Always;
    rule.fields = vec![
        RuleFieldEntry::new(
            RuleField::Arch(AuditArch::X86_64),
            RuleFieldFlags::Equal,
        ),
        RuleFieldEntry::new(
            RuleField::SaddrFam(AuditAddressFamily::Inet),
            RuleFieldFlags::Equal,
        ),
        RuleFieldEntry::new(
            RuleField::Filetype(AuditFileType::Directory),
            RuleFieldFlags::Equal,
        ),
        RuleFieldEntry::new(
            RuleField::Perm(AuditPermissions::Read | AuditPermissions::Write),
            RuleFieldFlags::Equal,
        ),
        RuleFieldEntry::new(
            RuleField::FieldCompare(AuditFieldCompare::UidToObjUid),
            RuleFieldFlags::Equal,
        ),
    ];
    rule.syscalls = RuleSyscalls::new_zeroed();
    assert_eq!(u32::from(rule.flags), 4);

    let syscalls = RuleSyscalls::from_slice(&[0u8; 64 * 4]).unwrap();
    assert_eq!((&syscalls).into_iter().count(), 0);
    assert_eq!(syscalls.into_iter().count(), 0);
    assert!(RuleSyscalls::from_slice(&[0u8; 64 * 4 - 1]).is_err());
    assert_eq!(
        <RuleSyscalls as Parseable<[u8]>>::parse(&[0u8; 64 * 4]).unwrap(),
        RuleSyscalls::new_zeroed()
    );
    assert!(
        <RuleSyscalls as Parseable<[u8]>>::parse(&[0u8; 64 * 4 - 1]).is_err()
    );

    let opaque_rule = RuleMessage::from_raw(vec![0xaa, 0xbb]);
    assert!(opaque_rule.is_opaque());
    assert_eq!(opaque_rule.raw(), Some(&[0xaa, 0xbb][..]));

    let unknown = RuleUnknownField::numeric(250, 42);
    assert_eq!(unknown.as_u32(), Some(42));
    rule.fields.push(RuleFieldEntry::new(
        RuleField::Unknown(unknown),
        RuleFieldFlags::Equal,
    ));

    let mut status = StatusMessage::new();
    status.mask = AuditStatus::Enabled | AuditStatus::Failure;
    status.enabled = AuditState::On;
    status.failure = AuditFailureAction::Printk;
    status.feature_bitmap = AuditFeatureBitmap::BacklogLimit;
    assert_eq!(status.enabled, AuditState::On);

    assert_eq!(u16::from(AuditEventType::Syscall), 1300);
    assert_eq!(u16::from(AuditEventType::Avc), 1400);
    assert_eq!(u16::from(AuditEventType::IntegrityData), 1800);
    assert_eq!(u16::from(AuditEventType::Kernel), 2000);
    assert_eq!(AuditEventType::from(1500), AuditEventType::Unknown(1500));

    let event = AuditMessage::Event {
        event_type: AuditEventType::LandlockAccess,
        data: String::from("audit(1.2:3): test"),
    };
    assert!(event.is_event());
    assert_eq!(event.message_type(), 1423);

    let replace = AuditMessage::Replace(46637);
    assert!(replace.is_replace());
    assert_eq!(replace.message_type(), 1329);

    let message = AuditMessage::Other(DefaultMessage::new(1100, vec![]));
    assert!(matches!(message, AuditMessage::Other(_)));
}
