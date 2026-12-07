// SPDX-License-Identifier: MIT

use netlink_packet_audit::{
    event::AuditEventType,
    rules::{
        AuditFieldCompare, AuditPermissions, RuleAction, RuleField,
        RuleFieldFlags, RuleFilter, RuleFlags, RuleMessage, RuleSyscalls,
    },
    status::{
        AuditFailureAction, AuditFeatureBitmap, AuditState, AuditStatus,
        StatusMessage,
    },
    AuditMessage, DefaultMessage,
};

#[test]
fn public_module_paths_are_available() {
    let mut rule = RuleMessage::new();
    rule.flags = RuleFlags::new(RuleFilter::Exit, false);
    rule.action = RuleAction::Always;
    rule.fields = vec![
        (
            RuleField::Perm(AuditPermissions::Read | AuditPermissions::Write),
            RuleFieldFlags::Equal,
        ),
        (
            RuleField::FieldCompare(AuditFieldCompare::UidToObjUid),
            RuleFieldFlags::Equal,
        ),
    ];
    rule.syscalls = RuleSyscalls::new_zeroed();
    assert_eq!(u32::from(rule.flags), 4);

    let mut status = StatusMessage::new();
    status.mask = AuditStatus::Enabled | AuditStatus::Failure;
    status.enabled = AuditState::On;
    status.failure = AuditFailureAction::Printk;
    status.feature_bitmap = AuditFeatureBitmap::BacklogLimit;
    assert_eq!(status.enabled, AuditState::On);

    assert_eq!(u16::from(AuditEventType::Syscall), 1300);

    let message = AuditMessage::Other(DefaultMessage::new(1100, vec![]));
    assert!(matches!(message, AuditMessage::Other(_)));
}
