// SPDX-License-Identifier: MIT

pub(crate) const AUDIT_EVENT_MESSAGE_MIN: u16 = 1300;
pub(crate) const AUDIT_EVENT_MESSAGE_MAX: u16 = 2099;

pub(crate) fn is_event_message_type(message_type: u16) -> bool {
    (AUDIT_EVENT_MESSAGE_MIN..=AUDIT_EVENT_MESSAGE_MAX).contains(&message_type)
}

const AUDIT_SYSCALL: u16 = 1300;
const AUDIT_PATH: u16 = 1302;
const AUDIT_IPC: u16 = 1303;
const AUDIT_SOCKETCALL: u16 = 1304;
const AUDIT_CONFIG_CHANGE: u16 = 1305;
const AUDIT_SOCKADDR: u16 = 1306;
const AUDIT_CWD: u16 = 1307;
const AUDIT_EXECVE: u16 = 1309;
const AUDIT_IPC_SET_PERM: u16 = 1311;
const AUDIT_MQ_OPEN: u16 = 1312;
const AUDIT_MQ_SENDRECV: u16 = 1313;
const AUDIT_MQ_NOTIFY: u16 = 1314;
const AUDIT_MQ_GETSETATTR: u16 = 1315;
const AUDIT_KERNEL_OTHER: u16 = 1316;
const AUDIT_FD_PAIR: u16 = 1317;
const AUDIT_OBJ_PID: u16 = 1318;
const AUDIT_TTY: u16 = 1319;
const AUDIT_EOE: u16 = 1320;
const AUDIT_BPRM_FCAPS: u16 = 1321;
const AUDIT_CAPSET: u16 = 1322;
const AUDIT_MMAP: u16 = 1323;
const AUDIT_NETFILTER_PKT: u16 = 1324;
const AUDIT_NETFILTER_CFG: u16 = 1325;
const AUDIT_SECCOMP: u16 = 1326;
const AUDIT_PROCTITLE: u16 = 1327;
const AUDIT_FEATURE_CHANGE: u16 = 1328;
pub(crate) const AUDIT_REPLACE: u16 = 1329;
const AUDIT_KERN_MODULE: u16 = 1330;
const AUDIT_FANOTIFY: u16 = 1331;
const AUDIT_TIME_INJOFFSET: u16 = 1332;
const AUDIT_TIME_ADJNTPVAL: u16 = 1333;
const AUDIT_BPF: u16 = 1334;
const AUDIT_EVENT_LISTENER: u16 = 1335;
const AUDIT_URINGOP: u16 = 1336;
const AUDIT_OPENAT2: u16 = 1337;
const AUDIT_DM_CTRL: u16 = 1338;
const AUDIT_DM_EVENT: u16 = 1339;
const AUDIT_FSOPEN: u16 = 1340;
const AUDIT_AVC: u16 = 1400;
const AUDIT_SELINUX_ERR: u16 = 1401;
const AUDIT_AVC_PATH: u16 = 1402;
const AUDIT_MAC_POLICY_LOAD: u16 = 1403;
const AUDIT_MAC_STATUS: u16 = 1404;
const AUDIT_MAC_CONFIG_CHANGE: u16 = 1405;
const AUDIT_MAC_UNLBL_ALLOW: u16 = 1406;
const AUDIT_MAC_CIPSOV4_ADD: u16 = 1407;
const AUDIT_MAC_CIPSOV4_DEL: u16 = 1408;
const AUDIT_MAC_MAP_ADD: u16 = 1409;
const AUDIT_MAC_MAP_DEL: u16 = 1410;
const AUDIT_MAC_IPSEC_ADDSA: u16 = 1411;
const AUDIT_MAC_IPSEC_DELSA: u16 = 1412;
const AUDIT_MAC_IPSEC_ADDSPD: u16 = 1413;
const AUDIT_MAC_IPSEC_DELSPD: u16 = 1414;
const AUDIT_MAC_IPSEC_EVENT: u16 = 1415;
const AUDIT_MAC_UNLBL_STCADD: u16 = 1416;
const AUDIT_MAC_UNLBL_STCDEL: u16 = 1417;
const AUDIT_MAC_CALIPSO_ADD: u16 = 1418;
const AUDIT_MAC_CALIPSO_DEL: u16 = 1419;
const AUDIT_IPE_ACCESS: u16 = 1420;
const AUDIT_IPE_CONFIG_CHANGE: u16 = 1421;
const AUDIT_IPE_POLICY_LOAD: u16 = 1422;
const AUDIT_LANDLOCK_ACCESS: u16 = 1423;
const AUDIT_LANDLOCK_DOMAIN: u16 = 1424;
const AUDIT_MAC_TASK_CONTEXTS: u16 = 1425;
const AUDIT_MAC_OBJ_CONTEXTS: u16 = 1426;
const AUDIT_ANOM_PROMISCUOUS: u16 = 1700;
const AUDIT_ANOM_ABEND: u16 = 1701;
const AUDIT_ANOM_LINK: u16 = 1702;
const AUDIT_ANOM_CREAT: u16 = 1703;
const AUDIT_INTEGRITY_DATA: u16 = 1800;
const AUDIT_INTEGRITY_METADATA: u16 = 1801;
const AUDIT_INTEGRITY_STATUS: u16 = 1802;
const AUDIT_INTEGRITY_HASH: u16 = 1803;
const AUDIT_INTEGRITY_PCR: u16 = 1804;
const AUDIT_INTEGRITY_RULE: u16 = 1805;
const AUDIT_INTEGRITY_EVM_XATTR: u16 = 1806;
const AUDIT_INTEGRITY_POLICY_RULE: u16 = 1807;
const AUDIT_INTEGRITY_USERSPACE: u16 = 1808;
const AUDIT_KERNEL: u16 = 2000;

/// Type of a kernel-to-user audit record.
///
/// The kernel reserves audit message types `1300..=2099` for records sent to
/// user space. Named variants correspond to the `AUDIT_*` message types in the
/// Linux UAPI; unassigned message types in that range are represented by
/// [`Self::Unknown`].
///
/// Message types outside this range are not represented by this enum. The
/// message parser uses dedicated `AuditMessage` variants where supported and
/// opaque `AuditMessage::Other` values otherwise.
#[derive(Copy, Debug, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum AuditEventType {
    Syscall,
    Path,
    Ipc,
    Socketcall,
    ConfigChange,
    Sockaddr,
    Cwd,
    Execve,
    IpcSetPerm,
    MqOpen,
    MqSendRecv,
    MqNotify,
    MqGetSetAttr,
    KernelOther,
    FdPair,
    ObjPid,
    Tty,
    Eoe,
    BprmFcaps,
    Capset,
    Mmap,
    NetfilterPkt,
    NetfilterCfg,
    Seccomp,
    Proctitle,
    FeatureChange,
    /// Kernel auditd replacement probe with a binary `pid_t` payload.
    Replace,
    KernModule,
    Fanotify,
    TimeInjOffset,
    TimeAdjNtpVal,
    Bpf,
    EventListener,
    UringOp,
    Openat2,
    DmCtrl,
    DmEvent,
    Fsopen,
    Avc,
    SelinuxErr,
    AvcPath,
    MacPolicyLoad,
    MacStatus,
    MacConfigChange,
    MacUnlblAllow,
    MacCipsov4Add,
    MacCipsov4Del,
    MacMapAdd,
    MacMapDel,
    MacIpsecAddSa,
    MacIpsecDelSa,
    MacIpsecAddSpd,
    MacIpsecDelSpd,
    MacIpsecEvent,
    MacUnlblStcAdd,
    MacUnlblStcDel,
    MacCalipsoAdd,
    MacCalipsoDel,
    IpeAccess,
    IpeConfigChange,
    IpePolicyLoad,
    LandlockAccess,
    LandlockDomain,
    MacTaskContexts,
    MacObjContexts,
    AnomPromiscuous,
    AnomAbend,
    AnomLink,
    AnomCreat,
    IntegrityData,
    IntegrityMetadata,
    IntegrityStatus,
    IntegrityHash,
    IntegrityPcr,
    IntegrityRule,
    IntegrityEvmXattr,
    IntegrityPolicyRule,
    IntegrityUserspace,
    Kernel,
    /// An audit message type without a dedicated variant.
    Unknown(u16),
}

impl From<u16> for AuditEventType {
    fn from(value: u16) -> Self {
        use self::AuditEventType::*;
        match value {
            AUDIT_SYSCALL => Syscall,
            AUDIT_PATH => Path,
            AUDIT_IPC => Ipc,
            AUDIT_SOCKETCALL => Socketcall,
            AUDIT_CONFIG_CHANGE => ConfigChange,
            AUDIT_SOCKADDR => Sockaddr,
            AUDIT_CWD => Cwd,
            AUDIT_EXECVE => Execve,
            AUDIT_IPC_SET_PERM => IpcSetPerm,
            AUDIT_MQ_OPEN => MqOpen,
            AUDIT_MQ_SENDRECV => MqSendRecv,
            AUDIT_MQ_NOTIFY => MqNotify,
            AUDIT_MQ_GETSETATTR => MqGetSetAttr,
            AUDIT_KERNEL_OTHER => KernelOther,
            AUDIT_FD_PAIR => FdPair,
            AUDIT_OBJ_PID => ObjPid,
            AUDIT_TTY => Tty,
            AUDIT_EOE => Eoe,
            AUDIT_BPRM_FCAPS => BprmFcaps,
            AUDIT_CAPSET => Capset,
            AUDIT_MMAP => Mmap,
            AUDIT_NETFILTER_PKT => NetfilterPkt,
            AUDIT_NETFILTER_CFG => NetfilterCfg,
            AUDIT_SECCOMP => Seccomp,
            AUDIT_PROCTITLE => Proctitle,
            AUDIT_FEATURE_CHANGE => FeatureChange,
            AUDIT_REPLACE => Replace,
            AUDIT_KERN_MODULE => KernModule,
            AUDIT_FANOTIFY => Fanotify,
            AUDIT_TIME_INJOFFSET => TimeInjOffset,
            AUDIT_TIME_ADJNTPVAL => TimeAdjNtpVal,
            AUDIT_BPF => Bpf,
            AUDIT_EVENT_LISTENER => EventListener,
            AUDIT_URINGOP => UringOp,
            AUDIT_OPENAT2 => Openat2,
            AUDIT_DM_CTRL => DmCtrl,
            AUDIT_DM_EVENT => DmEvent,
            AUDIT_FSOPEN => Fsopen,
            AUDIT_AVC => Avc,
            AUDIT_SELINUX_ERR => SelinuxErr,
            AUDIT_AVC_PATH => AvcPath,
            AUDIT_MAC_POLICY_LOAD => MacPolicyLoad,
            AUDIT_MAC_STATUS => MacStatus,
            AUDIT_MAC_CONFIG_CHANGE => MacConfigChange,
            AUDIT_MAC_UNLBL_ALLOW => MacUnlblAllow,
            AUDIT_MAC_CIPSOV4_ADD => MacCipsov4Add,
            AUDIT_MAC_CIPSOV4_DEL => MacCipsov4Del,
            AUDIT_MAC_MAP_ADD => MacMapAdd,
            AUDIT_MAC_MAP_DEL => MacMapDel,
            AUDIT_MAC_IPSEC_ADDSA => MacIpsecAddSa,
            AUDIT_MAC_IPSEC_DELSA => MacIpsecDelSa,
            AUDIT_MAC_IPSEC_ADDSPD => MacIpsecAddSpd,
            AUDIT_MAC_IPSEC_DELSPD => MacIpsecDelSpd,
            AUDIT_MAC_IPSEC_EVENT => MacIpsecEvent,
            AUDIT_MAC_UNLBL_STCADD => MacUnlblStcAdd,
            AUDIT_MAC_UNLBL_STCDEL => MacUnlblStcDel,
            AUDIT_MAC_CALIPSO_ADD => MacCalipsoAdd,
            AUDIT_MAC_CALIPSO_DEL => MacCalipsoDel,
            AUDIT_IPE_ACCESS => IpeAccess,
            AUDIT_IPE_CONFIG_CHANGE => IpeConfigChange,
            AUDIT_IPE_POLICY_LOAD => IpePolicyLoad,
            AUDIT_LANDLOCK_ACCESS => LandlockAccess,
            AUDIT_LANDLOCK_DOMAIN => LandlockDomain,
            AUDIT_MAC_TASK_CONTEXTS => MacTaskContexts,
            AUDIT_MAC_OBJ_CONTEXTS => MacObjContexts,
            AUDIT_ANOM_PROMISCUOUS => AnomPromiscuous,
            AUDIT_ANOM_ABEND => AnomAbend,
            AUDIT_ANOM_LINK => AnomLink,
            AUDIT_ANOM_CREAT => AnomCreat,
            AUDIT_INTEGRITY_DATA => IntegrityData,
            AUDIT_INTEGRITY_METADATA => IntegrityMetadata,
            AUDIT_INTEGRITY_STATUS => IntegrityStatus,
            AUDIT_INTEGRITY_HASH => IntegrityHash,
            AUDIT_INTEGRITY_PCR => IntegrityPcr,
            AUDIT_INTEGRITY_RULE => IntegrityRule,
            AUDIT_INTEGRITY_EVM_XATTR => IntegrityEvmXattr,
            AUDIT_INTEGRITY_POLICY_RULE => IntegrityPolicyRule,
            AUDIT_INTEGRITY_USERSPACE => IntegrityUserspace,
            AUDIT_KERNEL => Kernel,
            _ => Unknown(value),
        }
    }
}

impl From<AuditEventType> for u16 {
    fn from(value: AuditEventType) -> Self {
        use self::AuditEventType::*;
        match value {
            Syscall => AUDIT_SYSCALL,
            Path => AUDIT_PATH,
            Ipc => AUDIT_IPC,
            Socketcall => AUDIT_SOCKETCALL,
            ConfigChange => AUDIT_CONFIG_CHANGE,
            Sockaddr => AUDIT_SOCKADDR,
            Cwd => AUDIT_CWD,
            Execve => AUDIT_EXECVE,
            IpcSetPerm => AUDIT_IPC_SET_PERM,
            MqOpen => AUDIT_MQ_OPEN,
            MqSendRecv => AUDIT_MQ_SENDRECV,
            MqNotify => AUDIT_MQ_NOTIFY,
            MqGetSetAttr => AUDIT_MQ_GETSETATTR,
            KernelOther => AUDIT_KERNEL_OTHER,
            FdPair => AUDIT_FD_PAIR,
            ObjPid => AUDIT_OBJ_PID,
            Tty => AUDIT_TTY,
            Eoe => AUDIT_EOE,
            BprmFcaps => AUDIT_BPRM_FCAPS,
            Capset => AUDIT_CAPSET,
            Mmap => AUDIT_MMAP,
            NetfilterPkt => AUDIT_NETFILTER_PKT,
            NetfilterCfg => AUDIT_NETFILTER_CFG,
            Seccomp => AUDIT_SECCOMP,
            Proctitle => AUDIT_PROCTITLE,
            FeatureChange => AUDIT_FEATURE_CHANGE,
            Replace => AUDIT_REPLACE,
            KernModule => AUDIT_KERN_MODULE,
            Fanotify => AUDIT_FANOTIFY,
            TimeInjOffset => AUDIT_TIME_INJOFFSET,
            TimeAdjNtpVal => AUDIT_TIME_ADJNTPVAL,
            Bpf => AUDIT_BPF,
            EventListener => AUDIT_EVENT_LISTENER,
            UringOp => AUDIT_URINGOP,
            Openat2 => AUDIT_OPENAT2,
            DmCtrl => AUDIT_DM_CTRL,
            DmEvent => AUDIT_DM_EVENT,
            Fsopen => AUDIT_FSOPEN,
            Avc => AUDIT_AVC,
            SelinuxErr => AUDIT_SELINUX_ERR,
            AvcPath => AUDIT_AVC_PATH,
            MacPolicyLoad => AUDIT_MAC_POLICY_LOAD,
            MacStatus => AUDIT_MAC_STATUS,
            MacConfigChange => AUDIT_MAC_CONFIG_CHANGE,
            MacUnlblAllow => AUDIT_MAC_UNLBL_ALLOW,
            MacCipsov4Add => AUDIT_MAC_CIPSOV4_ADD,
            MacCipsov4Del => AUDIT_MAC_CIPSOV4_DEL,
            MacMapAdd => AUDIT_MAC_MAP_ADD,
            MacMapDel => AUDIT_MAC_MAP_DEL,
            MacIpsecAddSa => AUDIT_MAC_IPSEC_ADDSA,
            MacIpsecDelSa => AUDIT_MAC_IPSEC_DELSA,
            MacIpsecAddSpd => AUDIT_MAC_IPSEC_ADDSPD,
            MacIpsecDelSpd => AUDIT_MAC_IPSEC_DELSPD,
            MacIpsecEvent => AUDIT_MAC_IPSEC_EVENT,
            MacUnlblStcAdd => AUDIT_MAC_UNLBL_STCADD,
            MacUnlblStcDel => AUDIT_MAC_UNLBL_STCDEL,
            MacCalipsoAdd => AUDIT_MAC_CALIPSO_ADD,
            MacCalipsoDel => AUDIT_MAC_CALIPSO_DEL,
            IpeAccess => AUDIT_IPE_ACCESS,
            IpeConfigChange => AUDIT_IPE_CONFIG_CHANGE,
            IpePolicyLoad => AUDIT_IPE_POLICY_LOAD,
            LandlockAccess => AUDIT_LANDLOCK_ACCESS,
            LandlockDomain => AUDIT_LANDLOCK_DOMAIN,
            MacTaskContexts => AUDIT_MAC_TASK_CONTEXTS,
            MacObjContexts => AUDIT_MAC_OBJ_CONTEXTS,
            AnomPromiscuous => AUDIT_ANOM_PROMISCUOUS,
            AnomAbend => AUDIT_ANOM_ABEND,
            AnomLink => AUDIT_ANOM_LINK,
            AnomCreat => AUDIT_ANOM_CREAT,
            IntegrityData => AUDIT_INTEGRITY_DATA,
            IntegrityMetadata => AUDIT_INTEGRITY_METADATA,
            IntegrityStatus => AUDIT_INTEGRITY_STATUS,
            IntegrityHash => AUDIT_INTEGRITY_HASH,
            IntegrityPcr => AUDIT_INTEGRITY_PCR,
            IntegrityRule => AUDIT_INTEGRITY_RULE,
            IntegrityEvmXattr => AUDIT_INTEGRITY_EVM_XATTR,
            IntegrityPolicyRule => AUDIT_INTEGRITY_POLICY_RULE,
            IntegrityUserspace => AUDIT_INTEGRITY_USERSPACE,
            Kernel => AUDIT_KERNEL,
            Unknown(value) => value,
        }
    }
}
