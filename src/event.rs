// SPDX-License-Identifier: MIT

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
const AUDIT_REPLACE: u16 = 1329;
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
            Unknown(value) => value,
        }
    }
}
