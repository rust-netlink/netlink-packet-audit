// SPDX-License-Identifier: MIT

const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const AUDIT_ARCH_ALPHA: u32 = 0xC000_9026;
const AUDIT_ARCH_ARCOMPACT: u32 = 0x4000_005D;
const AUDIT_ARCH_ARCOMPACTBE: u32 = 0x0000_005D;
const AUDIT_ARCH_ARCV2: u32 = 0x4000_00C3;
const AUDIT_ARCH_ARCV2BE: u32 = 0x0000_00C3;
const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
const AUDIT_ARCH_ARMEB: u32 = 0x0000_0028;
const AUDIT_ARCH_C6X: u32 = 0x4000_008C;
const AUDIT_ARCH_C6XBE: u32 = 0x0000_008C;
const AUDIT_ARCH_CRIS: u32 = 0x4000_004C;
const AUDIT_ARCH_CSKY: u32 = 0x4000_00FC;
const AUDIT_ARCH_FRV: u32 = 0x0000_5441;
const AUDIT_ARCH_H8300: u32 = 0x0000_002E;
const AUDIT_ARCH_HEXAGON: u32 = 0x0000_00A4;
const AUDIT_ARCH_I386: u32 = 0x4000_0003;
const AUDIT_ARCH_IA64: u32 = 0xC000_0032;
const AUDIT_ARCH_LOONGARCH32: u32 = 0x4000_0102;
const AUDIT_ARCH_LOONGARCH64: u32 = 0xC000_0102;
const AUDIT_ARCH_M32R: u32 = 0x0000_0058;
const AUDIT_ARCH_M68K: u32 = 0x0000_0004;
const AUDIT_ARCH_MICROBLAZE: u32 = 0x0000_00BD;
const AUDIT_ARCH_MIPS: u32 = 0x0000_0008;
const AUDIT_ARCH_MIPS64: u32 = 0x8000_0008;
const AUDIT_ARCH_MIPS64N32: u32 = 0xA000_0008;
const AUDIT_ARCH_MIPSEL: u32 = 0x4000_0008;
const AUDIT_ARCH_MIPSEL64: u32 = 0xC000_0008;
const AUDIT_ARCH_MIPSEL64N32: u32 = 0xE000_0008;
const AUDIT_ARCH_NDS32: u32 = 0x4000_00A7;
const AUDIT_ARCH_NDS32BE: u32 = 0x0000_00A7;
const AUDIT_ARCH_NIOS2: u32 = 0x4000_0071;
const AUDIT_ARCH_OPENRISC: u32 = 0x0000_005C;
const AUDIT_ARCH_PARISC: u32 = 0x0000_000F;
const AUDIT_ARCH_PARISC64: u32 = 0x8000_000F;
const AUDIT_ARCH_PPC: u32 = 0x0000_0014;
const AUDIT_ARCH_PPC64: u32 = 0x8000_0015;
const AUDIT_ARCH_PPC64LE: u32 = 0xC000_0015;
const AUDIT_ARCH_RISCV32: u32 = 0x4000_00F3;
const AUDIT_ARCH_RISCV64: u32 = 0xC000_00F3;
const AUDIT_ARCH_S390: u32 = 0x0000_0016;
const AUDIT_ARCH_S390X: u32 = 0x8000_0016;
const AUDIT_ARCH_SH: u32 = 0x0000_002A;
const AUDIT_ARCH_SH64: u32 = 0x8000_002A;
const AUDIT_ARCH_SHEL: u32 = 0x4000_002A;
const AUDIT_ARCH_SHEL64: u32 = 0xC000_002A;
const AUDIT_ARCH_SPARC: u32 = 0x0000_0002;
const AUDIT_ARCH_SPARC64: u32 = 0x8000_002B;
const AUDIT_ARCH_TILEGX: u32 = 0xC000_00BF;
const AUDIT_ARCH_TILEGX32: u32 = 0x4000_00BF;
const AUDIT_ARCH_TILEPRO: u32 = 0x4000_00BC;
const AUDIT_ARCH_UNICORE: u32 = 0x4000_006E;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_XTENSA: u32 = 0x0000_005E;

/// A Linux audit architecture identifier.
///
/// These values are the `AUDIT_ARCH_*` constants from the Linux UAPI. The
/// value identifies an architecture ABI, including syscall bitness, byte
/// order, and calling-convention flags, rather than only a CPU architecture.
/// Unknown values are preserved in [`AuditArch::Other`].
#[derive(Copy, Debug, PartialEq, Eq, Clone, Hash)]
#[non_exhaustive]
pub enum AuditArch {
    I386,
    X86_64,
    Aarch64,
    Alpha,
    Arcompact,
    Arcompactbe,
    Arcv2,
    Arcv2be,
    Arm,
    Armeb,
    C6x,
    C6xbe,
    Cris,
    Csky,
    Frv,
    H8300,
    Hexagon,
    Ia64,
    Loongarch32,
    Loongarch64,
    M32r,
    M68k,
    Microblaze,
    Mips,
    Mips64,
    Mips64N32,
    Mipsel,
    Mipsel64,
    Mipsel64N32,
    Nds32,
    Nds32be,
    Nios2,
    Openrisc,
    Parisc,
    Parisc64,
    Ppc,
    Ppc64,
    Ppc64le,
    Riscv32,
    Riscv64,
    S390,
    S390x,
    Sh,
    Sh64,
    Shel,
    Shel64,
    Sparc,
    Sparc64,
    Tilegx,
    Tilegx32,
    Tilepro,
    Unicore,
    Xtensa,
    Other(u32),
}

impl AuditArch {
    /// Return the raw Linux audit architecture value.
    pub const fn bits(self) -> u32 {
        match self {
            Self::I386 => AUDIT_ARCH_I386,
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
            Self::Alpha => AUDIT_ARCH_ALPHA,
            Self::Arcompact => AUDIT_ARCH_ARCOMPACT,
            Self::Arcompactbe => AUDIT_ARCH_ARCOMPACTBE,
            Self::Arcv2 => AUDIT_ARCH_ARCV2,
            Self::Arcv2be => AUDIT_ARCH_ARCV2BE,
            Self::Arm => AUDIT_ARCH_ARM,
            Self::Armeb => AUDIT_ARCH_ARMEB,
            Self::C6x => AUDIT_ARCH_C6X,
            Self::C6xbe => AUDIT_ARCH_C6XBE,
            Self::Cris => AUDIT_ARCH_CRIS,
            Self::Csky => AUDIT_ARCH_CSKY,
            Self::Frv => AUDIT_ARCH_FRV,
            Self::H8300 => AUDIT_ARCH_H8300,
            Self::Hexagon => AUDIT_ARCH_HEXAGON,
            Self::Ia64 => AUDIT_ARCH_IA64,
            Self::Loongarch32 => AUDIT_ARCH_LOONGARCH32,
            Self::Loongarch64 => AUDIT_ARCH_LOONGARCH64,
            Self::M32r => AUDIT_ARCH_M32R,
            Self::M68k => AUDIT_ARCH_M68K,
            Self::Microblaze => AUDIT_ARCH_MICROBLAZE,
            Self::Mips => AUDIT_ARCH_MIPS,
            Self::Mips64 => AUDIT_ARCH_MIPS64,
            Self::Mips64N32 => AUDIT_ARCH_MIPS64N32,
            Self::Mipsel => AUDIT_ARCH_MIPSEL,
            Self::Mipsel64 => AUDIT_ARCH_MIPSEL64,
            Self::Mipsel64N32 => AUDIT_ARCH_MIPSEL64N32,
            Self::Nds32 => AUDIT_ARCH_NDS32,
            Self::Nds32be => AUDIT_ARCH_NDS32BE,
            Self::Nios2 => AUDIT_ARCH_NIOS2,
            Self::Openrisc => AUDIT_ARCH_OPENRISC,
            Self::Parisc => AUDIT_ARCH_PARISC,
            Self::Parisc64 => AUDIT_ARCH_PARISC64,
            Self::Ppc => AUDIT_ARCH_PPC,
            Self::Ppc64 => AUDIT_ARCH_PPC64,
            Self::Ppc64le => AUDIT_ARCH_PPC64LE,
            Self::Riscv32 => AUDIT_ARCH_RISCV32,
            Self::Riscv64 => AUDIT_ARCH_RISCV64,
            Self::S390 => AUDIT_ARCH_S390,
            Self::S390x => AUDIT_ARCH_S390X,
            Self::Sh => AUDIT_ARCH_SH,
            Self::Sh64 => AUDIT_ARCH_SH64,
            Self::Shel => AUDIT_ARCH_SHEL,
            Self::Shel64 => AUDIT_ARCH_SHEL64,
            Self::Sparc => AUDIT_ARCH_SPARC,
            Self::Sparc64 => AUDIT_ARCH_SPARC64,
            Self::Tilegx => AUDIT_ARCH_TILEGX,
            Self::Tilegx32 => AUDIT_ARCH_TILEGX32,
            Self::Tilepro => AUDIT_ARCH_TILEPRO,
            Self::Unicore => AUDIT_ARCH_UNICORE,
            Self::Xtensa => AUDIT_ARCH_XTENSA,
            Self::Other(value) => value,
        }
    }
}

impl From<u32> for AuditArch {
    fn from(value: u32) -> Self {
        match value {
            AUDIT_ARCH_I386 => Self::I386,
            AUDIT_ARCH_X86_64 => Self::X86_64,
            AUDIT_ARCH_AARCH64 => Self::Aarch64,
            AUDIT_ARCH_ALPHA => Self::Alpha,
            AUDIT_ARCH_ARCOMPACT => Self::Arcompact,
            AUDIT_ARCH_ARCOMPACTBE => Self::Arcompactbe,
            AUDIT_ARCH_ARCV2 => Self::Arcv2,
            AUDIT_ARCH_ARCV2BE => Self::Arcv2be,
            AUDIT_ARCH_ARM => Self::Arm,
            AUDIT_ARCH_ARMEB => Self::Armeb,
            AUDIT_ARCH_C6X => Self::C6x,
            AUDIT_ARCH_C6XBE => Self::C6xbe,
            AUDIT_ARCH_CRIS => Self::Cris,
            AUDIT_ARCH_CSKY => Self::Csky,
            AUDIT_ARCH_FRV => Self::Frv,
            AUDIT_ARCH_H8300 => Self::H8300,
            AUDIT_ARCH_HEXAGON => Self::Hexagon,
            AUDIT_ARCH_IA64 => Self::Ia64,
            AUDIT_ARCH_LOONGARCH32 => Self::Loongarch32,
            AUDIT_ARCH_LOONGARCH64 => Self::Loongarch64,
            AUDIT_ARCH_M32R => Self::M32r,
            AUDIT_ARCH_M68K => Self::M68k,
            AUDIT_ARCH_MICROBLAZE => Self::Microblaze,
            AUDIT_ARCH_MIPS => Self::Mips,
            AUDIT_ARCH_MIPS64 => Self::Mips64,
            AUDIT_ARCH_MIPS64N32 => Self::Mips64N32,
            AUDIT_ARCH_MIPSEL => Self::Mipsel,
            AUDIT_ARCH_MIPSEL64 => Self::Mipsel64,
            AUDIT_ARCH_MIPSEL64N32 => Self::Mipsel64N32,
            AUDIT_ARCH_NDS32 => Self::Nds32,
            AUDIT_ARCH_NDS32BE => Self::Nds32be,
            AUDIT_ARCH_NIOS2 => Self::Nios2,
            AUDIT_ARCH_OPENRISC => Self::Openrisc,
            AUDIT_ARCH_PARISC => Self::Parisc,
            AUDIT_ARCH_PARISC64 => Self::Parisc64,
            AUDIT_ARCH_PPC => Self::Ppc,
            AUDIT_ARCH_PPC64 => Self::Ppc64,
            AUDIT_ARCH_PPC64LE => Self::Ppc64le,
            AUDIT_ARCH_RISCV32 => Self::Riscv32,
            AUDIT_ARCH_RISCV64 => Self::Riscv64,
            AUDIT_ARCH_S390 => Self::S390,
            AUDIT_ARCH_S390X => Self::S390x,
            AUDIT_ARCH_SH => Self::Sh,
            AUDIT_ARCH_SH64 => Self::Sh64,
            AUDIT_ARCH_SHEL => Self::Shel,
            AUDIT_ARCH_SHEL64 => Self::Shel64,
            AUDIT_ARCH_SPARC => Self::Sparc,
            AUDIT_ARCH_SPARC64 => Self::Sparc64,
            AUDIT_ARCH_TILEGX => Self::Tilegx,
            AUDIT_ARCH_TILEGX32 => Self::Tilegx32,
            AUDIT_ARCH_TILEPRO => Self::Tilepro,
            AUDIT_ARCH_UNICORE => Self::Unicore,
            AUDIT_ARCH_XTENSA => Self::Xtensa,
            value => Self::Other(value),
        }
    }
}

impl From<AuditArch> for u32 {
    fn from(value: AuditArch) -> Self {
        value.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::AuditArch;

    #[test]
    fn known_values_round_trip() {
        for (value, arch) in [
            (0x4000_0003, AuditArch::I386),
            (0xC000_003E, AuditArch::X86_64),
            (0xC000_00B7, AuditArch::Aarch64),
            (0xE000_0008, AuditArch::Mipsel64N32),
            (0xC000_0102, AuditArch::Loongarch64),
        ] {
            assert_eq!(AuditArch::from(value), arch);
            assert_eq!(arch.bits(), value);
            assert_eq!(u32::from(arch), value);
        }
    }

    #[test]
    fn unknown_values_are_preserved() {
        let arch = AuditArch::from(0x1234_5678);
        assert_eq!(arch, AuditArch::Other(0x1234_5678));
        assert_eq!(arch.bits(), 0x1234_5678);
        assert_eq!(u32::from(arch), 0x1234_5678);
    }
}
