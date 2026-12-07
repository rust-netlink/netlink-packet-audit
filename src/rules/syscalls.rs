// SPDX-License-Identifier: MIT

use netlink_packet_core::{parse_u32, DecodeError};

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct RuleSyscalls(pub(crate) Vec<u32>);

pub(crate) const BITMASK_SIZE: usize = 64;
const BITMASK_BYTE_LEN: usize = BITMASK_SIZE * 4;
const BITMASK_BIT_LEN: u32 = BITMASK_SIZE as u32 * 32;

impl RuleSyscalls {
    /// Parse the native-endian syscall bitmask payload.
    pub fn from_slice(slice: &[u8]) -> Result<Self, DecodeError> {
        if slice.len() != BITMASK_BYTE_LEN {
            return Err(DecodeError::from(format!(
                "invalid bitmask size: expected {} bytes got {}",
                BITMASK_BYTE_LEN,
                slice.len()
            )));
        }
        let mut mask = RuleSyscalls::new_zeroed();
        for (word, chunk) in mask.0.iter_mut().zip(slice.chunks_exact(4)) {
            *word = parse_u32(chunk)?;
        }
        Ok(mask)
    }

    pub fn new_zeroed() -> Self {
        RuleSyscalls(vec![0; BITMASK_SIZE])
    }

    pub fn new_maxed() -> Self {
        RuleSyscalls(vec![0xffff_ffff; BITMASK_SIZE])
    }

    /// Unset all the bits
    pub fn unset_all(&mut self) -> &mut Self {
        self.0 = vec![0; BITMASK_SIZE];
        self
    }

    /// Return `true` if all the syscalls are set, `false` otherwise
    pub fn is_all(&self) -> bool {
        self.0.iter().take(BITMASK_SIZE).all(|&w| w == 0xffff_ffff)
    }

    /// Set all the bits
    pub fn set_all(&mut self) -> &mut Self {
        self.0 = vec![0xffff_ffff; BITMASK_SIZE];
        self
    }

    /// Unset the bit corresponding to the given syscall
    pub fn unset(&mut self, syscall: u32) -> &mut Self {
        if let Some((word, mask)) = Self::syscall_coordinates(syscall) {
            self.0[word] &= !mask;
        }
        self
    }

    /// Set the bit corresponding to the given syscall
    pub fn set(&mut self, syscall: u32) -> &mut Self {
        if let Some((word, mask)) = Self::syscall_coordinates(syscall) {
            self.0[word] |= mask;
        }
        self
    }

    /// Check if the bit corresponding to the given syscall is set
    pub fn has(&self, syscall: u32) -> bool {
        match Self::syscall_coordinates(syscall) {
            Some((word, mask)) => self.0[word] & mask == mask,
            None => false,
        }
    }

    fn syscall_coordinates(syscall: u32) -> Option<(usize, u32)> {
        let word_index = syscall / 32;
        if word_index as usize >= BITMASK_SIZE {
            return None;
        }
        let mask = 0x0000_0001 << (syscall - word_index * 32);
        Some((word_index as usize, mask))
    }
}

// FIXME: There is a LOT of copy paste for those iterator implementations...
// This feels wrong but I could not figure out how to avoid it :(

#[non_exhaustive]
pub struct RuleSyscallsIter<T> {
    index: u32,
    syscalls: T,
}

impl IntoIterator for RuleSyscalls {
    type Item = u32;
    type IntoIter = RuleSyscallsIter<RuleSyscalls>;

    fn into_iter(self) -> Self::IntoIter {
        RuleSyscallsIter {
            index: 0,
            syscalls: self,
        }
    }
}

impl Iterator for RuleSyscallsIter<RuleSyscalls> {
    type Item = u32;
    fn next(&mut self) -> Option<Self::Item> {
        while self.index < BITMASK_BIT_LEN {
            let index = self.index;
            self.index += 1;
            if self.syscalls.has(index) {
                return Some(index);
            }
        }
        None
    }
}

impl<'a> IntoIterator for &'a RuleSyscalls {
    type Item = u32;
    type IntoIter = RuleSyscallsIter<&'a RuleSyscalls>;

    fn into_iter(self) -> Self::IntoIter {
        RuleSyscallsIter {
            index: 0,
            syscalls: self,
        }
    }
}

impl Iterator for RuleSyscallsIter<&RuleSyscalls> {
    type Item = u32;
    fn next(&mut self) -> Option<Self::Item> {
        while self.index < BITMASK_BIT_LEN {
            let index = self.index;
            self.index += 1;
            if self.syscalls.has(index) {
                return Some(index);
            }
        }
        None
    }
}

impl<'a> IntoIterator for &'a mut RuleSyscalls {
    type Item = u32;
    type IntoIter = RuleSyscallsIter<&'a mut RuleSyscalls>;

    fn into_iter(self) -> Self::IntoIter {
        RuleSyscallsIter {
            index: 0,
            syscalls: self,
        }
    }
}

impl Iterator for RuleSyscallsIter<&mut RuleSyscalls> {
    type Item = u32;
    fn next(&mut self) -> Option<Self::Item> {
        while self.index < BITMASK_BIT_LEN {
            let index = self.index;
            self.index += 1;
            if self.syscalls.has(index) {
                return Some(index);
            }
        }
        None
    }
}

#[cfg(test)]
mod test {
    use super::*;
    #[test]
    fn test_from_slice() {
        let s: Vec<u8> = vec![0xff; BITMASK_BYTE_LEN];
        let syscalls = RuleSyscalls::from_slice(&s[..]).unwrap();
        assert_eq!(syscalls.0, vec![0xffff_ffff; BITMASK_SIZE]);

        let s: Vec<u8> = vec![0; BITMASK_BYTE_LEN];
        let syscalls = RuleSyscalls::from_slice(&s[..]).unwrap();
        assert_eq!(syscalls.0, vec![0; BITMASK_SIZE]);
    }

    #[test]
    fn test_from_slice_native_endian() {
        let raw = (1..=BITMASK_SIZE as u32)
            .flat_map(u32::to_ne_bytes)
            .collect::<Vec<_>>();
        let syscalls = RuleSyscalls::from_slice(&raw).unwrap();
        assert_eq!(syscalls.0, (1..=BITMASK_SIZE as u32).collect::<Vec<_>>());
    }

    #[test]
    fn test_iter() {
        let s: Vec<u8> = vec![0xff; BITMASK_BYTE_LEN];
        let syscalls = RuleSyscalls::from_slice(&s[..]).unwrap();
        let mut iter = syscalls.into_iter();
        for i in 0..BITMASK_BIT_LEN {
            assert_eq!(i, iter.next().unwrap());
        }
        assert!(iter.next().is_none());

        let s: Vec<u8> = vec![0; BITMASK_BYTE_LEN];
        let syscalls = RuleSyscalls::from_slice(&s[..]).unwrap();
        let mut iter = syscalls.into_iter();
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_all_and_has() {
        let mut syscalls = RuleSyscalls::new_zeroed();
        assert!(!syscalls.is_all());
        assert!(!syscalls.has(0));
        syscalls.set(0);
        assert!(syscalls.has(0));

        syscalls.set_all();
        assert!(syscalls.is_all());
        assert!(syscalls.has(BITMASK_BIT_LEN - 1));

        syscalls.unset_all();
        assert!(!syscalls.is_all());
        assert!(!syscalls.has(0));

        assert!(RuleSyscalls::new_maxed().is_all());
    }

    #[test]
    fn test_out_of_range_is_ignored() {
        let mut syscalls = RuleSyscalls::new_zeroed();

        syscalls.set(BITMASK_BIT_LEN);
        syscalls.unset(BITMASK_BIT_LEN);
        syscalls.set(u32::MAX);
        syscalls.unset(u32::MAX);

        assert_eq!(syscalls.0, vec![0; BITMASK_SIZE]);
        assert!(!syscalls.has(BITMASK_BIT_LEN));
        assert!(!syscalls.has(u32::MAX));

        syscalls.set(BITMASK_BIT_LEN - 1);
        assert!(syscalls.has(BITMASK_BIT_LEN - 1));
    }

    #[test]
    fn test_set_unset() {
        let mut syscalls = RuleSyscalls::new_zeroed();
        for i in 0..BITMASK_BIT_LEN {
            syscalls.set(i);
        }
        assert_eq!(syscalls.0, vec![0xffff_ffff; BITMASK_SIZE]);
        for i in 0..BITMASK_BIT_LEN {
            syscalls.unset(BITMASK_BIT_LEN - 1 - i);
        }
        assert_eq!(syscalls.0, vec![0; BITMASK_SIZE]);
    }
}
