//! A borrowed, zero-padded view of code for the external decoder.

use m68000::memory_access::MemoryAccess;

/// Code as the decoder may read it: every byte past the end is zero.
///
/// `m68000` panics when an extension word cannot be fetched rather than failing
/// the decode, so it must never see the end of a buffer. This supplies the
/// missing bytes without copying the image, and keeps the real addresses, which
/// PC-relative operands are resolved against.
///
/// The padding is not evidence. A caller must still check that the decoded range
/// lies inside the code, so a truncated instruction is refused.
pub(crate) struct CodeView<'a>(pub(crate) &'a [u8]);

impl CodeView<'_> {
    fn byte(&self, address: u32) -> u8 {
        usize::try_from(address)
            .ok()
            .and_then(|index| self.0.get(index))
            .copied()
            .unwrap_or(0)
    }
}

impl MemoryAccess for CodeView<'_> {
    fn get_byte(&mut self, address: u32) -> Option<u8> {
        Some(self.byte(address))
    }

    fn get_word(&mut self, address: u32) -> Option<u16> {
        let low = address.checked_add(1).map_or(0, |next| self.byte(next));
        Some(u16::from_be_bytes([self.byte(address), low]))
    }

    fn set_byte(&mut self, _: u32, _: u8) -> Option<()> {
        None
    }

    fn set_word(&mut self, _: u32, _: u16) -> Option<()> {
        None
    }

    fn reset_instruction(&mut self) {}
}
