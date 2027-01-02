//! What every protocol reader shares.

/// Whether one direction of a connection still has something to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    NeedMore,
    /// Everything readable was read, or the rest is encrypted.
    Done,
    /// The bytes are not the protocol this reader knows.
    Unrecognized,
}

/// Checked reads over untrusted bytes.
#[derive(Clone, Copy)]
pub(super) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(length)?;
        self.0 = tail;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|bytes| bytes[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.bytes(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn u24(&mut self) -> Option<usize> {
        self.bytes(3).map(|bytes| {
            usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2])
        })
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.bytes(4)
            .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// A vector prefixed with a one byte length.
    pub fn vector8(&mut self) -> Option<Reader<'a>> {
        let length = self.u8()?;
        self.bytes(usize::from(length)).map(Reader)
    }

    /// A vector prefixed with a two byte length.
    pub fn vector16(&mut self) -> Option<Reader<'a>> {
        let length = self.u16()?;
        self.bytes(usize::from(length)).map(Reader)
    }

    /// A vector prefixed with a four byte length.
    pub fn vector32(&mut self) -> Option<Reader<'a>> {
        let length = usize::try_from(self.u32()?).ok()?;
        self.bytes(length).map(Reader)
    }

    pub fn u16_list(self) -> Vec<u16> {
        self.0
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect()
    }

    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// Significant bits of a big-endian integer.
pub(super) fn bit_length(integer: &[u8]) -> Option<usize> {
    let first = integer.iter().position(|byte| *byte != 0)?;
    Some((integer.len() - first) * 8 - integer[first].leading_zeros() as usize)
}

/// Text a peer sent, with every byte that is not printable ASCII escaped, so it
/// cannot carry control characters into an alert.
pub(super) fn printable(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_is_escaped() {
        assert_eq!(printable(b"api.example.com"), "api.example.com");
        assert_eq!(printable(b"a\n\x1b[31m\xff"), "a\\n\\x1b[31m\\xff");
    }

    #[test]
    fn bit_lengths_ignore_leading_zeros() {
        assert_eq!(bit_length(&[0, 0x7f, 0xff]), Some(15));
        assert_eq!(bit_length(&[0x80]), Some(8));
        assert_eq!(bit_length(&[0, 0]), None);
    }
}
