/************************************************************************************************
 * @file   reader.rs
 *
 * @brief  Bounds-checked cursor over untrusted packet bytes
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! Every hand-rolled parser reads through [`Reader`], never by indexing a slice. Each read
//! returns `None` past the end of the buffer, so a lying length field ends the parse
//! instead of panicking.

/// A forward cursor over a byte slice. Multi-byte reads are big-endian (network order)
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    /// The full buffer being read
    buf: &'a [u8],
    /// Offset of the next unread byte
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Start a reader at the beginning of `buf`
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Offset of the next unread byte
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Bytes left to read
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// True when every byte has been read
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The whole underlying buffer, for parsers that jump to absolute offsets
    pub fn buffer(&self) -> &'a [u8] {
        self.buf
    }

    /// Move to an absolute offset, `None` if it is past the end
    pub fn seek(&mut self, pos: usize) -> Option<()> {
        if pos > self.buf.len() {
            return None;
        }
        self.pos = pos;
        Some(())
    }

    /// Take the next `n` bytes
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    /// Skip the next `n` bytes
    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.bytes(n).map(|_| ())
    }

    /// Split off the next `n` bytes as their own reader, for length-prefixed blocks
    pub fn sub(&mut self, n: usize) -> Option<Reader<'a>> {
        self.bytes(n).map(Reader::new)
    }

    /// Take everything left
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Read one byte
    pub fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    /// Read a big-endian u16
    pub fn u16(&mut self) -> Option<u16> {
        self.array::<2>().map(u16::from_be_bytes)
    }

    /// Read a big-endian 24-bit length, as used by TLS handshake headers
    pub fn u24(&mut self) -> Option<u32> {
        self.array::<3>()
            .map(|b| u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    /// Read a big-endian u32
    pub fn u32(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_be_bytes)
    }

    /// Read exactly `N` bytes into an array
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_big_endian_fields() {
        let mut r = Reader::new(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a]);
        assert_eq!(r.u8(), Some(0x01));
        assert_eq!(r.u16(), Some(0x0203));
        assert_eq!(r.u24(), Some(0x040506));
        assert_eq!(r.u32(), Some(0x0708090a));
        assert!(r.is_empty());
    }

    #[test]
    fn short_reads_fail_without_moving() {
        let mut r = Reader::new(&[0xaa, 0xbb]);
        assert_eq!(r.u32(), None);
        assert_eq!(r.pos(), 0);
        assert_eq!(r.bytes(usize::MAX), None);
        assert_eq!(r.u16(), Some(0xaabb));
        assert_eq!(r.u8(), None);
    }

    #[test]
    fn sub_reader_is_bounded() {
        let mut r = Reader::new(&[3, 1, 2, 3, 9]);
        let len = r.u8().unwrap() as usize;
        let mut inner = r.sub(len).unwrap();
        assert_eq!(inner.rest(), &[1, 2, 3]);
        assert_eq!(inner.u8(), None);
        assert_eq!(r.u8(), Some(9));
    }

    #[test]
    fn seek_is_bounded() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.seek(3), Some(()));
        assert_eq!(r.seek(4), None);
        assert_eq!(r.pos(), 3);
    }
}
