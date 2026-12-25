//! Reading numbers and pieces from data that comes from the network and may be cut off or wrong.

/// Takes things off the front of a slice and never goes past its end.
#[derive(Clone, Copy)]
pub struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (front, rest) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = rest;
        Some(front)
    }

    /// A number of `n` bytes, the highest byte first.
    pub fn number(&mut self, n: usize) -> Option<usize> {
        Some(self.take(n)?.iter().fold(0, |sum, &b| sum << 8 | b as usize))
    }

    /// A piece with its length in front of it. The length takes `n` bytes.
    pub fn part(&mut self, n: usize) -> Option<Bytes<'a>> {
        let length = self.number(n)?;
        Some(Bytes(self.take(length)?))
    }

    /// A number as QUIC writes it: the first two bits say how long it is.
    pub fn varint(&mut self) -> Option<usize> {
        let n = 1 << (self.0.first()? >> 6);
        Some(self.number(n)? & ((1u64 << (8 * n - 2)) - 1) as usize)
    }
}

/// Puts pieces that arrive in any order together again.
#[derive(Default)]
pub struct Puzzle(Vec<(usize, Vec<u8>)>);

impl Puzzle {
    pub fn add(&mut self, at: usize, piece: &[u8]) {
        if self.0.len() < 200 && at < 1 << 17 && !piece.is_empty() {
            self.0.push((at, piece.to_vec()));
            self.0.sort_by_key(|p| p.0);
        }
    }

    /// Everything from the start up to the first gap.
    pub fn front(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for (at, piece) in &self.0 {
            if *at > out.len() {
                break;
            }
            if let Some(more) = piece.get(out.len() - at..) {
                out.extend(more);
            }
        }
        out
    }
}
