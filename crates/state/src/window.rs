use borsh::{BorshDeserialize, BorshSerialize};

/// A replay window over increasing numbers (account nonces, channel
/// sequence numbers). Any unused number above `high - 64` is accepted, so a
/// proposer reordering a client's transactions within a block doesn't cause
/// spurious rejections. Bit `i` of `used` records whether `high - i` was used.
/// Zero is never valid.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub high: u64,
    pub used: u64,
}

impl Window {
    pub const SIZE: u64 = 64;

    /// Records `n` as used. Returns false if it was already used, is zero, or
    /// is below the window.
    pub fn use_number(&mut self, n: u64) -> bool {
        if n == 0 {
            return false;
        }
        if n > self.high {
            let shift = n - self.high;
            self.used = if shift >= Self::SIZE { 0 } else { self.used << shift };
            self.used |= 1;
            self.high = n;
            return true;
        }
        let d = self.high - n;
        if d >= Self::SIZE || (self.used >> d) & 1 == 1 {
            return false;
        }
        self.used |= 1 << d;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_reordering_within_the_window() {
        let mut w = Window::default();
        assert!(!w.use_number(0));
        assert!(w.use_number(6));
        assert!(w.use_number(5), "out of order but unused");
        assert!(!w.use_number(5), "replay");
        assert!(w.use_number(70));
        assert!(w.use_number(7), "70 - 63");
        assert!(!w.use_number(6), "below the window");
        assert!(!w.use_number(70));
        assert!(w.use_number(1_000_000), "jumping ahead is allowed");
        assert!(!w.use_number(70));
    }
}
