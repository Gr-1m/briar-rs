use crate::error::Error;

/// Size of the reordering window in stream numbers.
pub const REORDERING_WINDOW_SIZE: usize = 32;

/// The stream numbers added to and removed from a window after a slide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub added: Vec<u64>,
    pub removed: Vec<u64>,
}

/// A 32-element sliding window of seen stream numbers.
pub struct ReorderingWindow {
    base: u64,
    seen: [bool; REORDERING_WINDOW_SIZE],
}

impl ReorderingWindow {
    pub fn new(base: u64, bitmap: [u8; REORDERING_WINDOW_SIZE / 8]) -> Result<Self, Error> {
        if base > u32::MAX as u64 + 1 {
            return Err(Error::WindowBase);
        }
        let mut seen = [false; REORDERING_WINDOW_SIZE];
        for (byte_index, byte) in bitmap.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    seen[byte_index * 8 + bit] = true;
                }
            }
        }
        Ok(Self { base, seen })
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn bitmap(&self) -> [u8; REORDERING_WINDOW_SIZE / 8] {
        let mut bitmap = [0u8; REORDERING_WINDOW_SIZE / 8];
        for (index, seen) in self.seen.iter().enumerate() {
            if *seen {
                bitmap[index / 8] |= 0x80 >> (index % 8);
            }
        }
        bitmap
    }

    pub fn unseen(&self) -> Vec<u64> {
        self.seen
            .iter()
            .enumerate()
            .filter(|(_, seen)| !**seen)
            .map(|(index, _)| self.base + index as u64)
            .collect()
    }

    pub fn set_seen(&mut self, index: u64) -> Result<Change, Error> {
        if index < self.base
            || index >= self.base + REORDERING_WINDOW_SIZE as u64
            || index > u32::MAX as u64
        {
            return Err(Error::WindowIndex);
        }
        let offset = (index - self.base) as usize;
        if self.seen[offset] {
            return Err(Error::WindowAlreadySeen);
        }
        self.seen[offset] = true;

        let mut slide = offset.saturating_sub(REORDERING_WINDOW_SIZE / 2 - 1);
        while slide < REORDERING_WINDOW_SIZE && self.seen[slide] {
            slide += 1;
        }
        if slide == REORDERING_WINDOW_SIZE {
            return Err(Error::WindowIndex);
        }
        if slide == 0 {
            return Ok(Change {
                added: Vec::new(),
                removed: vec![index],
            });
        }

        let mut added = Vec::with_capacity(slide);
        let mut removed = Vec::with_capacity(slide + 1);
        for i in 0..slide {
            if !self.seen[i] {
                removed.push(self.base + i as u64);
            }
            added.push(self.base + REORDERING_WINDOW_SIZE as u64 + i as u64);
        }
        removed.push(index);

        self.base += slide as u64;
        self.seen.copy_within(slide.., 0);
        for seen in &mut self.seen[REORDERING_WINDOW_SIZE - slide..] {
            *seen = false;
        }
        Ok(Change { added, removed })
    }
}
