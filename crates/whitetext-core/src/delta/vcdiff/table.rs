//! Instruction code tables (RFC 3284 §5.4 to §5.6) and the address caches
//! (§5.1).

use alloc::vec;
use alloc::vec::Vec;

/// What an instruction does.
pub(super) const NOOP: u8 = 0;
pub(super) const ADD: u8 = 1;
pub(super) const RUN: u8 = 2;
pub(super) const COPY: u8 = 3;

/// One instruction of a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Instruction {
    pub(super) kind: u8,
    /// The size, or 0 if it follows the code.
    pub(super) size: u8,
    /// The address mode of a `COPY`.
    pub(super) mode: u8,
}

const NOTHING: Instruction = Instruction {
    kind: NOOP,
    size: 0,
    mode: 0,
};

/// The two instructions of each code.
pub(super) type Codes = [[Instruction; 2]; 256];

/// The length of a code table as a string (§7).
pub(super) const TABLE_LENGTH: usize = 6 * 256;

/// A code table, with the sizes of the address caches it is made for.
pub(super) struct Table {
    pub(super) near: u8,
    /// In units of 256 slots.
    pub(super) same: u8,
    pub(super) codes: Codes,
}

/// The table that every decoder knows (§5.6).
pub(super) static DEFAULT: Table = Table {
    near: 4,
    same: 3,
    codes: default_codes(),
};

/// The sizes that the default table has codes for: `ADD` up to this one,
pub(super) const MAX_CODED_ADD: usize = 17;
/// and `COPY` from 4 up to this one.
pub(super) const MAX_CODED_COPY: usize = 18;

/// The code of an `ADD` whose size follows; the next ones are those of the
/// sizes from 1.
pub(super) const ADD_CODE: u8 = 1;

/// The code of a `COPY` in `mode` whose size follows; the next ones are
/// those of the sizes from 4.
pub(super) const fn copy_code(mode: u8) -> u8 {
    19 + 16 * mode
}

const fn default_codes() -> Codes {
    const fn instruction(kind: u8, size: u8, mode: u8) -> Instruction {
        Instruction { kind, size, mode }
    }
    let mut codes = [[NOTHING; 2]; 256];
    codes[0][0] = instruction(RUN, 0, 0);
    let mut size = 0;
    while size <= MAX_CODED_ADD as u8 {
        codes[ADD_CODE as usize + size as usize][0] = instruction(ADD, size, 0);
        size += 1;
    }
    let mut next = 19;
    let mut mode = 0;
    while mode <= 8 {
        codes[next][0] = instruction(COPY, 0, mode);
        next += 1;
        let mut size = 4;
        while size <= MAX_CODED_COPY as u8 {
            codes[next][0] = instruction(COPY, size, mode);
            next += 1;
            size += 1;
        }
        mode += 1;
    }
    mode = 0;
    while mode <= 8 {
        let mut add = 1;
        while add <= 4 {
            let mut copy = 4;
            while copy <= if mode < 6 { 6 } else { 4 } {
                codes[next] = [instruction(ADD, add, 0), instruction(COPY, copy, mode)];
                next += 1;
                copy += 1;
            }
            add += 1;
        }
        mode += 1;
    }
    mode = 0;
    while mode <= 8 {
        codes[next] = [instruction(COPY, 4, mode), instruction(ADD, 1, 0)];
        next += 1;
        mode += 1;
    }
    assert!(next == 256);
    codes
}

impl Table {
    /// The codes as a string: the kinds of all first instructions, those of
    /// all second ones, then the sizes and the modes (§7).
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let fields: [fn(&Instruction) -> u8; 3] = [|i| i.kind, |i| i.size, |i| i.mode];
        let mut bytes = Vec::with_capacity(TABLE_LENGTH);
        for field in fields {
            for which in 0..2 {
                bytes.extend(self.codes.iter().map(|code| field(&code[which])));
            }
        }
        bytes
    }

    /// The reverse of [`to_bytes`](Self::to_bytes); `None` for a wrong
    /// length, an unknown instruction or an address mode that these caches
    /// do not have.
    pub(super) fn from_bytes(near: u8, same: u8, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != TABLE_LENGTH {
            return None;
        }
        let modes = 2 + u16::from(near) + u16::from(same);
        let mut codes = [[NOTHING; 2]; 256];
        for (index, code) in codes.iter_mut().enumerate() {
            for (which, instruction) in code.iter_mut().enumerate() {
                let field = |n: usize| bytes[(2 * n + which) * 256 + index];
                *instruction = Instruction {
                    kind: field(0),
                    size: field(1),
                    mode: field(2),
                };
                if instruction.kind > COPY
                    || (instruction.kind == COPY && u16::from(instruction.mode) >= modes)
                {
                    return None;
                }
            }
        }
        Some(Self { near, same, codes })
    }
}

/// The addresses of the last copies of a window (§5.1).
pub(super) struct AddressCache {
    pub(super) near: Vec<u64>,
    next: usize,
    pub(super) same: Vec<u64>,
    /// The slots of `same` that are not 0, to clear only those: a window can
    /// be much shorter than the cache is large.
    used: Vec<usize>,
}

impl AddressCache {
    pub(super) fn new(table: &Table) -> Self {
        Self {
            near: vec![0; usize::from(table.near)],
            next: 0,
            same: vec![0; usize::from(table.same) * 256],
            used: Vec::new(),
        }
    }

    /// Starts a window.
    pub(super) fn reset(&mut self) {
        self.near.fill(0);
        self.next = 0;
        for slot in self.used.drain(..) {
            self.same[slot] = 0;
        }
    }

    /// The slot of `address` in `same`, if there is such a cache.
    pub(super) fn slot(&self, address: u64) -> Option<usize> {
        // The remainder is less than a `usize`.
        (!self.same.is_empty()).then(|| (address % self.same.len() as u64) as usize)
    }

    pub(super) fn update(&mut self, address: u64) {
        if let Some(near) = self.near.get_mut(self.next) {
            *near = address;
            self.next = (self.next + 1) % self.near.len();
        }
        if let Some(slot) = self.slot(address) {
            if self.same[slot] == 0 && address != 0 {
                self.used.push(slot);
            }
            self.same[slot] = address;
        }
    }
}
