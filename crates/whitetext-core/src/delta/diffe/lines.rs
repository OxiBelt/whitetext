//! The lines that differ between two texts.
//!
//! The lines that both texts have exactly once are the fixed points, as many
//! of them as are in the same order in both (a patience diff), and the
//! same is done between them again. Unlike the shortest edit script, that
//! takes a time that does not depend on how much the texts differ.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

/// How often parts are compared again in themselves.
const MAX_DEPTH: usize = 16;

/// The changes that make `new` of `old`, in order: lines of `old`, and the
/// lines of `new` that take their place. Between two changes there is a line
/// that both have.
pub(super) fn changes(old: &[&[u8]], new: &[&[u8]]) -> Vec<(Range<usize>, Range<usize>)> {
    // Equal lines get the same number.
    let mut numbers = BTreeMap::new();
    let mut number = |line| {
        let next = numbers.len();
        *numbers.entry(line).or_insert(next)
    };
    let old: Vec<usize> = old.iter().map(|&line| number(line)).collect();
    let new: Vec<usize> = new.iter().map(|&line| number(line)).collect();
    let mut seen = vec![Seen::default(); numbers.len()];
    let mut changes = Vec::new();
    // The parts to compare, the next one last.
    let mut parts = Vec::from([(0..old.len(), 0..new.len(), 0)]);
    while let Some((mut a, mut b, depth)) = parts.pop() {
        while !a.is_empty() && !b.is_empty() && old[a.start] == new[b.start] {
            a.start += 1;
            b.start += 1;
        }
        while !a.is_empty() && !b.is_empty() && old[a.end - 1] == new[b.end - 1] {
            a.end -= 1;
            b.end -= 1;
        }
        if a.is_empty() && b.is_empty() {
            continue;
        }
        let fixed = if a.is_empty() || b.is_empty() || depth == MAX_DEPTH {
            Vec::new()
        } else {
            fixed_points(&old, &new, &a, &b, &mut seen)
        };
        if fixed.is_empty() {
            changes.push((a, b));
            continue;
        }
        let mut end = (a.end, b.end);
        for &(x, y) in fixed.iter().rev() {
            parts.push((x + 1..end.0, y + 1..end.1, depth + 1));
            end = (x, y);
        }
        parts.push((a.start..end.0, b.start..end.1, depth + 1));
    }
    changes
}

/// How often a line is in each part, and where.
#[derive(Clone, Default)]
struct Seen {
    old: usize,
    new: usize,
    at: usize,
}

/// The longest sequence of lines that are once in each part, in the same
/// order in both. `seen` has every line as never seen, before and after.
fn fixed_points(
    old: &[usize],
    new: &[usize],
    a: &Range<usize>,
    b: &Range<usize>,
    seen: &mut [Seen],
) -> Vec<(usize, usize)> {
    for x in a.clone() {
        seen[old[x]].old += 1;
    }
    for y in b.clone() {
        seen[new[y]].new += 1;
        seen[new[y]].at = y;
    }
    let unique: Vec<_> = a
        .clone()
        .filter_map(|x| {
            let seen = &seen[old[x]];
            (seen.old == 1 && seen.new == 1).then_some((x, seen.at))
        })
        .collect();
    for &line in old[a.clone()].iter().chain(&new[b.clone()]) {
        seen[line] = Seen::default();
    }
    // The longest increasing subsequence: `ends[n]` is the pair that ends
    // the best sequence of n + 1 pairs so far, `before` its predecessors.
    let mut ends: Vec<usize> = Vec::new();
    let mut before = vec![None; unique.len()];
    for (index, &(_, y)) in unique.iter().enumerate() {
        let length = ends.partition_point(|&end| unique[end].1 < y);
        before[index] = length.checked_sub(1).map(|last| ends[last]);
        if length == ends.len() {
            ends.push(index);
        } else {
            ends[length] = index;
        }
    }
    let mut fixed = Vec::with_capacity(ends.len());
    let mut next = ends.last().copied();
    while let Some(index) = next {
        fixed.push(unique[index]);
        next = before[index];
    }
    fixed.reverse();
    fixed
}
