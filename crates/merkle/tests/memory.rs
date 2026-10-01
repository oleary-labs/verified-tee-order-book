//! Measurement (chunk 4): heap bytes per leaf, counted by a global
//! allocator. A global allocator is unavoidably `unsafe`; test-only.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use detrand::Rng;
use merkle::{Key, Tree};
use types::hash::{Hash32, Sha256};

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

#[test]
fn bytes_per_leaf() {
    let mut r = Rng::new(1);
    let n = 1_000_000;
    let mut leaves: Vec<(Key, Hash32)> = (0..n)
        .map(|_| (std::array::from_fn(|_| r.next_u64() as u8), [1; 32]))
        .collect();
    leaves.sort_unstable_by_key(|x| x.0);
    let before = LIVE.load(Ordering::Relaxed);
    let tree = Tree::<Sha256>::from_sorted(&leaves);
    let per = (LIVE.load(Ordering::Relaxed) - before) as f64 / n as f64;
    println!("{n} leaves: {} nodes, {per:.0} bytes per leaf", tree.node_count());
    assert!(per < 300.0);
}
