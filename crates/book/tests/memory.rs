//! Measurement (chunk 2): heap bytes per resting order, counted by a global
//! allocator. Its own test binary, so nothing else allocates concurrently.
//! A global allocator is unavoidably `unsafe`; this file is the only place
//! the workspace allows it.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use book::{Book, Fees, NewOrder};
use types::order::{OrderId, OrderKind, Side, Stp};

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
fn bytes_per_resting_order() {
    for (n, levels) in [(1_000_000u64, 1_000u64), (1_000_000, 100_000)] {
        let before = LIVE.load(Ordering::Relaxed);
        let mut book = Book::new(0, Fees::ZERO);
        let mut out = Vec::new();
        for i in 0..n {
            let side = if i % 2 == 0 { Side::Bid } else { Side::Ask };
            let price = if side == Side::Bid {
                1_000_000 - i % levels
            } else {
                1_000_001 + i % levels
            };
            let o = NewOrder {
                account: (i % 5_000) as u32,
                id: OrderId::Nonce(i + 1),
                side,
                kind: OrderKind::Limit,
                stp: Stp::CancelTaker,
                price_ticks: price,
                qty_lots: 1,
                expiry_height: u32::MAX,
            };
            book.place(o, 1, &mut out);
            out.clear();
        }
        let per = (LIVE.load(Ordering::Relaxed) - before) as f64 / n as f64;
        println!("{n} resting orders over {} levels: {per:.0} bytes/order", 2 * levels);
        assert!(per < 200.0, "{per:.0} bytes per order");
        drop(book);
    }
}
