//! Zeroes memory as it is freed, for a host to install as its global allocator.
//! Passwords and recovery phrases pass through terminal, serialisation and
//! binding code whose copies cannot be wiped one at a time, but all of them are
//! freed through here. The desktop app has its own copy of this.
//!
//! What C libraries and system frameworks allocate does not pass through, and a
//! block is only wiped once it is freed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;

/// Larger blocks are left alone: they are mostly file contents, where zeroing
/// would cost the most.
const LARGEST_WIPED: usize = 64 * 1024;

pub struct WipeOnFree<A = System>(pub A);

// SAFETY: every block comes from the inner allocator with the caller's layout
// and goes back to it, and is only written to while it is still allocated.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe {
            if layout.size() <= LARGEST_WIPED {
                ptr::write_bytes(block, 0, layout.size());
                // Without this the compiler drops a write to memory about to be freed.
                zeroize::optimization_barrier(&block);
            }
            self.0.dealloc(block, layout);
        }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe {
            if layout.size() > LARGEST_WIPED {
                return self.0.realloc(block, layout, new_size);
            }
            // The inner realloc would free a block it moves without wiping it.
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            let new_block = self.0.alloc(new_layout);
            if !new_block.is_null() {
                ptr::copy_nonoverlapping(block, new_block, layout.size().min(new_size));
                self.dealloc(block, layout);
            }
            new_block
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Records each block as it arrives to be freed.
    #[derive(Default)]
    struct Freed(RefCell<Vec<Vec<u8>>>);

    unsafe impl GlobalAlloc for Freed {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            unsafe {
                let bytes = std::slice::from_raw_parts(block, layout.size());
                self.0.borrow_mut().push(bytes.to_vec());
                System.dealloc(block, layout);
            }
        }
    }

    fn filled(allocator: &WipeOnFree<Freed>, layout: Layout) -> *mut u8 {
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            ptr::write_bytes(block, b'x', layout.size());
            block
        }
    }

    #[test]
    fn a_freed_block_is_zeroed_up_to_the_limit() {
        for size in [1, 32, LARGEST_WIPED, LARGEST_WIPED + 1] {
            let allocator = WipeOnFree(Freed::default());
            let layout = Layout::from_size_align(size, 1).unwrap();
            let block = filled(&allocator, layout);
            unsafe { allocator.dealloc(block, layout) };

            let left = if size > LARGEST_WIPED { b'x' } else { 0 };
            assert_eq!(*allocator.0 .0.borrow(), [vec![left; size]], "{size}");
        }
    }

    #[test]
    fn a_resized_block_keeps_its_contents_and_leaves_none_behind() {
        for new_size in [8, 4096, LARGEST_WIPED * 2] {
            let allocator = WipeOnFree(Freed::default());
            let layout = Layout::from_size_align(64, 8).unwrap();
            let block = filled(&allocator, layout);
            unsafe {
                let moved = allocator.realloc(block, layout, new_size);
                assert!(!moved.is_null());
                let kept = std::slice::from_raw_parts(moved, new_size.min(64));
                assert!(kept.iter().all(|&byte| byte == b'x'), "{new_size}");
                assert_eq!(*allocator.0 .0.borrow(), [vec![0; 64]], "{new_size}");
                allocator.dealloc(moved, Layout::from_size_align(new_size, 8).unwrap());
            }
        }
    }
}
