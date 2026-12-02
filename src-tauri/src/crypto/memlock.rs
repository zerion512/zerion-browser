use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

pub struct LockedKey {
    bytes: Box<[u8; 32]>,
    locked: bool,
}

impl LockedKey {
    pub fn new(raw: [u8; 32]) -> Self {
        let mut boxed = Box::new(raw);
        let locked = platform::lock(boxed.as_mut_ptr(), boxed.len());
        Self {
            bytes: boxed,
            locked,
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn is_locked_in_ram(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            platform::unlock(self.bytes.as_mut_ptr(), self.bytes.len());
        }
    }
}

pub struct LockedSeed {
    page_ptr: *mut u8,
    page_len: usize,
    page_offset: usize,
    dedicated_page: bool,
    ram_locked: bool,
    kernel_encrypted: bool,
    cloaked_noaccess: bool,
    fallback: Box<[u8; 64]>,
    guard: Mutex<()>,
}

unsafe impl Send for LockedSeed {}
unsafe impl Sync for LockedSeed {}

impl LockedSeed {
    pub fn new(mut raw: [u8; 64]) -> Self {
        if let Some((ptr, len, offset, ram_locked, kernel_encrypted, cloaked_noaccess)) =
            platform::alloc_cloaked_seed(&raw)
        {
            raw.zeroize();
            return Self {
                page_ptr: ptr,
                page_len: len,
                page_offset: offset,
                dedicated_page: true,
                ram_locked,
                kernel_encrypted,
                cloaked_noaccess,
                fallback: Box::new([0u8; 64]),
                guard: Mutex::new(()),
            };
        }

        let mut boxed = Box::new(raw);
        raw.zeroize();
        let ram_locked = platform::lock(boxed.as_mut_ptr(), boxed.len());
        Self {
            page_ptr: core::ptr::null_mut(),
            page_len: 0,
            page_offset: 0,
            dedicated_page: false,
            ram_locked,
            kernel_encrypted: false,
            cloaked_noaccess: false,
            fallback: boxed,
            guard: Mutex::new(()),
        }
    }

    pub fn copy_out(&self) -> Zeroizing<[u8; 64]> {
        let _lock = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        if self.dedicated_page && !self.page_ptr.is_null() {
            return platform::read_cloaked_seed(
                self.page_ptr,
                self.page_len,
                self.page_offset,
                self.kernel_encrypted,
                self.cloaked_noaccess,
            );
        }
        Zeroizing::new(*self.fallback)
    }

    pub fn is_locked_in_ram(&self) -> bool {
        self.ram_locked
    }

    pub fn is_kernel_protected(&self) -> bool {
        self.kernel_encrypted
    }

    pub fn is_cloaked(&self) -> bool {
        self.cloaked_noaccess
    }
}

impl Drop for LockedSeed {
    fn drop(&mut self) {
        let _lock = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        if self.dedicated_page && !self.page_ptr.is_null() {
            platform::free_cloaked_seed(self.page_ptr, self.page_len, self.ram_locked);
            self.page_ptr = core::ptr::null_mut();
        } else {
            self.fallback.zeroize();
            if self.ram_locked {
                platform::unlock(self.fallback.as_mut_ptr(), self.fallback.len());
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use core::ffi::c_void;
    use rand::{rngs::OsRng, Rng, RngCore};
    use zeroize::Zeroizing;

    const PAGE_SIZE: usize = 4096;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;
    const CRYPTPROTECTMEMORY_SAME_PROCESS: u32 = 0x00;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
        fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn VirtualProtect(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_new_protect: u32,
            lpfl_old_protect: *mut u32,
        ) -> i32;
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectMemory(p_data_in: *mut c_void, cb_data_in: u32, dw_flags: u32) -> i32;
        fn CryptUnprotectMemory(p_data_in: *mut c_void, cb_data_in: u32, dw_flags: u32) -> i32;
    }

    pub fn lock(ptr: *mut u8, len: usize) -> bool {
        unsafe { VirtualLock(ptr as *mut c_void, len) != 0 }
    }

    pub fn unlock(ptr: *mut u8, len: usize) {
        unsafe {
            let _ = VirtualUnlock(ptr as *mut c_void, len);
        }
    }

    pub fn alloc_cloaked_seed(raw: &[u8; 64]) -> Option<(*mut u8, usize, usize, bool, bool, bool)> {
        unsafe {
            let mem = VirtualAlloc(
                core::ptr::null_mut(),
                PAGE_SIZE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            if mem.is_null() {
                return None;
            }
            let ptr = mem as *mut u8;
            let ram_locked = VirtualLock(mem, PAGE_SIZE) != 0;

            let page_slice = core::slice::from_raw_parts_mut(ptr, PAGE_SIZE);
            OsRng.fill_bytes(page_slice);

            let slot_count = (PAGE_SIZE - 64) / 16;
            let offset = OsRng.gen_range(0..slot_count) * 16;
            let key_ptr = ptr.add(offset);
            core::ptr::copy_nonoverlapping(raw.as_ptr(), key_ptr, 64);

            let kernel_encrypted =
                CryptProtectMemory(key_ptr as *mut c_void, 64, CRYPTPROTECTMEMORY_SAME_PROCESS)
                    != 0;

            let mut old_prot: u32 = 0;
            let cloaked = VirtualProtect(mem, PAGE_SIZE, PAGE_NOACCESS, &mut old_prot) != 0;
            Some((ptr, PAGE_SIZE, offset, ram_locked, kernel_encrypted, cloaked))
        }
    }

    pub fn read_cloaked_seed(
        ptr: *mut u8,
        len: usize,
        offset: usize,
        kernel_encrypted: bool,
        cloaked_noaccess: bool,
    ) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        unsafe {
            let mut old_prot: u32 = 0;
            if cloaked_noaccess {
                let _ = VirtualProtect(ptr as *mut c_void, len, PAGE_READWRITE, &mut old_prot);
            }
            let key_ptr = ptr.add(offset);
            if kernel_encrypted {
                let _ = CryptUnprotectMemory(
                    key_ptr as *mut c_void,
                    64,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                );
            }
            core::ptr::copy_nonoverlapping(key_ptr, out.as_mut_ptr(), 64);
            if kernel_encrypted {
                let _ = CryptProtectMemory(
                    key_ptr as *mut c_void,
                    64,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                );
            }
            if cloaked_noaccess {
                let _ = VirtualProtect(ptr as *mut c_void, len, PAGE_NOACCESS, &mut old_prot);
            }
        }
        out
    }

    pub fn free_cloaked_seed(ptr: *mut u8, len: usize, ram_locked: bool) {
        unsafe {
            let mut old_prot: u32 = 0;
            let _ = VirtualProtect(ptr as *mut c_void, len, PAGE_READWRITE, &mut old_prot);
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0u8);
            }
            if ram_locked {
                let _ = VirtualUnlock(ptr as *mut c_void, len);
            }
            let _ = VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
        }
    }
}

#[cfg(unix)]
mod platform {
    use zeroize::Zeroizing;

    extern "C" {
        fn mlock(addr: *const core::ffi::c_void, len: usize) -> i32;
        fn munlock(addr: *const core::ffi::c_void, len: usize) -> i32;
    }

    pub fn lock(ptr: *mut u8, len: usize) -> bool {
        unsafe { mlock(ptr as *const core::ffi::c_void, len) == 0 }
    }

    pub fn unlock(ptr: *mut u8, len: usize) {
        unsafe {
            let _ = munlock(ptr as *const core::ffi::c_void, len);
        }
    }

    pub fn alloc_cloaked_seed(_raw: &[u8; 64]) -> Option<(*mut u8, usize, usize, bool, bool, bool)> {
        None
    }

    pub fn read_cloaked_seed(
        _ptr: *mut u8,
        _len: usize,
        _offset: usize,
        _kernel_encrypted: bool,
        _cloaked_noaccess: bool,
    ) -> Zeroizing<[u8; 64]> {
        Zeroizing::new([0u8; 64])
    }

    pub fn free_cloaked_seed(_ptr: *mut u8, _len: usize, _ram_locked: bool) {}
}

#[cfg(not(any(target_os = "windows", unix)))]
mod platform {
    use zeroize::Zeroizing;

    pub fn lock(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub fn unlock(_ptr: *mut u8, _len: usize) {}

    pub fn alloc_cloaked_seed(_raw: &[u8; 64]) -> Option<(*mut u8, usize, usize, bool, bool, bool)> {
        None
    }

    pub fn read_cloaked_seed(
        _ptr: *mut u8,
        _len: usize,
        _offset: usize,
        _kernel_encrypted: bool,
        _cloaked_noaccess: bool,
    ) -> Zeroizing<[u8; 64]> {
        Zeroizing::new([0u8; 64])
    }

    pub fn free_cloaked_seed(_ptr: *mut u8, _len: usize, _ram_locked: bool) {}
}
