use std::sync::Mutex;

struct CanaryPages {
    guard_pages: [*mut u8; 2],
    virgin_pages: [*mut u8; 2],
}

unsafe impl Send for CanaryPages {}

pub struct AntiDumpCanary {
    inner: Mutex<CanaryPages>,
    armed: bool,
}

unsafe impl Send for AntiDumpCanary {}
unsafe impl Sync for AntiDumpCanary {}

#[cfg(target_os = "windows")]
mod win_canary {
    use core::ffi::c_void;
    use rand::{rngs::OsRng, RngCore};

    const PAGE_SIZE: usize = 4096;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_GUARD: u32 = 0x100;

    #[repr(C)]
    struct MemoryBasicInformation {
        base_address: *mut c_void,
        allocation_base: *mut c_void,
        allocation_protect: u32,
        #[cfg(target_pointer_width = "64")]
        partition_id: u16,
        region_size: usize,
        state: u32,
        protect: u32,
        mem_type: u32,
    }

    #[repr(C)]
    struct PsapiWorkingSetExInformation {
        virtual_address: *mut c_void,
        virtual_attributes: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn VirtualAlloc(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
        fn VirtualProtect(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_new_protect: u32,
            lpfl_old_protect: *mut u32,
        ) -> i32;
        fn VirtualQuery(
            lp_address: *const c_void,
            lp_buffer: *mut MemoryBasicInformation,
            dw_length: usize,
        ) -> usize;
        fn K32QueryWorkingSetEx(h_process: isize, pv: *mut c_void, cb: u32) -> i32;
    }

    fn is_page_in_working_set(ptr: *mut u8) -> Option<bool> {
        let mut info = PsapiWorkingSetExInformation {
            virtual_address: ptr as *mut c_void,
            virtual_attributes: 0,
        };
        let ok = unsafe {
            K32QueryWorkingSetEx(
                GetCurrentProcess(),
                &mut info as *mut PsapiWorkingSetExInformation as *mut c_void,
                core::mem::size_of::<PsapiWorkingSetExInformation>() as u32,
            )
        };
        if ok == 0 {
            return None;
        }
        Some((info.virtual_attributes & 1) != 0)
    }

    pub fn create_traps() -> ([*mut u8; 2], [*mut u8; 2], bool) {
        let mut guard_pages = [core::ptr::null_mut(); 2];
        let mut virgin_pages = [core::ptr::null_mut(); 2];
        let mut ok_count = 0usize;
        let mut noise = [0u8; 64];

        for slot in &mut guard_pages {
            unsafe {
                let mem = VirtualAlloc(
                    core::ptr::null_mut(),
                    PAGE_SIZE,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                );
                if mem.is_null() {
                    continue;
                }
                OsRng.fill_bytes(&mut noise);
                core::ptr::copy_nonoverlapping(noise.as_ptr(), mem as *mut u8, 64);
                let mut old_prot: u32 = 0;
                if VirtualProtect(mem, PAGE_SIZE, PAGE_READWRITE | PAGE_GUARD, &mut old_prot) != 0 {
                    *slot = mem as *mut u8;
                    ok_count += 1;
                } else {
                    let _ = VirtualFree(mem, 0, MEM_RELEASE);
                }
            }
        }

        for slot in &mut virgin_pages {
            unsafe {
                let mem = VirtualAlloc(
                    core::ptr::null_mut(),
                    PAGE_SIZE,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                );
                if mem.is_null() {
                    continue;
                }
                let ptr = mem as *mut u8;
                if is_page_in_working_set(ptr) == Some(false) {
                    *slot = ptr;
                    ok_count += 1;
                } else {
                    let _ = VirtualFree(mem, 0, MEM_RELEASE);
                }
            }
        }

        (guard_pages, virgin_pages, ok_count > 0)
    }

    pub fn poll_tripped(guard_pages: &[*mut u8; 2], virgin_pages: &mut [*mut u8; 2]) -> bool {
        let mut tripped = false;

        for &ptr in guard_pages {
            if ptr.is_null() {
                continue;
            }
            unsafe {
                let mut mbi: MemoryBasicInformation = core::mem::zeroed();
                let res = VirtualQuery(
                    ptr as *const c_void,
                    &mut mbi,
                    core::mem::size_of::<MemoryBasicInformation>(),
                );
                if res != 0 && (mbi.protect & PAGE_GUARD) == 0 {
                    tripped = true;
                    let mut old_prot: u32 = 0;
                    let _ = VirtualProtect(
                        ptr as *mut c_void,
                        PAGE_SIZE,
                        PAGE_READWRITE | PAGE_GUARD,
                        &mut old_prot,
                    );
                }
            }
        }

        for slot in virgin_pages.iter_mut() {
            let ptr = *slot;
            if ptr.is_null() {
                continue;
            }
            if is_page_in_working_set(ptr) == Some(true) {
                tripped = true;
                unsafe {
                    let _ = VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
                    let fresh = VirtualAlloc(
                        core::ptr::null_mut(),
                        PAGE_SIZE,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE,
                    );
                    if !fresh.is_null() && is_page_in_working_set(fresh as *mut u8) == Some(false) {
                        *slot = fresh as *mut u8;
                    } else {
                        if !fresh.is_null() {
                            let _ = VirtualFree(fresh, 0, MEM_RELEASE);
                        }
                        *slot = core::ptr::null_mut();
                    }
                }
            }
        }

        tripped
    }

    pub fn release_traps(guard_pages: &mut [*mut u8; 2], virgin_pages: &mut [*mut u8; 2]) {
        for slot in guard_pages.iter_mut().chain(virgin_pages.iter_mut()) {
            if !slot.is_null() {
                unsafe {
                    let _ = VirtualFree(*slot as *mut c_void, 0, MEM_RELEASE);
                }
                *slot = core::ptr::null_mut();
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_canary {
    pub fn create_traps() -> ([*mut u8; 2], [*mut u8; 2], bool) {
        ([core::ptr::null_mut(); 2], [core::ptr::null_mut(); 2], false)
    }

    pub fn poll_tripped(_guard: &[*mut u8; 2], _virgin: &mut [*mut u8; 2]) -> bool {
        false
    }

    pub fn release_traps(_guard: &mut [*mut u8; 2], _virgin: &mut [*mut u8; 2]) {}
}

impl AntiDumpCanary {
    pub fn new() -> Self {
        let (guard_pages, virgin_pages, armed) = win_canary::create_traps();
        Self {
            inner: Mutex::new(CanaryPages {
                guard_pages,
                virgin_pages,
            }),
            armed,
        }
    }

    pub fn is_armed(&self) -> bool {
        self.armed
    }

    pub fn check_dump_tripwire(&self) -> bool {
        if !self.armed {
            return false;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let guard_copy = g.guard_pages;
        win_canary::poll_tripped(&guard_copy, &mut g.virgin_pages)
    }
}

impl Default for AntiDumpCanary {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AntiDumpCanary {
    fn drop(&mut self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut gp = g.guard_pages;
        let mut vp = g.virgin_pages;
        win_canary::release_traps(&mut gp, &mut vp);
        g.guard_pages = gp;
        g.virgin_pages = vp;
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn virgin_working_set_trap_triggers_on_read() {
        let canary = AntiDumpCanary::new();
        assert!(canary.is_armed());
        assert!(!canary.check_dump_tripwire());
        let ptr = {
            let g = canary.inner.lock().unwrap();
            g.virgin_pages[0]
        };
        if !ptr.is_null() {
            let _val = unsafe { core::ptr::read_volatile(ptr) };
            assert!(canary.check_dump_tripwire());
        }
    }
}
