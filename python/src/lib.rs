use hades_emu::{Context, Emu, EmuError, Hades, HookId, MemAccess, Reg, Snapshot};
use pyo3::buffer::PyBuffer;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use pyo3::{PyTraverseError, PyVisit, ffi};
use std::cell::{Cell, RefCell, UnsafeCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

create_exception!(hades, HadesError, PyException);

const REGS: [(&str, Reg); 26] = [
    ("RAX", Reg::RAX),
    ("RCX", Reg::RCX),
    ("RDX", Reg::RDX),
    ("RBX", Reg::RBX),
    ("RSP", Reg::RSP),
    ("RBP", Reg::RBP),
    ("RSI", Reg::RSI),
    ("RDI", Reg::RDI),
    ("R8", Reg::R8),
    ("R9", Reg::R9),
    ("R10", Reg::R10),
    ("R11", Reg::R11),
    ("R12", Reg::R12),
    ("R13", Reg::R13),
    ("R14", Reg::R14),
    ("R15", Reg::R15),
    ("RIP", Reg::RIP),
    ("RFLAGS", Reg::RFLAGS),
    ("FS_BASE", Reg::FsBase),
    ("GS_BASE", Reg::GsBase),
    ("ES", Reg::ES),
    ("CS", Reg::CS),
    ("SS", Reg::SS),
    ("DS", Reg::DS),
    ("FS", Reg::FS),
    ("GS", Reg::GS),
];

const ACCESS: [(&str, MemAccess); 9] = [
    ("READ", MemAccess::Read),
    ("WRITE", MemAccess::Write),
    ("FETCH", MemAccess::Fetch),
    ("READ_UNMAPPED", MemAccess::ReadUnmapped),
    ("WRITE_UNMAPPED", MemAccess::WriteUnmapped),
    ("FETCH_UNMAPPED", MemAccess::FetchUnmapped),
    ("READ_PROT", MemAccess::ReadProt),
    ("WRITE_PROT", MemAccess::WriteProt),
    ("FETCH_PROT", MemAccess::FetchProt),
];

fn access_id(a: MemAccess) -> usize {
    ACCESS.iter().position(|&(_, x)| x == a).unwrap_or(0)
}

fn reg(id: usize) -> PyResult<Reg> {
    REGS.get(id).map(|&(_, r)| r).ok_or_else(|| PyValueError::new_err(format!("invalid register id {id}")))
}

fn xmm_index(i: usize) -> PyResult<usize> {
    if i < 16 { Ok(i) } else { Err(PyValueError::new_err(format!("invalid xmm index {i}"))) }
}

fn to_err(e: EmuError) -> PyErr {
    Python::attach(|py| {
        let err = HadesError::new_err(e.to_string());
        let (kind, addr, size, rip, vector, intno, access, detail) = match &e {
            EmuError::Memory { access, addr, size, rip } => {
                ("memory", Some(*addr), Some(*size), Some(*rip), None, None, Some(access_id(*access)), None)
            }
            EmuError::Exception { vector, rip } => ("exception", None, None, Some(*rip), Some(*vector), None, None, None),
            EmuError::Interrupt { intno, rip } => ("interrupt", None, None, Some(*rip), None, Some(*intno), None, None),
            EmuError::Syscall { rip } => ("syscall", None, None, Some(*rip), None, None, None, None),
            EmuError::Unsupported { rip, text } => ("unsupported", None, None, Some(*rip), None, None, None, Some(text.clone())),
            EmuError::Translate { rip, msg } => ("translate", None, None, Some(*rip), None, None, None, Some(msg.clone())),
            EmuError::Map(m) => ("map", None, None, None, None, None, None, Some(m.clone())),
            EmuError::Busy => ("busy", None, None, None, None, None, None, None),
            EmuError::Init(m) => ("init", None, None, None, None, None, None, Some(m.clone())),
        };
        let v = err.value(py);
        let set = || -> PyResult<()> {
            v.setattr("kind", kind)?;
            v.setattr("addr", addr)?;
            v.setattr("size", size)?;
            v.setattr("rip", rip)?;
            v.setattr("vector", vector)?;
            v.setattr("intno", intno)?;
            v.setattr("access", access)?;
            v.setattr("detail", detail)?;
            Ok(())
        };
        match set() {
            Ok(()) => err,
            Err(e) => e,
        }
    })
}

struct Shared {
    obj: Cell<*mut ffi::PyObject>,
    current: Cell<*mut Emu>,
    error: RefCell<Option<PyErr>>,
    callbacks: RefCell<Vec<Option<Py<PyAny>>>>,
}

impl Shared {
    fn invoke<T>(
        &self,
        emu: &mut Emu,
        key: usize,
        default: T,
        f: impl for<'py> FnOnce(&Bound<'py, PyAny>, &Bound<'py, PyAny>) -> PyResult<T>,
    ) -> T {
        if self.error.borrow().is_some() {
            return default;
        }
        Python::attach(|py| {
            let Some(cb) = self.callbacks.borrow().get(key).and_then(|c| c.as_ref().map(|c| c.clone_ref(py))) else {
                return default;
            };
            let obj = unsafe { Bound::from_borrowed_ptr(py, self.obj.get()) };
            let prev = self.current.replace(emu as *mut Emu);
            let r = f(cb.bind(py), &obj);
            self.current.set(prev);
            match r {
                Ok(v) => v,
                Err(e) => {
                    self.error.borrow_mut().get_or_insert(e);
                    emu.emu_stop();
                    default
                }
            }
        })
    }
}

#[pyclass(unsendable, name = "Context", module = "hades")]
struct PyContext(Context);

#[pyclass(unsendable, name = "Snapshot", module = "hades")]
struct PySnapshot(Snapshot);

#[pyclass(unsendable, name = "Hades", module = "hades")]
struct PyHades {
    hades: UnsafeCell<Hades>,
    shared: Rc<Shared>,
    keys: RefCell<HashMap<HookId, usize>>,
}

impl PyHades {
    #[allow(clippy::mut_from_ref)]
    fn emu(&self) -> &mut Emu {
        let cur = self.shared.current.get();
        if cur.is_null() { unsafe { &mut *self.hades.get() } } else { unsafe { &mut *cur } }
    }

    fn register(&self, slf: &Bound<'_, Self>, callback: Py<PyAny>, add: impl FnOnce(&mut Emu, usize, Rc<Shared>) -> HookId) -> HookId {
        self.shared.obj.set(slf.as_ptr());
        let key = {
            let mut cbs = self.shared.callbacks.borrow_mut();
            cbs.push(Some(callback));
            cbs.len() - 1
        };
        let id = add(self.emu(), key, self.shared.clone());
        self.keys.borrow_mut().insert(id, key);
        id
    }
}

#[pymethods]
impl PyHades {
    #[new]
    fn new() -> PyResult<Self> {
        let hades = Hades::new().map_err(to_err)?;
        Ok(Self {
            hades: UnsafeCell::new(hades),
            shared: Rc::new(Shared {
                obj: Cell::new(std::ptr::null_mut()),
                current: Cell::new(std::ptr::null_mut()),
                error: RefCell::new(None),
                callbacks: RefCell::new(Vec::new()),
            }),
            keys: RefCell::new(HashMap::new()),
        })
    }

    fn mem_map(&self, addr: u64, size: u64, perms: u8) -> PyResult<()> {
        self.emu().mem_map(addr, size, perms).map_err(to_err)
    }

    fn mem_unmap(&self, addr: u64, size: u64) -> PyResult<()> {
        self.emu().mem_unmap(addr, size).map_err(to_err)
    }

    fn mem_protect(&self, addr: u64, size: u64, perms: u8) -> PyResult<()> {
        self.emu().mem_protect(addr, size, perms).map_err(to_err)
    }

    fn mem_regions(&self) -> Vec<(u64, u64, u8)> {
        self.emu().mem_regions()
    }

    fn mem_read<'py>(&self, py: Python<'py>, addr: u64, size: usize) -> PyResult<Bound<'py, PyBytes>> {
        let emu = self.emu();
        PyBytes::new_with(py, size, |buf| emu.mem_read(addr, buf).map_err(to_err))
    }

    fn mem_write(&self, addr: u64, data: PyBuffer<u8>) -> PyResult<()> {
        if !data.is_c_contiguous() {
            return Err(PyValueError::new_err("buffer must be contiguous"));
        }
        let bytes = unsafe { std::slice::from_raw_parts(data.buf_ptr() as *const u8, data.len_bytes()) };
        self.emu().mem_write(addr, bytes).map_err(to_err)
    }

    fn reg_read(&self, reg_id: usize) -> PyResult<u64> {
        Ok(self.emu().reg_read(reg(reg_id)?))
    }

    fn reg_write(&self, reg_id: usize, value: u64) -> PyResult<()> {
        self.emu().reg_write(reg(reg_id)?, value);
        Ok(())
    }

    fn xmm_read(&self, index: usize) -> PyResult<u128> {
        Ok(self.emu().xmm_read(xmm_index(index)?))
    }

    fn xmm_write(&self, index: usize, value: u128) -> PyResult<()> {
        self.emu().xmm_write(xmm_index(index)?, value);
        Ok(())
    }

    #[pyo3(signature = (begin, until, timeout_us=0, count=0))]
    fn emu_start(&self, begin: u64, until: u64, timeout_us: u64, count: u64) -> PyResult<()> {
        let nested = !self.shared.current.get().is_null();
        if !nested {
            self.shared.error.replace(None);
        }
        let timeout = (timeout_us > 0).then(|| Duration::from_micros(timeout_us));
        let r = self.emu().emu_start(begin, until, timeout, count);
        if !nested && let Some(e) = self.shared.error.take() {
            return Err(e);
        }
        r.map_err(to_err)
    }

    fn emu_stop(&self) {
        self.emu().emu_stop();
    }

    #[pyo3(signature = (callback, begin=1, end=0))]
    fn add_code_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>, begin: u64, end: u64) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_code_hook(begin, end, move |e, addr, size| s.invoke(e, key, (), |cb, obj| cb.call1((obj, addr, size)).map(drop)))
        })
    }

    #[pyo3(signature = (callback, begin=1, end=0))]
    fn add_block_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>, begin: u64, end: u64) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_block_hook(begin, end, move |e, addr, size| s.invoke(e, key, (), |cb, obj| cb.call1((obj, addr, size)).map(drop)))
        })
    }

    #[pyo3(signature = (callback, mask=hades_emu::HOOK_MEM_READ | hades_emu::HOOK_MEM_WRITE, begin=1, end=0))]
    fn add_mem_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>, mask: u8, begin: u64, end: u64) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_mem_hook(mask, begin, end, move |e, access, addr, size, value| {
                s.invoke(e, key, (), |cb, obj| cb.call1((obj, access_id(access), addr, size, value)).map(drop))
            })
        })
    }

    fn add_invalid_mem_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_invalid_mem_hook(move |e, access, addr, size, value| {
                s.invoke(e, key, false, |cb, obj| cb.call1((obj, access_id(access), addr, size, value))?.is_truthy())
            })
        })
    }

    fn add_intr_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_intr_hook(move |e, n| s.invoke(e, key, (), |cb, obj| cb.call1((obj, n)).map(drop)))
        })
    }

    fn add_syscall_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_syscall_hook(move |e| s.invoke(e, key, (), |cb, obj| cb.call1((obj,)).map(drop)))
        })
    }

    fn add_cpuid_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_cpuid_hook(move |e, leaf, sub| {
                s.invoke(e, key, None, |cb, obj| {
                    let r: Option<(u32, u32, u32, u32)> = cb.call1((obj, leaf, sub))?.extract()?;
                    Ok(r.map(|(a, b, c, d)| [a, b, c, d]))
                })
            })
        })
    }

    fn add_rdtsc_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_rdtsc_hook(move |e| s.invoke(e, key, None, |cb, obj| cb.call1((obj,))?.extract::<Option<u64>>()))
        })
    }

    fn add_rdrand_hook(slf: &Bound<'_, Self>, callback: Py<PyAny>) -> HookId {
        slf.borrow().register(slf, callback, |emu, key, s| {
            emu.add_rdrand_hook(move |e, seed, size| {
                s.invoke(e, key, None, |cb, obj| cb.call1((obj, seed, size))?.extract::<Option<u64>>())
            })
        })
    }

    fn hook_del(&self, id: HookId) {
        self.emu().hook_del(id);
        let Some(key) = self.keys.borrow_mut().remove(&id) else { return };
        let cb = self.shared.callbacks.borrow_mut().get_mut(key).and_then(Option::take);
        drop(cb);
    }

    fn context_save(&self) -> PyContext {
        PyContext(self.emu().context_save())
    }

    fn context_restore(&self, ctx: PyRef<'_, PyContext>) {
        self.emu().context_restore(&ctx.0);
    }

    fn snapshot(&self) -> PySnapshot {
        PySnapshot(self.emu().snapshot())
    }

    fn snapshot_restore(&self, snap: PyRef<'_, PySnapshot>) -> PyResult<()> {
        self.emu().snapshot_restore(&snap.0).map_err(to_err)
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Ok(cbs) = self.shared.callbacks.try_borrow() {
            for cb in cbs.iter() {
                visit.call(cb)?;
            }
        }
        Ok(())
    }

    fn __clear__(&self) {
        let cbs = self.shared.callbacks.try_borrow_mut().map(|mut c| std::mem::take(&mut *c));
        drop(cbs);
    }
}

#[pymodule]
fn _hades(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyHades>()?;
    m.add_class::<PyContext>()?;
    m.add_class::<PySnapshot>()?;
    m.add("HadesError", m.py().get_type::<HadesError>())?;
    for (i, (name, _)) in REGS.iter().enumerate() {
        m.add(format!("REG_{name}"), i)?;
    }
    for (i, (name, _)) in ACCESS.iter().enumerate() {
        m.add(format!("ACCESS_{name}"), i)?;
    }
    m.add("PERM_NONE", 0u8)?;
    m.add("PERM_READ", hades_emu::PERM_READ)?;
    m.add("PERM_WRITE", hades_emu::PERM_WRITE)?;
    m.add("PERM_EXEC", hades_emu::PERM_EXEC)?;
    m.add("PERM_ALL", hades_emu::PERM_ALL)?;
    m.add("HOOK_MEM_READ", hades_emu::HOOK_MEM_READ)?;
    m.add("HOOK_MEM_WRITE", hades_emu::HOOK_MEM_WRITE)?;
    m.add("EXC_DIVIDE", hades_emu::EXC_DIVIDE)?;
    m.add("EXC_DEBUG", hades_emu::EXC_DEBUG)?;
    m.add("EXC_BREAKPOINT", hades_emu::EXC_BREAKPOINT)?;
    m.add("EXC_INVALID_OPCODE", hades_emu::EXC_INVALID_OPCODE)?;
    m.add("EXC_GENERAL_PROTECTION", hades_emu::EXC_GENERAL_PROTECTION)?;
    m.add("EXC_X87", hades_emu::EXC_X87)?;
    m.add("EXC_SIMD", hades_emu::EXC_SIMD)?;
    Ok(())
}
