import weakref

from .. import _hades as _n
from .._hades import HadesError
from . import x86_const as _x
from .unicorn_const import *

__version__ = f"{UC_VERSION_MAJOR}.{UC_VERSION_MINOR}.{UC_VERSION_PATCH}"

_M64 = (1 << 64) - 1

_ERRSTR = {
    UC_ERR_OK: "OK (UC_ERR_OK)",
    UC_ERR_NOMEM: "No memory available or memory not present (UC_ERR_NOMEM)",
    UC_ERR_ARCH: "Invalid/unsupported architecture (UC_ERR_ARCH)",
    UC_ERR_HANDLE: "Invalid handle (UC_ERR_HANDLE)",
    UC_ERR_MODE: "Invalid mode (UC_ERR_MODE)",
    UC_ERR_VERSION: "Different API version between core & binding (UC_ERR_VERSION)",
    UC_ERR_READ_UNMAPPED: "Invalid memory read (UC_ERR_READ_UNMAPPED)",
    UC_ERR_WRITE_UNMAPPED: "Invalid memory write (UC_ERR_WRITE_UNMAPPED)",
    UC_ERR_FETCH_UNMAPPED: "Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)",
    UC_ERR_HOOK: "Invalid hook type (UC_ERR_HOOK)",
    UC_ERR_INSN_INVALID: "Invalid instruction (UC_ERR_INSN_INVALID)",
    UC_ERR_MAP: "Invalid memory mapping (UC_ERR_MAP)",
    UC_ERR_WRITE_PROT: "Write to write-protected memory (UC_ERR_WRITE_PROT)",
    UC_ERR_READ_PROT: "Read from non-readable memory (UC_ERR_READ_PROT)",
    UC_ERR_FETCH_PROT: "Fetch from non-executable memory (UC_ERR_FETCH_PROT)",
    UC_ERR_ARG: "Invalid argument (UC_ERR_ARG)",
    UC_ERR_READ_UNALIGNED: "Read from unaligned memory (UC_ERR_READ_UNALIGNED)",
    UC_ERR_WRITE_UNALIGNED: "Write to unaligned memory (UC_ERR_WRITE_UNALIGNED)",
    UC_ERR_FETCH_UNALIGNED: "Fetch from unaligned memory (UC_ERR_FETCH_UNALIGNED)",
    UC_ERR_RESOURCE: "Insufficient resource (UC_ERR_RESOURCE)",
    UC_ERR_EXCEPTION: "Unhandled CPU exception (UC_ERR_EXCEPTION)",
    UC_ERR_OVERFLOW: "Provided buffer is too small (UC_ERR_OVERFLOW)",
}


class UcError(Exception):
    def __init__(self, errno, *args):
        super().__init__(*args)
        self.errno = errno

    def __str__(self):
        return _ERRSTR.get(self.errno, "Unknown error code")


_ACCESS = {
    _n.ACCESS_READ: UC_MEM_READ,
    _n.ACCESS_WRITE: UC_MEM_WRITE,
    _n.ACCESS_FETCH: UC_MEM_FETCH,
    _n.ACCESS_READ_UNMAPPED: UC_MEM_READ_UNMAPPED,
    _n.ACCESS_WRITE_UNMAPPED: UC_MEM_WRITE_UNMAPPED,
    _n.ACCESS_FETCH_UNMAPPED: UC_MEM_FETCH_UNMAPPED,
    _n.ACCESS_READ_PROT: UC_MEM_READ_PROT,
    _n.ACCESS_WRITE_PROT: UC_MEM_WRITE_PROT,
    _n.ACCESS_FETCH_PROT: UC_MEM_FETCH_PROT,
}

_ACCESS_ERR = {
    _n.ACCESS_READ: UC_ERR_READ_UNMAPPED,
    _n.ACCESS_WRITE: UC_ERR_WRITE_UNMAPPED,
    _n.ACCESS_FETCH: UC_ERR_FETCH_UNMAPPED,
    _n.ACCESS_READ_UNMAPPED: UC_ERR_READ_UNMAPPED,
    _n.ACCESS_WRITE_UNMAPPED: UC_ERR_WRITE_UNMAPPED,
    _n.ACCESS_FETCH_UNMAPPED: UC_ERR_FETCH_UNMAPPED,
    _n.ACCESS_READ_PROT: UC_ERR_READ_PROT,
    _n.ACCESS_WRITE_PROT: UC_ERR_WRITE_PROT,
    _n.ACCESS_FETCH_PROT: UC_ERR_FETCH_PROT,
}

_INVALID_BIT = {
    UC_MEM_READ_UNMAPPED: UC_HOOK_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED: UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MEM_FETCH_UNMAPPED: UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_PROT: UC_HOOK_MEM_READ_PROT,
    UC_MEM_WRITE_PROT: UC_HOOK_MEM_WRITE_PROT,
    UC_MEM_FETCH_PROT: UC_HOOK_MEM_FETCH_PROT,
}

_HOOK_KIND = {
    UC_HOOK_INTR: "intr",
    UC_HOOK_INSN: "insn",
    UC_HOOK_CODE: "code",
    UC_HOOK_BLOCK: "code",
    UC_HOOK_MEM_READ_UNMAPPED: "invalid",
    UC_HOOK_MEM_WRITE_UNMAPPED: "invalid",
    UC_HOOK_MEM_FETCH_UNMAPPED: "invalid",
    UC_HOOK_MEM_READ_PROT: "invalid",
    UC_HOOK_MEM_WRITE_PROT: "invalid",
    UC_HOOK_MEM_FETCH_PROT: "invalid",
    UC_HOOK_MEM_READ: "mem",
    UC_HOOK_MEM_WRITE: "mem",
    UC_HOOK_INSN_INVALID: "insn_invalid",
}

_MAP_ERR = {"Unaligned": UC_ERR_ARG, "Overlap": UC_ERR_MAP}


def _errno(e):
    kind = e.kind
    if kind == "memory":
        return _ACCESS_ERR.get(e.access, UC_ERR_EXCEPTION)
    if kind == "exception":
        return UC_ERR_INSN_INVALID if e.vector == _n.EXC_INVALID_OPCODE else UC_ERR_EXCEPTION
    if kind in ("interrupt", "syscall"):
        return UC_ERR_EXCEPTION
    if kind == "unsupported":
        return UC_ERR_INSN_INVALID
    if kind == "map":
        return _MAP_ERR.get(e.detail, UC_ERR_NOMEM)
    if kind == "translate":
        return UC_ERR_RESOURCE
    if kind == "init":
        return UC_ERR_NOMEM
    return UC_ERR_ARG


def _gprs():
    legacy = (
        (_n.REG_RAX, "RAX", "EAX", "AX", "AL", "AH"),
        (_n.REG_RCX, "RCX", "ECX", "CX", "CL", "CH"),
        (_n.REG_RDX, "RDX", "EDX", "DX", "DL", "DH"),
        (_n.REG_RBX, "RBX", "EBX", "BX", "BL", "BH"),
        (_n.REG_RSP, "RSP", "ESP", "SP", "SPL", None),
        (_n.REG_RBP, "RBP", "EBP", "BP", "BPL", None),
        (_n.REG_RSI, "RSI", "ESI", "SI", "SIL", None),
        (_n.REG_RDI, "RDI", "EDI", "DI", "DIL", None),
    )
    numbered = tuple((getattr(_n, f"REG_R{k}"), f"R{k}", f"R{k}D", f"R{k}W", f"R{k}B", None) for k in range(8, 16))
    table = {}
    for reg, q, d, w, b, hi in legacy + numbered:
        table[getattr(_x, "UC_X86_REG_" + q)] = (reg, 0, _M64, False)
        table[getattr(_x, "UC_X86_REG_" + d)] = (reg, 0, 0xFFFFFFFF, True)
        table[getattr(_x, "UC_X86_REG_" + w)] = (reg, 0, 0xFFFF, True)
        table[getattr(_x, "UC_X86_REG_" + b)] = (reg, 0, 0xFF, True)
        if hi:
            table[getattr(_x, "UC_X86_REG_" + hi)] = (reg, 8, 0xFF, True)
    table.update({
        _x.UC_X86_REG_RIP: (_n.REG_RIP, 0, _M64, False),
        _x.UC_X86_REG_EIP: (_n.REG_RIP, 0, 0xFFFFFFFF, False),
        _x.UC_X86_REG_IP: (_n.REG_RIP, 0, 0xFFFF, True),
        _x.UC_X86_REG_RFLAGS: (_n.REG_RFLAGS, 0, _M64, False),
        _x.UC_X86_REG_EFLAGS: (_n.REG_RFLAGS, 0, 0xFFFFFFFF, False),
        _x.UC_X86_REG_FLAGS: (_n.REG_RFLAGS, 0, 0xFFFF, True),
        _x.UC_X86_REG_FS_BASE: (_n.REG_FS_BASE, 0, _M64, False),
        _x.UC_X86_REG_GS_BASE: (_n.REG_GS_BASE, 0, _M64, False),
        _x.UC_X86_REG_ES: (_n.REG_ES, 0, 0xFFFF, False),
        _x.UC_X86_REG_CS: (_n.REG_CS, 0, 0xFFFF, False),
        _x.UC_X86_REG_SS: (_n.REG_SS, 0, 0xFFFF, False),
        _x.UC_X86_REG_DS: (_n.REG_DS, 0, 0xFFFF, False),
        _x.UC_X86_REG_FS: (_n.REG_FS, 0, 0xFFFF, False),
        _x.UC_X86_REG_GS: (_n.REG_GS, 0, 0xFFFF, False),
    })
    return table


_REGS = _gprs()
_XMMS = {getattr(_x, f"UC_X86_REG_XMM{i}"): i for i in range(16)}
_M128 = (1 << 128) - 1


def _covers(begin, end, addr):
    return begin > end or begin <= addr <= end


def uc_version():
    return UC_API_MAJOR, UC_API_MINOR, (UC_API_MAJOR << 24) | (UC_API_MINOR << 16) | (UC_API_PATCH << 8) | UC_API_EXTRA


def version_bind():
    return uc_version()


def uc_arch_supported(query):
    return query == UC_ARCH_X86


class UcContext:
    def __init__(self, context, arch, mode):
        self._context = context
        self._arch = arch
        self._mode = mode

    @property
    def context(self):
        return self._context

    @property
    def arch(self):
        return self._arch

    @property
    def mode(self):
        return self._mode


class Uc:
    def __init__(self, arch, mode, cpu=None):
        if arch != UC_ARCH_X86:
            raise UcError(UC_ERR_ARCH)
        if mode != UC_MODE_64:
            raise UcError(UC_ERR_MODE)
        self._arch = arch
        self._mode = mode
        try:
            self._h = _n.Hades()
        except HadesError as e:
            raise UcError(_errno(e)) from e
        self._hooks = {}
        self._next_handle = 1
        self._intr = {}
        self._insn_invalid = {}
        self._syscall = {}
        self._cpuid = {}
        self._rdtsc = {}
        self._dispatch = set()
        self._ref = weakref.ref(self)
        ref = self._ref
        self._h.add_syscall_hook(lambda h: ref()._on_syscall(h))

    def emu_start(self, begin, until, timeout=0, count=0):
        try:
            self._h.emu_start(begin, until, timeout, count)
        except HadesError as e:
            raise UcError(_errno(e)) from e

    def emu_stop(self):
        self._h.emu_stop()

    def mem_map(self, address, size, perms=UC_PROT_ALL):
        try:
            self._h.mem_map(address, size, perms)
        except HadesError as e:
            raise UcError(_errno(e)) from e

    def mem_unmap(self, address, size):
        try:
            self._h.mem_unmap(address, size)
        except HadesError as e:
            raise UcError(_errno(e)) from e

    def mem_protect(self, address, size, perms=UC_PROT_ALL):
        try:
            self._h.mem_protect(address, size, perms)
        except HadesError as e:
            raise UcError(_errno(e)) from e

    def mem_regions(self):
        yield from self._h.mem_regions()

    def mem_read(self, address, size):
        try:
            return bytearray(self._h.mem_read(address, size))
        except HadesError as e:
            raise UcError(_errno(e), address, size) from e

    def mem_write(self, address, data):
        try:
            self._h.mem_write(address, data)
        except HadesError as e:
            raise UcError(_errno(e), address, len(data)) from e

    def reg_read(self, reg_id, aux=None):
        r = _REGS.get(reg_id)
        if r is None:
            x = _XMMS.get(reg_id)
            if x is None:
                raise UcError(UC_ERR_ARG, reg_id)
            return self._h.xmm_read(x)
        reg, shift, mask, _ = r
        return (self._h.reg_read(reg) >> shift) & mask

    def reg_write(self, reg_id, value):
        r = _REGS.get(reg_id)
        if r is None:
            x = _XMMS.get(reg_id)
            if x is None:
                raise UcError(UC_ERR_ARG, reg_id)
            self._h.xmm_write(x, value & _M128)
            return
        reg, shift, mask, merge = r
        if merge:
            value = (self._h.reg_read(reg) & ~(mask << shift) & _M64) | ((value & mask) << shift)
        else:
            value &= mask
        self._h.reg_write(reg, value)

    def reg_read_batch(self, reg_data):
        return tuple(self.reg_read(*r) if isinstance(r, tuple) else self.reg_read(r) for r in reg_data)

    def reg_write_batch(self, reg_data):
        for reg_id, value in reg_data:
            self.reg_write(reg_id, value)

    def context_save(self):
        return UcContext(self._h.context_save(), self._arch, self._mode)

    def context_update(self, context):
        context._context = self._h.context_save()

    def context_restore(self, context):
        self._h.context_restore(context._context)

    def query(self, prop):
        if prop == UC_QUERY_MODE:
            return self._mode
        if prop == UC_QUERY_ARCH:
            return self._arch
        if prop == UC_QUERY_PAGE_SIZE:
            return 0x1000
        raise UcError(UC_ERR_ARG, prop)

    def hook_add(self, htype, callback, user_data=None, begin=1, end=0, arg1=0, arg2=0):
        kinds = {_HOOK_KIND.get(1 << n) for n in range(32) if htype >> n & 1}
        if len(kinds) != 1 or None in kinds:
            raise UcError(UC_ERR_ARG)
        kind = kinds.pop()
        h = self._h
        uc = self._ref
        native = []
        table = None
        if kind == "code":
            def on_code(_, address, size):
                callback(uc(), address, size, user_data)
            if htype & UC_HOOK_CODE:
                native.append(h.add_code_hook(on_code, begin, end))
            if htype & UC_HOOK_BLOCK:
                native.append(h.add_block_hook(on_code, begin, end))
        elif kind == "mem":
            mask = (_n.HOOK_MEM_READ if htype & UC_HOOK_MEM_READ else 0) | (_n.HOOK_MEM_WRITE if htype & UC_HOOK_MEM_WRITE else 0)

            def on_mem(_, access, address, size, value):
                if access == _n.ACCESS_WRITE:
                    callback(uc(), UC_MEM_WRITE, address, size, value, user_data)
                else:
                    callback(uc(), UC_MEM_READ, address, size, 0, user_data)
            native.append(h.add_mem_hook(on_mem, mask, begin, end))
        elif kind == "invalid":
            def on_invalid(_, access, address, size, value):
                access = _ACCESS[access]
                if not htype & _INVALID_BIT.get(access, 0) or not _covers(begin, end, address):
                    return False
                return bool(callback(uc(), access, address, size, value, user_data))
            native.append(h.add_invalid_mem_hook(on_invalid))
        elif kind == "intr":
            table = self._intr
            self._install("intr")
        elif kind == "insn_invalid":
            table = self._insn_invalid
            self._install("intr")
        elif arg1 in (_x.UC_X86_INS_SYSCALL, _x.UC_X86_INS_SYSENTER):
            table = self._syscall
        elif arg1 == _x.UC_X86_INS_CPUID:
            table = self._cpuid
            self._install("cpuid")
        elif arg1 in (_x.UC_X86_INS_RDTSC, _x.UC_X86_INS_RDTSCP):
            table = self._rdtsc
            self._install("rdtsc")
        else:
            raise UcError(UC_ERR_ARG)
        handle = self._next_handle
        self._next_handle += 1
        if table is not None:
            table[handle] = (callback, user_data, begin, end)
        self._hooks[handle] = (native, table)
        return handle

    def hook_del(self, handle):
        entry = self._hooks.pop(handle, None)
        if entry is None:
            raise UcError(UC_ERR_ARG, handle)
        native, table = entry
        for n in native:
            self._h.hook_del(n)
        if table is not None:
            del table[handle]

    def _install(self, name):
        if name in self._dispatch:
            return
        self._dispatch.add(name)
        ref = self._ref
        if name == "intr":
            self._h.add_intr_hook(lambda h, intno: ref()._on_intr(h, intno))
        elif name == "cpuid":
            self._h.add_cpuid_hook(lambda h, leaf, subleaf: ref()._on_cpuid(h))
        else:
            self._h.add_rdtsc_hook(lambda h: ref()._on_rdtsc(h))

    def _on_intr(self, _, intno):
        if intno == _n.EXC_INVALID_OPCODE:
            for callback, user_data, _b, _e in list(self._insn_invalid.values()):
                if callback(self, user_data):
                    return
            raise UcError(UC_ERR_INSN_INVALID)
        if not self._intr:
            raise UcError(UC_ERR_EXCEPTION)
        for callback, user_data, _b, _e in list(self._intr.values()):
            callback(self, intno, user_data)

    def _on_syscall(self, h):
        if not self._syscall:
            return
        rip = h.reg_read(_n.REG_RIP) - 2
        h.reg_write(_n.REG_RIP, rip)
        for callback, user_data, begin, end in list(self._syscall.values()):
            if _covers(begin, end, rip):
                callback(self, user_data)
        h.reg_write(_n.REG_RIP, (h.reg_read(_n.REG_RIP) + 2) & _M64)

    def _insn_hooks(self, table):
        rip = self._h.reg_read(_n.REG_RIP)
        skip = False
        for callback, user_data, begin, end in list(table.values()):
            if _covers(begin, end, rip):
                skip = bool(callback(self, user_data))
        return skip

    def _on_cpuid(self, h):
        if not self._insn_hooks(self._cpuid):
            return None
        return tuple(h.reg_read(r) & 0xFFFFFFFF for r in (_n.REG_RAX, _n.REG_RBX, _n.REG_RCX, _n.REG_RDX))

    def _on_rdtsc(self, h):
        if not self._insn_hooks(self._rdtsc):
            return None
        return ((h.reg_read(_n.REG_RDX) & 0xFFFFFFFF) << 32) | (h.reg_read(_n.REG_RAX) & 0xFFFFFFFF)
