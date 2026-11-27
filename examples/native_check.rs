use hades_emu::*;
use iced_x86::code_asm::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows_sys::Win32::Foundation::EXCEPTION_SINGLE_STEP;
use windows_sys::Win32::System::Diagnostics::Debug::{AddVectoredExceptionHandler, EXCEPTION_POINTERS};
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAlloc};

static ACTIVE: AtomicBool = AtomicBool::new(false);
static CODE: AtomicU64 = AtomicU64::new(0);
static FAULT_RIP: AtomicU64 = AtomicU64::new(0);
static RECOVER: AtomicU64 = AtomicU64::new(0);

unsafe extern "system" fn veh(p: *mut EXCEPTION_POINTERS) -> i32 {
    if !ACTIVE.load(Ordering::SeqCst) {
        return 0;
    }
    unsafe {
        let rec = &*(*p).ExceptionRecord;
        let ctx = &mut *(*p).ContextRecord;
        CODE.store(rec.ExceptionCode as u32 as u64, Ordering::SeqCst);
        FAULT_RIP.store(ctx.Rip, Ordering::SeqCst);
        ctx.Rip = RECOVER.load(Ordering::SeqCst);
        ctx.EFlags &= !0x100;
    }
    -1
}

fn build_runner(base: u64, saved: u64) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    let mut done = a.create_label();
    for r in [rbx, rbp, rdi, rsi, r12, r13, r14, r15] {
        a.push(r).unwrap();
    }
    a.mov(r12, rcx).unwrap();
    a.mov(r13, saved + 0x2000).unwrap();
    a.mov(eax, -1).unwrap();
    a.mov(edx, -1).unwrap();
    a.xsave64(ptr(r13)).unwrap();
    a.mov(rax, saved).unwrap();
    a.mov(qword_ptr(rax), rsp).unwrap();
    a.call(r12).unwrap();
    a.set_label(&mut done).unwrap();
    a.mov(r13, saved + 0x2000).unwrap();
    a.mov(eax, -1).unwrap();
    a.mov(edx, -1).unwrap();
    a.xrstor64(ptr(r13)).unwrap();
    a.mov(eax, 0x2B).unwrap();
    a.db(&[0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0]).unwrap();
    a.mov(eax, 0x53).unwrap();
    a.db(&[0x8E, 0xE0]).unwrap();
    a.cld().unwrap();
    for r in [r15, r14, r13, r12, rsi, rdi, rbp, rbx] {
        a.pop(r).unwrap();
    }
    a.ret().unwrap();
    a.mov(rax, saved).unwrap();
    a.mov(rsp, qword_ptr(rax)).unwrap();
    a.jmp(done).unwrap();
    a.assemble(base).unwrap()
}

fn snippet(buf: u64, body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    a.mov(rbx, buf).unwrap();
    a.xor(eax, eax).unwrap();
    a.xor(ecx, ecx).unwrap();
    a.xor(edx, edx).unwrap();
    body(&mut a).unwrap();
    a.ret().unwrap();
    a.assemble(0).unwrap()
}

fn main() {
    unsafe { AddVectoredExceptionHandler(1, Some(veh)) };
    let exe = unsafe { VirtualAlloc(core::ptr::null(), 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) } as u64;
    let buf = unsafe { VirtualAlloc(core::ptr::null(), 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as u64;
    let saved = buf + 0x8000;
    let runner = build_runner(exe, saved);
    unsafe { core::ptr::copy_nonoverlapping(runner.as_ptr(), exe as *mut u8, runner.len()) };
    let recover_off = {
        let d = iced_x86::Decoder::with_ip(64, &runner, exe, 0);
        d.into_iter().find(|i| i.mnemonic() == iced_x86::Mnemonic::Ret).unwrap().next_ip()
    };
    RECOVER.store(recover_off, Ordering::SeqCst);
    let snip_at = exe + 0x1000;

    let far = |sel: u16| {
        let mut v = 0x1234u32.to_le_bytes().to_vec();
        v.extend(sel.to_le_bytes());
        v
    };
    let iret = |c: i32, s: i32| {
        move |a: &mut CodeAssembler| {
            a.mov(rsi, rsp)?;
            a.push(s)?;
            a.push(rsi)?;
            a.pushfq()?;
            a.push(c)?;
            a.push(0x1234)?;
            a.iretq()
        }
    };
    let raw = |b: &'static [u8]| move |a: &mut CodeAssembler| a.db(b);
    type Body = Box<dyn FnOnce(&mut CodeAssembler) -> Result<(), IcedError>>;
    let cases: Vec<(&str, Vec<u8>, Body)> = vec![
        ("sysenter", vec![], Box::new(raw(&[0x0F, 0x34]))),
        ("sysexit", vec![], Box::new(raw(&[0x0F, 0x35]))),
        ("sysretq", vec![], Box::new(raw(&[0x48, 0x0F, 0x07]))),
        ("monitor", vec![], Box::new(raw(&[0x0F, 0x01, 0xC8]))),
        ("mwait", vec![], Box::new(raw(&[0x0F, 0x01, 0xC9]))),
        ("wrpkru", vec![], Box::new(raw(&[0x0F, 0x01, 0xEF]))),
        ("rdpkru", vec![], Box::new(raw(&[0x0F, 0x01, 0xEE]))),
        ("incsspq", vec![], Box::new(raw(&[0xF3, 0x48, 0x0F, 0xAE, 0xE8]))),
        ("saveprevssp", vec![], Box::new(raw(&[0xF3, 0x0F, 0x01, 0xEA]))),
        ("rstorssp", vec![], Box::new(raw(&[0xF3, 0x0F, 0x01, 0x2B]))),
        ("wrssq", vec![], Box::new(raw(&[0x48, 0x0F, 0x38, 0xF6, 0x03]))),
        ("setssbsy", vec![], Box::new(raw(&[0xF3, 0x0F, 0x01, 0xE8]))),
        ("clrssbsy", vec![], Box::new(raw(&[0xF3, 0x0F, 0xAE, 0x33]))),
        ("wrussq", vec![], Box::new(raw(&[0x66, 0x48, 0x0F, 0x38, 0xF5, 0x03]))),
        ("rdsspq", vec![], Box::new(raw(&[0xF3, 0x48, 0x0F, 0x1E, 0xC8]))),
        ("xsaves64", vec![], Box::new(raw(&[0x48, 0x0F, 0xC7, 0x2B]))),
        ("xrstors64", vec![], Box::new(raw(&[0x48, 0x0F, 0xC7, 0x1B]))),
        ("xbegin", vec![], Box::new(raw(&[0xC7, 0xF8, 0, 0, 0, 0]))),
        ("xend", vec![], Box::new(raw(&[0x0F, 0x01, 0xD5]))),
        ("xabort", vec![], Box::new(raw(&[0xC6, 0xF8, 0x01]))),
        ("bndcl", vec![], Box::new(raw(&[0xF3, 0x0F, 0x1A, 0x00]))),
        ("bndmk", vec![], Box::new(raw(&[0xF3, 0x0F, 0x1B, 0x03]))),
        ("movdir64b", vec![], Box::new(raw(&[0x66, 0x0F, 0x38, 0xF8, 0x0B]))),
        ("enqcmd", vec![], Box::new(raw(&[0xF2, 0x0F, 0x38, 0xF8, 0x0B]))),
        ("umonitor", vec![], Box::new(raw(&[0xF3, 0x0F, 0xAE, 0xF3]))),
        ("ldtilecfg", vec![], Box::new(raw(&[0xC4, 0xE2, 0x78, 0x49, 0x03]))),
        ("mov ds,0x10", vec![], Box::new(raw(&[0xB8, 0x10, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov ds,0x40", vec![], Box::new(raw(&[0xB8, 0x40, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov ds,0x58", vec![], Box::new(raw(&[0xB8, 0x58, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov ds,0x70", vec![], Box::new(raw(&[0xB8, 0x70, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov ds,0x2C", vec![], Box::new(raw(&[0xB8, 0x2C, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov ds,0x33", vec![], Box::new(raw(&[0xB8, 0x33, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov ds,0x18", vec![], Box::new(raw(&[0xB8, 0x18, 0, 0, 0, 0x8E, 0xD8]))),
        ("mov es,0", vec![], Box::new(raw(&[0x31, 0xC0, 0x8E, 0xC0]))),
        ("mov ss,0", vec![], Box::new(raw(&[0x31, 0xC0, 0x8E, 0xD0]))),
        ("mov ss,0x23", vec![], Box::new(raw(&[0xB8, 0x23, 0, 0, 0, 0x8E, 0xD0]))),
        ("mov ss,0x28", vec![], Box::new(raw(&[0xB8, 0x28, 0, 0, 0, 0x8E, 0xD0]))),
        ("mov ss,0x53", vec![], Box::new(raw(&[0xB8, 0x53, 0, 0, 0, 0x8E, 0xD0]))),
        ("mov cs", vec![], Box::new(raw(&[0xB8, 0x33, 0, 0, 0, 0x8E, 0xC8]))),
        ("mov fs,0x10", vec![], Box::new(raw(&[0xB8, 0x10, 0, 0, 0, 0x8E, 0xE0]))),
        ("lss null", far(0), Box::new(raw(&[0x0F, 0xB2, 0x33]))),
        ("lfs 0x40", far(0x40), Box::new(raw(&[0x0F, 0xB4, 0x33]))),
        ("jmp far null", far(0), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x10", far(0x10), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x13", far(0x13), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x2B", far(0x2B), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x40", far(0x40), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x48", far(0x48), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x53", far(0x53), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x70", far(0x70), Box::new(raw(&[0xFF, 0x2B]))),
        ("jmp far 0x37", far(0x37), Box::new(raw(&[0xFF, 0x2B]))),
        ("call far 0x10", far(0x10), Box::new(raw(&[0xFF, 0x1B]))),
        ("iretq ss=0", vec![], Box::new(iret(0x33, 0))),
        ("iretq ss=0x28", vec![], Box::new(iret(0x33, 0x28))),
        ("iretq ss=0x23", vec![], Box::new(iret(0x33, 0x23))),
        ("iretq cs=0x30", vec![], Box::new(iret(0x30, 0x2B))),
        ("iretq cs=0x2B", vec![], Box::new(iret(0x2B, 0x2B))),
        ("iretq cs=0x13", vec![], Box::new(iret(0x13, 0x2B))),
        ("iretq cs=0", vec![], Box::new(iret(0, 0x2B))),
        ("retf cs=0x30", vec![], Box::new(|a: &mut CodeAssembler| {
            a.push(0x30)?;
            a.push(0x1234)?;
            a.db(&[0x48, 0xCB])
        })),
        ("xsave64 misaligned", vec![], Box::new(raw(&[0x48, 0x0F, 0xAE, 0x63, 0x08]))),
        ("xrstor64 xcomp!=0", { let mut v = vec![0u8; 576]; v[520] = 1; v }, Box::new(|a: &mut CodeAssembler| {
            a.mov(eax, 3)?;
            a.db(&[0x48, 0x0F, 0xAE, 0x2B])
        })),
        ("xrstor64 bad mxcsr", { let mut v = vec![0u8; 576]; v[24..28].copy_from_slice(&0xFFFF_0000u32.to_le_bytes()); v[28..32].copy_from_slice(&0xFFFFu32.to_le_bytes()); v }, Box::new(|a: &mut CodeAssembler| {
            a.mov(eax, 3)?;
            a.db(&[0x48, 0x0F, 0xAE, 0x2B])
        })),
        ("xrstor64 bv>xcr0", { let mut v = vec![0u8; 576]; v[519] = 0x40; v }, Box::new(|a: &mut CodeAssembler| {
            a.mov(eax, 3)?;
            a.db(&[0x48, 0x0F, 0xAE, 0x2B])
        })),
        ("xrstor64 compacted bv>xcomp", { let mut v = vec![0u8; 576]; v[512] = 3; v[520] = 1; v[527] = 0x80; v }, Box::new(|a: &mut CodeAssembler| {
            a.mov(eax, 3)?;
            a.db(&[0x48, 0x0F, 0xAE, 0x2B])
        })),
        ("gather same regs", vec![], Box::new(raw(&[0xC4, 0xE2, 0x75, 0x90, 0x04, 0x8B]))),
        ("evex gather k0", vec![], Box::new(raw(&[0x62, 0xF2, 0x7D, 0x48, 0x90, 0x04, 0x8B]))),
        ("popfw TF", vec![], Box::new(|a: &mut CodeAssembler| {
            a.sub(rsp, 2)?;
            a.mov(word_ptr(rsp), 0x0102)?;
            a.db(&[0x66, 0x9D])?;
            a.nop()?;
            a.nop()
        })),
    ];

    let mut mismatches = 0;
    for (name, data, body) in cases {
        let code = snippet(buf, body);
        let mut init = data.clone();
        init.resize(0x1000, 0);
        unsafe {
            core::ptr::copy_nonoverlapping(init.as_ptr(), buf as *mut u8, init.len());
            core::ptr::copy_nonoverlapping(code.as_ptr(), snip_at as *mut u8, code.len());
        }
        CODE.store(0, Ordering::SeqCst);
        FAULT_RIP.store(0, Ordering::SeqCst);
        ACTIVE.store(true, Ordering::SeqCst);
        let f: extern "win64" fn(u64) = unsafe { core::mem::transmute(exe as usize) };
        f(snip_at);
        ACTIVE.store(false, Ordering::SeqCst);
        let ncode = CODE.load(Ordering::SeqCst) as u32;
        let nrip = FAULT_RIP.load(Ordering::SeqCst);
        let native = match ncode {
            0 => "ok".to_string(),
            0xC000_001D => format!("#UD@{:#x}", nrip - snip_at),
            0xC000_0005 | 0xC000_0096 => format!("#GP@{:#x}", nrip - snip_at),
            c if c == EXCEPTION_SINGLE_STEP as u32 => format!("#DB@{:#x}", nrip - snip_at),
            c => format!("{c:#x}@{:#x}", nrip - snip_at),
        };

        let mut h = Hades::new().unwrap();
        h.mem_map(snip_at & !0xfff, 0x1000, PERM_ALL).unwrap();
        h.mem_map(buf, 0x1000, PERM_READ | PERM_WRITE).unwrap();
        h.mem_map(0x7ff0_0000, 0x10000, PERM_READ | PERM_WRITE).unwrap();
        h.mem_write(snip_at, &code).unwrap();
        h.mem_write(buf, &init).unwrap();
        h.reg_write(Reg::RSP, 0x7ff0_8000);
        let end = snip_at + code.len() as u64 - 1;
        let emu = match h.emu_start(snip_at, end, None, 0) {
            Ok(()) => "ok".to_string(),
            Err(EmuError::Exception { vector: 6, rip }) => format!("#UD@{:#x}", rip - snip_at),
            Err(EmuError::Exception { vector: 13, rip }) => format!("#GP@{:#x}", rip - snip_at),
            Err(EmuError::Exception { vector: 1, rip }) => format!("#DB@{:#x}", rip - snip_at),
            Err(e) => format!("{e}"),
        };
        let mark = if native == emu { "  " } else { mismatches += 1; "!!" };
        println!("{mark} {name:28} native={native:14} hades={emu}");
    }

    let mut init_area = vec![0u8; 0x1000];
    init_area[0xC00 + 24..0xC00 + 28].copy_from_slice(&0x1F80u32.to_le_bytes());
    let reset = move |a: &mut CodeAssembler| -> Result<(), IcedError> {
        a.mov(eax, -1)?;
        a.mov(edx, -1)?;
        a.xrstor64(ptr(rbx + 0xC00))
    };
    let fill_vec = move |a: &mut CodeAssembler, zmm: bool| -> Result<(), IcedError> {
        let xs = [xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15];
        let ys = [ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11, ymm12, ymm13, ymm14, ymm15];
        let zs = [zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm8, zmm9, zmm10, zmm11, zmm12, zmm13, zmm14, zmm15,
            zmm16, zmm17, zmm18, zmm19, zmm20, zmm21, zmm22, zmm23, zmm24, zmm25, zmm26, zmm27, zmm28, zmm29, zmm30, zmm31];
        for k in 0..if zmm { 32 } else { 16 } {
            a.mov(eax, 0x1000_0001 * (k as u32 + 1))?;
            if zmm {
                a.vpbroadcastd(zs[k], eax)?;
            } else if k % 2 == 0 {
                a.vpbroadcastd(ys[k], eax)?;
            } else {
                a.movd(xs[k], eax)?;
            }
        }
        if zmm {
            for (n, kr) in [k1, k2, k3, k4, k5, k6, k7].into_iter().enumerate() {
                a.mov(rax, 0x0101_0101_0101_0101u64 * (n as u64 + 1))?;
                a.kmovq(kr, rax)?;
            }
        }
        Ok(())
    };
    let x_area = move |a: &mut CodeAssembler, op: &[u8]| -> Result<(), IcedError> {
        a.mov(eax, -1)?;
        a.mov(edx, -1)?;
        a.lea(rcx, ptr(rbx + 0x40))?;
        a.db(op)
    };
    let label_target = |a: &mut CodeAssembler| -> Result<(), IcedError> { a.mov(dword_ptr(rbx + 0x800), 0x77) };
    let far64 = |off: u64, sel: u16| {
        let mut v = vec![0u8; 0x10];
        v[0..8].copy_from_slice(&off.to_le_bytes());
        v[8..10].copy_from_slice(&sel.to_le_bytes());
        v
    };
    let probe = snippet(buf, |a| {
        let mut l = a.create_label();
        a.jmp(l)?;
        a.set_label(&mut l)?;
        label_target(a)
    });
    let tgt = snip_at + probe.len() as u64 - 1 - 10;
    let state_cases: Vec<(&str, Vec<u8>, Body)> = vec![
        ("push fs width", vec![], Box::new(|a: &mut CodeAssembler| {
            a.mov(qword_ptr(rsp - 8), -1)?;
            a.db(&[0x0F, 0xA0])?;
            a.pop(rax)?;
            a.mov(qword_ptr(rbx + 0x800), rax)
        })),
        ("push gs 16", vec![], Box::new(|a: &mut CodeAssembler| {
            a.mov(qword_ptr(rsp - 8), -1)?;
            a.db(&[0x66, 0x0F, 0xA8])?;
            a.mov(qword_ptr(rbx + 0x800), rsp)?;
            a.db(&[0x66, 0x0F, 0xA9])?;
            a.sub(qword_ptr(rbx + 0x800), rsp)?;
            a.mov(rax, qword_ptr(rsp - 8))?;
            a.mov(qword_ptr(rbx + 0x808), rax)
        })),
        ("mov r/m, ds widths", vec![], Box::new(|a: &mut CodeAssembler| {
            a.mov(rax, -1i64)?;
            a.db(&[0x8C, 0xD8])?;
            a.mov(qword_ptr(rbx + 0x800), rax)?;
            a.mov(rax, -1i64)?;
            a.db(&[0x66, 0x8C, 0xD8])?;
            a.mov(qword_ptr(rbx + 0x808), rax)?;
            a.mov(rax, -1i64)?;
            a.db(&[0x48, 0x8C, 0xD8])?;
            a.mov(qword_ptr(rbx + 0x810), rax)?;
            a.mov(qword_ptr(rbx + 0x818), -1)?;
            a.db(&[0x8C, 0x93, 0x18, 0x08, 0, 0])
        })),
        ("pushfw/popfw", vec![], Box::new(|a: &mut CodeAssembler| {
            a.stc()?;
            a.mov(qword_ptr(rsp - 8), -1)?;
            a.db(&[0x66, 0x9C])?;
            a.mov(rax, qword_ptr(rsp - 6))?;
            a.mov(qword_ptr(rbx + 0x800), rax)?;
            a.mov(word_ptr(rsp), 0x0ED5)?;
            a.db(&[0x66, 0x9D])?;
            a.pushfq()?;
            a.pop(rax)?;
            a.and(eax, 0x0FD5)?;
            a.cld()?;
            a.mov(qword_ptr(rbx + 0x808), rax)
        })),
        ("lss rex.w", far64(0x0000_002B_1122_3344, 0x2B), Box::new(|a: &mut CodeAssembler| {
            a.mov(rsi, -1i64)?;
            a.db(&[0x48, 0x0F, 0xB2, 0x33])?;
            a.mov(qword_ptr(rbx + 0x800), rsi)
        })),
        ("lfs 32", far64(0x1122_3344, 0x2B), Box::new(|a: &mut CodeAssembler| {
            a.mov(rsi, -1i64)?;
            a.db(&[0x0F, 0xB4, 0x33])?;
            a.mov(qword_ptr(rbx + 0x800), rsi)?;
            a.db(&[0x8C, 0xE0])?;
            a.mov(qword_ptr(rbx + 0x808), rax)
        })),
        ("jmp far rex.w", far64(tgt, 0x33), Box::new(move |a: &mut CodeAssembler| {
            let mut l = a.create_label();
            a.db(&[0x48, 0xFF, 0x2B])?;
            a.set_label(&mut l)?;
            label_target(a)
        })),
        ("call far rex.w + retfq", far64(tgt, 0x33), Box::new(move |a: &mut CodeAssembler| {
            a.mov(rsi, rsp)?;
            a.db(&[0x48, 0xFF, 0x1B])?;
            label_target(a)
        })),
        ("iretq ok", vec![], Box::new(|a: &mut CodeAssembler| {
            let mut l = a.create_label();
            a.mov(rsi, rsp)?;
            a.push(0x2B)?;
            a.push(rsi)?;
            a.pushfq()?;
            a.or(qword_ptr(rsp), 0x0C1)?;
            a.push(0x33)?;
            a.lea(rax, ptr(l))?;
            a.push(rax)?;
            a.iretq()?;
            a.set_label(&mut l)?;
            a.pushfq()?;
            a.pop(rax)?;
            a.and(eax, 0x8D5)?;
            a.mov(qword_ptr(rbx + 0x800), rax)?;
            a.sub(rsi, rsp)?;
            a.mov(qword_ptr(rbx + 0x808), rsi)?;
            a.db(&[0x8C, 0xD0])?;
            a.mov(qword_ptr(rbx + 0x810), rax)
        })),
        ("xsave64 avx512", init_area.clone(), Box::new(move |a: &mut CodeAssembler| {
            reset(a)?;
            fill_vec(a, true)?;
            x_area(a, &[0x48, 0x0F, 0xAE, 0x21])?;
            reset(a)
        })),
        ("xsavec64 avx512", init_area.clone(), Box::new(move |a: &mut CodeAssembler| {
            reset(a)?;
            fill_vec(a, true)?;
            x_area(a, &[0x48, 0x0F, 0xC7, 0x21])?;
            reset(a)
        })),
        ("xsave64 sse+avx", init_area.clone(), Box::new(move |a: &mut CodeAssembler| {
            reset(a)?;
            fill_vec(a, false)?;
            x_area(a, &[0x48, 0x0F, 0xAE, 0x21])?;
            reset(a)
        })),
        ("xsavec64 sse only", init_area.clone(), Box::new(move |a: &mut CodeAssembler| {
            reset(a)?;
            a.mov(eax, 0x55)?;
            a.movd(xmm3, eax)?;
            x_area(a, &[0x48, 0x0F, 0xC7, 0x21])?;
            reset(a)
        })),
        ("xsave (32-bit fmt) x87", init_area.clone(), Box::new(move |a: &mut CodeAssembler| {
            reset(a)?;
            a.fld1()?;
            a.fldpi()?;
            a.mov(eax, 1)?;
            a.xor(edx, edx)?;
            a.lea(rcx, ptr(rbx + 0x40))?;
            a.db(&[0x0F, 0xAE, 0x21])?;
            reset(a)
        })),
        ("xrstor64 then xsave64", {
            let mut v = init_area.clone();
            v[0x40 + 512] = 0x06;
            for k in 0..256 { v[0x40 + 160 + k] = k as u8; }
            for k in 0..256 { v[0x40 + 576 + k] = 255 - k as u8; }
            v[0x40 + 24..0x40 + 28].copy_from_slice(&0x1F80u32.to_le_bytes());
            v
        }, Box::new(move |a: &mut CodeAssembler| {
            reset(a)?;
            a.mov(eax, -1)?;
            a.mov(edx, -1)?;
            a.xrstor64(ptr(rbx + 0x40))?;
            a.vmovdqu(ymmword_ptr(rbx + 0x700), ymm5)?;
            a.mov(eax, -1)?;
            a.mov(edx, -1)?;
            a.xsave64(ptr(rbx + 0x400))?;
            reset(a)
        })),
        ("maskmovdqu/maskmovq", { let mut v: Vec<u8> = (0..32).map(|k| if k >= 16 { if k % 3 == 0 { 0x80 } else { 0x11 } } else { k as u8 + 0x40 }).collect(); v.resize(0x400, 0xAA); v }, Box::new(|a: &mut CodeAssembler| {
            a.movdqu(xmm0, xmmword_ptr(rbx))?;
            a.movdqu(xmm1, xmmword_ptr(rbx + 0x10))?;
            a.lea(rdi, ptr(rbx + 0x300))?;
            a.maskmovdqu(xmm0, xmm1)?;
            a.fninit()?;
            a.fld1()?;
            a.movq(mm2, qword_ptr(rbx))?;
            a.movq(mm5, qword_ptr(rbx + 0x10))?;
            a.lea(rdi, ptr(rbx + 0x380))?;
            a.maskmovq(mm2, mm5)?;
            a.fnstenv(ptr(rbx + 0x3C0))?;
            a.mov(qword_ptr(rbx + 0x3CC), 0)?;
            a.mov(qword_ptr(rbx + 0x3D4), 0)?;
            a.emms()
        })),
        ("clzero", vec![0xAA; 0x1000], Box::new(|a: &mut CodeAssembler| {
            a.lea(rax, ptr(rbx + 0x7A5))?;
            a.clzero()
        })),
        ("vpgatherqd ymm", { let mut v: Vec<u8> = (0..64u32).flat_map(|k| (k * 3).to_le_bytes()).collect(); v.resize(0x400, 0); v }, Box::new(|a: &mut CodeAssembler| {
            a.mov(eax, 2)?;
            a.vmovq(xmm1, rax)?;
            a.mov(eax, 5)?;
            a.vpinsrq(xmm1, xmm1, rax, 1)?;
            a.vinserti128(ymm1, ymm1, xmm1, 1)?;
            a.vpcmpeqd(xmm2, xmm2, xmm2)?;
            a.vpxor(xmm0, xmm0, xmm0)?;
            a.vpgatherqd_3(xmm0, ptr(rbx + ymm1 * 4 + 8), xmm2)?;
            a.vmovdqu(ymmword_ptr(rbx + 0x800), ymm0)?;
            a.vmovdqu(ymmword_ptr(rbx + 0x820), ymm2)?;
            a.vzeroupper()
        })),
        ("evex vpgatherqq/scatter", { let mut v: Vec<u8> = (0..64u64).flat_map(|k| (k * 7).to_le_bytes()).collect(); v.resize(0x800, 0); v }, Box::new(|a: &mut CodeAssembler| {
            a.mov(eax, 3)?;
            a.vpbroadcastq(zmm1, rax)?;
            a.mov(eax, 0xA5)?;
            a.kmovw(k1, eax)?;
            a.vpternlogd(zmm0, zmm0, zmm0, 0xFF)?;
            a.vpgatherqq(zmm0.k1(), ptr(rbx + zmm1 * 8 + 0x10))?;
            a.vmovdqu64(zmmword_ptr(rbx + 0x700), zmm0)?;
            a.kmovw(ecx, k1)?;
            a.mov(qword_ptr(rbx + 0x6F0), rcx)?;
            a.mov(eax, 0x3C)?;
            a.kmovw(k2, eax)?;
            a.vpscatterqq(ptr(rbx + zmm1 * 8 + 0x400).k2(), zmm0)?;
            a.vzeroupper()
        })),
    ];
    for (name, data, body) in state_cases {
        let code = snippet(buf, body);
        let mut init = data.clone();
        init.resize(0x1000, 0);
        unsafe {
            core::ptr::copy_nonoverlapping(init.as_ptr(), buf as *mut u8, init.len());
            core::ptr::copy_nonoverlapping(code.as_ptr(), snip_at as *mut u8, code.len());
        }
        CODE.store(0, Ordering::SeqCst);
        ACTIVE.store(true, Ordering::SeqCst);
        let f: extern "win64" fn(u64) = unsafe { core::mem::transmute(exe as usize) };
        f(snip_at);
        ACTIVE.store(false, Ordering::SeqCst);
        let ncode = CODE.load(Ordering::SeqCst) as u32;
        let native = unsafe { core::slice::from_raw_parts(buf as *const u8, 0x1000) }.to_vec();

        let mut h = Hades::new().unwrap();
        h.mem_map(snip_at & !0xfff, 0x1000, PERM_ALL).unwrap();
        h.mem_map(buf, 0x1000, PERM_READ | PERM_WRITE).unwrap();
        h.mem_map(0x7ff0_0000, 0x10000, PERM_READ | PERM_WRITE).unwrap();
        h.mem_write(snip_at, &code).unwrap();
        h.mem_write(buf, &init).unwrap();
        h.reg_write(Reg::RSP, 0x7ff0_8000);
        let r = h.emu_start(snip_at, snip_at + code.len() as u64 - 1, None, 0);
        let emu = h.mem_read_vec(buf, 0x1000).unwrap();
        let diffs: Vec<usize> = (0..0x1000).filter(|&k| native[k] != emu[k]).collect();
        let ok = (ncode == 0) == r.is_ok() && diffs.is_empty();
        if !ok {
            mismatches += 1;
        }
        println!("{} {name:28} native_exc={ncode:#x} hades={r:?} diff_bytes={}", if ok { "  " } else { "!!" }, diffs.len());
        for &k in diffs.iter().take(12) {
            println!("      +{k:#05x}: native={:02x} hades={:02x}", native[k], emu[k]);
        }
    }
    println!("mismatches: {mismatches}");
}
