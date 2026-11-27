use hades_emu::*;
use iced_x86::{Code, ConditionCode, Encoder, Instruction, MemoryOperand, Register};
use std::collections::HashMap;
use std::fmt::Write as _;

pub const CODE: u64 = 0x3000_0000;
pub const DATA: u64 = 0x3020_0000;
pub const DATA_SIZE: u64 = 0x2000;
pub const STACK: u64 = 0x3030_0000;
pub const STACK_SIZE: u64 = 0x10000;
pub const FS_BASE: u64 = 0x800;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

enum Item {
    I(Instruction),
    Jcc(ConditionCode, Vec<Item>),
    Call(Vec<Item>),
}

const OF: u32 = 1;
const SF: u32 = 2;
const ZF: u32 = 4;
const AF: u32 = 8;
const CF: u32 = 16;
const PF: u32 = 32;
const ALL: u32 = OF | SF | ZF | AF | CF | PF;

const WRITABLE: [usize; 14] = [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn reg_of(idx: usize, size: u32) -> Register {
    let base = match size {
        64 => Register::RAX,
        32 => Register::EAX,
        16 => Register::AX,
        _ => {
            return [
                Register::AL, Register::CL, Register::DL, Register::BL, Register::SPL, Register::BPL, Register::SIL, Register::DIL,
                Register::R8L, Register::R9L, Register::R10L, Register::R11L, Register::R12L, Register::R13L, Register::R14L, Register::R15L,
            ][idx];
        }
    };
    let all: Vec<Register> = Register::values().collect();
    all[base as usize + idx]
}

#[derive(Clone, Copy)]
struct Feats {
    fma: bool,
    avx512: bool,
    bmi: bool,
    adx: bool,
    movbe: bool,
}

impl Feats {
    fn host() -> Option<Feats> {
        if !is_x86_feature_detected!("avx2") {
            return None;
        }
        Some(Feats {
            fma: is_x86_feature_detected!("fma"),
            avx512: is_x86_feature_detected!("avx512f"),
            bmi: is_x86_feature_detected!("bmi2") && is_x86_feature_detected!("lzcnt") && is_x86_feature_detected!("popcnt"),
            adx: is_x86_feature_detected!("adx"),
            movbe: is_x86_feature_detected!("movbe"),
        })
    }
}

const YMM: [Register; 8] = [Register::YMM0, Register::YMM1, Register::YMM2, Register::YMM3, Register::YMM4, Register::YMM5, Register::YMM6, Register::YMM7];
const XMM: [Register; 8] = [Register::XMM0, Register::XMM1, Register::XMM2, Register::XMM3, Register::XMM4, Register::XMM5, Register::XMM6, Register::XMM7];
const ZMM: [Register; 8] = [Register::ZMM0, Register::ZMM1, Register::ZMM2, Register::ZMM3, Register::ZMM4, Register::ZMM5, Register::ZMM6, Register::ZMM7];
const KREG: [Register; 3] = [Register::K1, Register::K2, Register::K3];
const STI: [Register; 8] = [Register::ST0, Register::ST1, Register::ST2, Register::ST3, Register::ST4, Register::ST5, Register::ST6, Register::ST7];
const OUT_FPU: u64 = STACK + 0x100;
const OUT_VEC: u64 = STACK + 0x200;
const OUT_K: u64 = STACK + 0x800;
const OUT_INIT: u64 = STACK + 0x1000;
const SCRATCH: u64 = 0x3040_0000;

struct Gen {
    rng: Rng,
    codes: HashMap<String, Code>,
    defined: u32,
    enc: Encoder,
    ext: Option<Feats>,
    native: bool,
    fp: u32,
}

impl Gen {
    fn code(&self, name: &str) -> Code {
        *self.codes.get(name).unwrap_or_else(|| panic!("no code {name}"))
    }

    fn mem(&mut self, size_hint: u64) -> MemoryOperand {
        let disp_max = 0x1f00 - size_hint;
        match self.rng.below(10) {
            0..=3 => MemoryOperand::with_base_displ(Register::RBP, self.rng.below(disp_max) as i64),
            4 => MemoryOperand::with_base_displ(Register::RSP, self.rng.below(0x400) as i64),
            5 => MemoryOperand::new(Register::RBP, Register::R13, self.rng.pick(&[1, 2, 4, 8]), self.rng.below(0x700) as i64, 4, false, Register::None),
            6 => MemoryOperand::with_base_displ(Register::RIP, (DATA + self.rng.below(disp_max)) as i64),
            7 => MemoryOperand::new(Register::RBP, Register::None, 1, self.rng.below(0x700) as i64, 4, false, self.fs()),
            8 => MemoryOperand::with_base_displ(Register::EBP, self.rng.below(disp_max) as i64),
            _ => MemoryOperand::new(Register::RSP, Register::R13, 1, self.rng.below(0x200) as i64, 4, false, Register::None),
        }
    }

    fn fs(&self) -> Register {
        if self.native { Register::None } else { Register::FS }
    }

    fn wreg(&mut self) -> usize {
        self.rng.pick(&WRITABLE)
    }
    fn rreg(&mut self) -> usize {
        if self.rng.chance(8) { 4 } else { self.rng.below(16) as usize }
    }

    fn size(&mut self) -> u32 {
        self.rng.pick(&[8, 16, 32, 64, 64, 64, 32])
    }

    fn imm_name(size: u32) -> &'static str {
        match size {
            64 | 32 => "imm32",
            16 => "imm16",
            _ => "imm8",
        }
    }

    fn cond(&mut self) -> Option<ConditionCode> {
        use ConditionCode as C;
        let all = [
            (C::o, OF), (C::no, OF), (C::b, CF), (C::ae, CF), (C::e, ZF), (C::ne, ZF), (C::be, CF | ZF), (C::a, CF | ZF),
            (C::s, SF), (C::ns, SF), (C::p, PF), (C::np, PF), (C::l, SF | OF), (C::ge, SF | OF), (C::le, ZF | SF | OF), (C::g, ZF | SF | OF),
        ];
        let ok: Vec<_> = all.iter().filter(|(_, f)| self.defined & f == *f).map(|(c, _)| *c).collect();
        if ok.is_empty() { None } else { Some(self.rng.pick(&ok)) }
    }

    fn cc_name(c: ConditionCode) -> &'static str {
        use ConditionCode as C;
        match c {
            C::o => "o", C::no => "no", C::b => "b", C::ae => "ae", C::e => "e", C::ne => "ne", C::be => "be", C::a => "a",
            C::s => "s", C::ns => "ns", C::p => "p", C::np => "np", C::l => "l", C::ge => "ge", C::le => "le", _ => "g",
        }
    }

    fn accept(&mut self, i: Instruction, out: &mut Vec<Item>) -> bool {
        let read = i.rflags_read() & ALL;
        if read & !self.defined != 0 {
            return false;
        }
        let ok = self.enc.encode(&i, CODE).is_ok();
        let _ = self.enc.take_buffer();
        if !ok {
            return false;
        }
        let def = (i.rflags_written() | i.rflags_cleared() | i.rflags_set()) & ALL;
        self.defined = (self.defined | def) & !(i.rflags_undefined() & ALL);
        out.push(Item::I(i));
        true
    }

    fn uses_index(m: &MemoryOperand) -> bool {
        m.index == Register::R13
    }

    fn emit_mem_prep(&mut self, m: &MemoryOperand, out: &mut Vec<Item>) {
        if Self::uses_index(m) {
            out.push(Item::I(Instruction::with2(Code::Movzx_r32_rm8, Register::R13D, Register::R13L).unwrap()));
        }
    }

    fn one(&mut self, out: &mut Vec<Item>, depth: u32) {
        if let Some(f) = self.ext
            && self.rng.chance(40)
        {
            self.ext_one(f, out, depth);
            return;
        }
        let r = self.rng.below(100);
        let size = self.size();
        let s = size.to_string();
        let res: Option<Instruction> = match r {
            0..=17 => {
                let op = self.rng.pick(&["Add", "Or", "Adc", "Sbb", "And", "Sub", "Xor", "Cmp"]);
                let form = self.rng.below(5);
                let dst = self.wreg();
                match form {
                    0 => Instruction::with2(self.code(&format!("{op}_rm{s}_r{s}")), reg_of(dst, size), reg_of(self.rreg(), size)).ok(),
                    1 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(self.code(&format!("{op}_r{s}_rm{s}")), reg_of(dst, size), m).ok()
                    }
                    2 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(self.code(&format!("{op}_rm{s}_r{s}")), m, reg_of(self.rreg(), size)).ok()
                    }
                    3 => {
                        let imm = self.rng.next() as i32 >> self.rng.below(31);
                        let imm = match size { 8 => imm as i8 as i32, 16 => imm as i16 as i32, _ => imm };
                        let c = self.code(&format!("{op}_rm{s}_{}", Self::imm_name(size)));
                        if size == 16 || size == 8 {
                            Instruction::with2(c, reg_of(dst, size), imm as u32 & if size == 8 { 0xff } else { 0xffff }).ok()
                        } else {
                            Instruction::with2(c, reg_of(dst, size), imm).ok()
                        }
                    }
                    _ => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        let c = self.code(&format!("{op}_rm{s}_imm8"));
                        Instruction::with2(c, m, self.rng.below(256) as i32 as i8 as i32).ok()
                    }
                }
            }
            18..=21 => {
                let op = self.rng.pick(&["Inc", "Dec", "Neg", "Not"]);
                if self.rng.chance(50) {
                    Instruction::with1(self.code(&format!("{op}_rm{s}")), reg_of(self.wreg(), size)).ok()
                } else {
                    let m = self.mem(8);
                    self.emit_mem_prep(&m, out);
                    Instruction::with1(self.code(&format!("{op}_rm{s}")), m).ok()
                }
            }
            22..=27 => {
                let op = self.rng.pick(&["Rol", "Ror", "Rcl", "Rcr", "Shl", "Shr", "Sar"]);
                let dst = self.wreg();
                match self.rng.below(3) {
                    0 => Instruction::with2(self.code(&format!("{op}_rm{s}_imm8")), reg_of(dst, size), 1 + self.rng.below(size as u64 - 1) as u32).ok(),
                    1 => Instruction::with2(self.code(&format!("{op}_rm{s}_1")), reg_of(dst, size), 1u32).ok(),
                    _ => {
                        let i = Instruction::with2(self.code(&format!("{op}_rm{s}_CL")), reg_of(dst, size), Register::CL).ok();
                        if let Some(i) = i
                            && self.accept(i, out)
                        {
                            self.defined = 0;
                        }
                        None
                    }
                }
            }
            28..=37 => {
                let dst = self.wreg();
                match self.rng.below(6) {
                    0 => Instruction::with2(self.code(&format!("Mov_rm{s}_r{s}")), reg_of(dst, size), reg_of(self.rreg(), size)).ok(),
                    1 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(self.code(&format!("Mov_r{s}_rm{s}")), reg_of(dst, size), m).ok()
                    }
                    2 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(self.code(&format!("Mov_rm{s}_r{s}")), m, reg_of(self.rreg(), size)).ok()
                    }
                    3 => Instruction::with2(Code::Mov_r64_imm64, reg_of(dst, 64), self.rng.next()).ok(),
                    4 => {
                        let hi = self.rng.pick(&[Register::AH, Register::CH, Register::DH, Register::BH]);
                        let lo = self.rng.pick(&[Register::AL, Register::CL, Register::DL, Register::BL, Register::AH, Register::BH]);
                        match self.rng.below(3) {
                            0 => Instruction::with2(Code::Mov_r8_rm8, hi, lo).ok(),
                            1 => Instruction::with2(Code::Add_r8_rm8, hi, MemoryOperand::with_base_displ(Register::RBP, self.rng.below(0x100) as i64)).ok(),
                            _ => Instruction::with2(Code::Mov_rm8_r8, MemoryOperand::with_base_displ(Register::RBP, self.rng.below(0x100) as i64), hi).ok(),
                        }
                    }
                    _ => {
                        let name = self.rng.pick(&["Movzx_r32_rm8", "Movzx_r64_rm16", "Movsx_r64_rm8", "Movsxd_r64_rm32", "Movsx_r32_rm16"]);
                        let (ds, ss) = match name {
                            "Movzx_r32_rm8" => (32, 8),
                            "Movzx_r64_rm16" => (64, 16),
                            "Movsx_r64_rm8" => (64, 8),
                            "Movsxd_r64_rm32" => (64, 32),
                            _ => (32, 16),
                        };
                        if self.rng.chance(50) {
                            Instruction::with2(self.code(name), reg_of(dst, ds), reg_of(self.rreg(), ss)).ok()
                        } else {
                            let m = self.mem(8);
                            self.emit_mem_prep(&m, out);
                            Instruction::with2(self.code(name), reg_of(dst, ds), m).ok()
                        }
                    }
                }
            }
            38..=42 => {
                let base = self.rng.pick(&[Register::RSP, Register::R15, Register::RAX, Register::RBP, Register::R12, Register::None]);
                let index = self.rng.pick(&[Register::R15, Register::RCX, Register::None, Register::R14]);
                let m = MemoryOperand::new(base, index, self.rng.pick(&[1, 2, 4, 8]), self.rng.next() as i32 as i64 >> 8, 4, false, Register::None);
                let dsz = self.rng.pick(&[64, 32, 16]);
                let c = self.code(&format!("Lea_r{dsz}_m"));
                if base == Register::None && index == Register::None {
                    None
                } else {
                    Instruction::with2(c, reg_of(self.wreg(), dsz), m).ok()
                }
            }
            43..=46 => {
                let a = self.wreg();
                let b = self.wreg();
                match self.rng.below(5) {
                    0 => Instruction::with2(Code::Xchg_rm64_r64, reg_of(a, 64), reg_of(b, 64)).ok(),
                    1 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(Code::Xchg_rm64_r64, m, reg_of(b, 64)).ok()
                    }
                    2 => Instruction::with2(Code::Xadd_rm64_r64, reg_of(a, 64), reg_of(b, 64)).ok(),
                    3 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(Code::Cmpxchg_rm64_r64, m, reg_of(b, 64)).ok()
                    }
                    _ => Instruction::with1(Code::Bswap_r64, reg_of(a, 64)).ok(),
                }
            }
            47..=51 => match self.rng.below(4) {
                0 => Instruction::with2(Code::Imul_r64_rm64, reg_of(self.wreg(), 64), reg_of(self.rreg(), 64)).ok(),
                1 => Instruction::with3(Code::Imul_r32_rm32_imm32, reg_of(self.wreg(), 32), reg_of(self.rreg(), 32), self.rng.next() as i32).ok(),
                2 => Instruction::with1(Code::Mul_rm64, reg_of(self.rreg(), 64)).ok(),
                _ => {
                    let m = self.mem(8);
                    self.emit_mem_prep(&m, out);
                    Instruction::with1(Code::Imul_rm32, m).ok()
                }
            },
            52..=56 => {
                let c = self.cond();
                c.and_then(|c| {
                    let n = Self::cc_name(c);
                    if self.rng.chance(50) {
                        Instruction::with1(self.code(&format!("Set{n}_rm8")), reg_of(self.wreg(), 8)).ok()
                    } else {
                        Instruction::with2(self.code(&format!("Cmov{n}_r64_rm64")), reg_of(self.wreg(), 64), reg_of(self.rreg(), 64)).ok()
                    }
                })
            }
            57..=60 => {
                let op = self.rng.pick(&["Bt", "Bts", "Btr", "Btc"]);
                match self.rng.below(3) {
                    0 => Instruction::with2(self.code(&format!("{op}_rm64_imm8")), reg_of(self.wreg(), 64), self.rng.below(64) as u32).ok(),
                    1 => {
                        let m = self.mem(8);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(self.code(&format!("{op}_rm32_imm8")), m, self.rng.below(32) as u32).ok()
                    }
                    _ => {
                        out.push(Item::I(Instruction::with2(Code::Mov_r32_imm32, Register::R11D, self.rng.below(2000) as u32).unwrap()));
                        let disp = self.rng.below(0x1000) as i64;
                        Instruction::with2(self.code(&format!("{op}_rm64_r64")), MemoryOperand::with_base_displ(Register::RBP, disp), Register::R11).ok()
                    }
                }
            }
            61..=64 => {
                let a = self.wreg();
                let b = self.wreg();
                if self.rng.chance(60) {
                    out.push(Item::I(Instruction::with1(Code::Push_r64, reg_of(self.rreg(), 64)).unwrap()));
                    Instruction::with1(Code::Pop_r64, reg_of(a, 64)).ok()
                } else if self.rng.chance(50) {
                    let m = MemoryOperand::with_base_displ(Register::RBP, self.rng.below(0x1000) as i64);
                    out.push(Item::I(Instruction::with1(Code::Push_rm64, m).unwrap()));
                    let m2 = MemoryOperand::with_base_displ(Register::RBP, self.rng.below(0x1000) as i64);
                    Instruction::with1(Code::Pop_rm64, m2).ok()
                } else {
                    out.push(Item::I(Instruction::with1(Code::Pushq_imm32, self.rng.next() as i32).unwrap()));
                    Instruction::with1(Code::Pop_r64, reg_of(b, 64)).ok()
                }
            }
            65..=67 => {
                if self.defined & (CF | PF | AF | ZF | SF | OF) == ALL && self.rng.chance(50) {
                    out.push(Item::I(Instruction::with(Code::Pushfq)));
                    out.push(Item::I(Instruction::with2(Code::And_rm64_imm32, MemoryOperand::with_base(Register::RSP), 0x8D5).unwrap()));
                    let r = self.wreg();
                    Instruction::with1(Code::Pop_r64, reg_of(r, 64)).ok()
                } else if self.rng.chance(50) {
                    let r = self.wreg();
                    out.push(Item::I(Instruction::with2(Code::And_rm64_imm32, reg_of(r, 64), 0x8D5).unwrap()));
                    out.push(Item::I(Instruction::with1(Code::Push_r64, reg_of(r, 64)).unwrap()));
                    let i = Instruction::with(Code::Popfq);
                    out.push(Item::I(i));
                    self.defined = ALL;
                    None
                } else if self.defined & (CF | PF | AF | ZF | SF) == (CF | PF | AF | ZF | SF) {
                    Some(Instruction::with(Code::Lahf))
                } else {
                    Some(Instruction::with(Code::Sahf))
                }
            }
            68..=70 => Some(Instruction::with(self.rng.pick(&[Code::Cqo, Code::Cdqe, Code::Cwde, Code::Cdq, Code::Stc, Code::Clc, Code::Cmc]))),
            71..=74 => {
                let x = self.rng.pick(&[Register::XMM0, Register::XMM1, Register::XMM2, Register::XMM3]);
                let y = self.rng.pick(&[Register::XMM0, Register::XMM1, Register::XMM2, Register::XMM3]);
                match self.rng.below(5) {
                    0 => {
                        let m = self.mem(16);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(Code::Movdqu_xmm_xmmm128, x, m).ok()
                    }
                    1 => {
                        let m = self.mem(16);
                        self.emit_mem_prep(&m, out);
                        Instruction::with2(Code::Movdqu_xmmm128_xmm, m, x).ok()
                    }
                    2 => Instruction::with2(self.rng.pick(&[Code::Paddd_xmm_xmmm128, Code::Pxor_xmm_xmmm128, Code::Pmullw_xmm_xmmm128, Code::Punpcklbw_xmm_xmmm128]), x, y).ok(),
                    3 => Instruction::with3(Code::Pshufd_xmm_xmmm128_imm8, x, y, self.rng.below(256) as u32).ok(),
                    _ => Instruction::with2(Code::Movq_rm64_xmm, reg_of(self.wreg(), 64), x).ok(),
                }
            }
            75..=79 => {
                let n = 1 + self.rng.below(40);
                let down = self.rng.chance(25);
                let (src, dst) = if down { (0x400 + self.rng.below(0x800), 0x1400 + self.rng.below(0x800)) } else { (self.rng.below(0x800), 0x800 + self.rng.below(0x1000)) };
                let dst = if self.rng.chance(20) { src + self.rng.below(4) } else { dst };
                out.push(Item::I(Instruction::with2(Code::Lea_r64_m, Register::RSI, MemoryOperand::with_base_displ(Register::RBP, src as i64)).unwrap()));
                out.push(Item::I(Instruction::with2(Code::Lea_r64_m, Register::RDI, MemoryOperand::with_base_displ(Register::RBP, dst as i64)).unwrap()));
                out.push(Item::I(Instruction::with2(Code::Mov_r32_imm32, Register::ECX, n as u32).unwrap()));
                if down {
                    out.push(Item::I(Instruction::with(Code::Std)));
                }
                use iced_x86::RepPrefixKind as K;
                let n = Register::None;
                let i = match self.rng.below(8) {
                    0 => Instruction::with_movsb(64, n, K::Repe),
                    1 => Instruction::with_movsq(64, n, K::Repe),
                    2 => Instruction::with_stosb(64, K::Repe),
                    3 => Instruction::with_stosq(64, K::Repe),
                    4 => Instruction::with_lodsb(64, n, K::Repe),
                    5 => Instruction::with_cmpsb(64, n, K::Repe),
                    6 => Instruction::with_scasb(64, K::Repne),
                    _ => Instruction::with_movsd(64, n, K::Repe),
                }
                .unwrap();
                self.accept(i, out);
                if down {
                    out.push(Item::I(Instruction::with(Code::Cld)));
                }
                None
            }
            80..=84 if depth < 2 => {
                if let Some(c) = self.cond() {
                    let before = self.defined;
                    let mut inner = Vec::new();
                    for _ in 0..1 + self.rng.below(3) {
                        self.one(&mut inner, depth + 1);
                    }
                    self.defined &= before;
                    out.push(Item::Jcc(c, inner));
                }
                None
            }
            85..=87 if depth < 2 => {
                let mut inner = Vec::new();
                for _ in 0..1 + self.rng.below(4) {
                    self.one(&mut inner, depth + 1);
                }
                out.push(Item::Call(inner));
                None
            }
            88..=90 => {
                let op = self.rng.pick(&["Test_rm64_r64", "Test_rm32_r32", "Cmp_rm64_r64"]);
                Instruction::with2(self.code(op), reg_of(self.rreg(), if op.contains("32") { 32 } else { 64 }), reg_of(self.rreg(), if op.contains("32") { 32 } else { 64 })).ok()
            }
            91..=94 => {
                let dst = self.wreg();
                let m = MemoryOperand::new(Register::RBP, Register::None, 1, self.rng.below(0x700) as i64, 4, false, self.fs());
                if self.rng.chance(50) {
                    Instruction::with2(Code::Mov_r64_rm64, reg_of(dst, 64), m).ok()
                } else {
                    Instruction::with2(Code::Add_rm32_r32, m, reg_of(dst, 32)).ok()
                }
            }
            _ => {
                let dst = self.wreg();
                if self.rng.chance(50) {
                    Instruction::with2(Code::Mov_rm64_r64, reg_of(dst, 64), Register::RSP).ok()
                } else {
                    Instruction::with2(Code::Lea_r64_m, reg_of(dst, 64), MemoryOperand::with_base_displ(Register::RSP, self.rng.below(0x80) as i64 - 0x40)).ok()
                }
            }
        };
        if let Some(i) = res {
            self.accept(i, out);
        }
    }
}

macro_rules! i2 {
    ($c:expr, $a:expr, $b:expr) => {
        Instruction::with2($c, $a, $b).ok()
    };
}

macro_rules! i3 {
    ($c:expr, $a:expr, $b:expr, $x:expr) => {
        Instruction::with3($c, $a, $b, $x).ok()
    };
}

macro_rules! i4 {
    ($c:expr, $a:expr, $b:expr, $x:expr, $d:expr) => {
        Instruction::with4($c, $a, $b, $x, $d).ok()
    };
}

impl Gen {
    fn vec3(&mut self) -> (usize, usize, usize) {
        let mut v = [0usize, 1, 2, 3, 4, 5, 6, 7];
        for k in (1..8).rev() {
            let j = self.rng.below(k as u64 + 1) as usize;
            v.swap(k, j);
        }
        (v[0], v[1], v[2])
    }

    fn v(&mut self) -> usize {
        self.rng.below(8) as usize
    }

    fn vmem(&mut self, size: u64, out: &mut Vec<Item>) -> MemoryOperand {
        let m = self.mem(size);
        self.emit_mem_prep(&m, out);
        m
    }

    fn ext_one(&mut self, f: Feats, out: &mut Vec<Item>, depth: u32) {
        let mut fams = vec![0, 0, 1, 1, 2, 3, 3, 4, 5];
        if f.avx512 {
            fams.extend([6, 6, 7]);
        }
        let res = match self.rng.pick(&fams) {
            0 => self.ext_avx(f, out),
            1 => self.ext_gather(out),
            2 => self.ext_misc_int(f, out),
            3 => self.ext_x87(out, depth),
            4 => self.ext_sys(out),
            5 => self.ext_xsave(f, out, depth),
            6 => self.ext_avx512(out),
            _ => self.ext_avx512_gather(out),
        };
        if let Some(i) = res {
            self.accept(i, out);
        }
    }

    fn ext_avx(&mut self, f: Feats, out: &mut Vec<Item>) -> Option<Instruction> {
        let (d, a, b) = (YMM[self.v()], YMM[self.v()], YMM[self.v()]);
        match self.rng.below(9) {
            0 => {
                let name = self.rng.pick(&[
                    "VEX_Vpaddd_ymm_ymm_ymmm256", "VEX_Vpxor_ymm_ymm_ymmm256", "VEX_Vpmulld_ymm_ymm_ymmm256", "VEX_Vpshufb_ymm_ymm_ymmm256",
                    "VEX_Vpminud_ymm_ymm_ymmm256", "VEX_Vpcmpeqd_ymm_ymm_ymmm256", "VEX_Vpsllvd_ymm_ymm_ymmm256", "VEX_Vaddps_ymm_ymm_ymmm256",
                    "VEX_Vmulpd_ymm_ymm_ymmm256", "VEX_Vpunpcklbw_ymm_ymm_ymmm256",
                ]);
                let c = self.code(name);
                if self.rng.chance(30) {
                    let m = self.vmem(32, out);
                    i3!(c, d, a, m)
                } else {
                    i3!(c, d, a, b)
                }
            }
            1 => {
                let name = self.rng.pick(&["VEX_Vpermq_ymm_ymmm256_imm8", "VEX_Vpshufd_ymm_ymmm256_imm8", "VEX_Vroundps_ymm_ymmm256_imm8"]);
                let c = self.code(name);
                let imm = self.rng.below(if c == Code::VEX_Vroundps_ymm_ymmm256_imm8 { 16 } else { 256 }) as u32;
                i3!(c, d, a, imm)
            }
            2 => {
                let name = self.rng.pick(&["VEX_Vpblendd_ymm_ymm_ymmm256_imm8", "VEX_Vperm2i128_ymm_ymm_ymmm256_imm8"]);
                let c = self.code(name);
                i4!(c, d, a, b, self.rng.below(256) as u32)
            }
            3 => {
                let m = self.vmem(32, out);
                if self.rng.chance(50) { i2!(Code::VEX_Vmovdqu_ymm_ymmm256, d, m) } else { i2!(Code::VEX_Vmovdqu_ymmm256_ymm, m, d) }
            }
            4 => match self.rng.below(3) {
                0 => i2!(Code::VEX_Vpbroadcastd_ymm_xmmm32, d, XMM[self.v()]),
                1 => i3!(Code::VEX_Vextracti128_xmmm128_ymm_imm8, XMM[self.v()], a, self.rng.below(2) as u32),
                _ => i4!(Code::VEX_Vinserti128_ymm_ymm_xmmm128_imm8, d, a, XMM[self.v()], self.rng.below(2) as u32),
            },
            5 => {
                let g = self.wreg();
                match self.rng.below(3) {
                    0 => i2!(Code::VEX_Vmovmskps_r32_ymm, reg_of(g, 32), a),
                    1 => i2!(Code::VEX_Vpmovmskb_r32_ymm, reg_of(g, 32), a),
                    _ => i2!(Code::VEX_Vmovq_rm64_xmm, reg_of(g, 64), XMM[self.v()]),
                }
            }
            6 => i2!(Code::VEX_Vptest_ymm_ymmm256, a, b),
            7 => i3!(Code::VEX_Vpaddq_xmm_xmm_xmmm128, XMM[self.v()], XMM[self.v()], XMM[self.v()]),
            _ => match self.rng.below(3) {
                0 => i2!(Code::VEX_Vsqrtps_ymm_ymmm256, d, a),
                1 => i2!(Code::VEX_Vcvtdq2ps_ymm_ymmm256, d, a),
                _ if f.fma => i3!(Code::VEX_Vfmadd231ps_ymm_ymm_ymmm256, d, a, b),
                _ => i2!(Code::VEX_Vsqrtps_ymm_ymmm256, d, a),
            },
        }
    }

    fn ext_gather(&mut self, out: &mut Vec<Item>) -> Option<Instruction> {
        let (d, ix, mk) = self.vec3();
        let src = YMM[self.v()];
        let disp = self.rng.below(0x700) as i64;
        let qword = self.rng.chance(40);
        if qword {
            out.push(Item::I(i3!(Code::VEX_Vpsrlq_ymm_ymm_imm8, YMM[ix], src, 56).unwrap()));
            let m = MemoryOperand::new(Register::RBP, YMM[ix], 8, disp, 4, false, Register::None);
            if self.rng.chance(50) {
                i3!(Code::VEX_Vpgatherqq_ymm_vm64y_ymm, YMM[d], m, YMM[mk])
            } else {
                i3!(Code::VEX_Vpgatherqd_xmm_vm64y_xmm, XMM[d], m, XMM[mk])
            }
        } else {
            out.push(Item::I(i3!(Code::VEX_Vpsrld_ymm_ymm_imm8, YMM[ix], src, 24).unwrap()));
            let m = MemoryOperand::new(Register::RBP, YMM[ix], 4, disp, 4, false, Register::None);
            let c = if self.rng.chance(50) { Code::VEX_Vpgatherdd_ymm_vm32y_ymm } else { Code::VEX_Vgatherdps_ymm_vm32y_ymm };
            i3!(c, YMM[d], m, YMM[mk])
        }
    }

    fn ext_misc_int(&mut self, f: Feats, out: &mut Vec<Item>) -> Option<Instruction> {
        let d = reg_of(self.wreg(), 64);
        let a = reg_of(self.rreg(), 64);
        let b = reg_of(self.rreg(), 64);
        match self.rng.below(6) {
            0 if f.bmi => {
                let name = self.rng.pick(&["VEX_Pdep_r64_r64_rm64", "VEX_Pext_r64_r64_rm64", "VEX_Andn_r64_r64_rm64"]);
                let c = self.code(name);
                if self.rng.chance(30) {
                    let m = self.vmem(8, out);
                    i3!(c, d, a, m)
                } else {
                    i3!(c, d, a, b)
                }
            }
            1 if f.bmi => match self.rng.below(3) {
                0 => i3!(Code::VEX_Bzhi_r64_rm64_r64, d, a, b),
                1 => i3!(Code::VEX_Shlx_r64_rm64_r64, d, a, b),
                _ => i3!(Code::VEX_Rorx_r64_rm64_imm8, d, a, self.rng.below(64) as u32),
            },
            2 if f.bmi => {
                let name = self.rng.pick(&["Lzcnt_r64_rm64", "Tzcnt_r64_rm64", "Popcnt_r64_rm64", "Crc32_r64_rm64"]);
                let c = self.code(name);
                i2!(c, d, a)
            }
            3 if f.adx => {
                let c = if self.rng.chance(50) { Code::Adcx_r64_rm64 } else { Code::Adox_r64_rm64 };
                i2!(c, d, a)
            }
            4 if f.movbe => {
                let m = self.vmem(8, out);
                i2!(Code::Movbe_r64_m64, d, m)
            }
            _ => {
                let m = MemoryOperand::with_base_displ(Register::RBP, (self.rng.below(0x1E0) * 16) as i64);
                let mut i = Instruction::with1(Code::Cmpxchg16b_m128, m).ok()?;
                i.set_has_lock_prefix(self.rng.chance(50));
                Some(i)
            }
        }
    }

    fn ext_x87(&mut self, out: &mut Vec<Item>, depth: u32) -> Option<Instruction> {
        let top = depth == 0;
        if top && self.fp < 7 && (self.fp == 0 || self.rng.chance(35)) {
            self.fp += 1;
            return match self.rng.below(4) {
                0 => {
                    let m = self.vmem(8, out);
                    Instruction::with1(Code::Fld_m64fp, m).ok()
                }
                1 => Some(Instruction::with(Code::Fld1)),
                2 => Some(Instruction::with(Code::Fldpi)),
                _ => Some(Instruction::with(Code::Fldz)),
            };
        }
        if top && self.fp >= 2 && self.rng.chance(30) {
            self.fp -= 1;
            let c = self.rng.pick(&[Code::Faddp_sti_st0, Code::Fmulp_sti_st0, Code::Fsubp_sti_st0, Code::Fdivp_sti_st0]);
            return i2!(c, Register::ST1, Register::ST0);
        }
        if top && self.fp >= 1 && self.rng.chance(15) {
            self.fp -= 1;
            let m = self.vmem(8, out);
            return Instruction::with1(Code::Fstp_m64fp, m).ok();
        }
        if self.fp == 0 {
            return None;
        }
        let st = STI[self.rng.below(self.fp as u64) as usize];
        match self.rng.below(9) {
            0 => Some(Instruction::with(self.rng.pick(&[Code::Fsqrt, Code::Fchs, Code::Fabs, Code::Frndint, Code::Fsin]))),
            1 => i2!(Code::Fadd_st0_sti, Register::ST0, st),
            2 => i2!(Code::Fxch_st0_sti, Register::ST0, st),
            3 => i2!(Code::Fcomi_st0_sti, Register::ST0, st),
            4 => {
                let m = self.vmem(4, out);
                Instruction::with1(Code::Fist_m32int, m).ok()
            }
            5 => Instruction::with1(Code::Fnstsw_AX, Register::AX).ok(),
            6 if self.fp >= 2 => Some(Instruction::with(self.rng.pick(&[Code::Fprem, Code::Fscale]))),
            _ => Some(Instruction::with(Code::Fchs)),
        }
    }

    fn ext_sys(&mut self, out: &mut Vec<Item>) -> Option<Instruction> {
        match self.rng.below(5) {
            0 => {
                let s = self.rng.pick(&[Register::ES, Register::CS, Register::SS, Register::DS, Register::FS, Register::GS]);
                i2!(Code::Mov_r32m16_Sreg, reg_of(self.wreg(), 32), s)
            }
            1 => {
                out.push(Item::I(Instruction::with(self.rng.pick(&[Code::Pushq_FS, Code::Pushq_GS]))));
                Instruction::with1(Code::Pop_r64, reg_of(self.wreg(), 64)).ok()
            }
            2 if self.defined == ALL => {
                out.push(Item::I(Instruction::with(Code::Pushfw)));
                Instruction::with1(Code::Pop_r16, reg_of(self.wreg(), 16)).ok()
            }
            2 | 3 => {
                let r = self.wreg();
                out.push(Item::I(Instruction::with2(Code::And_rm32_imm32, reg_of(r, 32), 0x8D5).unwrap()));
                out.push(Item::I(Instruction::with1(Code::Push_r16, reg_of(r, 16)).unwrap()));
                out.push(Item::I(Instruction::with(Code::Popfw)));
                self.defined = ALL;
                None
            }
            _ => {
                let lea = Instruction::with2(Code::Lea_r64_m, Register::RDI, MemoryOperand::with_base_displ(Register::RBP, self.rng.below(0x1F00) as i64)).unwrap();
                out.push(Item::I(lea));
                let (a, b) = (XMM[self.v()], XMM[self.v()]);
                if self.rng.chance(50) {
                    Instruction::with_maskmovdqu(64, a, b, Register::None).ok()
                } else {
                    Instruction::with_vmaskmovdqu(64, a, b, Register::None).ok()
                }
            }
        }
    }

    fn ext_xsave(&mut self, f: Feats, out: &mut Vec<Item>, depth: u32) -> Option<Instruction> {
        if depth != 0 {
            return None;
        }
        let mut masks = vec![2u32, 4, 6];
        if f.avx512 {
            masks.push(0xE6);
        }
        let rfbm = self.rng.pick(&masks);
        let base = (self.rng.below(16) * 64) as i64;
        let m = MemoryOperand::with_base_displ(Register::RBP, base);
        let push = |out: &mut Vec<Item>, i: Instruction| out.push(Item::I(i));
        push(out, Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 0xFFu32).unwrap());
        push(out, Instruction::with2(Code::Mov_r32_imm32, Register::EDX, 0u32).unwrap());
        push(out, Instruction::with1(Code::Xsaveopt64_mem, abs(SCRATCH)).unwrap());
        push(out, Instruction::with1(Code::Xrstor64_mem, abs(SCRATCH)).unwrap());
        push(out, Instruction::with2(Code::Mov_r32_imm32, Register::EAX, rfbm).unwrap());
        push(out, Instruction::with2(Code::Mov_r32_imm32, Register::EDX, 0u32).unwrap());
        let restore = self.rng.chance(50);
        if restore {
            for k in 0..8 {
                push(out, Instruction::with2(Code::Mov_rm64_imm32, MemoryOperand::with_base_displ(Register::RBP, base + 512 + 8 * k), 0).unwrap());
            }
        }
        let c = if self.rng.chance(50) { Code::Xsave64_mem } else { Code::Xsavec64_mem };
        push(out, Instruction::with1(c, m).unwrap());
        if restore {
            push(out, i3!(Code::VEX_Vpxor_ymm_ymm_ymmm256, YMM[self.v()], YMM[self.v()], YMM[self.v()]).unwrap());
            return Instruction::with1(Code::Xrstor64_mem, m).ok();
        }
        None
    }

    fn ext_avx512(&mut self, out: &mut Vec<Item>) -> Option<Instruction> {
        let k = KREG[self.rng.below(3) as usize];
        if self.rng.chance(25) {
            return i2!(Code::VEX_Kmovq_kr_r64, k, reg_of(self.rreg(), 64));
        }
        let (d, a, b) = (ZMM[self.v()], ZMM[self.v()], ZMM[self.v()]);
        let zero = self.rng.chance(40);
        let mut i = match self.rng.below(5) {
            0 => i3!(Code::EVEX_Vpaddd_zmm_k1z_zmm_zmmm512b32, d, a, b)?,
            1 => i4!(Code::EVEX_Vpternlogd_zmm_k1z_zmm_zmmm512b32_imm8, d, a, b, self.rng.below(256) as u32)?,
            2 => {
                let m = self.vmem(64, out);
                let mut i = i2!(Code::EVEX_Vpcompressd_zmmm512_k1z_zmm, m, a)?;
                i.set_op_mask(k);
                return Some(i);
            }
            3 => i2!(Code::EVEX_Vpexpandd_zmm_k1z_zmmm512, d, a)?,
            _ => {
                let m = self.vmem(64, out);
                i2!(Code::EVEX_Vmovdqu32_zmm_k1z_zmmm512, d, m)?
            }
        };
        i.set_op_mask(k);
        i.set_zeroing_masking(zero);
        Some(i)
    }

    fn ext_avx512_gather(&mut self, out: &mut Vec<Item>) -> Option<Instruction> {
        let (d, ix, _) = self.vec3();
        let k = KREG[self.rng.below(3) as usize];
        out.push(Item::I(i3!(Code::EVEX_Vpsrld_zmm_k1z_zmmm512b32_imm8, ZMM[ix], ZMM[self.v()], 24).unwrap()));
        let m = MemoryOperand::new(Register::RBP, ZMM[ix], 4, self.rng.below(0x700) as i64, 4, false, Register::None);
        let mut i = if self.rng.chance(60) {
            i2!(Code::EVEX_Vpgatherdd_zmm_k1_vm32z, ZMM[d], m)?
        } else {
            i2!(Code::EVEX_Vpscatterdd_vm32z_k1_zmm, m, ZMM[d])?
        };
        i.set_op_mask(k);
        Some(i)
    }
}

fn ext_prelude(f: Feats) -> Vec<Item> {
    let mut v = vec![
        Item::I(Instruction::with2(Code::Mov_r32_imm32, Register::EAX, 0xFFu32).unwrap()),
        Item::I(Instruction::with2(Code::Mov_r32_imm32, Register::EDX, 0u32).unwrap()),
        Item::I(Instruction::with1(Code::Xrstor64_mem, abs(OUT_INIT)).unwrap()),
        Item::I(Instruction::with2(Code::Mov_rm32_imm32, abs(OUT_FPU + 8), 0x1F80u32).unwrap()),
        Item::I(Instruction::with1(Code::Ldmxcsr_m32, abs(OUT_FPU + 8)).unwrap()),
    ];
    for (k, &y) in YMM.iter().enumerate() {
        let m = MemoryOperand::with_base_displ(Register::RBP, 0x1C00 + 32 * k as i64);
        v.push(Item::I(i2!(Code::VEX_Vmovdqu_ymm_ymmm256, y, m).unwrap()));
    }
    if f.avx512 {
        for (n, &k) in KREG.iter().enumerate() {
            v.push(Item::I(i2!(Code::VEX_Kmovq_kr_r64, k, reg_of([1, 3, 6][n], 64)).unwrap()));
        }
    }
    v
}

fn abs(addr: u64) -> MemoryOperand {
    MemoryOperand::with_base_displ(Register::RIP, addr as i64)
}

fn ext_epilogue(f: Feats) -> Vec<Item> {
    let mut v = vec![
        Item::I(Instruction::with1(Code::Fnstcw_m2byte, abs(OUT_FPU)).unwrap()),
        Item::I(Instruction::with1(Code::Fnstsw_m2byte, abs(OUT_FPU + 2)).unwrap()),
        Item::I(Instruction::with1(Code::Stmxcsr_m32, abs(OUT_FPU + 4)).unwrap()),
    ];
    for k in 0..8 {
        v.push(Item::I(Instruction::with1(Code::Fstp_m80fp, abs(OUT_FPU + 16 + 16 * k)).unwrap()));
    }
    for k in 0..8 {
        let i = if f.avx512 {
            i2!(Code::EVEX_Vmovdqu64_zmmm512_k1z_zmm, abs(OUT_VEC + 64 * k as u64), ZMM[k])
        } else {
            i2!(Code::VEX_Vmovdqu_ymmm256_ymm, abs(OUT_VEC + 32 * k as u64), YMM[k])
        };
        v.push(Item::I(i.unwrap()));
    }
    if f.avx512 {
        for (n, &k) in KREG.iter().enumerate() {
            v.push(Item::I(i2!(Code::VEX_Kmovq_m64_kr, abs(OUT_K + 8 * n as u64), k).unwrap()));
        }
    }
    v
}

fn encode(items: &[Item], ip: u64, enc: &mut Encoder, out: &mut Vec<u8>) {
    for it in items {
        let here = ip + out.len() as u64;
        match it {
            Item::I(i) => {
                let ok = enc.encode(i, here).is_ok();
                let bytes = enc.take_buffer();
                if ok {
                    out.extend(bytes);
                }
            }
            Item::Jcc(c, inner) => {
                let mut body = Vec::new();
                encode(inner, here + 6, enc, &mut body);
                let code = match c {
                    ConditionCode::o => Code::Jo_rel32_64, ConditionCode::no => Code::Jno_rel32_64,
                    ConditionCode::b => Code::Jb_rel32_64, ConditionCode::ae => Code::Jae_rel32_64,
                    ConditionCode::e => Code::Je_rel32_64, ConditionCode::ne => Code::Jne_rel32_64,
                    ConditionCode::be => Code::Jbe_rel32_64, ConditionCode::a => Code::Ja_rel32_64,
                    ConditionCode::s => Code::Js_rel32_64, ConditionCode::ns => Code::Jns_rel32_64,
                    ConditionCode::p => Code::Jp_rel32_64, ConditionCode::np => Code::Jnp_rel32_64,
                    ConditionCode::l => Code::Jl_rel32_64, ConditionCode::ge => Code::Jge_rel32_64,
                    ConditionCode::le => Code::Jle_rel32_64, _ => Code::Jg_rel32_64,
                };
                let j = Instruction::with_branch(code, here + 6 + body.len() as u64).unwrap();
                enc.encode(&j, here).unwrap();
                out.extend(enc.take_buffer());
                out.extend(body);
            }
            Item::Call(inner) => {
                let mut body = Vec::new();
                encode(inner, here + 10, enc, &mut body);
                let call = Instruction::with_branch(Code::Call_rel32_64, here + 10).unwrap();
                enc.encode(&call, here).unwrap();
                out.extend(enc.take_buffer());
                let jmp = Instruction::with_branch(Code::Jmp_rel32_64, here + 10 + body.len() as u64 + 1).unwrap();
                enc.encode(&jmp, here + 5).unwrap();
                out.extend(enc.take_buffer());
                out.extend(body);
                out.push(0xC3);
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub fn fnv(data: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn dump(hex_code: &str) {
    let hex_code = hex_code.trim();
    use iced_x86::{Decoder, Formatter, IntelFormatter};
    let bytes: Vec<u8> = (0..hex_code.len()).step_by(2).map(|i| u8::from_str_radix(&hex_code[i..i + 2], 16).unwrap()).collect();
    let mut f = IntelFormatter::new();
    for i in Decoder::with_ip(64, &bytes, CODE, 0) {
        let mut s = String::new();
        f.format(&i, &mut s);
        println!("{:#x}: {s}", i.ip());
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let start = line.find(&format!("\"{key}\":\"")).unwrap() + key.len() + 4;
    let rest = &line[start..];
    &rest[..rest.find('"').unwrap()]
}

fn list(line: &str, key: &str) -> Vec<u128> {
    let start = line.find(&format!("\"{key}\":[")).unwrap() + key.len() + 4;
    let rest = &line[start..];
    rest[..rest.find(']').unwrap()].split(',').map(|v| v.parse().unwrap()).collect()
}

fn trace(path: &str, case: usize) {
    let text = std::fs::read_to_string(path).unwrap();
    let line = text.lines().nth(case).unwrap();
    let code = unhex(field(line, "code"));
    let data = unhex(field(line, "data"));
    let regs = list(line, "regs");
    let xmm = list(line, "xmm");
    let mut emu = Hades::new().unwrap();
    emu.mem_map(CODE, 0x10000, PERM_ALL).unwrap();
    emu.mem_map(DATA, DATA_SIZE, PERM_READ | PERM_WRITE).unwrap();
    emu.mem_map(STACK, STACK_SIZE, PERM_READ | PERM_WRITE).unwrap();
    emu.mem_write(CODE, &code).unwrap();
    emu.mem_write(DATA, &data).unwrap();
    for (i, r) in Reg::GPRS.iter().enumerate() {
        emu.reg_write(*r, regs[i] as u64);
    }
    emu.reg_write(Reg::RFLAGS, 0x202);
    emu.reg_write(Reg::FsBase, FS_BASE);
    for (i, x) in xmm.iter().enumerate() {
        emu.xmm_write(i, *x);
    }
    emu.add_code_hook(1, 0, |e, addr, _| {
        let r: Vec<String> = Reg::GPRS.iter().map(|r| e.reg_read(*r).to_string()).collect();
        println!("[{addr},{},{}]", r.join(","), e.reg_read(Reg::RFLAGS));
    });
    let r = emu.emu_start(CODE, CODE + code.len() as u64, None, 0);
    let fr: Vec<String> = Reg::GPRS.iter().map(|r| emu.reg_read(*r).to_string()).collect();
    println!("[{},{},{}]", emu.reg_read(Reg::RIP), fr.join(","), emu.reg_read(Reg::RFLAGS));
    eprintln!("{r:?}");
}

mod native {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use windows_sys::Win32::System::Diagnostics::Debug::{AddVectoredExceptionHandler, EXCEPTION_POINTERS};
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAlloc};

    pub const HARNESS: u64 = 0x3010_0000;
    const IN: u64 = HARNESS;
    const OUT: u64 = HARNESS + 0x100;
    const FLAGS: u64 = HARNESS + 0x180;
    const HOST_RSP: u64 = HARNESS + 0x188;
    const ENTRY_SLOT: u64 = HARNESS + 0x190;
    const RET_SLOT: u64 = HARNESS + 0x198;
    const RUNNER: u64 = HARNESS + 0x1000;

    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static FAULT: AtomicU64 = AtomicU64::new(0);
    static FAULT_RIP: AtomicU64 = AtomicU64::new(0);

    unsafe extern "system" fn veh(p: *mut EXCEPTION_POINTERS) -> i32 {
        if !ACTIVE.load(Ordering::SeqCst) {
            return 0;
        }
        unsafe {
            let ctx = &mut *(*p).ContextRecord;
            FAULT.store((*(*p).ExceptionRecord).ExceptionCode as u32 as u64, Ordering::SeqCst);
            FAULT_RIP.store(ctx.Rip, Ordering::SeqCst);
            ctx.Rsp = *(HOST_RSP as *const u64);
            ctx.Rip = *(RET_SLOT as *const u64);
            ctx.EFlags &= !0x500;
        }
        -1
    }

    fn absm(a: u64) -> MemoryOperand {
        MemoryOperand::new(Register::None, Register::None, 1, a as i64, 4, false, Register::None)
    }

    fn asm(ip: u64, ins: &[Instruction]) -> Vec<u8> {
        let mut enc = Encoder::new(64);
        let mut out = Vec::new();
        for i in ins {
            enc.encode(i, ip + out.len() as u64).unwrap();
            out.extend(enc.take_buffer());
        }
        out
    }

    const SAVED: [Register; 8] = [Register::RBX, Register::RBP, Register::RDI, Register::RSI, Register::R12, Register::R13, Register::R14, Register::R15];
    const HOST_XMM: [Register; 10] = [
        Register::XMM6, Register::XMM7, Register::XMM8, Register::XMM9, Register::XMM10,
        Register::XMM11, Register::XMM12, Register::XMM13, Register::XMM14, Register::XMM15,
    ];

    fn alloc(addr: u64, size: u64, prot: u32) {
        let p = unsafe { VirtualAlloc(addr as *const _, size as usize, MEM_COMMIT | MEM_RESERVE, prot) } as u64;
        assert_eq!(p, addr, "cannot reserve {addr:#x} in this process");
    }

    pub fn init() {
        alloc(CODE, 0x10000, PAGE_EXECUTE_READWRITE);
        alloc(HARNESS, 0x10000, PAGE_EXECUTE_READWRITE);
        alloc(DATA, DATA_SIZE, PAGE_READWRITE);
        alloc(STACK, STACK_SIZE, PAGE_READWRITE);
        alloc(SCRATCH, 0x4000, PAGE_READWRITE);
        unsafe { AddVectoredExceptionHandler(1, Some(veh)) };
        let rsp = |d: i64| MemoryOperand::with_base_displ(Register::RSP, d);
        let mut e = Vec::new();
        for r in SAVED {
            e.push(Instruction::with1(Code::Push_r64, r).unwrap());
        }
        e.push(Instruction::with2(Code::Sub_rm64_imm32, Register::RSP, 0xB8).unwrap());
        for (k, x) in HOST_XMM.iter().enumerate() {
            e.push(Instruction::with2(Code::Movdqu_xmmm128_xmm, rsp(16 * k as i64), *x).unwrap());
        }
        e.push(Instruction::with1(Code::Fnstcw_m2byte, rsp(160)).unwrap());
        e.push(Instruction::with1(Code::Stmxcsr_m32, rsp(164)).unwrap());
        e.push(Instruction::with2(Code::Mov_rm64_r64, absm(HOST_RSP), Register::RSP).unwrap());
        e.push(Instruction::with1(Code::Pushq_imm32, 0x202).unwrap());
        e.push(Instruction::with(Code::Popfq));
        for (k, r) in Reg::GPRS.iter().enumerate() {
            if k != 4 {
                e.push(Instruction::with2(Code::Mov_r64_rm64, reg_of(*r as usize, 64), absm(IN + 8 * k as u64)).unwrap());
            }
        }
        e.push(Instruction::with2(Code::Mov_r64_rm64, Register::RSP, absm(IN + 32)).unwrap());
        e.push(Instruction::with1(Code::Jmp_rm64, absm(ENTRY_SLOT)).unwrap());
        let entry = asm(RUNNER, &e);
        let ret_at = RUNNER + entry.len() as u64;
        let mut r = Vec::new();
        for (k, x) in HOST_XMM.iter().enumerate() {
            r.push(Instruction::with2(Code::Movdqu_xmm_xmmm128, *x, rsp(16 * k as i64)).unwrap());
        }
        r.push(Instruction::with1(Code::Fldcw_m2byte, rsp(160)).unwrap());
        r.push(Instruction::with1(Code::Ldmxcsr_m32, rsp(164)).unwrap());
        r.push(Instruction::with(Code::Cld));
        r.push(Instruction::with(Code::VEX_Vzeroupper));
        r.push(Instruction::with2(Code::Add_rm64_imm32, Register::RSP, 0xB8).unwrap());
        for reg in SAVED.iter().rev() {
            r.push(Instruction::with1(Code::Pop_r64, *reg).unwrap());
        }
        r.push(Instruction::with(Code::Retnq));
        let ret = asm(ret_at, &r);
        unsafe {
            core::ptr::copy_nonoverlapping(entry.as_ptr(), RUNNER as *mut u8, entry.len());
            core::ptr::copy_nonoverlapping(ret.as_ptr(), ret_at as *mut u8, ret.len());
            *(RET_SLOT as *mut u64) = ret_at;
        }
    }

    pub struct Outcome {
        pub fault: Option<(u32, u64)>,
        pub regs: [u64; 16],
        pub rflags: u64,
        pub mem: Vec<u8>,
    }

    pub fn run(code: &[u8], regs: &[u64; 16], data: &[u8]) -> Outcome {
        let end = CODE + code.len() as u64;
        let mut x = Vec::new();
        for (k, r) in Reg::GPRS.iter().enumerate() {
            x.push(Instruction::with2(Code::Mov_rm64_r64, absm(OUT + 8 * k as u64), reg_of(*r as usize, 64)).unwrap());
        }
        x.push(Instruction::with2(Code::Mov_r64_rm64, Register::RSP, absm(HOST_RSP)).unwrap());
        x.push(Instruction::with(Code::Pushfq));
        x.push(Instruction::with1(Code::Pop_rm64, absm(FLAGS)).unwrap());
        x.push(Instruction::with1(Code::Jmp_rm64, absm(RET_SLOT)).unwrap());
        let stub = asm(end, &x);
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), CODE as *mut u8, code.len());
            core::ptr::copy_nonoverlapping(stub.as_ptr(), end as *mut u8, stub.len());
            core::ptr::copy_nonoverlapping(data.as_ptr(), DATA as *mut u8, data.len());
            core::ptr::write_bytes(STACK as *mut u8, 0, STACK_SIZE as usize);
            core::ptr::copy_nonoverlapping(regs.as_ptr(), IN as *mut u64, 16);
            core::ptr::write_bytes(OUT as *mut u8, 0, 0x90);
            *(ENTRY_SLOT as *mut u64) = CODE;
        }
        FAULT.store(0, Ordering::SeqCst);
        ACTIVE.store(true, Ordering::SeqCst);
        let f: extern "win64" fn() = unsafe { core::mem::transmute(RUNNER as usize) };
        f();
        ACTIVE.store(false, Ordering::SeqCst);
        let code = FAULT.load(Ordering::SeqCst) as u32;
        let mut out = [0u64; 16];
        unsafe { core::ptr::copy_nonoverlapping(OUT as *const u64, out.as_mut_ptr(), 16) };
        let mut mem = unsafe { core::slice::from_raw_parts(DATA as *const u8, DATA_SIZE as usize) }.to_vec();
        mem.extend(unsafe { core::slice::from_raw_parts(STACK as *const u8, STACK_SIZE as usize) });
        Outcome {
            fault: (code != 0).then(|| (code, FAULT_RIP.load(Ordering::SeqCst))),
            regs: out,
            rflags: unsafe { *(FLAGS as *const u64) },
            mem,
        }
    }
}

fn gen_case(g: &mut Gen) -> (Vec<u8>, [u64; 16], Vec<u8>, Vec<u128>) {
    g.defined = 0;
    g.fp = 0;
    let mut items = g.ext.map(ext_prelude).unwrap_or_default();
    let n = 20 + g.rng.below(40);
    for _ in 0..n {
        g.one(&mut items, 0);
    }
    items.push(Item::I(Instruction::with2(Code::Add_rm64_r64, Register::RAX, Register::RCX).unwrap()));
    if let Some(f) = g.ext {
        items.extend(ext_epilogue(f));
    }
    let mut enc = Encoder::new(64);
    let mut code = Vec::new();
    encode(&items, CODE, &mut enc, &mut code);
    let mut regs = [0u64; 16];
    for r in regs.iter_mut() {
        *r = g.rng.next() >> g.rng.below(64);
    }
    regs[4] = STACK + 0x8000;
    regs[5] = DATA;
    let data: Vec<u8> = (0..DATA_SIZE).map(|_| g.rng.next() as u8).collect();
    let xmm: Vec<u128> = (0..4).map(|_| (g.rng.next() as u128) << 64 | g.rng.next() as u128).collect();
    (code, regs, data, xmm)
}

fn native_emu() -> (Hades, u64) {
    let mut emu = Hades::new().unwrap();
    emu.mem_map(CODE, 0x10000, PERM_ALL).unwrap();
    emu.mem_map(DATA, DATA_SIZE, PERM_READ | PERM_WRITE).unwrap();
    emu.mem_map(STACK, STACK_SIZE, PERM_READ | PERM_WRITE).unwrap();
    emu.mem_map(SCRATCH, 0x4000, PERM_READ | PERM_WRITE).unwrap();
    let mode = std::env::var("DIFF_MODE").unwrap_or_default();
    if mode == "hooks" {
        emu.add_mem_hook(HOOK_MEM_READ | HOOK_MEM_WRITE, 1, 0, |_, _, _, _, _| {});
        emu.add_block_hook(1, 0, |_, _, _| {});
        emu.add_code_hook(CODE + 0x20, CODE + 0x80, |_, _, _| {});
    }
    (emu, if mode == "count" { 1_000_000 } else { 0 })
}

const GPR_NAMES: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

fn compare(emu: &mut Hades, budget: u64, code: &[u8], regs: &[u64; 16], data: &[u8]) -> (Vec<String>, bool) {
    let n = native::run(code, regs, data);
    emu.mem_write(CODE, code).unwrap();
    emu.mem_write(DATA, data).unwrap();
    emu.mem_write(STACK, &vec![0u8; STACK_SIZE as usize]).unwrap();
    for (i, r) in Reg::GPRS.iter().enumerate() {
        emu.reg_write(*r, regs[i]);
    }
    emu.reg_write(Reg::RFLAGS, 0x202);
    emu.reg_write(Reg::FsBase, 0);
    emu.reg_write(Reg::GsBase, 0);
    let r = emu.emu_start(CODE, CODE + code.len() as u64, None, budget);
    let mut diffs = Vec::new();
    let mut faulted = false;
    match (&r, n.fault) {
        (Ok(()), None) => {
            for (k, name) in GPR_NAMES.iter().enumerate() {
                let h = emu.reg_read(Reg::GPRS[k]);
                if h != n.regs[k] {
                    diffs.push(format!("{name}: hades={h:#x} native={:#x}", n.regs[k]));
                }
            }
            let hf = emu.reg_read(Reg::RFLAGS);
            if (hf ^ n.rflags) & 0xCD5 != 0 {
                diffs.push(format!("rflags: hades={hf:#x} native={:#x}", n.rflags));
            }
            let mut hm = emu.mem_read_vec(DATA, DATA_SIZE as usize).unwrap();
            hm.extend(emu.mem_read_vec(STACK, STACK_SIZE as usize).unwrap());
            let bad: Vec<usize> = (0..hm.len()).filter(|&k| hm[k] != n.mem[k]).collect();
            if let Some(&first) = bad.first() {
                let at = |k: usize| if k < DATA_SIZE as usize { DATA + k as u64 } else { STACK + (k - DATA_SIZE as usize) as u64 };
                diffs.push(format!("memory: {} bytes differ, first at {:#x} (hades={:02x} native={:02x})", bad.len(), at(first), hm[first], n.mem[first]));
            }
        }
        (Err(e), Some((c, rip))) => {
            faulted = true;
            let hrip = match e {
                EmuError::Exception { rip, .. } | EmuError::Memory { rip, .. } => *rip,
                _ => 0,
            };
            if hrip != rip {
                diffs.push(format!("fault: hades={e} native={c:#x} at {rip:#x}"));
            }
        }
        (Err(e), None) => diffs.push(format!("hades error {e}, native ok")),
        (Ok(()), Some((c, rip))) => diffs.push(format!("native fault {c:#x} at {rip:#x}, hades ok")),
    }
    (diffs, faulted)
}

fn reduce(path: &str, case: usize) {
    use iced_x86::{BlockEncoder, BlockEncoderOptions, Decoder, Formatter, InstructionBlock, IntelFormatter};
    let text = std::fs::read_to_string(path).unwrap();
    let line = text.lines().find(|l| l.starts_with(&format!("{{\"case\":{case},"))).expect("case not in file");
    let code = unhex(field(line, "code"));
    let data = unhex(field(line, "data"));
    let regs: Vec<u64> = list(line, "regs").iter().map(|&v| v as u64).collect();
    let regs: [u64; 16] = regs.try_into().unwrap();
    native::init();
    let (mut emu, budget) = native_emu();
    let mut insns: Vec<Instruction> = Decoder::with_ip(64, &code, CODE, 0).into_iter().collect();
    let encode = |v: &[Instruction]| -> Option<Vec<u8>> {
        let block = InstructionBlock::new(v, CODE);
        BlockEncoder::encode(64, block, BlockEncoderOptions::NONE).ok().map(|r| r.code_buffer)
    };
    let (base, _) = compare(&mut emu, budget, &code, &regs, &data);
    let kind = |d: &[String]| d.iter().map(|x| x.rsplit("first at").next().unwrap_or(x).to_string()).collect::<Vec<_>>();
    let keep = Feats::host().map(|f| ext_prelude(f).len()).unwrap_or(0);
    let want = kind(&base);
    println!("original: {base:?}");
    let mut changed = true;
    while changed {
        changed = false;
        let mut k = keep;
        while k < insns.len() {
            let mut trial = insns.clone();
            trial.remove(k);
            if let Some(bytes) = encode(&trial) {
                let (d, _) = compare(&mut emu, budget, &bytes, &regs, &data);
                if !d.is_empty() && kind(&d) == want {
                    insns = trial;
                    changed = true;
                    continue;
                }
            }
            k += 1;
        }
    }
    let bytes = encode(&insns).unwrap();
    let (d, _) = compare(&mut emu, budget, &bytes, &regs, &data);
    let mut f = IntelFormatter::new();
    for i in Decoder::with_ip(64, &bytes, CODE, 0) {
        let mut s = String::new();
        f.format(&i, &mut s);
        println!("{:#x}: {s}", i.ip());
    }
    println!("reduced: {d:?}");
}

fn native_main(cases: usize, seed: u64, fail_path: &str) {
    let codes: HashMap<String, Code> = Code::values().map(|c| (format!("{c:?}"), c)).collect();
    let ext = Feats::host();
    let mut g = Gen { rng: Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1), codes, defined: 0, enc: Encoder::new(64), ext, native: true, fp: 0 };
    native::init();
    let (mut emu, budget) = native_emu();
    let mut fails = String::new();
    let (mut ok, mut faults) = (0, 0);
    for case in 0..cases {
        let (code, regs, data, _) = gen_case(&mut g);
        let (diffs, faulted) = compare(&mut emu, budget, &code, &regs, &data);
        faults += faulted as usize;
        if diffs.is_empty() {
            ok += 1;
        } else {
            if fails.len() < 2_000_000 {
                let r: Vec<String> = regs.iter().map(|v| v.to_string()).collect();
                let _ = writeln!(fails, "{{\"case\":{case},\"code\":\"{}\",\"regs\":[{}],\"data\":\"{}\",\"diffs\":{:?}}}", hex(&code), r.join(","), hex(&data), diffs);
            }
            eprintln!("case {case}: {}", diffs.join("; "));
        }
    }
    std::fs::write(fail_path, fails).unwrap();
    let feats = match ext {
        Some(f) => format!("avx2{}{}", if f.avx512 { " avx512" } else { "" }, if f.bmi { " bmi" } else { "" }),
        None => "base".into(),
    };
    println!("{ok}/{cases} cases match the host CPU ({feats}; {faults} faulted identically)");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("dump") {
        dump(&args[2]);
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("native") {
        let cases = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);
        let seed = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
        native_main(cases, seed, args.get(4).map(|s| s.as_str()).unwrap_or("native_fails.jsonl"));
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("reduce") {
        reduce(&args[2], args[3].parse().unwrap());
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("trace") {
        trace(&args[2], args[3].parse().unwrap());
        return;
    }
    let cases: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let seed: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let out_path = args.get(3).cloned().unwrap_or_else(|| "cases.jsonl".into());
    let codes: HashMap<String, Code> = Code::values().map(|c| (format!("{c:?}"), c)).collect();
    let mut g = Gen { rng: Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1), codes, defined: 0, enc: Encoder::new(64), ext: None, native: false, fp: 0 };
    let mut out = String::new();
    let mut emu = Hades::new().unwrap();
    emu.mem_map(CODE, 0x10000, PERM_ALL).unwrap();
    emu.mem_map(DATA, DATA_SIZE, PERM_READ | PERM_WRITE).unwrap();
    emu.mem_map(STACK, STACK_SIZE, PERM_READ | PERM_WRITE).unwrap();
    let mut errors = 0;
    let mode = std::env::var("DIFF_MODE").unwrap_or_default();
    if mode == "hooks" {
        emu.add_mem_hook(HOOK_MEM_READ | HOOK_MEM_WRITE, 1, 0, |_, _, _, _, _| {});
        emu.add_block_hook(1, 0, |_, _, _| {});
        emu.add_code_hook(CODE + 0x20, CODE + 0x80, |_, _, _| {});
    }
    let budget = if mode == "count" { 1_000_000 } else { 0 };
    for case in 0..cases {
        let (code, regs, data, xmm) = gen_case(&mut g);
        let stack = vec![0u8; STACK_SIZE as usize];
        emu.mem_write(CODE, &code).unwrap();
        emu.mem_write(DATA, &data).unwrap();
        emu.mem_write(STACK, &stack).unwrap();
        for (i, r) in Reg::GPRS.iter().enumerate() {
            emu.reg_write(*r, regs[i]);
        }
        emu.reg_write(Reg::RFLAGS, 0x202);
        emu.reg_write(Reg::FsBase, FS_BASE);
        emu.reg_write(Reg::GsBase, 0);
        for (i, x) in xmm.iter().enumerate() {
            emu.xmm_write(i, *x);
        }
        let r = emu.emu_start(CODE, CODE + code.len() as u64, None, budget);
        let mut line = format!(
            "{{\"case\":{case},\"code\":\"{}\",\"regs\":[{}],\"data\":\"{}\",\"xmm\":[{}],",
            hex(&code),
            regs.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","),
            hex(&data),
            xmm.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","),
        );
        match r {
            Ok(()) => {
                let fr: Vec<String> = Reg::GPRS.iter().map(|r| emu.reg_read(*r).to_string()).collect();
                let mut mem = emu.mem_read_vec(DATA, DATA_SIZE as usize).unwrap();
                mem.extend(emu.mem_read_vec(STACK, STACK_SIZE as usize).unwrap());
                let fx: Vec<String> = (0..4).map(|i| emu.xmm_read(i).to_string()).collect();
                let _ = write!(
                    line,
                    "\"out\":{{\"regs\":[{}],\"rflags\":{},\"rip\":{},\"memhash\":{},\"xmm\":[{}]}}}}",
                    fr.join(","),
                    emu.reg_read(Reg::RFLAGS),
                    emu.reg_read(Reg::RIP),
                    fnv(&mem),
                    fx.join(",")
                );
            }
            Err(e) => {
                errors += 1;
                let _ = write!(line, "\"error\":\"{e}\"}}");
            }
        }
        out.push_str(&line);
        out.push('\n');
    }
    std::fs::write(&out_path, out).unwrap();
    eprintln!("wrote {cases} cases to {out_path} ({errors} hades errors), {} cached blocks", emu.cached_blocks());
}
