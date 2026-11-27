# Hades-Emu

A fast x86-64 user-mode CPU emulator for Windows x64 hosts.

## Performance (vs Unicorn 2.1.4)

Best of N fresh runs

| workload | guest insns | Unicorn ms | Hades ms | speedup |
|---|---:|---:|---:|---:|
| alu_xorshift (register ALU loop) | 330 M | 77.6 | 38.0 | 2.0× |
| mem_rmw (load/add/store over 64 KiB) | 22.9 M | 152.1 | 7.3 | 20.8× |
| call_fib30 (recursive call/ret) | 21.5 M | 293.5 | 29.7 | 9.9× |
| insertion_sort (6000 × i32) | 72.2 M | 489.0 | 27.9 | 17.5× |
| rep_movsb (30 × 1 MiB) | 182 | 3541.0 | 1.1 | 3182× |
| push_pop | 90 M | 1592.5 | 69.2 | 23.0× |

### Real world example: VMProtect 3.9 virtualized binary

`vmp-usermode-3-9-virtualized.exe` runs from its PE entry point through VMProtect's obfuscated, virtualized loader in an identical guest env on both engines. The same image/DLL mappings, PEB/TEB/loader list, and API/syscall semantics. The Hades harness is `examples/pe_run.rs` , `tools/pe_run_unicorn.py` is a Unicorn port of it. Along the way the loader:

- walks the loader list and resolves exports by itself
- maps a fresh ntdll from `\KnownDlls` and makes direct syscalls
- runs the debugger checks, debug port/object queries with aliased and misaligned buffers, debug object counting, thread hiding, the kernel debugger query, the TitanHide probe and the invalid handle `NtClose`
- reads and maps its own file, changes page protections and fills the import table.

Both runs stop at VMProtect's single step check, `popfq` with TF set followed by `rdtsc`. A real OS would deliver that `#DB` to VMP's handler, neither harness models exception delivery (Soon 👀).

| run (entry -> stop) | guest insns | Unicorn ms | Hades ms | speedup |
| --- | ---: | ---: | ---: | ---: |
| VMP virtualized loader -> single step trap | 948 M | 23 160 | 1 091 | **21.2×** |
| plain MSVC CRT start up -> end of `main` | 18 K | 15.8 | 7.9 | 2.0× |

Timings are best of 5 runs for Hades and best of 3 for Unicorn, measured around the emulation call with translation included (`python tools/bench_vmp.py <exe> 1400011a3`). That is about 870 M guest instructions/s for Hades vs 41 M/s for Unicorn on VMP's handler code. The instruction count comes from `HADES_COUNT=1`. 

Equivalence (`python tools/compare_runs.py`, run with `HADES_VERBOSE=1`):

- **VMP build:** both engines produce the identical 34 call API/syscall sequence (names and return values) and stop at the same RIP with the same RSP, flags and GPRs, except RAX:RDX, which hold the single stepped `rdtsc` result. Memory differs in 5 stack bytes, an earlier stored `rdtsc` value. Those same bytes also differ between two Hades runs.
- **Plain build:** identical 231 call sequence and final RIP/RSP/flags. The only differing state is written by MSVC's `__isa_available_init` from `cpuid`/`xgetbv` (Hades exposes the host CPU, Unicorn its QEMU model), plus the R11 scratch register left behind by the CPU-dependent paths.

```
HADES_VERBOSE=1 cargo run --release --example pe_run -- <exe> <stop_rip> <dump_lo> <dump_hi> h.bin > h.log
HADES_VERBOSE=1 python tools/pe_run_unicorn.py      <exe> <stop_rip> <dump_lo> <dump_hi> u.bin > u.log
python tools/compare_runs.py h.log u.log h.bin u.bin
```

`HADES_VERBOSE=1` prints every API and syscall with arguments and result. `HADES_COUNT=1` counts executed guest instructions. `HADES_MODE=count|hooks` reruns with single instruction blocks or memory hook call sites everywhere, as a codegen cross check

## Usage

```rust
use hades_emu::*;

let mut emu = Hades::new()?;
emu.mem_map(0x140000000, 0x10000, PERM_ALL)?;
emu.mem_map(0x7ff00000, 0x100000, PERM_READ | PERM_WRITE)?;
emu.mem_write(0x140000000, &code)?;
emu.reg_write(Reg::RSP, 0x7fff0000);
emu.reg_write(Reg::GsBase, teb_address);

emu.add_code_hook(1, 0, |e, addr, size| println!("{addr:#x} {size}"));        // begin > end: everywhere
emu.add_mem_hook(HOOK_MEM_WRITE, 0x10000000, 0x1000ffff, |_, acc, addr, size, value| {});
emu.add_syscall_hook(|e| { let nr = e.reg_read(Reg::RAX); e.reg_write(Reg::RAX, 0); });
emu.add_intr_hook(|e, vector| { /* int3, int n, #DE/#UD/#GP from guest code */ });
emu.add_invalid_mem_hook(|e, access, addr, size, _| {
    e.mem_map(addr & !0xfff, 0x1000, PERM_READ | PERM_WRITE).is_ok() // true = retry the access
});
emu.add_cpuid_hook(|e, leaf, subleaf| (leaf == 0).then_some([0xD, ebx, ecx, edx]));
emu.add_rdtsc_hook(|e| Some(fake_tsc));
emu.add_rdrand_hook(|e, rdseed, bytes| Some(4));

emu.emu_start(0x140000000, until, Some(Duration::from_secs(5)), 0)?;
```

Hooks receive `&mut Emu` and can read and write registers (`reg_*`, `xmm_*`), memory and mappings, change RIP (execution resumes there), or call `emu_stop()`. `stop_handle()` returns a `Send + Sync` handle that stops emulation from another thread.

The `cpuid`, `rdtsc` and `rdrand` hooks return `Some` to replace the result or `None` to use the host value. They also cover `rdtscp` and `rdseed`. Without these hooks the instructions run natively.

`context_save()`/`context_restore()` save and restore all registers including vector state. `snapshot()`/`snapshot_restore()` also save memory and mappings. After a snapshot Hades tracks which pages get written, so restoring the latest snapshot only copies those pages back. Taking a snapshot of 64 MiB takes 29 ms, and running plus restoring a loop that dirties 16 pages takes 2.6 µs. Both can be called from hooks.

`set_call_stack(true)` makes Hades keep a call stack while it runs. `call_stack()` returns the frames, innermost first, with the call site, return address, target and RSP of each call. A frame is dropped when a `ret` or a newer `call` uses its stack slot or a lower one, so returns done by hooks, `longjmp` and push+ret jumps keep the stack correct. The call stack is part of the context. With it enabled a call and its return cost about 7.5 ns more, and with it off generated code is unchanged.

Errors are explicit: `EmuError::Memory { access, addr, size, rip }`, `Exception { vector, rip }`, `Interrupt`, `Syscall`, `Unsupported { rip, text }`.

## Python

```
pip install maturin
maturin build --release -m python/Cargo.toml
pip install python/target/wheels/hades-0.1.0-cp313-cp313-win_amd64.whl
```

```python
import hades

emu = hades.Hades()
emu.mem_map(0x140000000, 0x1000, hades.PERM_ALL)
emu.mem_write(0x140000000, code)
emu.add_code_hook(lambda e, addr, size: print(hex(addr), size))
emu.emu_start(0x140000000, 0x140000000 + len(code))
print(emu.reg_read(hades.REG_RAX))
```

`hades.Hades` has the same methods and hooks as the Rust API. Errors raise `hades.HadesError`.

Existing Unicorn scripts can switch by importing from `hades.unicorn` and `hades.unicorn.x86_const` instead of `unicorn` and `unicorn.x86_const`. Only `UC_ARCH_X86` with `UC_MODE_64` is supported. `tools/pe_run_unicorn.py` runs unchanged this way and finishes the VMP run in 1.1 s instead of 18 s. A Python code hook costs 136 ns, against 320 ns in Unicorn.

## Project layout

```
src/
  lib.rs              public re-exports
  snapshot.rs         context, snapshot and call stack
  emu.rs              Hades / Emu API: memory, registers, control
  error.rs            EmuError, MemAccess
  cpu.rs              host CPU features
  hooks.rs            hook registry and add_*_hook API
  memory.rs           guest memory regions and permissions
  jit/
    mod.rs            block cache, chaining, invalidation, jump cache
    classify.rs       instruction classification, flag liveness, memory operands
    translate.rs      guest -> host translation
    asm.rs            host code emitter
    regs.rs           register mapping and scratch allocation
  runtime/
    mod.rs            run loop, dispatcher, soft-TLB fill
    trampolines.rs    entry/exit/helper/indirect branch stubs
    state.rs          CpuState layout shared with generated code
    region.rs         executable region allocation
    interp.rs         string ops, xlat, enter, bt* with memory
    interp_sys.rs     hooked cpuid, rdtsc, rdrand
    interp_seg.rs     segment loads, far jmp/call/ret, iret, 16 bit pushf/popf
    interp_vec.rs     guest xsave/xrstor, gathers and scatters, maskmov, movdir64b, clzero
    xstate.rs         guest vector registers inside the saved XSAVE area
    veh.rs            host fault -> guest exception
tests/                integration tests
examples/             bench (vs Unicorn), difftest (fuzzer), native_check (system instructions vs the host CPU), pe_run (Windows PE harness)
tools/                Unicorn counterparts and comparison scripts (Python, needs `unicorn`)
python/               Python bindings and the Unicorn compatible layer
```

## Design

- **Registers stay in host registers.** Guest GPRs map 1:1 onto host GPRs, except that guest `rsp` lives in host `r15` and guest `r15` lives in memory. The host keeps its own `rsp`. Guest RFLAGS stay in host RFLAGS, and XMM/YMM/ZMM and x87 state stay live. Most instructions (`ALU`, `SSE/AVX`, `cpuid`, `rdtsc`, `lock` prefixed operations) run natively. They are only re encoded when they touch `rsp`/`r15` or memory.
- **Soft TLB.** Every memory operand goes through an inline, 4096-entry, direct mapped TLB with separate R/W/RW tags. One compare covers both the permission check and page crossing. The guest address is rewritten to `[host_ptr]`, so the original instruction (`add [m], r`, `cmpxchg16b`, `movdqu`, `fxsave` …) still executes natively on host memory. Guest regions are host contiguous because adjacent mappings are merged.
- **Flag liveness.** The lookup clobbers arithmetic flags. A backward liveness pass inserts a cheap `lahf`/`seto` save/restore only where guest flags are live.
- **Control flow.** Direct branches are patched into chained `jmp rel32`s. `ret` and indirect `jmp`/`call` use an inline 64K entry jump cache. Stop and timeout checks are flag free (`jrcxz`) and sit only on backward edges and indirect branches.
- **Hooks are compiled in.** Code, block and memory hooks generate calls only where they apply. Callbacks run through one trampoline. While the guest's AVX/AVX-512 state is still in init state, it saves XMM0–15 and MXCSR directly, otherwise it uses XSAVEOPT.
- **Self modifying code.** Pages holding translated code never get a write TLB entry. A write to them invalidates the overlapping blocks. If the current block is invalidated, its code is cut right after the current instruction.
- **Precise exceptions.** Host faults raised by natively executed guest instructions go through a vectored exception handler. It rebuilds exact guest state (including scratch registers spilled at that point) and returns `Exception { vector, rip }` or calls interrupt hooks.
- **Interpreter fallback.** String instructions (with page chunked fast paths for `rep movs`/`rep stos`), `xlat`, `enter`, `bt*` with a memory operand and register bit offset, segment loads, far jumps, calls and returns, `iret`, guest `xsave`/`xrstor`, VSIB gathers and scatters, `maskmovdqu`/`maskmovq`, `movdir64b` and `clzero` run in Rust.

## Verification

- `cargo test`: 50 integration tests covering semantics, hooks, faults, SMC, `until`/count/timeout, TF single stepping, vector-state preservation, system instructions, snapshots and the call stack.

- Differential fuzzing against Unicorn, random programs exercising ALU ops, shifts, mul, `lea` with RSP/R15, high byte registers, `xchg`/`xadd`/`cmpxchg`, `setcc`/`cmovcc`, `bt*`, push/pop (including memory forms), `pushfq`/`popfq`, `lahf`/`sahf`, string ops with `std`, forward `jcc`, `call`/`ret`, RIP relative, FS relative and 32 bit addressing, and SSE. The generator tracks architecturally defined flags so it never compares undefined bits. 26,000 programs matched across three codegen modes

  ```
  DIFF_MODE=plain|hooks|count cargo run --release --example difftest -- 2000 <seed> target/c.jsonl
  python tools/difftest.py target/c.jsonl
  python tools/difftrace.py target/c.jsonl <case>   # first diverging instruction
  ```

- Differential fuzzing against the host CPU. The same generator adds AVX2, AVX 512 with masks, gathers and scatters, x87, BMI, `adcx`/`adox`, `movbe`, `cmpxchg16b`, `maskmovdqu`, segment register reads, 16 bit `pushf`/`popf` and `xsave`/`xsavec`/`xrstor`. Each program runs natively and in Hades, and registers, flags and memory (including all vector, opmask and x87 state, stored at the end) must match exactly. 60,000 programs matched across three codegen modes. `reduce` shrinks a failing case to the instructions that still fail.

  ```
  DIFF_MODE=plain|hooks|count cargo run --release --example difftest -- native 10000 <seed> target/n.jsonl
  cargo run --release --example difftest -- reduce target/n.jsonl <case>
  ```

- `native_check` runs system instructions (far transfers, `iret`, segment loads, `sysenter`, CET, TSX, XSAVE faults, gather faults) natively and in Hades and compares the exception and RIP, or the resulting memory.

## Limitations

- Host must be Windows x64 with XSAVE. The guest is 64 bit user mode only.
- `cpuid`, `rdtsc` and `rdrand` return host values unless hooked, and guest AVX 512 works only if the host has it.
- Segments follow the Windows x64 GDT. CS is `0x33`, data is `0x2B`, FS is `0x53` and 32 bit code is `0x23`. Bad selectors raise `#GP` like hardware. Far transfers into 32 bit code (Heaven's Gate) return `EmuError::Unsupported`.
- `sysenter`/`sysexit`/`sysret`, `monitor`/`mwait`, CET shadow stack instructions, `rdpkru`/`wrpkru` and TSX raise the same exception they raise in Windows user mode on the host. `rdssp` and MPX instructions are NOPs. If the host has RTM, `xbegin` always aborts with RAX = 0.
- Behavior that differs between Intel and AMD follows the host CPU.
- Guest `xsave`/`xrstor` cover x87, SSE, AVX and AVX 512. AMX instructions on hosts with AMX return `EmuError::Unsupported`.
- x87 FIP/FDP/FOP are host values.
- `xsave` can report AVX or AVX 512 state as not in use when those registers hold zeros, where the CPU would still report it in use. A Windows context switch does the same on real hardware.
- Privileged instructions raise `#GP`. TF and AC are never loaded into the host. A `popfq`, 16 bit `popf` or `iret` that sets TF single steps like hardware. The next instruction executes, then `#DB` (vector 1, `EXC_DEBUG`) is raised with RIP after it.
- When a memory access faults while the guest's arithmetic flags are dead (overwritten before being read), the flag bits in the reported state are unspecified. Resuming is unaffected. `div`/`idiv` always keep precise flags.
- Hooks added or removed from inside a callback take effect at the next backward branch or indirect jump. `emu_stop()` from a code hook stops before the hooked instruction.
- Memory read hooks fire before the access and receive the current memory value. Write hooks fire after the access and receive the written value.
- The code cache is 128 MiB and is flushed when full.
