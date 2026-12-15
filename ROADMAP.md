# KESTREL-LSE — Roadmap

**Goal:** Raspberry Pi 400 (Cortex-A72, ARMv8.0) par Windows 11 **26H2** (latest) natively boot karna. No Hyper-V, no virtualization, no Linux. (Phase 0 sirf fallback/baseline hai.)

**Blocker (confirmed):** Newer builds ARMv8.1 LSE atomics (`CAS`, `LDADD`, `SWP`...) use karti hain. Cortex-A72 me LSE nahi hai, to boot pe crash. WoR imager ka max build = 25163. Microsoft ki hardware requirement me `PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE` listed hai.

## Phase 0 — Quick win (bina hack ke "higher" version)
- Highest build jo already chalti hai: **Windows 11 23H2 (22631.x)** ya 22H2 (22621.x). Dono < 25163, imager accept karega.
- UUP dump se arm64 ISO banao (Windows 10 19041 se kaafi upar).
- Exit: Pi 400 par 22631 boot + driver pack.

## Phase 1 — Measure (kitna LSE hai?)
- UUP dump se ek newer build (e.g. 26100) ke arm64 files lo (**GitHub CI**, kyunki sandbox se MS CDN reachable nahi).
- `tools/lse_scan.py` se har PE binary me LSE instruction count: ntoskrnl, hal, win32k*, drivers, system DLLs.
- Exit: report `reports/lse_scan_<build>.csv`. Decide karo: sirf kernel-mode ya user-mode bhi.

## Phase 2 — Bisect
- 25163 ke baad pehli build dhundo jahan boot fail hota hai (CI se multiple builds scan, Pi pe boot test).
- Exit: "first LSE build" number + kaun si binaries badli.

## Phase 3 — Approach (DECIDED 2026-12-15)
**Constraint (user):** target = Win11 26H2, fully native. No Hyper-V, no virtualization/EL2 hypervisor, no Linux/VM/emulator layer.

**Decision: static offline binary rewrite (approach A) only.** EL2 shim and hybrid options dropped (virtualization).
- Har LSE instruction (`CAS*`, `LD<op>*`, `SWP*`, `ST<op>*`, `CASP`) ko `b stub` se replace; stub me `ldaxr/stlxr` retry loop, phir `b` wapas next instruction pe. Per-site stub, nayi executable section me (±128 MiB branch range ke andar).
- Design challenges (PoC me solve karne hain):
  - Scratch register: stxr status + temp chahiye. Liveness analysis ya instruction ke apne registers reuse; stack spill risky (ARM64 Windows red zone, interrupt context).
  - Memory-order semantics (A/L/AL variants) sahi LL/SC combo se.
  - Section add: PE headers, checksum, relocations, CFG/XFG metadata, unwind info.
  - Signing: patched ntoskrnl/hal/drivers ka signature/hash catalog mismatch. UEFI hamare control me hai (Secure Boot off), baaki bypass Phase 4 me (test-signing / integrity checks).
  - PatchGuard: static patch kernel image ko hi badalta hai, runtime me nahi, par check karna hai.
  - Servicing: Windows Update/CU patched files overwrite karega, isliye re-patch pipeline chahiye.
- Exit: ek chhoti binary pe PoC (patched ko Pi 4 pe ya test harness me verify), phir ntoskrnl.

## Phase 4 — Kernel boot
- ntoskrnl + hal + boot-critical drivers patch, WinPE / `winload` tak boot, phir desktop.
- Test mode / signature enforcement, PatchGuard handling.

## Phase 5 — Userland coverage
- Baaki DLL/EXE patch ya trap fallback, stability + performance test.

## Phase 6 — Packaging
- Ek-command build script (UUP -> patched image -> WoR-compatible), CI workflow, docs.

## Rules
- Chhote kaam Claude sandbox me. CI sirf heavy kaam (UUP download, scans, builds).
- Pi test PC ka Ethernet kabhi disable/unplug nahi karna.

## Research sources
- [WoR FAQ](https://worproject.com/faq): 25163 last bootable build on Pi 4 and older
- [Neowin](https://www.neowin.net/news/first-generation-windows-on-arm-pcs-will-not-be-able-to-run-windows-11-24h2/): 24H2 needs ARMv8.1, v8.0 boot pe crash
- [Arm community thread](https://community.arm.com/support-forums/f/operating-systems-forum/56000/windows-11-24h2-on-arm-will-refuse-cortex-a72): Cortex-A72 lacks LSE
- [LSE-Emu](https://github.com/SildurFX/LSE-Emu): Linux-only SIGILL emulation + lazy patching idea (Windows pe direct nahi chalega)
- [BVM](https://www.jeffgeerling.com/blog/2025/windows-11-arm-vms-on-raspberry-pi-bvm/): VM route, but bare-metal boot ka solution nahi
