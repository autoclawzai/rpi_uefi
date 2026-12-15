# KESTREL-LSE — Roadmap

**Goal:** Raspberry Pi 400 (Cortex-A72, ARMv8.0) par Windows 11 ki 25163 se **newer** build (24H2 / 26100+) boot karna.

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

## Phase 3 — Approach choose (prototype)
Teen candidates:
- **A. Static binary rewrite** (offline): har LSE instruction ko LL/SC (`ldaxr/stlxr`) loop ke trampoline se replace. Teri `rtl8188eu-woa` wali static translation jaisa. Risks: size mismatch (trampoline chahiye), PatchGuard, code integrity/signing.
- **B. EL2 shim / mini-hypervisor in UEFI**: Windows ko EL1 guest ki tarah chalao, UNDEF emulate karo. Challenge: EL1 UNDEF seedha EL2 nahi aata; vector page ko stage-2 XN karke trap karna padega (slow). Lazy patching (LSE-Emu jaisa) se speed milegi.
- **C. Hybrid**: static rewrite for kernel+hot paths, EL2 trap as safety net for baaki.
- Exit: ek approach pe decision + PoC (ek chhoti binary pe).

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
