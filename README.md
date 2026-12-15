# rpi_uefi

Session code name: **KESTREL-LSE**

Goal: Raspberry Pi 400 par Windows 11 ki 25163 se newer builds boot karna (blocker: ARMv8.1 LSE atomics, Cortex-A72 me nahi hain).

- [ROADMAP.md](ROADMAP.md): multi-phase plan
- [PROGRESS.md](PROGRESS.md): status + log
- `tools/lse_scan.py`: PE binaries me LSE instruction counter
