<div align="center">
  <h1>BarelyMetal</h1>
</div>

<div align="center">
  <img src="logopack/barelymetal-full.png" alt="BarelyMetal Logo" width=512px>
</div>

**BarelyMetal** is the central progress tracker and hardening checklist for a KVM/QEMU bare-metal virtualization & anti-detection stack (**verified `0/84` in VMAware 2.8+ — `"Running on bare metal"`**, with Secure Boot, TPM 2.0, SMM, and VFIO GPU passthrough) split across three upstream forks and a companion stealth display viewer:

1. **[QEMU](https://github.com/xnqs/qemu)** — Emulated hardware identity, Intel+AMD auto-matched PCI/HPET/SMBIOS defaults, clean DSDT/MADT/FADT/PIT (`PNP0100`), `fw_cfg`, storage/USB/HDA/PCI sanitization, and `RDPRU`/CPUID passthrough.
2. **[EDK2 / OVMF](https://github.com/xnqs/edk2)** *(+ optional SeaBIOS)* — UEFI firmware matching patched `fw_cfg` signatures + `ExitBootServices` lock, AMI/OEM strings, `BGRT` boot logo, hardened TCG 2.0 PCR 0 Measured Boot logs, Secure Boot, SMM, and TPM 2.0.
3. **[Linux Kernel (`kvm.ko`)](https://github.com/xnqs/BarelyMetalLinux)** — 9 `arch/x86/kvm/` patches for CPUID fallback, `TSC_OFFSET` VM-exit timing compensation & slewing, MSR handling/telemetry, `#UD`/`#DB` & AMD SVM `#GP`→`#UD` emulation, native `RDPRU`, and opt-in AMD runtime `cpuid_passthrough`.
4. **[BarelyMetalView](https://github.com/xnqs/BarelyMetalView)** *(Phase 1–3 live-verified — `0/84` VMAware, `~0.7%` CPU)* — Zero-`ivshmem`, zero-socket, zero-kernel-driver out-of-band display viewer (Raw BGRA/NV12 + single-page 2 MiB direct native NVENC/AMF & MF HW H.264/HEVC encode up to 50 Mbps, zero-copy VA-API → EGLImage DMA-BUF / NVDEC decode, DXGI/WGC/NvFBC capture, early-boot Secure Desktop service, hardware cursor plane, idle starfield HUD, Wayland & X11).

---

## Split Projects & Trackers

| Component | Repository | Focus | Tracker |
| :--- | :--- | :--- | :--- |
| **QEMU Fork** | [`xnqs/qemu`](https://github.com/xnqs/qemu) | Master checklist, hardware profile, CPUID leaves, ACPI/SMBIOS, PCI, NVMe/IDE/SCSI, USB/PS2 | [kvm_antidetection_checklist.md](./kvm_antidetection_checklist.md) |
| **EDK2 / OVMF Fork** | [`xnqs/edk2`](https://github.com/xnqs/edk2) | Custom UEFI firmware (`QemuFwCfgLib`, OEM strings, `LogoDxe`/`BGRT`, Secure Boot & TPM 2.0) | [ovmf_seabios_hardening.md](./ovmf_seabios_hardening.md) |
| **Linux Kernel Fork** | [`xnqs/BarelyMetalLinux`](https://github.com/xnqs/BarelyMetalLinux) | `arch/x86/kvm/` patches (`cpuid.c`, `vmx.c`/`svm.c`, `msrs.c`/`x86.c`) and host OS configuration | [linux_kvm_hardening.md](./linux_kvm_hardening.md) · [patches/linux/](./patches/linux/) |
| **BarelyMetalView** | [`xnqs/BarelyMetalView`](https://github.com/xnqs/BarelyMetalView) | Zero-`ivshmem` guest-RAM ring-buffer display viewer (`protocol/`, `guest/`, `host/` — BGRA/NV12 + HW cursor, Wayland/X11) | [barelymetal_view.md](./barelymetal_view.md) · [plans/view_todo.md](./plans/view_todo.md) |

---

## Portable Linux KVM Patcher

To apply the BarelyMetal KVM patches to **any modern Linux kernel (`6.6 LTS` – `7.4+`)** — or emit a zero-fuzz `.patch` for distro builds (Arch `PKGBUILD`, Gentoo, Debian, etc.) — use [`patches/linux/apply-barelymetal-kvm.py`](./patches/linux/apply-barelymetal-kvm.py):

```bash
./patches/linux/apply-barelymetal-kvm.py --check /path/to/linux
./patches/linux/apply-barelymetal-kvm.py --apply /path/to/linux
./patches/linux/apply-barelymetal-kvm.py --emit-patch barelymetal-kvm.patch /path/to/linux
```

See [`patches/linux/README.md`](./patches/linux/README.md) for full documentation, version auto-detection details, pre-generated patchsets (`v6.6`–`v7.4`), and module parameter tuning.

---

## Target Hardware Profile

All three forks are kept consistent around a single physical desktop hardware identity:

- **Motherboard / Firmware**: `ASUSTeK COMPUTER INC.` — `ROG STRIX Z790-E GAMING WIFI` (Intel) / `ROG STRIX B650E-F GAMING WIFI` (AMD) (`American Megatrends Inc.`)
- **ACPI IDs**: OEM `ALASKA` / Table `A M I   ` / Creator `AMI ` (`WAET`, `FWCF`/`QEMU0002`, `DBUG`/`DBGB`, `PHPR`, `GSIA`–`GSIH` removed; `TIMR`/`PNP0100` PIT + 14.31818 MHz HPET)
- **PCI & Audio**: Subsystem `0x1043:0x8694` (ASUSTeK), Intel/AMD auto-matched PCIe bridges & xHCI, Realtek `0x10EC` HDA codec
- **`fw_cfg` Signatures**: `"ASUS"` and `"ASUS CFG"` (`0x4153555320434647ULL`) + `ExitBootServices` (`0xFFFE`) port lock — must match between QEMU and OVMF
- **Memory (SMBIOS Type 17)**: Samsung DDR5 5600 MT/s (1.1 V)
- **Storage**: `Samsung SSD 980 PRO 1TB` (`5B2QGXA7`) with realistic SMART telemetry

---

## Reference Config & Automation Hooks

- **[`examples/win11-barelymetal.xml`](./examples/win11-barelymetal.xml)** — Fully documented, sanitized `0/84` VMAware libvirt domain XML template with inline explanations for every XML-side spoof.
- **[`hooks/qemu`](./hooks/qemu)** & **[`hooks/cpuid-passthrough-ctl.sh`](./hooks/cpuid-passthrough-ctl.sh)** — Libvirt QEMU hook (and manual helper) that manages AMD SVM `kvm_amd.cpuid_passthrough` across VM boot/shutdown.

---

## Troubleshooting

See **[TROUBLESHOOTING.md](./TROUBLESHOOTING.md)** for common VFIO/guest issues and verified fixes — including **NVIDIA Laptop / Mobile GPU Error Code 43** when hiding Hyper-V (`-hypervisor`) via the included ACPI battery SSDT ([`ssdt-battery.dsl`](./ssdt-battery.dsl)), Looking Glass `ivshmem` driver matching and SPICE UUID mismatches with raw SMBIOS DMI dumps, AMD `cpuid_passthrough=1` boot hangs, ghost Windows PnP / `HDAUDIO VEN_1AF4` cleanup, and quick host/guest diagnostics.
