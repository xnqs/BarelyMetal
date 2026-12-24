<div align="center">
  <h1>BarelyMetal</h1>
</div>

<div align="center">
  <img src="logopack/barelymetal-full.png" alt="BarelyMetal Logo" width=512px>
</div>

**BarelyMetal** is the central progress tracker and hardening checklist for a KVM/QEMU bare-metal virtualization & anti-detection stack split across three upstream forks:

1. **[QEMU](https://github.com/xnqs/qemu)** — Emulated hardware identity, ACPI/SMBIOS defaults, `fw_cfg`, storage/USB/PCI sanitization, and CPUID passthrough.
2. **[EDK2 / OVMF](https://github.com/xnqs/edk2)** *(+ optional SeaBIOS)* — UEFI firmware matching patched `fw_cfg` signatures, AMI/OEM strings, `BGRT` boot logo, Secure Boot, SMM, and TPM 2.0.
3. **[Linux Kernel (`kvm.ko`)](https://github.com/xnqs/BarelyMetalLinux)** — `arch/x86/kvm/` patches for CPUID fallback, `TSC_OFFSET` VM-exit timing compensation & slewing, MSR handling/telemetry, `#UD`/`#DB` emulation, and host isolation/VFIO tuning.

---

## Split Projects & Trackers

| Component | Repository | Focus | Tracker |
| :--- | :--- | :--- | :--- |
| **QEMU Fork** | [`xnqs/qemu`](https://github.com/xnqs/qemu) | Master checklist, hardware profile, CPUID leaves, ACPI/SMBIOS, PCI, NVMe/IDE/SCSI, USB/PS2 | [kvm_antidetection_checklist.md](./kvm_antidetection_checklist.md) |
| **EDK2 / OVMF Fork** | [`xnqs/edk2`](https://github.com/xnqs/edk2) | Custom UEFI firmware (`QemuFwCfgLib`, OEM strings, `LogoDxe`/`BGRT`, Secure Boot & TPM 2.0) | [ovmf_seabios_hardening.md](./ovmf_seabios_hardening.md) |
| **Linux Kernel Fork** | [`xnqs/BarelyMetalLinux`](https://github.com/xnqs/BarelyMetalLinux) | `arch/x86/kvm/` patches (`cpuid.c`, `vmx.c`/`svm.c`, `msrs.c`/`x86.c`) and host OS configuration | [linux_kvm_hardening.md](./linux_kvm_hardening.md) · [patches/linux/](./patches/linux/) |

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

- **Motherboard / Firmware**: `ASUSTeK COMPUTER INC.` — `ROG STRIX Z790-E GAMING WIFI` (`American Megatrends Inc.`)
- **ACPI IDs**: OEM `ALASKA` / Table `A M I   ` / Creator `AMI ` (`WAET` and `FWCF`/`QEMU0002` removed)
- **PCI Subsystem**: `0x1043:0x8694` (ASUSTeK)
- **`fw_cfg` Signatures**: `"ASUS"` and `"ASUS CFG"` (`0x4153555320434647ULL`) — must match between QEMU and OVMF
- **Memory (SMBIOS Type 17)**: Samsung DDR5 5600 MT/s (1.1 V)
- **Storage**: `Samsung SSD 980 PRO 1TB` (`5B2QGXA7`) with realistic SMART telemetry

---

## Troubleshooting

See **[TROUBLESHOOTING.md](./TROUBLESHOOTING.md)** for common VFIO/guest issues and verified fixes — including **NVIDIA Laptop / Mobile GPU Error Code 43** when hiding Hyper-V (`-hypervisor`) via the included ACPI battery SSDT ([`ssdt-battery.dsl`](./ssdt-battery.dsl)), Looking Glass `ivshmem` driver matching and SPICE UUID mismatches with raw SMBIOS DMI dumps, and quick host/guest diagnostics.
