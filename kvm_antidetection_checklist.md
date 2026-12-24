# KVM / QEMU VM Anti-Detection & Hardening Checklist

> [!NOTE]
> **Applied Hardware Profile (QEMU Source)**: **ASUS / AMI Desktop** — ACPI `ALASKA` / `A M I   ` / `AMI `, PCI Subsystem `0x1043:0x8694` (ASUSTeK), SMBIOS `ASUSTeK COMPUTER INC.` / `ROG STRIX Z790-E GAMING WIFI` / DDR5 Samsung 5600 MT/s (1.1V), NVMe `Samsung SSD 980 PRO 1TB` (`5B2QGXA7`), `fw_cfg` signatures `"ASUS"` / `"ASUS CFG"`.

---

## 1. CPUID Leaves, Topology & Architectural Flags

### A. Hypervisor Present Bit & Hypervisor Leaves (`0x40000000`–`0x400000FF`)
- [ ] **Hypervisor bit (`CPUID.01H:ECX[31]`)**: Disable in QEMU/libvirt config (`-cpu host,-hypervisor` or `<feature policy='disable' name='hypervisor'/>`).
- [ ] **KVM Signature (`KVMKVMKVM\0\0\0` at `0x40000000`)**: Hide with `kvm=off` (`<kvm><hidden state='on'/></kvm>`).
- [ ] **Hyper-V Enlightenments**: Choose Pure Bare-Metal (remove all `hv_*` flags) or Windows 10/11 VBS Mimicry (`+vmx`/`+svm` nested Hyper-V).
- [x] **Out-of-Range / Bogus CPUID Leaf Fallback**: Patched Linux KVM [`cpuid.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/cpuid.h#L147-L152) and [`cpuid.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/cpuid.c#L2085-L2132) (`kvm_cpuid()` & `get_out_of_range_cpuid_entry()`) to suppress `0x40000000`–`0x4FFFFFFF` when `-hypervisor` is active and match physical Intel/AMD vendor fallback behavior. *(See [linux_kvm_hardening.md](./linux_kvm_hardening.md) & [patches/linux/](./patches/linux/))*

### B. CPU Topology, Cache & Frequency Leaves
- [ ] **Brand, Stepping & Cache Coherence**: Configure `-cpu host,kvm=off,-hypervisor,migratable=no,+invtsc,host-cache-info=on,l3-cache=on,pmu=on`.
- [ ] **Realistic Core/Thread Ratios**: Configure physical topology (e.g., `sockets=1,dies=1,cores=6,threads=2`).
- [x] **Intel Frequency & Crystal Clock Leaves (`0x15` and `0x16`)**: Patched [`cpu.c`](file:///home/robert/gitrepos/xnqs/qemu/target/i386/cpu.c#L8985-L9004) (`cpu_x86_cpuid()` and [`x86_cpu_expand_features()`](file:///home/robert/gitrepos/xnqs/qemu/target/i386/cpu.c#L9951-L9961)) to pass through host leaves `0x15` and `0x16` on Intel CPUs.
- [x] **Intel `VMX` Bit Trap (`CPUID.01H:ECX[5]`)**: Patched [`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L144-L145) with `kvm_intel.vmx_feat_ctl_locked` to support both nested VMX (`nested=1`, default) and BIOS-locked VT-x disabled emulation (`vmx_feat_ctl_locked=1`: `MSR 0x3A = 0x1`, `VMXON` -> `#GP(0)`).
- [ ] **PMU (`pmu=on`)**: Enable in QEMU/libvirt CPU configuration.

---

## 2. Timing Side-Channels (`RDTSC` / `RDTSCP` / `APERF` / `TLB`)

- [x] **KVM Kernel `TSC_OFFSET` Adjustment & Slewing**: Patched [`kvm_host.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/include/asm/kvm_host.h#L895-L899), [`x86.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.h#L357-L444), [`x86.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.c#L1268-L1270), [`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L7407-L7527), and [`svm.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/svm/svm.c#L4632-L4755) to compensate unconditional VM-exit cycles (`CPUID`/`RDMSR`/`XSETBV`/`INVD`) directly via `TSC_OFFSET` and gradually slew `tsc_slew_debt` back toward real time.
- [ ] **Host Latency Minimization**: Configure 1:1 `vcpupin`, `isolcpus`, `nohz_full`, `rcu_nocbs`, `processor.max_cstate=1 idle=poll`, and `FIFO` scheduling.
- [ ] **2D Page-Walk Latency (EPT / NPT)**: Back guest RAM with **1 GiB Static HugePages** (`default_hugepagesz=1G hugepagesz=1G`).

---

## 3. Machine Type & Hidden QEMU Backdoors

- [ ] **Disable VMware Backdoor (`vmport=off`)**: Pass `-machine q35,vmport=off,kernel_irqchip=on` (`<vmport state='off'/>`).
- [x] **Change `fw_cfg` I/O Signatures (`0x510`/`0x511`/`0x514`)**: Patched [`fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvram/fw_cfg.c#L59) and [`qemu_fw_cfg.h`](file:///home/robert/gitrepos/xnqs/qemu/include/standard-headers/linux/qemu_fw_cfg.h#L74) (`FW_CFG_DMA_SIGNATURE` -> `0x4153555320434647ULL` / `"ASUS CFG"`) and [`fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvram/fw_cfg.c#L1005) (`FW_CFG_SIGNATURE` -> `"ASUS"`).
- [x] **Strip `FWCF` (`QEMU0002`) from ACPI DSDT**: Removed `fw_cfg_add_acpi_dsdt()` calls in [`acpi-build.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/i386/acpi-build.c#L1188-L1192) and [`acpi-microvm.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/i386/acpi-microvm.c#L120-L122).
- [ ] **Strip Virtual Guest Devices**: Remove `vmgenid`, `pvpanic`, `virtio-balloon`, `virtio-rng`, `virtio-serial`, `qemu-ga`, and `spicevmc` in VM XML/CLI.

---

## 4. SMBIOS / DMI Tables

- [x] **Patch Default QEMU SMBIOS Strings**: Updated [`fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/i386/fw_cfg.c#L78-L82) to default to `"ASUSTeK COMPUTER INC."`, `"ROG STRIX Z790-E GAMING WIFI"`, `"Rev 1.xx"`.
- [x] **Patch SMBIOS Type 17 Defaults**: Updated [`smbios.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/smbios/smbios.c#L882-L915) and [`smbios.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/smbios/smbios.c#L1041-L1048) with DDR5 (`0x22`), 64-bit width, 5600 MT/s, 1100 mV, Single Rank, `"DIMM_A1"`, `"BANK 0"`, `"Samsung"`, part `"M323R2GA3BB0-CQKOD"`, serial `"0000A7F3"`.
- [ ] **Full Physical SMBIOS Binary Dump (Types 7, 8, 9, 26–28, 41, OEM 128+)**: Dump and sanitize `/sys/firmware/dmi/tables/DMI` from a matching physical motherboard and load via `-smbios file=...`.

---

## 5. ACPI Tables & AML (`DSDT`, `FADT`, `WAET`, `BGRT`, `MSDM`)

- [x] **Patch ACPI Header OEM IDs & Creator ID**: Updated [`aml-build.h`](file:///home/robert/gitrepos/xnqs/qemu/include/hw/acpi/aml-build.h#L8-L9) (`"ALASKA"`, `"A M I   "`) and [`aml-build.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/acpi/aml-build.c#L1761) (`"AMI "`).
- [x] **Remove `WAET` Table**: Removed `build_waet()` and its invocation from [`acpi-build.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/i386/acpi-build.c#L2165-L2172).
- [ ] **Enable S3 / S4 Sleep States**: Pass `-global ICH9-LPC.disable_s3=0 -global ICH9-LPC.disable_s4=0`.
- [ ] **Inject ACPI Thermal Zone / Fan SSDT**: Provide `-acpitable file=ssdt-thermal.aml` and audit compiled DSDT with `iasl -d`.
- [ ] **Include `BGRT` and `MSDM`/`SLIC`**: Provided via custom OVMF `LogoDxe` and optional `-acpitable file=msdm.bin`.

---

## 6. Custom OVMF / EDK2 UEFI Firmware

- [x] **Patch OVMF `QemuFwCfgLib` Signatures & `ExitBootServices` Port Lock**: Updated [`QemuFwCfgSec.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgSec.c#L48), [`QemuFwCfgPei.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgPei.c#L89), [`QemuFwCfgDxe.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgDxe.c#L73), [`QemuFwCfgMmioPei.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgMmioPei.c#L219), and [`QemuFwCfgMmioDxe.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgMmioDxe.c#L220) to `"ASUS"` (sanitized [`QemuFwCfgCacheInit.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgCacheInit.c#L19)), and added `ExitBootServices` `fw_cfg` lock (`0xFFFE`) across [`Platform.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/PlatformDxe/Platform.c#L957-L971) and QEMU [`fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvram/fw_cfg.c#L269-L600). *(See [ovmf_seabios_hardening.md](./ovmf_seabios_hardening.md))*
- [x] **Replace Firmware Strings & GOP Driver Names**: Patched [`MdeModulePkg.dec`](file:///home/robert/gitrepos/xnqs/edk2/MdeModulePkg/MdeModulePkg.dec#L1979-L2229), [`OvmfPkgX64.dsc`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/OvmfPkgX64.dsc#L706-L715), [`QemuVideoDxe`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/QemuVideoDxe/Driver.c#L47-L71), [`SmbiosPlatformDxe.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c#L22-L80) (cleared Type 0 `VirtualMachineSupported` bit), [`VirtHstiDxe`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/VirtHstiDxe/QemuQ35.c#L21), [`SioBusDxe`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/SioBusDxe/ComponentName.c#L16), [`Platform.uni`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/PlatformDxe/Platform.uni#L22-L24), and [`QemuBootOrderLib.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuBootOrderLib/QemuBootOrderLib.c#L1803-L1809) (dropped runtime exposure of `VMMBootOrderNNNN`).
- [x] **Replace OEM Boot Logo (`LogoDxe`)**: Swapped TianoCore splash in [`Logo.bmp`](file:///home/robert/gitrepos/xnqs/edk2/MdeModulePkg/Logo/Logo.bmp) for a custom 256×256 24-bit BMP logo (`BGRT` enabled with `ALASKA` / `A M I   ` / `AMI ` headers).
- [x] **Compile OVMF with Secure Boot, SMM & TPM 2.0**: Built cleanly (`-a X64 -t GCC -b RELEASE -D SECURE_BOOT_ENABLE=TRUE -D SMM_REQUIRE=TRUE -D TPM2_ENABLE=TRUE -D TPM2_CONFIG_ENABLE=TRUE -D NETWORK_ENABLE=FALSE -D BUILD_SHELL=FALSE` -> `Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd` & `OVMF_VARS.fd`).
- [x] **Enroll Secure Boot Keys (PK/KEK/db/dbx)**: Enrolled ASUS-styled OEM `PK`, genuine Microsoft 2011+2023 `KEK`/`db`, and official Microsoft amd64 `DBXUpdate.bin` into `Build/OvmfX64/RELEASE_GCC/FV/OVMF_VARS_SECBOOT.fd` via [`enroll_secureboot_vars.py`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/EnrollDefaultKeys/enroll_secureboot_vars.py) (verified via live QEMU SMM+Secure Boot POST).
- [ ] **Sanitize UEFI NVRAM Boot Entries**: Verify clean guest boot entry names in `OVMF_VARS_SECBOOT.fd` after OS install (`EFI Internal Shell` stripped and `VMMBootOrderNNNN` runtime exposure already removed).

---

## 7. PCI / PCIe Bus, Subsystem IDs & VFIO Passthrough

- [x] **Patch Default QEMU PCI Subsystem IDs (`0x1AF4:0x1100`)**: Updated [`pci.h`](file:///home/robert/gitrepos/xnqs/qemu/include/hw/pci/pci.h#L81-L82) to ASUS **`0x1043:0x8694`**.
- [ ] **VFIO GPU Passthrough**: Bind physical GPU + audio (`multifunction=on`, dumped VBIOS if needed), remove emulated VGA/QXL/virtio-gpu. *(Laptop/Mobile NVIDIA GPUs hitting Error Code 43 under `-hypervisor`: inject [`ssdt-battery.dsl`](./ssdt-battery.dsl) — see [TROUBLESHOOTING.md](./TROUBLESHOOTING.md#1-nvidia-laptop--mobile-gpu-error-code-43-when-hiding-hyper-v--hypervisor).)*
- [ ] **PCIe Root Port Link Speed & Width**: Set `speed=16,width=16` on `-device pcie-root-port`.
- [ ] **Monitor EDID & Audio Endpoint**: Connect real monitor or HDMI/DP EDID dummy plug; avoid Looking Glass `ivshmem` (`1af4:1110`).

---

## 8. Storage, Network, USB, Input & TPM 2.0

### A. Storage Drives & SMART Telemetry
- [x] **NVMe Model, Firmware & SMART Telemetry**: Patched [`ctrl.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvme/ctrl.c#L227), [`ctrl.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvme/ctrl.c#L5152-L5177), and [`ctrl.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvme/ctrl.c#L9346-L9349) (`"Samsung SSD 980 PRO 1TB"`, `"5B2QGXA7"`, 311 K / 37–39 °C fluctuation, 248+ power-on hours, 42 power cycles, non-zero read/write counters).
- [x] **IDE / ATAPI / SCSI Default Strings**: Patched [`core.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/ide/core.c#L2667-L2694), [`atapi.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/ide/atapi.c#L789-L790), and [`scsi-disk.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/scsi/scsi-disk.c#L2579-L2676) to remove `"QEMU"` / `"QM%05d"` / `QEMU_HW_VERSION`.
- [ ] **Non-Round Disk Capacity / VFIO NVMe**: Use exact factory byte count (e.g., `1,000,204,886,016` bytes) or pass through a physical NVMe drive via `vfio-pci`.

### B. Networking, MAC OUI & Gateway ARP
- [ ] **Guest NIC & MAC OUI**: Use VFIO NIC or `e1000e` with a real Intel MAC OUI (never `52:54:00`).
- [ ] **Host Bridge MAC Spoofing**: Change `virbr0` / host bridge MAC to a real router vendor OUI and normalize IP TTLs.

### C. USB & Human Input Devices
- [x] **USB HID / Hub / Storage Identifiers**: Patched [`dev-hid.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/usb/dev-hid.c#L65-L77) (Logitech `0x046d`), [`dev-hub.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/usb/dev-hub.c#L106-L110) (`NEC Corp.`), and [`dev-storage.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/usb/dev-storage.c#L49-L56) (`SanDisk` `0x0781`).
- [x] **PS/2 Input Handler Names**: Patched [`ps2.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/input/ps2.c#L1238-L1264) (`"Standard PS/2 Keyboard"`, `"PS/2 Compatible Mouse"`).
- [ ] **Remove `usb-tablet` / Use VFIO USB Controller or `usb-host`/`evdev`**: Avoid absolute-coordinate `usb-tablet` in VM configuration.

### D. TPM 2.0
- [ ] **TPM 2.0 Vendor Strings / Hardware TPM**: Patch `libtpms`/`swtpm` manufacturer strings or pass through a physical discrete TPM.

---

## 9. Low-Level MSRs & KVM Instruction Emulation

- [x] **Keep `ignore_msrs=0` + Emulate Thermal / RAPL / APERF / MPERF MSRs**: Verified `ignore_msrs=0` default and patched [`msrs.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L1954-L1999) (`kvm_get_msr_common()` / `kvm_set_msr_common()`) to emulate `MSR_IA32_TEMPERATURE_TARGET`, `MSR_IA32_THERM_STATUS`, `MSR_IA32_PACKAGE_THERM_STATUS`, `MSR_RAPL_POWER_UNIT`, RAPL energy counters (`0x611`/`0x619`/`0x639`/`0x641`), and `MSR_IA32_MPERF`/`APERF`.
- [x] **Block KVM Synthetic MSRs (`0x4b564d00`–`0x4b564dff`) & Unused Hyper-V MSRs (`0x400000xx`)** with `#GP(0)`: Patched [`msrs.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L1458-L1463) & [`msrs.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L1926-L1931) to unconditionally return `1` (`#GP(0)`) when `-hypervisor` is active.
- [x] **Patch `kvm_emulate_hypercall()` (`VMCALL`/`VMMCALL`)** to inject `#UD`: Patched [`x86.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.c#L7515-L7556) (`kvm_emulate_hypercall()` & `emulator_fix_hypercall()`) to inject `#UD` without returning `-KVM_ENOSYS` or patching guest opcodes.
- [x] **Verify `RFLAGS.TF` + `CPUID` / `MOV SS` Single-Step `#DB` Handling**: Audited `kvm_skip_emulated_instruction()` / `kvm_deliver_exception_payload()` and patched [`vmx_inject_exception()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L1958-L1979) to fold & clear `GUEST_PENDING_DBG_EXCEPTIONS`, preventing duplicate `#DB` on `MOV/POP SS; CPUID` with `TF=1`.

---

## 10. Build, Guest OS Hygiene & Verification

- [x] **Compile Patched QEMU**: Built cleanly (`[444/444] Linking target qemu-system-x86_64`).
- [ ] **Fresh Guest OS Installation *After* Hardening**: Install Windows/Linux only after all firmware, ACPI, SMBIOS, and PCI changes are active.
- [ ] **Omit Guest Tools**: Do not install `virtio-win`, `qemu-ga`, `spice-vdagent`, `BalloonService`, or `vioserial`.
- [ ] **Verify Inside Guest**: Run **VMAware** (`vmaware --all`), **Al-Khaser**, **Pafish**, and **hvdetecc / Ring-0 PoCs**.
