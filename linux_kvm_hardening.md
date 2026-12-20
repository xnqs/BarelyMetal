# Linux Host & Kernel (`kvm.ko`) Anti-Detection Guide

This guide covers all **Linux host kernel source patches** and **host OS configuration** items from the KVM anti-detection plan that live outside QEMU.

---

## 1. Kernel Source Patches (`arch/x86/kvm/`)

> [!NOTE]
> All 5 kernel source patches below are applied to [`BarelyMetalLinux`](https://github.com/xnqs/BarelyMetalLinux) (Linux 7.4-rc7, verified clean with `W=1` build of `kvm.o`/`kvm-intel.o`/`kvm-amd.o` and `scripts/checkpatch.pl` 0 errors / 0 warnings) and exported as a portable modern-kernel patchset in [`patches/linux/`](./patches/linux/) (universal [`apply-barelymetal-kvm.py`](./patches/linux/apply-barelymetal-kvm.py) + pre-generated zero-fuzz series for `v6.6`, `v6.12`, `v6.18`, `v7.2`, `v7.3`, and `v7.4`).

### A. Out-of-Range / Bogus CPUID Leaf Fallback (`arch/x86/kvm/cpuid.c`)
- [x] Patch `kvm_cpuid()` so queries to unimplemented/out-of-range leaves (e.g., `0x13371337`, `0x40000000`–`0x4FFFFFFF` when hypervisor leaves are hidden) match your physical CPU vendor:
  - **Intel host**: Clamp/return the values of the **highest supported basic CPUID leaf** (`max_basic_leaf`) instead of returning all zeros ([`cpuid.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/cpuid.h#L147-L152), [`cpuid.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/cpuid.c#L2085-L2132)).
  - **AMD host**: Return `0` across `EAX/EBX/ECX/EDX`.
- [x] Ensure `0x40000000`–`0x4FFFFFFF` does not leak zeroed hypervisor ranges on Intel silicon when `kvm=off` and `-hypervisor` are active (skipped in both `kvm_cpuid()` and `get_out_of_range_cpuid_entry()` whenever `CPUID.01H:ECX[31]` is clear).

### B. `VMX` Bit & `MSR_IA32_FEATURE_CONTROL` (`0x3A`)
- [x] Support both bare-metal-consistent modes on Intel hosts via [`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L144-L145) (`vmx_feat_ctl_locked` module parameter):
  1. **Nested VMX Enabled** (default `nested=1 vmx_feat_ctl_locked=0`): Load `kvm_intel` with `nested=1` and pass `+vmx` to QEMU.
  2. **VT-x Locked/Disabled Emulation** (`vmx_feat_ctl_locked=1`): Keeps `CPUID.01H:ECX.VMX = 1` ([`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L8023-L8024)) and emulates `MSR_IA32_FEAT_CTL` (`0x3A`) returning `0x1` (`FEAT_CTL_LOCKED`) with `#GP(0)` on guest writes and `#GP(0)` on `VMXON` with `CR4.VMXE=1` ([`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L2222-L2537), [`handle_vmx_instruction()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L6290-L6302)).

### C. VM-Exit Timing Compensation (`TSC_OFFSET` Adjustment & Slewing)
- [x] Patched both Intel [`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L7407-L7527) and AMD [`svm.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/svm/svm.c#L4632-L4755) with shared helpers in [`x86.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.h#L357-L444) and [`kvm_host.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/include/asm/kvm_host.h#L895-L899):
  - Does **not** enable `CPU_BASED_RDTSC_EXITING`.
  - Records `rdtsc()` immediately upon VM-Exit entry and right before VM-Entry for unconditional exits (`EXIT_REASON_CPUID`, `EXIT_REASON_MSR_READ`, `EXIT_REASON_XSETBV`, `EXIT_REASON_INVD` on VMX; `SVM_EXIT_CPUID`, `SVM_EXIT_MSR` read, `SVM_EXIT_XSETBV`, `SVM_EXIT_INVD` on SVM).
  - Subtracts `(elapsed + tsc_exit_hw_overhead - fake_native_cost)` (`35 + (jitter % 20)` cycles via lock-free per-vCPU xorshift32 seeded in [`x86.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.c#L9448)) directly from hardware `TSC_OFFSET` (`vmcs_write64(TSC_OFFSET, ...)` on Intel, `vmcb->control.tsc_offset` on AMD) while keeping `l1_tsc_offset`/`tsc_offset` synchronized.
- [x] **Defeat Racing-Thread & Wall-Clock Desync Checks**:
  - Tracks cumulative subtracted cycles per vCPU in `vcpu->arch.tsc_slew_debt` (capped at 100 ms, reset on explicit `kvm_vcpu_write_tsc_offset()` in [`x86.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.c#L1268-L1270)) and gradually slews `TSC_OFFSET` forward back toward real time during normal non-compensated exits once a burst subsides (`>= 100,000` quiet cycles), keeping `RDTSC` aligned with `QueryPerformanceCounter`, HPET, ACPI PM Timer, and NTP/HTTPS RTT.

### D. Low-Level MSR Handling (`arch/x86/kvm/msrs.c` / `arch/x86/kvm/x86.c`)
- [x] **Verified `ignore_msrs=0` default** in [`msrs.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L16) so invalid MSRs (`RDMSR(0xDEADBEEF)`) properly inject `#GP(0)`.
- [x] **Block KVM Synthetic MSRs (`0x4b564d00`–`0x4b564dff`) & Hyper-V MSRs (`0x40000000`–`0x400000FF`)**:
  - In [`kvm_set_msr_common()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L1458-L1463) and [`kvm_get_msr_common()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L1926-L1931), unconditionally return `1` (`#GP(0)`, bypassing `ignore_msrs`) for `0x4b564d00`–`0x4b564dff`, `MSR_KVM_WALL_CLOCK` (`0x11`), `MSR_KVM_SYSTEM_TIME` (`0x12`), and `0x40000000`–`0x400000FF` whenever `-hypervisor` (`CPUID.01H:ECX[31] == 0`) is active.
- [x] **Emulate Realistic Hardware Telemetry MSRs** in [`kvm_get_msr_common()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/msrs.c#L1954-L1999) (with safe write handling in `kvm_set_msr_common()`):
  - `MSR_IA32_TEMPERATURE_TARGET` (`0x1A2`), `MSR_IA32_THERM_STATUS` (`0x19C`) & `MSR_IA32_PACKAGE_THERM_STATUS` (`0x1B1`): TjMax = `100 °C`, valid digital readout fluctuating naturally across `~38–45 °C`.
  - `MSR_RAPL_POWER_UNIT` (`0x606`) & RAPL energy counters (`MSR_PKG_ENERGY_STATUS` `0x611`, `MSR_PP0_ENERGY_STATUS` `0x639`, `MSR_DRAM_ENERGY_STATUS` `0x619`, `MSR_PP1_ENERGY_STATUS` `0x641`): standard Intel desktop power/energy units (`0x000a0e03`) with monotonically incrementing 32-bit counters derived from `ktime_get_boottime_ns()`.
  - `MSR_IA32_MPERF` (`0xE7`) & `MSR_IA32_APERF` (`0xE8`): monotonically incrementing counters derived from guest TSC with a realistic ~1.0625x effective clock ratio.

### E. Hypercall `#UD` & Single-Step `#DB` Emulation (`arch/x86/kvm/x86.c` & `arch/x86/kvm/vmx/vmx.c`)
- [x] **Patched [`kvm_emulate_hypercall()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.c#L7515-L7535) & [`emulator_fix_hypercall()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.c#L7548-L7556)**:
  - Calls `kvm_queue_exception(vcpu, UD_VECTOR)` instead of returning `-KVM_ENOSYS` (`-1000`) in `RAX` whenever `-hypervisor` is set or KVM PV features are disabled, and disables silent guest code patching of `VMCALL`/`VMMCALL` opcodes in `emulator_fix_hypercall()`.
- [x] **Verified Single-Step Trap Flag (`RFLAGS.TF`) & Fixed VMX `MOV SS; CPUID` Double-`#DB`**:
  - Audited `kvm_skip_emulated_instruction()` and `kvm_deliver_exception_payload()` (confirmed `DR6.BS = 1` with `DR6_RTM` & `DR6_BUS_LOCK` preserved) and patched [`vmx_inject_exception()`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L1958-L1979) to fold and clear `GUEST_PENDING_DBG_EXCEPTIONS` when injecting `#DB` after interrupt-shadow clearing so `MOV/POP SS; CPUID` with `TF=1` delivers a single bare-metal-accurate `#DB`.

---

## 2. Host Kernel Boot Parameters & CPU Isolation

- [ ] **1 GiB Static HugePages** (collapses EPT/NPT 2D page walks from 4 levels to 1):
  ```text
  default_hugepagesz=1G hugepagesz=1G hugepages=<N>
  ```
- [ ] **IOMMU & VFIO**:
  ```text
  intel_iommu=on iommu=pt   # or amd_iommu=on iommu=pt
  ```
- [ ] **VM-Exit Latency Minimization**:
  ```text
  isolcpus=<guest_cpus> nohz_full=<guest_cpus> rcu_nocbs=<guest_cpus> processor.max_cstate=1 idle=poll
  ```
- [ ] **KVM Module Options (`/etc/modprobe.d/kvm.conf`)**:
  ```text
  options kvm ignore_msrs=0 report_ignored_msrs=0
  options kvm_intel nested=1   # if using VBS/nested VMX
  ```
- [ ] **1:1 vCPU Pinning & Real-Time Scheduling**: Pin vCPUs and emulator/IO threads to isolated physical cores/SMT siblings and use `FIFO` scheduling priority.

---

## 3. Host Networking, VFIO, SMBIOS Dump & `swtpm`

- [ ] **Spoof Host Bridge MAC (`virbr0` / `br0`)**:
  - Replace default `52:54:00:...` or `fe:54:00:...` bridge MAC with a real router vendor OUI (e.g., AsusTek, Netgear, Ubiquiti) so `arp -a` inside the guest does not leak a libvirt/QEMU gateway MAC.
  - Normalize IP TTLs if routing through NAT.
- [ ] **VFIO PCIe Device Binding**:
  - Bind dedicated GPU (`.0` video + `.1` audio), NVMe SSD, NIC, and/or USB controller to `vfio-pci`.
  - Dump a clean GPU VBIOS if required; use a physical monitor or HDMI/DP EDID dummy plug.
- [ ] **Dump & Sanitize Host/Reference SMBIOS Tables**:
  - Read `/sys/firmware/dmi/tables/smbios_entry_point` and `/sys/firmware/dmi/tables/DMI` from a physical ASUS/Intel board, sanitize serials/UUIDs, and adjust Type 4/16/17/19 to match VM cores & RAM.
- [ ] **Patch `libtpms` / `swtpm`** (or pass through a physical SPI/LPC TPM):
  - Replace `"SW   "` / `"IBM  "` in `TPM_PT_MANUFACTURER` with a real hardware vendor ID (`IFX `, `INTC`, `NTC `, `AMD `).

---

## 4. Verification on Host & Guest

- [ ] Verify `cat /sys/module/kvm/parameters/ignore_msrs` outputs `N`.
- [ ] Verify HugePages allocation via `grep Huge /proc/meminfo` (`Hugepagesize: 1048576 kB`).
- [ ] Verify guest ring-0 behavior with **hvdetecc** (`RDMSR(#GP)`, `VMCALL(#UD)`, `RDTSC + CPUID + racing thread`, `APERF/MPERF`).
