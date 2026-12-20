# Linux Host & Kernel (`kvm.ko`) Anti-Detection Guide

This guide covers all **Linux host kernel source patches** and **host OS configuration** items from the KVM anti-detection plan that live outside QEMU.

---

## 1. Kernel Source Patches (`arch/x86/kvm/`)

### A. Out-of-Range / Bogus CPUID Leaf Fallback (`arch/x86/kvm/cpuid.c`)
- [ ] Patch `kvm_cpuid()` so queries to unimplemented/out-of-range leaves (e.g., `0x13371337`, `0x40000000`–`0x4FFFFFFF` when hypervisor leaves are hidden) match your physical CPU vendor:
  - **Intel host**: Clamp/return the values of the **highest supported basic CPUID leaf** (`max_basic_leaf`) instead of returning all zeros.
  - **AMD host**: Return `0` across `EAX/EBX/ECX/EDX`.
- [ ] Ensure `0x40000000`–`0x4FFFFFFF` does not leak zeroed hypervisor ranges on Intel silicon when `kvm=off` and `-hypervisor` are active.

### B. `VMX` Bit & `MSR_IA32_FEATURE_CONTROL` (`0x3A`)
- [ ] Decide between two bare-metal-consistent modes on Intel hosts:
  1. **Nested VMX Enabled**: Load `kvm_intel` with `nested=1` and pass `+vmx` to QEMU.
  2. **VT-x Locked/Disabled Emulation**: Keep `CPUID.01H:ECX.VMX = 1` (matching real Intel silicon with VT-x disabled in BIOS) and emulate `MSR_IA32_FEATURE_CONTROL` (`0x3A`) returning `0x1` (bit 0 `Lock = 1`, bit 2 `VMXON outside SMX = 0`) so `VMXON` raises `#GP(0)` identically to bare metal.

### C. VM-Exit Timing Compensation (`TSC_OFFSET` Adjustment & Slewing)
- [ ] Patch `arch/x86/kvm/vmx/vmx.c` (Intel) or `arch/x86/kvm/svm/svm.c` (AMD):
  - **Do not** enable `CPU_BASED_RDTSC_EXITING` to return static fake values.
  - Record `rdtsc()` immediately upon VM-Exit entry and again right before `VMRESUME`/`VMRUN` for unconditional exits (`EXIT_REASON_CPUID`, `EXIT_REASON_MSR_READ`, `EXIT_REASON_XSETBV`, `EXIT_REASON_INVD`).
  - Subtract `(exit_cycles - fake_native_cost)` (e.g., `35 + (get_random_u32() % 20)` cycles) from the vCPU's hardware `TSC_OFFSET` (`vmcs_write64(TSC_OFFSET, ...)` on Intel, `vmcb->control.tsc_offset` on AMD).
- [ ] **Defeat Racing-Thread & Wall-Clock Desync Checks**:
  - Track cumulative subtracted cycles per vCPU (`vcpu->arch.tsc_slew_debt`) and gradually slew `TSC_OFFSET` forward back toward real time during normal execution after a `CPUID` burst subsides, keeping `RDTSC` aligned with `QueryPerformanceCounter`, HPET, ACPI PM Timer, and NTP/HTTPS RTT.

### D. Low-Level MSR Handling (`arch/x86/kvm/x86.c`)
- [ ] **Never set `ignore_msrs=1`**: Keep `options kvm ignore_msrs=0` so invalid MSRs (`RDMSR(0xDEADBEEF)`) properly inject `#GP(0)`.
- [ ] **Block KVM Synthetic MSRs (`0x4b564d00`–`0x4b564dff`)**:
  - In `kvm_get_msr_common()` and `kvm_set_msr_common()`, return `1` (inject `#GP(0)`) for `MSR_KVM_WALL_CLOCK`, `MSR_KVM_SYSTEM_TIME`, `MSR_KVM_WALL_CLOCK_NEW`, `MSR_KVM_SYSTEM_TIME_NEW`, `MSR_KVM_ASYNC_PF_EN`, `MSR_KVM_STEAL_TIME`, `MSR_KVM_PV_EOI_EN`, `MSR_KVM_POLL_CONTROL`, etc.
  - If using the **Pure Bare-Metal Strategy** (not mimicking Windows VBS/Hyper-V), also reject `0x40000000`–`0x400000FF` Hyper-V MSRs with `#GP(0)`.
- [ ] **Emulate Realistic Hardware Telemetry MSRs** in `kvm_get_msr_common()`:
  - `MSR_IA32_THERM_STATUS` (`0x19C`) & `MSR_TEMPERATURE_TARGET` (`0x1A2`): Return realistic TjMax (e.g., 100 °C) and digital readout (~38–45 °C) with valid bit set.
  - `MSR_PKG_ENERGY_STATUS` (`0x611`) / RAPL counters: Return a monotonically incrementing energy counter derived from host uptime/TSC.
  - `IA32_APERF` (`0xE8`) & `IA32_MPERF` (`0xE7`): Return realistic incrementing clock ratios.

### E. Hypercall `#UD` & Single-Step `#DB` Emulation (`arch/x86/kvm/x86.c`)
- [ ] **Patch `kvm_emulate_hypercall()`**:
  - Instead of returning `-KVM_ENOSYS` (`-1000`) in `RAX`, call `kvm_queue_exception(vcpu, UD_VECTOR)` so `VMCALL` / `VMMCALL` raises `#UD` identically to bare metal outside VMX root operation.
- [ ] **Verify Single-Step Trap Flag (`RFLAGS.TF`)**:
  - Audit `kvm_skip_emulated_instruction()` to confirm `#DB` injection (`DR6.BS = 1` with modern BLD/RTM bits preserved) matches bare-metal silicon for `TF=1` before `CPUID` and `POP SS; CPUID` / `MOV SS; CPUID`.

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
