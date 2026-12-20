# BarelyMetal Linux KVM Anti-Detection Patchset

Portable KVM hardening patchset for modern Linux kernels (**6.6 LTS**, **6.12 LTS**, **6.18 LTS**, **7.0 – 7.4+**).

## Patches Included

| # | Patch | Target | Purpose |
| :--- | :--- | :--- | :--- |
| `0001` | CPUID out-of-range fallback | `arch/x86/kvm/cpuid.{c,h}` | Suppresses `0x40000000`–`0x4FFFFFFF` when `-hypervisor` (`CPUID.01H:ECX[31] == 0`); Intel guests clamp to max basic leaf (`basic->eax`), AMD/Hygon guests return `0`. |
| `0002` | Intel VMX `MSR_IA32_FEAT_CTL` lock | `arch/x86/kvm/vmx/vmx.c` | Adds `kvm_intel.vmx_feat_ctl_locked=1` to advertise `CPUID.01H:ECX.VMX=1` with `MSR 0x3A = 0x1` (`FEAT_CTL_LOCKED`) so `WRMSR(0x3A)` and `VMXON` raise `#GP(0)` like bare metal with VT-x disabled in BIOS (while keeping `nested=1` working when `vmx_feat_ctl_locked=0`). |
| `0003` | VM-exit `TSC_OFFSET` compensation & slewing | `kvm_host.h`, `x86.{c,h}`, `vmx/vmx.c`, `svm/svm.c` | Compensates unconditional VM-exits (`CPUID`, `RDMSR`, `XSETBV`, `INVD`) directly via hardware `TSC_OFFSET` (Intel VMCS & AMD VMCB) with jittered native cost (`35..54` cycles), tracking `vcpu->arch.tsc_slew_debt` and slewing back toward real time once bursts subside. |
| `0004` | Paravirt MSR `#GP` block & telemetry MSRs | `arch/x86/kvm/msrs.c` *(7.3+)* / `arch/x86/kvm/x86.c` *(6.x–7.2)* | Unconditionally returns `#GP(0)` for KVM synthetic MSRs (`0x4b564d00`–`0x4b564dff`, `0x11`, `0x12`) and Hyper-V MSRs (`0x40000000`–`0x400000ff`) when `-hypervisor` is set; emulates `MSR_IA32_TEMPERATURE_TARGET` (`0x1A2`), `MSR_IA32_THERM_STATUS` (`0x19C`), `MSR_IA32_PACKAGE_THERM_STATUS` (`0x1B1`), `MSR_RAPL_POWER_UNIT` (`0x606`), RAPL energy counters (`0x611`/`0x619`/`0x639`/`0x641`), and `MSR_IA32_MPERF`/`APERF` (`0xE7`/`0xE8`). |
| `0005` | Hypercall `#UD` & VMX `MOV SS` `#DB` fix | `arch/x86/kvm/x86.c`, `arch/x86/kvm/vmx/vmx.c` | Injects `#UD` on `VMCALL`/`VMMCALL` (and disables silent instruction-byte patching in `emulator_fix_hypercall()`) when hypervisor/KVM PV is hidden; folds & clears `GUEST_PENDING_DBG_EXCEPTIONS` in `vmx_inject_exception()` to prevent duplicate `#DB` on `MOV/POP SS; CPUID` with `RFLAGS.TF=1`. |

## Usage

### Option A — Universal Applier / Generator (Recommended for Any Modern Kernel 6.6 – 7.4+)

Because upstream Linux refactored KVM across 6.x → 7.x (e.g., splitting `arch/x86/kvm/msrs.c` out of `x86.c` in 7.3, introducing `guest_cpu_cap_has()` in 6.18, and `vt_get_exit_reason()` in 7.4), [`apply-barelymetal-kvm.py`](./apply-barelymetal-kvm.py) inspects your target kernel tree and either applies the patches directly or emits an exact zero-fuzz `.patch` file for your kernel:

```bash
# Dry-run check against any Linux kernel source tree
./apply-barelymetal-kvm.py --check /path/to/linux

# Apply directly to the kernel source tree
./apply-barelymetal-kvm.py --apply /path/to/linux

# Or emit a single zero-fuzz .patch (for Arch PKGBUILD, Gentoo, Debian, DKMS, git apply)
./apply-barelymetal-kvm.py --emit-patch barelymetal-kvm.patch /path/to/linux

# Or emit a numbered 0001..0005 series + series file
./apply-barelymetal-kvm.py --emit-series ./my-kernel-patches /path/to/linux
```

### Option B — Pre-Generated Patchsets

Pre-generated, `checkpatch.pl`-clean (0 errors, 0 warnings), zero-fuzz patch series and combined `.patch` files are provided for:

- [`v7.4/`](./v7.4/) *(Linux 7.4-rc7 / `BarelyMetalLinux`)*
- [`v7.3/`](./v7.3/) *(Linux 7.3)*
- [`v7.2/`](./v7.2/) *(Linux 7.2 — e.g. Arch `7.2.x`)*
- [`v6.18/`](./v6.18/) *(Linux 6.18 LTS)*
- [`v6.12/`](./v6.12/) *(Linux 6.12 LTS)*
- [`v6.6/`](./v6.6/) *(Linux 6.6 LTS)*

```bash
# Apply combined patch with standard patch(1) or git apply
cd /path/to/linux
patch -p1 < /path/to/BarelyMetal/patches/linux/v7.2/barelymetal-kvm-v7.2.patch

# Or apply individual commits with git am (v7.4)
git am /path/to/BarelyMetal/patches/linux/v7.4/000*.patch
```

## Module Parameters

```text
# /etc/modprobe.d/kvm.conf
options kvm ignore_msrs=0 report_ignored_msrs=0

# Intel hosts (kvm_intel):
#   tsc_compensate=1           Enable VM-exit TSC_OFFSET compensation & slewing (default: 1)
#   tsc_exit_hw_overhead=200   Baseline hardware VM-exit+entry cycles to subtract (default: 200; tunable at runtime)
#   nested=1                   Nested VMX mode (default: 1)
#   vmx_feat_ctl_locked=0      Set to 1 for BIOS-locked VT-x disabled emulation (MSR 0x3A = 0x1, VMXON -> #GP(0))
options kvm_intel nested=1 tsc_compensate=1 tsc_exit_hw_overhead=200

# AMD hosts (kvm_amd):
#   tsc_compensate=1           Enable VM-exit TSC_OFFSET compensation & slewing (default: 1)
#   tsc_exit_hw_overhead=200   Baseline hardware VM-exit+entry cycles to subtract (default: 200; tunable at runtime)
options kvm_amd nested=1 tsc_compensate=1 tsc_exit_hw_overhead=200
```
