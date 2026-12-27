# BarelyMetal Linux KVM Anti-Detection Patchset & Patcher

Portable KVM hardening patchset and version-adaptive kernel patcher for modern Linux kernels (**6.6 LTS**, **6.12 LTS**, **6.18 LTS**, **7.0 – 7.4+**).

---

## Patches Included

| # | Patch | Target Files | What It Does |
| :--- | :--- | :--- | :--- |
| `1` | **CPUID out-of-range fallback** | `arch/x86/kvm/cpuid.{c,h}` | Adds `kvm_guest_has_hypervisor()` (`CPUID.01H:ECX[31]`). When `-hypervisor` is active, guest queries to `0x40000000`–`0x4FFFFFFF` never match stale/zeroed hypervisor leaves: Intel-compatible guests fall back to `basic->eax` (max basic leaf), AMD/Hygon guests return `0`. |
| `2` | **Intel VMX `MSR_IA32_FEAT_CTL` lock** | `arch/x86/kvm/vmx/vmx.c` | Adds `kvm_intel.vmx_feat_ctl_locked` (default `0`). When set to `1`, keeps `CPUID.01H:ECX.VMX=1` while locking `MSR 0x3A` to `0x1` (`FEAT_CTL_LOCKED`) so guest `WRMSR(0x3A)` and `VMXON` (with `CR4.VMXE=1`) raise `#GP(0)` identically to bare metal with VT-x disabled in BIOS. When `0`, standard `nested=1` works normally. |
| `3` | **VM-exit `TSC_OFFSET` compensation & slewing** | `arch/x86/include/asm/kvm_host.h`, `arch/x86/kvm/x86.{c,h}`, `vmx/vmx.c`, `svm/svm.c` | Measures `rdtsc_ordered()` directly around `vmx_vcpu_enter_exit()`/`svm_vcpu_enter_exit()` (inside SVM's `SPEC_CTRL` brackets) for unconditional exits (`CPUID`, `RDMSR`, `XSETBV`, `INVD`) without enabling `RDTSC` exiting. Subtracts `(elapsed + tsc_exit_hw_overhead - fake_cost)` (`35..54` cycles via lock-free xorshift32) from hardware `TSC_OFFSET` while keeping `l1_tsc_offset`/`tsc_offset` coherent. Tracks cumulative debt in `vcpu->arch.tsc_slew_debt` (capped at 100 ms) and only updates `tsc_last_comp_tsc` when subtracting so saturated debt drains cleanly on quiet exits (`>= 100,000` cycles). |
| `4` | **Paravirt MSR `#GP` block & telemetry MSRs** | `arch/x86/kvm/msrs.c` *(7.3+)* or `arch/x86/kvm/x86.c` *(6.6–7.2)* | Unconditionally returns `1` (`#GP(0)`, bypassing `ignore_msrs`) for KVM synthetic MSRs (`0x4b564d00`–`0x4b564dff`, `0x11`, `0x12`) and Hyper-V MSRs (`0x40000000`–`0x400000ff`) when `-hypervisor` is active. Emulates `MSR_IA32_TEMPERATURE_TARGET` (`0x1A2`, TjMax 100 °C), `MSR_IA32_THERM_STATUS` (`0x19C`, ~38–45 °C valid readout), `MSR_IA32_PACKAGE_THERM_STATUS` (`0x1B1`), `MSR_RAPL_POWER_UNIT` (`0x606`, `0x000a0e03`), monotonic RAPL energy counters (`0x611`/`0x619`/`0x639`/`0x641`), and `MSR_IA32_MPERF`/`APERF` (`0xE7`/`0xE8`, ~1.0625× ratio). |
| `5` | **Hypercall `#UD` & VMX `MOV SS` `#DB` fix** | `arch/x86/kvm/x86.c`, `arch/x86/kvm/vmx/vmx.c` | Injects `#UD` in `kvm_emulate_hypercall()` (instead of returning `-KVM_ENOSYS` / `-1000` in `RAX`) and disables silent `VMCALL`/`VMMCALL` opcode rewriting in `emulator_fix_hypercall()` when `-hypervisor` is set or KVM PV features are absent. In `vmx_inject_exception()`, folds and clears `GUEST_PENDING_DBG_EXCEPTIONS` when no interrupt shadow is active so `MOV/POP SS; CPUID` with `RFLAGS.TF=1` does not trigger a duplicate `#DB`. |
| `6` | **AMD SVM Ring-3 `#GP` → `#UD` conversion** | `arch/x86/kvm/svm/svm.c` | Centralizes `GP_VECTOR` interception in `svm_recalc_gp_intercept()` (excluding SEV guests) so hidden AMD guests with `EFER.SVME=0` convert Ring-3 `VMRUN`/`VMLOAD`/`VMSAVE`/`STGI`/`CLGI`/`SKINIT`/`INVLPGA` faults from hardware `#GP(0)` to architectural `#UD`, guarded against `SVM_EXITINTINFO_VALID`. |
| `7` | **Ring-3 `VMCALL` `PrivUD` & native AMD `#UD`** | `arch/x86/kvm/emulate.c`, `arch/x86/kvm/x86.{c,h}`, `arch/x86/kvm/svm/svm.c` | Adds `PrivUD` alongside `Priv` on `VMCALL` (`group7_rm0[1]`) so CPL > 0 raises `#UD` instead of `#GP(0)` on both Intel and AMD, and clears `UD_VECTOR` interception on hidden same-vendor AMD guests (`MOVBE`/`RDPID`, `force_emulation_prefix=0`) for zero-VM-exit native `#UD` delivery. |
| `8` | **AMD SVM native `RDPRU` & disabled `0x8000000A` zeroing** | `arch/x86/kvm/cpuid.c`, `arch/x86/kvm/svm/svm.c` | Exposes `X86_FEATURE_RDPRU` (`kvm_amd.rdpru=1`), preserves `RdpruMaxInput` in `CPUID.80000008H:EDX[23:16]`, clears `INTERCEPT_RDPRU` for native Ring-3 execution, and zeroes leaf `0x8000000A` when guest `X86_FEATURE_SVM` is disabled. |
| `9` | **AMD SVM opt-in runtime `cpuid_passthrough`** | `arch/x86/kvm/svm/svm.{c,h}`, `arch/x86/kvm/svm/nested.c` | Adds writable `kvm_amd.cpuid_passthrough` (`0644`, default `0`) to clear `INTERCEPT_CPUID` post-boot in long mode for hidden, non-SEV, non-nested L1 guests (when CPUID faulting is disabled, while forcing `INTERCEPT_CPUID` on `vmcb02` for L2), giving native ~20-cycle `CPUID` and bare-metal host leaves. Pair with [`hooks/qemu`](../../hooks/qemu). |

> [!NOTE]
> Patches `1`, `4`, `5`, `6`, `7` (`UD_VECTOR`), and `9` gate their hypervisor-hiding behavior on `CPUID.01H:ECX[31]` (`-hypervisor` in QEMU/libvirt), so regular Linux/Windows VMs that keep the hypervisor bit enabled continue working normally on the same host kernel.

---

## Kernel Patcher: `apply-barelymetal-kvm.py`

[`apply-barelymetal-kvm.py`](./apply-barelymetal-kvm.py) is a standalone Python 3 tool (standard library only — **zero external dependencies**) that inspects any modern Linux kernel source tree and either applies the patches directly or generates exact, zero-fuzz unified diff `.patch` files tailored to that specific kernel version.

### Requirements

- Python 3.8+ (`python3`)
- An unpacked Linux kernel source tree containing `arch/x86/kvm/` and `arch/x86/include/asm/kvm_host.h`

### CLI Reference

```text
usage: apply-barelymetal-kvm.py [-h]
                                (--check | --apply | --emit-patch FILE | --emit-series DIR)
                                [--patches PATCHES]
                                kernel_dir
```

| Flag | Description |
| :--- | :--- |
| `kernel_dir` | Path to the target Linux kernel source root (e.g., `/usr/src/linux` or `~/linux-7.2.11`). |
| `--check` | Dry-run all selected patches in memory without modifying any files. Prints the detected kernel layout and exits `0` only if every anchor matches cleanly. |
| `--apply` | Apply selected patches directly in-place to `kernel_dir`. Safe to re-run (each patch checks for its own marker and skips if already applied). |
| `--emit-patch FILE` | Generate a single combined, zero-fuzz unified diff (`-p1`) compatible with `patch -p1`, `git apply`, Arch `PKGBUILD`, Gentoo `/etc/portage/patches`, and Debian builds. Leaves `kernel_dir` untouched. |
| `--emit-series DIR` | Generate 9 numbered patches (`0001-*.patch` .. `0009-*.patch`) with commit-style subject/descriptions plus a `series` index file (compatible with `quilt` / `git am`). Leaves `kernel_dir` untouched. |
| `--patches LIST` | Comma-separated subset of patch numbers `1`–`9` to run (default: `1,2,3,4,5,6,7,8,9`). Example: `--patches 1,3,4,5,6,7,8,9` to omit the Intel-only `vmx_feat_ctl_locked` patch. |

### How Automatic Version Adaptation Works

Upstream Linux refactored `arch/x86/kvm/` several times between 6.6 and 7.4, which breaks static `.patch` files across major releases. Before transforming anything, `KernelEnv` probes the target source tree for layout/API markers and emits version-accurate C code automatically:

| Detected Feature | `v6.6` LTS | `v6.12` LTS | `v6.18` LTS | `v7.0`–`v7.2` | `v7.3` | `v7.4+` | What Changes Automatically |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `arch/x86/kvm/msrs.c` | No (`x86.c`) | No (`x86.c`) | No (`x86.c`) | No (`x86.c`) | Yes | Yes | Routes Patch 4 to `msrs.c` vs `x86.c`. |
| `guest_tsc_protected` | No | No | Yes | Yes | Yes | Yes | Includes/omits `!vcpu->arch.guest_tsc_protected` guard in TSC helpers. |
| `guest_cpu_cap_has()` | No | No | Yes | Yes | Yes | Yes | Emits `guest_cpu_cap_has()` vs `guest_cpuid_has()` for `VMX`/`SVM`/`RDPRU`. |
| `svm_is_vmrun_failure()` | No | No | No | Yes | Yes | Yes | Guards SVM exit recording with `!svm_is_vmrun_failure(...)` when available. |
| `svm_get_decoded_instr_exit_code()` | No | No | No | Yes | Yes | Yes | Routes Patch 6 `#GP`→`#UD` decoding to `svm_get_decoded_instr_exit_code()` vs legacy `svm_instr_opcode()`. |
| `is_sev_guest()` | No | No | No | Yes | Yes | Yes | Uses `is_sev_guest(vcpu)` vs `sev_guest(vcpu->kvm)`. |
| `EXPORT_SYMBOL_FOR_KVM_INTERNAL` | No | No | No | Yes | Yes | Yes | Exports `force_emulation_prefix` with `EXPORT_SYMBOL_FOR_KVM_INTERNAL` vs `EXPORT_SYMBOL_GPL`. |
| `vt_get_exit_reason()` | No | No | No | No | No | Yes | Uses `vt_get_exit_reason(vcpu)` vs `to_vmx(vcpu)->exit_reason`. |

In addition, the patcher adapts cleanly to signature changes across versions (`vmx_vcpu_run`, `svm_vcpu_run`, `vmx_vcpu_enter_exit`, `svm_vcpu_enter_exit`, `kvm_emulate_hypercall`, `vmx_inject_exception`, `x86.h`/`cpuid.h` anchors, and `S_IRUGO` vs `0444` module param permissions), and uses only `static inline` helpers in `x86.h` so no version-specific `EXPORT_SYMBOL_GPL` vs `EXPORT_SYMBOL_FOR_KVM_INTERNAL` mismatches occur.

---

## Workflows & Examples

### 1. Patch a Local Kernel Tree Directly

```bash
# Always verify first (no files touched)
./apply-barelymetal-kvm.py --check /path/to/linux

# Apply all 9 patches in-place
./apply-barelymetal-kvm.py --apply /path/to/linux
```

### 2. Generate a Zero-Fuzz `.patch` for Distro Packaging

**Arch Linux (`PKGBUILD` / `linux-tkg`) or Gentoo (`/etc/portage/patches/sys-kernel/`):**

```bash
# Emit a single .patch matching your exact extracted kernel source
./apply-barelymetal-kvm.py --emit-patch barelymetal-kvm.patch /path/to/linux-source

# Verify with patch(1) and kernel checkpatch.pl
patch --dry-run -p1 -d /path/to/linux-source < barelymetal-kvm.patch
/path/to/linux-source/scripts/checkpatch.pl --no-signoff --no-tree barelymetal-kvm.patch
```

**Export a 9-patch `quilt` / `git am` series:**

```bash
./apply-barelymetal-kvm.py --emit-series ./my-kernel-series /path/to/linux-source
```

### 3. Selective Patching

```bash
# Example: apply all AMD-relevant patches (skip Intel-only vmx_feat_ctl_locked)
./apply-barelymetal-kvm.py --apply --patches 1,3,4,5,6,7,8,9 /path/to/linux
```

### 4. Use Pre-Generated Patchsets (No Python Needed)

Pre-generated, `checkpatch.pl`-clean (0 errors, 0 warnings), zero-fuzz 9-patch series and combined `.patch` files are included for:

- [`v7.4/`](./v7.4/) *(Linux 7.4 / `BarelyMetalLinux`)*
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

### 5. Build Only the KVM Modules (Quick Compile Test)

```bash
make -j$(nproc) modules_prepare
make -j$(nproc) W=1 arch/x86/kvm/kvm.o arch/x86/kvm/kvm-intel.o arch/x86/kvm/kvm-amd.o
```

---

## Module Parameters & Tuning

Place in `/etc/modprobe.d/kvm.conf` (and reload `kvm_intel`/`kvm_amd` or rebuild initramfs):

```text
# Keep ignore_msrs=0 so invalid MSR probes (#GP) match bare metal
options kvm ignore_msrs=0 report_ignored_msrs=0

# Intel hosts (kvm_intel):
#   tsc_compensate=1           Enable VM-exit TSC_OFFSET compensation & slewing (default: 1, rw at runtime)
#   tsc_exit_hw_overhead=200   Baseline hardware VM-exit+entry cycles to subtract (default: 200, rw at runtime)
#   nested=1                   Nested VMX mode (default: 1, ro)
#   vmx_feat_ctl_locked=0      Set to 1 for BIOS-locked VT-x disabled emulation (MSR 0x3A=0x1, VMXON -> #GP(0), ro)
options kvm_intel nested=1 tsc_compensate=1 tsc_exit_hw_overhead=200

# AMD hosts (kvm_amd):
#   tsc_compensate=1           Enable VM-exit TSC_OFFSET compensation & slewing (default: 1, rw at runtime)
#   tsc_exit_hw_overhead=200   Baseline hardware VM-exit+entry cycles to subtract (default: 200, rw at runtime)
#   rdpru=1                    Expose & pass through native AMD RDPRU (default: 1, ro)
#   cpuid_passthrough=0        MUST stay 0 at boot! Toggle to 1 post-boot via hooks/qemu (default: 0, rw at runtime)
options kvm_amd nested=1 rdpru=1 cpuid_passthrough=0 tsc_compensate=1 tsc_exit_hw_overhead=200
```

> [!TIP]
> On AMD hosts, install [`hooks/qemu`](../../hooks/qemu) to `/etc/libvirt/hooks/qemu` so `cpuid_passthrough` automatically resets to `0` on VM boot/shutdown and flips to `1` once Windows reaches the desktop (see [TROUBLESHOOTING.md §4](../../TROUBLESHOOTING.md#4-spoofed-vm-refuses-to-boot-when-kvm_amdcpuid_passthrough1-amd-svm)).

### Runtime Calibration of `tsc_exit_hw_overhead`

`tsc_compensate` and `tsc_exit_hw_overhead` can be tuned live without rebooting or unloading KVM:

```bash
# Example on AMD host (use kvm_intel on Intel hosts)
echo 300 | sudo tee /sys/module/kvm_amd/parameters/tsc_exit_hw_overhead

# Disable compensation cleanly (any accumulated tsc_slew_debt drains smoothly back to 0)
echo 0 | sudo tee /sys/module/kvm_amd/parameters/tsc_compensate
```

- **Default (`200`)** is deliberately conservative so guest `RDTSC` can **never** step backwards even on very fast CPUs with low hardware VM-exit/entry latency.
- If a guest benchmark (`RDTSC; CPUID; RDTSC`) still measures ~250–350 cycles on your CPU, increase `tsc_exit_hw_overhead` in steps of `50` (e.g., `250`, `300`, `350`) until median `CPUID` latency lands around `~80–150` cycles — always verifying that `min(t2 - t1)` stays strictly positive (never negative/wrapped).

---

## Troubleshooting

- **`Expected exactly 1 match for [...]`**: The target tree is either older than Linux 6.6, has conflicting third-party KVM patches (e.g., an existing RDTSC spoof patch), or is a newer kernel whose KVM internals changed. Run `--check` to see which anchor failed and inspect the corresponding function in `arch/x86/kvm/`.
- **Re-running `--apply` on an already-patched tree**: Each patch checks for a unique marker (`kvm_guest_has_hypervisor`, `vmx_feat_ctl_locked`, `tsc_slew_debt`, `MSR_IA32_TEMPERATURE_TARGET`, `!vcpu->arch.pv_cpuid.features`) and is skipped cleanly if already applied.
- **KVM symbol export build error on Linux 7.x**: Upstream 7.x enforces `EXPORT_SYMBOL_FOR_KVM_INTERNAL` in `arch/x86/kvm/Makefile`. This patchset requires zero new exported symbols, so it compiles cleanly under both 6.x and 7.x build rules.
