# Linux Kernel KVM (`xnqs/BarelyMetalLinux`) — Pass 2 VMAware Remediation Plan & TODO

> **Target Repo:** `/home/robert/gitrepos/xnqs/BarelyMetalLinux` (Linux `7.4.0`)
> **Pass 1 Results (Confirmed Cleared):** `SVM exceptions` (Patch 6), `KVM interception` (Patch 7), `instruction capabilities` (Patch 8 `RDPRU`) — all 3 cleared on the very first boot!
> **Pass 2 VMAware Detections Owned:** `timing anomalies` (`VM::TIMER` + PAFish `rdtsc_diff_vmexit`), `CPUID signatures`.
> **Cross-Vendor Invariant:** Keep **Intel (`kvm-intel.ko`) 100% intact and unregressed** (all SVM-only additions live inside `arch/x86/kvm/svm/`; any shared `x86.h`/`cpuid.c` fix must remain dual Intel+AMD safe).

---

## P0 — Debug & Fix Patch 3 (`tsc_compensate` / `tsc_exit_hw_overhead`) on AMD SVM

- [x] **Diagnose why changing `tsc_exit_hw_overhead` (`200` → `900` → `1200`) had ZERO effect on PAFish `rdtsc_diff_vmexit()`** *(Fixed in `BarelyMetalLinux` `21a68c49d52c` & synced to `apply-barelymetal-kvm.py` `500facf`)*
  - **Root Cause Found:** `kvm_tsc_comp_apply()` in [`x86.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/x86.h#L382-L443) unconditionally updated `vcpu->arch.tsc_last_comp_tsc = now` *before* checking `tsc_slew_debt < max_debt`. Once debt saturated (100 ms), compensation returned `false` (applying zero subtraction regardless of `tsc_exit_hw_overhead`) while continuously resetting `tsc_last_comp_tsc`, starving quiet-period payback indefinitely. Additionally, `rdtsc()` was unordered and SVM hooks sat outside `x86_spec_ctrl_set_guest()`/`restore_host()`.
  - **Implemented Fix:**
    1. Only update `vcpu->arch.tsc_last_comp_tsc = now` when a subtraction is actually applied so saturated debt drains cleanly on subsequent non-compensated exits.
    2. Switch `rdtsc()` → `rdtsc_ordered()` in `kvm_tsc_comp_record_exit()` and `kvm_tsc_comp_apply()`.
    3. Use `READ_ONCE()` on runtime-writable `tsc_compensate` and `tsc_exit_hw_overhead` in both [`svm.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/svm/svm.c#L4744-L4872) and [`vmx.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/vmx/vmx.c#L7407-L7525), and move SVM hooks directly around `svm_vcpu_enter_exit()` (inside the `SPEC_CTRL` brackets, matching VMX).

---

## P0 — Patch 9 (AMD SVM): Runtime `cpuid_passthrough` Toggle (`timing anomalies` + `CPUID signatures`)

- [x] **Implement opt-in runtime `kvm_amd.cpuid_passthrough` module parameter to clear `INTERCEPT_CPUID` after guest boot** *(Implemented in `BarelyMetalLinux` `6b36597e7635` & synced to `apply-barelymetal-kvm.py` `500facf`)*
  - **Files:** [`arch/x86/kvm/svm/svm.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/svm/svm.h#L369-L370), [`arch/x86/kvm/svm/svm.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/svm/svm.c#L194-L195), [`arch/x86/kvm/svm/nested.c`](file:///home/robert/gitrepos/xnqs/BarelyMetalLinux/arch/x86/kvm/svm/nested.c#L175-L176)
  - **Implemented Design:**
    1. Default `false`, runtime-writable (`0644`) via `/sys/module/kvm_amd/parameters/cpuid_passthrough`.
    2. IRQ-safe eligibility caching: `svm->cpuid_passthrough_eligible = !kvm_guest_has_hypervisor(vcpu) && !is_sev_guest(vcpu)` computed in `svm_recalc_instruction_intercepts()` (IRQs enabled), avoiding `lockdep_assert_irqs_enabled()` in `kvm_find_cpuid_entry2()`.
    3. `svm_sync_cpuid_passthrough()` (called from both `svm_recalc_instruction_intercepts()` and `svm_vcpu_run()`) toggles only `INTERCEPT_CPUID` gated on `READ_ONCE(cpuid_passthrough) && svm->cpuid_passthrough_eligible && !is_guest_mode(vcpu) && !cpuid_fault_enabled(vcpu) && is_long_mode(vcpu)`, with `cpuid_passthrough_active = false` reset in `init_vmcb()`.
    4. `nested_vmcb02_recalc_intercepts()` unconditionally forces `vmcb_set_intercept(&vmcb02->control, INTERCEPT_CPUID)` so L1 passthrough never leaks into nested L2.
    5. Zero Intel impact (100% confined to `arch/x86/kvm/svm/`).

---

## P1 — Audit `CPUID signatures` with `cpuid_passthrough=0` (Dual Intel + AMD Benefit)

- [ ] **Check why `CPUID signatures` still fired in VMAware while `cpuid_passthrough=0` (and VBS = 0)** *(Deferred until after live Windows 11 test of Patch 9 `cpuid_passthrough=1`)*
  - **Audit Notes:** Verified `kvm_cpuid()` already forces `0,0,0,0` for `0x40000000`–`0x4FFFFFFF` when `!kvm_guest_has_hypervisor(vcpu)` on AMD. Remaining `__do_cpuid_func()` deltas vs. bare-metal Ryzen 5 6600H are `0x80000000:EAX` (`0x80000022` vs. `0x80000023`) and `0x80000008:EAX[23:16]` (`GuestPhysAddrSize` `48` vs. `0`); revisit only if needed for `cpuid_passthrough=0` / Intel parity after verifying Patch 9.

---

## Build & Verification Checklist (Kernel Pass 2)

- [x] Strict compile test (`make O=/tmp/kvm-build -j12 W=1 arch/x86/kvm/kvm.o arch/x86/kvm/kvm-intel.o arch/x86/kvm/kvm-amd.o`) — 0 warnings / 0 errors on both Intel and AMD modules.
- [x] `scripts/checkpatch.pl --git HEAD~2..HEAD --no-signoff` — 0 errors / 0 warnings on both commits (`21a68c49d52c`, `6b36597e7635`).
- [x] Commit each logical fix cleanly in `BarelyMetalLinux` and sync `BarelyMetal/patches/linux/apply-barelymetal-kvm.py` (`500facf`, verified byte-for-byte identical against clean upstream Linux 7.4 `5c47761b4044`, idempotent `--check`, and standalone `--patches 9`).
- [ ] Live verification plan:
  1. Boot Windows 11 with `cpuid_passthrough=0` (default) + verify PAFish `rdtsc_diff_vmexit()` passes with fixed Patch 3.
  2. Toggle `echo 1 | sudo tee /sys/module/kvm_amd/parameters/cpuid_passthrough` on the running VM (with 1:1 `vcpupin` + 1 GiB HugePages) — verify guest stays stable and does not crash.
  3. Re-run VMAware + PAFish and confirm `timing anomalies`, `CPUID signatures`, and PAFish `rdtsc_diff_vmexit()` all clear, while `SVM exceptions`, `KVM interception`, and `instruction capabilities` remain cleared.
  4. Toggle `echo 0 | sudo tee /sys/module/kvm_amd/parameters/cpuid_passthrough` and confirm clean rollback without guest crash.

---

## Out of Scope for Kernel Pass 2
- ACPI `PNP0100` PIT, DSDT `PRTP`/`PRTA` → `IRQP`/`IRQA`, `GPE0`, FADT C-state latencies, SMBIOS Type 3 → **QEMU (`qemu_pass2_todo.md`)**.
- EDK2 requires no Pass 2 changes (`measured boot logs` already cleared in Pass 1).
- Windows ghost display/PCI cleanup + host HugePages/`vcpupin` XML tuning → **Host/Guest config**.
