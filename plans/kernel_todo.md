# Linux Kernel KVM (`xnqs/BarelyMetalLinux`) — VMAware Remediation Plan & TODO

> **Target Repo:** `/home/robert/gitrepos/xnqs/BarelyMetalLinux` *(and port all new patches back into `/home/robert/gitrepos/xnqs/BarelyMetal/patches/linux/apply-barelymetal-kvm.py` + pre-generated series)*
> **VMAware Detections Owned:** `SVM exceptions`, `KVM interception`, `instruction capabilities`, `timing anomalies`, and `CPUID signatures` (audit)
> **Host Hardware:** **AMD Ryzen 5 6600H** (`AuthenticAMD`, Family 25 Model 68, Zen 3+, SVM / NPT / NRIPS / RDPRU / CLZERO / STIBP) running Linux `7.4.0-tkg-eevdf`.
> **Existing Patches to Preserve:** Keep all 5 existing BarelyMetal patches intact (1: CPUID out-of-range fallback, 2: Intel VMX `vmx_feat_ctl_locked`, 3: VM-exit `TSC_OFFSET` compensation + slewing, 4: Paravirt MSR `#GP` block + telemetry MSRs, 5: `kvm_emulate_hypercall()` `#UD` + VMX `MOV SS` `#DB` fix). Gate all hypervisor-hiding behavior on `!kvm_guest_has_hypervisor(vcpu)` so regular VMs remain unaffected.

---

## P0 — Fix `SVM exceptions` (`VM::SVM_EXCEPTIONS`) on AMD SVM

- [x] **Patch 6: Intercept `#GP` in `svm.c` when guest `EFER.SVME == 0` and convert Ring-3 SVM instruction faults from `#GP` to `#UD`** *(Implemented in `BarelyMetalLinux` `887dedbb7b82`, synced to `apply-barelymetal-kvm.py`, and confirmed cleared on Pass 1 live boot)*
  - **Files:** `arch/x86/kvm/svm/svm.c` (and `arch/x86/kvm/svm/svm.h` if helper needed)
  - **Root Cause:** AMD SVM hardware requires `vmcb->save.efer |= EFER_SVME` for `VMRUN` to execute, even when the guest's architectural `vcpu->arch.efer` has `EFER_SVME == 0` (normal Windows without VBS/Hyper-V). Because hardware sees `SVME=1`, executing AMD SVM instructions (`VMRUN`, `VMLOAD`, `VMSAVE`, `STGI`, `CLGI`, `SKINIT`, `INVLPGA`) at **CPL > 0** causes the CPU to check `CPL != 0` *before* SVM instruction intercepts and directly deliver **`#GP(0)`** to the guest — whereas bare-metal AMD with `EFER.SVME == 0` MUST deliver **`#UD`**!
  - **Action:**
    1. When `!kvm_guest_has_hypervisor(vcpu)` and guest architectural `!(vcpu->arch.efer & EFER_SVME)` (in `svm_recalc_instruction_intercepts()` / `init_vmcb()` / `svm_set_efer()`), set the `#GP` exception intercept (`svm_set_intercept_for_vector(vcpu, GP_VECTOR)` / `set_exception_intercept(svm, GP_VECTOR)`). Clear the extra `#GP` intercept if guest legitimately sets `EFER.SVME = 1`.
    2. Add/update `gp_interception()` in `svm_exit_handlers` (`SVM_EXIT_EXCP_BASE + GP_VECTOR`):
       - Only when `!kvm_guest_has_hypervisor(vcpu)` and `!(vcpu->arch.efer & EFER_SVME)` and `svm_get_cpl(vcpu) > 0` and error code (`exit_info_1`) == 0:
       - Safely read the faulting instruction bytes at guest RIP (`kvm_read_guest_virt()` / `x86_decode_insn()`), skipping valid legacy/REX prefixes, and check for the 3-byte AMD SVM opcodes:
         - `0F 01 D8` (`VMRUN`)
         - `0F 01 DA` (`VMLOAD`)
         - `0F 01 DB` (`VMSAVE`)
         - `0F 01 DC` (`STGI`)
         - `0F 01 DD` (`CLGI`)
         - `0F 01 DE` (`SKINIT`)
         - `0F 01 DF` (`INVLPGA`)
         *(Note: `0F 01 D9` is `VMMCALL`, handled separately below.)*
       - If matched → call `kvm_queue_exception(vcpu, UD_VECTOR); return 1;`.
       - Otherwise → re-inject the original `#GP` with `exit_info_1` (`kvm_queue_exception_e(vcpu, GP_VECTOR, svm->vmcb->control.exit_info_1); return 1;`).
    3. Make sure this does **not** break normal `#GP` handling in Windows kernel/user mode and does not double-fault or corrupt RIP/error code on non-SVM `#GP`s.

---

## P0 — Fix `KVM interception` (`VM::KVM_INTERCEPTION`) on AMD SVM

- [x] **Patch 7: Ensure `VMCALL` (`0F 01 C1`) and `VMMCALL` (`0F 01 D9`) at CPL > 0 always raise `#UD` (never `#GP`, never `#PF`, never patch opcodes)** *(Implemented in `BarelyMetalLinux` `0268dbc35149`, synced to `apply-barelymetal-kvm.py`, and confirmed cleared on Pass 1 live boot)*
  - **Files:** `arch/x86/kvm/emulate.c`, `arch/x86/kvm/svm/svm.c`, `arch/x86/kvm/x86.c`
  - **Root Cause:**
    - BarelyMetal Patch 5 already patches `kvm_emulate_hypercall()` and `emulator_fix_hypercall()`, **but on AMD SVM**:
      1. Executing `VMCALL` (`0F 01 C1`, Intel opcode) at CPL=3 triggers `#UD` → KVM's `ud_interception()` invokes the x86 instruction emulator (`EMULTYPE_TRAP_UD`).
      2. In `arch/x86/kvm/emulate.c`, the opcode table entry for `VMCALL`/`VMMCALL` (`em_hypercall`) uses the **`Priv`** flag (which checks `cpl > 0` and injects **`#GP(0)`** *before* `em_hypercall()` is ever entered!) instead of **`PrivUD`** (which injects **`#UD`** at `cpl > 0`)!
      3. Additionally, if `KVM_X86_QUIRK_FIX_HYPERCALL_INSN` tries to rewrite `VMCALL` → `VMMCALL` on a read-only code page, it triggers `#PF` instead of `#UD`, which VMAware specifically detects (`VM::KVM_INTERCEPTION`).
  - **Action:**
    1. In `arch/x86/kvm/emulate.c`, change `VMCALL` (`0F 01 C1`) and `VMMCALL` (`0F 01 D9`) opcode flags from `Priv` to **`PrivUD`** (verify whether `PrivUD` already exists in `emulate.c` — `((u64)1 << 51)` — and verify `em_hypercall` / `check_perm` honors it).
    2. In `arch/x86/kvm/svm/svm.c` (`ud_interception()`): when `!kvm_guest_has_hypervisor(vcpu)` (and no KVM PV features are enabled), avoid attempting hypercall-fixup emulation on `#UD` and cleanly inject `#UD` immediately (preserving normal emulation only for required `EMULTYPE_TRAP_UD_FORCED` cases if needed).
    3. Verify `vmmcall_interception()` → `kvm_emulate_hypercall()` injects `#UD` at **both** CPL=0 and CPL=3 when `!kvm_guest_has_hypervisor(vcpu)`.

---

## P1 — Fix `instruction capabilities` (AMD Zen 3+ `RDPRU` & Feature Parity)

- [x] **Patch 8: Expose and allow native `RDPRU` execution on AMD hosts** *(Implemented in `BarelyMetalLinux` `6a52ce373c79`, synced to `apply-barelymetal-kvm.py`, and confirmed cleared on Pass 1 live boot)*
  - **Files:** `arch/x86/kvm/svm/svm.c`, `arch/x86/kvm/cpuid.c`
  - **Root Cause:** Physical AMD Zen 2/3/4/5 CPUs (including Ryzen 5 6600H) advertise `X86_FEATURE_RDPRU` (`CPUID 0x80000008:EBX[4]`) and execute `RDPRU` natively in Ring 3 (`ECX=0` → `MPERF`, `ECX=1` → `APERF`). Stock KVM sets `INTERCEPT_RDPRU` in `init_vmcb()` and hides/traps `RDPRU`, causing `#UD` or missing CPUID capability vs. CPU family/model.
  - **Action:**
    - Check whether Linux 7.4 `svm.c` currently sets `INTERCEPT_RDPRU` unconditionally and whether `svm_set_cpu_caps()` advertises `X86_FEATURE_RDPRU`.
    - When the host CPU has `X86_FEATURE_RDPRU` and guest CPUID advertises it (gated on a `kvm_amd` module parameter or `!kvm_guest_has_hypervisor(vcpu)`), advertise `X86_FEATURE_RDPRU` in `svm_set_cpu_caps()` and clear `INTERCEPT_RDPRU` in `svm_recalc_instruction_intercepts()` / `init_vmcb()` so `RDPRU` runs natively at bare-metal speed (note: verify `MPERF`/`APERF` values under `RDPRU` remain coherent with guest TSC).
- [ ] **Audit other AMD single-step / exception / instruction capability edge cases**
  - **Files:** `arch/x86/kvm/svm/svm.c`, `arch/x86/kvm/x86.c`
  - **Action:**
    - Check AMD SVM handling of `MOV/POP SS; CPUID` with `RFLAGS.TF=1` (Patch 5 fixed Intel `vmx_inject_exception()`, audit AMD `svm_inject_exception()` / `skip_emulated_instruction()` for parity).
    - Audit `CLZERO`, `STIBP`, `WBNOINVD`, `INVLPGB`, and `MONITOR`/`MWAIT` capability bits exposed by KVM on Ryzen 5 6600H vs. host `/proc/cpuinfo`.

---

## P1 — Audit `CPUID signatures` & `timing anomalies`

- [ ] **Audit Patch 1 (`cpuid.c`) on AMD for any residual `CPUID signatures` hits**
  - **Files:** `arch/x86/kvm/cpuid.c`, `arch/x86/kvm/cpuid.h`
  - **Action:**
    - Verify `kvm_guest_has_hypervisor(vcpu)` returns `false` with the user's XML (`<feature policy="disable" name="hypervisor"/>` + `<kvm><hidden state="on"/></kvm>`).
    - Verify leaves `0x40000000`–`0x4FFFFFFF` return `0, 0, 0, 0` on AMD (matching physical Ryzen 5 6600H).
    - Verify leaf `0x8000000A` (SVM revision/NASID) is zeroed when guest `svm` is disabled in XML (`<feature policy="disable" name="svm"/>`).
    - Check whether any other leaf (e.g., `0x00000000`, `0x00000001`, `0x80000000`–`0x80000021`) deviates from bare-metal `AMD Ryzen 5 6600H`.
- [ ] **Tune & verify Patch 3 (`TSC_OFFSET` compensation) against modern VMAware `VM::TIMER`**
  - **Files:** `arch/x86/kvm/x86.h`, `arch/x86/kvm/svm/svm.c`
  - **Action:**
    - Re-enable `tsc_compensate=1` on host (currently `N` in `/sys/module/kvm_amd/parameters/tsc_compensate`!) and calibrate `tsc_exit_hw_overhead` on Ryzen 5 6600H (`200` → `250`/`300`/`350`) while verifying `min(t2 - t1) > 0`.
    - Check if `SVM_EXIT_EXCP_BASE + GP_VECTOR` (from Patch 6) or `SVM_EXIT_EXCP_BASE + UD_VECTOR` / `DB_VECTOR` also needs TSC compensation in `svm_exit_needs_tsc_comp()` if VMAware measures exception-timing latency (`#DB`/`#GP`/`#UD` latency checks).
    - **Optional advanced (if `VM::TIMER` racing-thread / context-switch checks still fire):** Investigate fast-path CPUID handling / minimal VM-exit overhead on AMD SVM.

---

## P2 — Sync Back to BarelyMetal Portable Patcher

- [x] **Update [`patches/linux/apply-barelymetal-kvm.py`](file:///home/robert/gitrepos/xnqs/BarelyMetal/patches/linux/apply-barelymetal-kvm.py)** *(Synced Patches 6–8 in `c1af412`, Patch 3 fix + Patch 9 in `500facf`, verified byte-for-byte identical against Linux 7.4)*
  - Add Patches 6 (`SVM_EXCEPTIONS` `#GP`→`#UD`), 7 (`KVM_INTERCEPTION` `PrivUD` + `ud_interception`), 8 (`RDPRU` exposure), and 9 (`cpuid_passthrough`) with version-adaptive anchors for Linux `v6.6`–`v7.4+`.

---

## Build & Verification Checklist (Kernel)

- [x] Compile test with strict warnings:
  ```bash
  make -j$(nproc) W=1 arch/x86/kvm/kvm.o arch/x86/kvm/kvm-intel.o arch/x86/kvm/kvm-amd.o
  ```
- [x] Run `scripts/checkpatch.pl` on all new commits (0 errors, 0 warnings).
- [x] Verify `/sys/module/kvm/parameters/ignore_msrs` = `N` and `/sys/module/kvm_amd/parameters/tsc_compensate` = `Y`.
- [ ] Inside Windows 11 guest (cold boot): *(Pass 1 cleared `SVM exceptions`, `KVM interception`, and `instruction capabilities`; `timing anomalies` & `CPUID signatures` moved to `plans/kernel_pass2_todo.md`)*
  - Confirm Ring-3 `VMRUN`/`VMLOAD`/`VMSAVE`/`CLGI`/`INVLPGA` raise **`0xC000001D` (`STATUS_ILLEGAL_INSTRUCTION` / `#UD`)**, NOT `0xC0000096` (`STATUS_PRIVILEGED_INSTRUCTION` / `#GP`).
  - Confirm Ring-3 `VMCALL` and `VMMCALL` both raise **`0xC000001D` (`#UD`)** without modifying code pages.
  - Confirm `RDPRU` (`ECX=0/1`) executes cleanly without `#UD`.
  - Re-run `vmaware --all --verbose` and confirm `SVM exceptions`, `KVM interception`, `instruction capabilities`, `CPUID signatures`, and `timing anomalies` clear.

---

## Out of Scope for Kernel (Delegated Elsewhere)
- ACPI DSDT `DBUG`/`DBGB`, MADT ISOs, PCI `1B36`/`1AF4`/Q35 VID/DIDs, HPET 14.318 MHz, SMBIOS defaults → **QEMU (`qemu_todo.md`)**.
- OVMF PCR 0 firmware blob addresses & `swtpm` manufacturer strings → **EDK2 (`edk2_todo.md`)**.
- Libvirt XML device removal (`virtio-serial`, `memballoon`, `ivshmem`, `usb-tablet`, `52:54:00` MAC), HugePages, vCPU pinning, and Windows ghost virtual GPU cleanup → **Host/Guest config**.
