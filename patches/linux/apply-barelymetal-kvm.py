#!/usr/bin/env python3
"""
BarelyMetal Linux KVM Anti-Detection Patchset Applier & Generator.

Applies or emits clean, zero-fuzz unified diff patches for any modern Linux
kernel (6.1 LTS, 6.6 LTS, 6.12 LTS, 6.18 LTS, 7.0 - 7.4+):

  1. CPUID out-of-range fallback & hidden hypervisor range suppression
  2. Intel VMX BIOS-locked VT-x disabled emulation (MSR_IA32_FEAT_CTL = 0x1)
  3. Unconditional VM-exit TSC_OFFSET timing compensation & slew recovery
  4. Paravirt MSR blocking (#GP) & hardware telemetry MSR emulation
  5. Hypercall #UD injection (no -ENOSYS / no code patching) & VMX MOV-SS #DB fix
  6. AMD SVM Ring-3 SVM instruction #GP -> #UD conversion when EFER.SVME=0
  7. Ring-3 VMCALL PrivUD fix & skip #UD intercept on hidden AMD guests
  8. AMD SVM native RDPRU exposure (with RdpruMaxInput) & zero disabled 0x8000000A
  9. AMD SVM opt-in runtime cpuid_passthrough toggle (native CPUID post-boot)

Usage:
  ./apply-barelymetal-kvm.py --check /path/to/linux
  ./apply-barelymetal-kvm.py --apply /path/to/linux
  ./apply-barelymetal-kvm.py --emit-patch barelymetal-kvm.patch /path/to/linux
  ./apply-barelymetal-kvm.py --emit-series ./out-patches /path/to/linux
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple


PATCH_META = {
    1: (
        "0001-KVM-x86-cpuid-Match-bare-metal-out-of-range-CPUID-fa.patch",
        "KVM: x86: cpuid: Match bare-metal out-of-range CPUID fallback when hidden",
        (
            "When the guest hypervisor present bit (CPUID.01H:ECX[31]) is hidden\n"
            "(-hypervisor), physical CPUs have no hypervisor leaf range at\n"
            "0x40000000-0x4FFFFFFF.\n"
            "\n"
            "Ensure guest CPUID queries in 0x40000000-0x4FFFFFFF do not match stale\n"
            "or zeroed hypervisor entries when CPUID.01H:ECX[31] is clear, and skip\n"
            "hypervisor class lookup in get_out_of_range_cpuid_entry() so:\n"
            "- Intel-compatible guests fall back to the highest basic CPUID leaf\n"
            "  (basic->eax), matching physical Intel silicon.\n"
            "- AMD/Hygon-compatible guests return zeros across EAX/EBX/ECX/EDX,\n"
            "  matching physical AMD silicon.\n"
            "\n"
            "Internal exact_only lookups and guests with CPUID.01H:ECX[31] set\n"
            "remain unaffected."
        ),
    ),
    2: (
        "0002-KVM-VMX-Support-BIOS-locked-VT-x-disabled-MSR_IA32_F.patch",
        "KVM: VMX: Support BIOS-locked VT-x disabled MSR_IA32_FEAT_CTL emulation",
        (
            "Add kvm_intel module parameter `vmx_feat_ctl_locked` (default 0) so\n"
            "Intel hosts can choose between:\n"
            "  1. Nested VMX enabled (`nested=1`, `vmx_feat_ctl_locked=0`)\n"
            "  2. BIOS-locked VT-x disabled emulation (`vmx_feat_ctl_locked=1`),\n"
            "     keeping CPUID.01H:ECX.VMX = 1 while emulating MSR_IA32_FEAT_CTL\n"
            "     (0x3A) as FEAT_CTL_LOCKED (0x1) so guest writes to 0x3A and VMXON\n"
            "     with CR4.VMXE = 1 raise #GP(0) identically to bare metal with VT-x\n"
            "     disabled in firmware."
        ),
    ),
    3: (
        "0003-KVM-x86-Compensate-unconditional-VM-exit-TSC-overhea.patch",
        "KVM: x86: Compensate unconditional VM-exit TSC overhead with slewing",
        (
            "Compensate VM-exit timing overhead for unconditional exits (CPUID,\n"
            "RDMSR, XSETBV, INVD) on both Intel VMX and AMD SVM by measuring host\n"
            "rdtsc_ordered() directly across vcpu_enter_exit and subtracting\n"
            "(elapsed + hw_overhead - fake_native_cost) from the vCPU's hardware\n"
            "TSC_OFFSET while keeping l1_tsc_offset/tsc_offset synchronized.\n"
            "\n"
            "Track cumulative subtracted cycles per vCPU in vcpu->arch.tsc_slew_debt\n"
            "and gradually slew TSC_OFFSET forward back toward real time during\n"
            "normal non-compensated exits once a burst subsides, defeating both\n"
            "RDTSC+CPUID latency probes and racing-thread/wall-clock desync checks.\n"
            "\n"
            "Controlled at runtime via `tsc_compensate` (default 1) and\n"
            "`tsc_exit_hw_overhead` (default 200) module parameters on kvm_intel\n"
            "and kvm_amd."
        ),
    ),
    4: (
        "0004-KVM-x86-msrs-Block-paravirt-MSRs-when-hidden-and-emu.patch",
        "KVM: x86: msrs: Block paravirt MSRs when hidden and emulate telemetry MSRs",
        (
            "When CPUID.01H:ECX[31] (hypervisor present bit) is hidden from the\n"
            "guest, unconditionally reject guest RDMSR/WRMSR accesses to KVM\n"
            "synthetic MSRs (0x4b564d00-0x4b564dff, MSR_KVM_WALL_CLOCK,\n"
            "MSR_KVM_SYSTEM_TIME) and Hyper-V MSRs (0x40000000-0x400000ff) with\n"
            "return value 1 (#GP(0)), bypassing ignore_msrs.\n"
            "\n"
            "Also emulate realistic bare-metal hardware telemetry MSRs in\n"
            "kvm_get_msr_common() (and accept sticky-clear/reset writes where\n"
            "architecturally valid):\n"
            "- MSR_IA32_TEMPERATURE_TARGET (0x1A2): TjMax = 100 C\n"
            "- MSR_IA32_THERM_STATUS (0x19C) & MSR_IA32_PACKAGE_THERM_STATUS (0x1B1):\n"
            "  valid digital readout corresponding to ~38-45 C\n"
            "- MSR_RAPL_POWER_UNIT (0x606) & RAPL energy status MSRs (0x611/0x619/\n"
            "  0x639/0x641): standard Intel power/energy units with monotonically\n"
            "  incrementing energy counters derived from boottime\n"
            "- MSR_IA32_MPERF (0xE7) & MSR_IA32_APERF (0xE8): monotonically\n"
            "  incrementing guest TSC-derived counters with realistic clock ratio."
        ),
    ),
    5: (
        "0005-KVM-x86-Inject-UD-on-disabled-hypercalls-and-fix-MOV.patch",
        "KVM: x86: Inject #UD on disabled hypercalls and fix VMX MOV-SS #DB",
        (
            "1. In kvm_emulate_hypercall(), inject #UD instead of returning\n"
            "   -KVM_ENOSYS (-1000) in RAX whenever the hypervisor present bit is\n"
            "   hidden or no KVM paravirt features are exposed. In\n"
            "   emulator_fix_hypercall(), also propagate #UD instead of silently\n"
            "   patching guest VMCALL/VMMCALL instruction bytes when hypervisor or\n"
            "   paravirt hypercalls are disabled.\n"
            "2. In vmx_inject_exception(), when injecting #DB with no active\n"
            "   interrupt shadow (e.g. after kvm_skip_emulated_instruction() clears\n"
            "   MOV/POP SS blocking on an emulated CPUID with RFLAGS.TF=1), fold any\n"
            "   hardware-recorded GUEST_PENDING_DBG_EXCEPTIONS bits into ex->payload\n"
            "   and clear GUEST_PENDING_DBG_EXCEPTIONS to prevent delivering a\n"
            "   spurious duplicate #DB on VM-Entry."
        ),
    ),
    6: (
        "0006-KVM-SVM-Convert-Ring-3-SVM-instruction-GP-faults-to-.patch",
        "KVM: SVM: Convert Ring-3 SVM instruction #GP faults to #UD when EFER.SVME=0",
        (
            "AMD SVM hardware requires VMCB save.efer.SVME=1 for VMRUN even when the\n"
            "guest architectural EFER.SVME is clear. As a result, executing SVM\n"
            "instructions (VMRUN, VMLOAD, VMSAVE, STGI, CLGI, SKINIT, INVLPGA) at\n"
            "CPL > 0 triggers a hardware #GP(0) privilege check before SVM instruction\n"
            "intercepts run, whereas bare-metal AMD with EFER.SVME=0 raises #UD.\n"
            "\n"
            "Centralize GP_VECTOR interception in svm_recalc_gp_intercept() (called\n"
            "from svm_set_efer() and svm_recalc_instruction_intercepts()) so #GP is\n"
            "intercepted when hypervisor presence is hidden and guest EFER.SVME=0,\n"
            "while never intercepting #GP for SEV guests and leaving regular guests\n"
            "with CPUID.01H:ECX[31]=1 unaffected.\n"
            "\n"
            "Extend svm_get_decoded_instr_exit_code() to recognize STGI, CLGI, SKINIT,\n"
            "and INVLPGA alongside VMRUN/VMLOAD/VMSAVE, guard gp_interception()\n"
            "against #GP occurring during event vectoring (SVM_EXITINTINFO_VALID), and\n"
            "restrict the nested RAX page_address_valid() check to VMRUN/VMLOAD/VMSAVE."
        ),
    ),
    7: (
        "0007-KVM-x86-Raise-UD-on-Ring-3-VMCALL-and-skip-UD-interc.patch",
        "KVM: x86: Raise #UD on Ring-3 VMCALL and skip #UD intercept on hidden AMD guests",
        (
            "Executing VMCALL (0F 01 C1) at CPL > 0 on an AMD host triggers #UD and\n"
            "enters KVM's x86 instruction emulator via ud_interception(). Because\n"
            "group7_rm0[1] (VMCALL) used the Priv flag without PrivUD, the emulator\n"
            "injected #GP(0) at CPL > 0 before reaching em_hypercall().\n"
            "\n"
            "1. Add PrivUD alongside Priv on VMCALL (group7_rm0[1]) in emulate.c so\n"
            "   Ring-3 VMCALL raises #UD instead of #GP(0) whenever #UD emulation runs\n"
            "   (on both AMD and Intel hosts), leaving VMMCALL untouched.\n"
            "2. Export force_emulation_prefix for KVM internal use and clear UD_VECTOR\n"
            "   interception in svm_recalc_ud_intercept() when hypervisor presence is\n"
            "   hidden on a same-vendor AMD guest whose host natively supports MOVBE\n"
            "   and RDPID (and forced emulation prefix is disabled), allowing hardware\n"
            "   to deliver #UD natively with zero VM-Exit overhead."
        ),
    ),
    8: (
        "0008-KVM-SVM-Expose-native-RDPRU-and-zero-disabled-SVM-le.patch",
        "KVM: SVM: Expose native RDPRU and zero disabled SVM leaf 0x8000000A",
        (
            "Physical AMD Zen 2/3/4/5 processors advertise X86_FEATURE_RDPRU in\n"
            "CPUID 0x80000008:EBX[4] along with RdpruMaxInput in EDX[23:16] and\n"
            "execute RDPRU natively at Ring 3. Stock KVM intercepts RDPRU\n"
            "unconditionally and hides the capability from userspace.\n"
            "\n"
            "1. Register X86_FEATURE_RDPRU as a vendor feature in CPUID_8000_0008_EBX\n"
            "   and advertise it in svm_set_cpu_caps() when host-supported, gated on a\n"
            "   new kvm_amd module parameter 'rdpru' (default 1).\n"
            "2. Preserve CPUID 0x80000008:EDX[23:16] (RdpruMaxInput) in\n"
            "   __do_cpuid_func() when X86_FEATURE_RDPRU is supported, and toggle\n"
            "   INTERCEPT_RDPRU per-vCPU in svm_recalc_instruction_intercepts() based\n"
            "   on guest CPUID so RDPRU executes natively when exposed and traps with\n"
            "   #UD when disabled.\n"
            "3. Explicitly treat leaf 0x8000000A as absent in kvm_cpuid() when the\n"
            "   guest does not advertise X86_FEATURE_SVM, preventing stale SVM\n"
            "   revision/NASID entries from leaking to guests with SVM disabled."
        ),
    ),
    9: (
        "0009-KVM-SVM-Add-opt-in-runtime-cpuid_passthrough-module-.patch",
        "KVM: SVM: Add opt-in runtime cpuid_passthrough module parameter",
        (
            "Add a runtime-writable kvm_amd module parameter 'cpuid_passthrough'\n"
            "(default false, 0644) that clears INTERCEPT_CPUID in vmcb01 for hidden,\n"
            "non-SEV, non-nested L1 guests in long mode when CPUID faulting is not\n"
            "active.\n"
            "\n"
            "Unlike Intel VMX, AMD SVM allows clearing INTERCEPT_CPUID so CPUID\n"
            "executes natively on physical silicon with zero VM-Exit overhead once a\n"
            "1:1 pinned guest has finished booting.\n"
            "\n"
            "1. Cache cpuid_passthrough_eligible (!kvm_guest_has_hypervisor &&\n"
            "   !is_sev_guest) in struct vcpu_svm inside\n"
            "   svm_recalc_instruction_intercepts() where IRQs are enabled, avoiding\n"
            "   CPUID table lookups inside the IRQ-disabled svm_vcpu_run() path.\n"
            "2. Sync INTERCEPT_CPUID in svm_sync_cpuid_passthrough() (called from\n"
            "   both svm_recalc_instruction_intercepts() and svm_vcpu_run()) using\n"
            "   only IRQ-safe state (READ_ONCE(cpuid_passthrough), cached eligibility,\n"
            "   !is_guest_mode, !cpuid_fault_enabled, is_long_mode), and reset\n"
            "   cpuid_passthrough_active in init_vmcb().\n"
            "3. Unconditionally enforce INTERCEPT_CPUID on vmcb02 in\n"
            "   nested_vmcb02_recalc_intercepts() so L1 passthrough never leaks into\n"
            "   nested L2 guests."
        ),
    ),
}


def replace_once(text: str, old: str, new: str, desc: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(
            f"Expected exactly 1 match for [{desc}], found {count}"
        )
    return text.replace(old, new, 1)


def regex_replace_once(
    text: str, pattern: str, repl, desc: str, flags: int = 0
) -> str:
    matches = list(re.finditer(pattern, text, flags))
    if len(matches) != 1:
        raise RuntimeError(
            f"Expected exactly 1 regex match for [{desc}], found {len(matches)}"
        )
    m = matches[0]
    replacement = repl(m) if callable(repl) else repl
    return text[: m.start()] + replacement + text[m.end() :]


class KernelEnv:
    def __init__(self, root: Path):
        self.root = root
        self.has_msrs_c = (root / "arch/x86/kvm/msrs.c").is_file()
        self.msrs_rel = (
            "arch/x86/kvm/msrs.c" if self.has_msrs_c else "arch/x86/kvm/x86.c"
        )
        kvm_host = (root / "arch/x86/include/asm/kvm_host.h").read_text()
        vmx_c = (root / "arch/x86/kvm/vmx/vmx.c").read_text()
        svm_c = (root / "arch/x86/kvm/svm/svm.c").read_text()
        cpuid_h = (root / "arch/x86/kvm/cpuid.h").read_text()
        cpuid_c = (root / "arch/x86/kvm/cpuid.c").read_text()
        x86_c = (root / "arch/x86/kvm/x86.c").read_text()

        self.has_guest_tsc_protected = "guest_tsc_protected" in kvm_host
        self.has_vt_get_exit_reason = "vt_get_exit_reason" in vmx_c
        self.has_guest_cpu_cap_has = "guest_cpu_cap_has" in cpuid_h
        self.has_svm_is_vmrun_failure = "svm_is_vmrun_failure" in svm_c
        self.has_is_sev_guest = "is_sev_guest(" in svm_c
        self.has_svm_decoded_helper = "svm_get_decoded_instr_exit_code(" in svm_c
        self.has_kvm_internal_export = "EXPORT_SYMBOL_FOR_KVM_INTERNAL" in x86_c
        self.has_vendor_f_cpuid = "#define VENDOR_F(" in cpuid_c

    def summary(self) -> str:
        return (
            f"msrs_file={self.msrs_rel}, "
            f"vt_get_exit_reason={self.has_vt_get_exit_reason}, "
            f"guest_tsc_protected={self.has_guest_tsc_protected}, "
            f"guest_cpu_cap_has={self.has_guest_cpu_cap_has}, "
            f"svm_is_vmrun_failure={self.has_svm_is_vmrun_failure}, "
            f"is_sev_guest={self.has_is_sev_guest}, "
            f"kvm_internal_export={self.has_kvm_internal_export}"
        )


def ensure_kvm_guest_has_hypervisor(files: Dict[str, str]) -> None:
    rel = "arch/x86/kvm/cpuid.h"
    text = files[rel]
    if "kvm_guest_has_hypervisor(" in text:
        return

    helper = (
        "\nstatic inline bool kvm_guest_has_hypervisor(struct kvm_vcpu *vcpu)\n"
        "{\n"
        "\tstruct kvm_cpuid_entry2 *entry = kvm_find_cpuid_entry(vcpu, 1);\n"
        "\n"
        "\treturn entry && (entry->ecx & BIT(31));\n"
        "}\n"
    )
    anchor = (
        "static inline bool guest_cpuid_is_intel_compatible(struct kvm_vcpu *vcpu)\n"
        "{\n"
        "\treturn !guest_cpuid_is_amd_compatible(vcpu);\n"
        "}\n"
    )
    if anchor in text:
        files[rel] = replace_once(
            text, anchor, anchor + helper, "cpuid.h guest_cpuid_is_intel_compatible"
        )
    else:
        idx = text.rfind("#endif")
        if idx == -1:
            raise RuntimeError("Could not find #endif in arch/x86/kvm/cpuid.h")
        files[rel] = text[:idx] + helper + "\n" + text[idx:]


def apply_patch_1(env: KernelEnv, files: Dict[str, str]) -> None:
    ensure_kvm_guest_has_hypervisor(files)

    rel = "arch/x86/kvm/cpuid.c"
    text = files[rel]
    if "kvm_guest_has_hypervisor(vcpu)" in text:
        return

    text = replace_once(
        text,
        "\tif (function >= 0x40000000 && function <= 0x4fffffff)\n"
        "\t\tclass = kvm_find_cpuid_entry(vcpu, function & 0xffffff00);",
        "\tif (function >= 0x40000000 && function <= 0x4fffffff)\n"
        "\t\tclass = kvm_guest_has_hypervisor(vcpu) ?\n"
        "\t\t\tkvm_find_cpuid_entry(vcpu, function & 0xffffff00) : NULL;",
        "cpuid.c get_out_of_range_cpuid_entry hypervisor class",
    )
    text = replace_once(
        text,
        "\tentry = kvm_find_cpuid_entry_index(vcpu, function, index);\n"
        "\texact = !!entry;",
        "\tif (!exact_only &&\n"
        "\t    function >= 0x40000000 && function <= 0x4fffffff &&\n"
        "\t    !kvm_guest_has_hypervisor(vcpu))\n"
        "\t\tentry = NULL;\n"
        "\telse\n"
        "\t\tentry = kvm_find_cpuid_entry_index(vcpu, function, index);\n"
        "\texact = !!entry;",
        "cpuid.c kvm_cpuid hidden hypervisor range",
    )
    files[rel] = text


def apply_patch_2(env: KernelEnv, files: Dict[str, str]) -> None:
    rel = "arch/x86/kvm/vmx/vmx.c"
    text = files[rel]
    if "vmx_feat_ctl_locked" in text:
        return

    exit_reason_expr = (
        "vt_get_exit_reason(vcpu).basic"
        if env.has_vt_get_exit_reason
        else "to_vmx(vcpu)->exit_reason.basic"
    )
    has_vmx_expr = (
        "guest_cpu_cap_has(vcpu, X86_FEATURE_VMX)"
        if env.has_guest_cpu_cap_has
        else "guest_cpuid_has(vcpu, X86_FEATURE_VMX)"
    )

    text = regex_replace_once(
        text,
        r"(static bool __read_mostly nested = 1;\nmodule_param\(nested, bool, [^)]+\);)",
        lambda m: (
            m.group(1)
            + "\n\n"
            "/*\n"
            " * Emulate BIOS-locked VT-x disabled state (MSR_IA32_FEAT_CTL = 0x1) while\n"
            " * still advertising CPUID.01H:ECX.VMX = 1 so RDMSR(0x3A) returns 0x1,\n"
            " * WRMSR(0x3A) raises #GP(0), and VMXON raises #GP(0) identically to Intel\n"
            " * bare metal with VT-x disabled in firmware.\n"
            " */\n"
            "static bool __read_mostly vmx_feat_ctl_locked;\n"
            "module_param(vmx_feat_ctl_locked, bool, 0444);"
        ),
        "vmx.c nested module_param",
    )

    text = replace_once(
        text,
        "\tcase MSR_IA32_FEAT_CTL:\n"
        "\t\tmsr_info->data = vmx->msr_ia32_feature_control;\n"
        "\t\tbreak;",
        "\tcase MSR_IA32_FEAT_CTL:\n"
        "\t\tmsr_info->data = vmx_feat_ctl_locked ?\n"
        "\t\t\t\t FEAT_CTL_LOCKED : vmx->msr_ia32_feature_control;\n"
        "\t\tbreak;",
        "vmx.c vmx_get_msr MSR_IA32_FEAT_CTL",
    )

    text = replace_once(
        text,
        "\tcase MSR_IA32_FEAT_CTL:\n"
        "\t\tif (!is_vmx_feature_control_msr_valid(vmx, msr_info))\n"
        "\t\t\treturn 1;",
        "\tcase MSR_IA32_FEAT_CTL:\n"
        "\t\tif (vmx_feat_ctl_locked) {\n"
        "\t\t\tif (!msr_info->host_initiated)\n"
        "\t\t\t\treturn 1;\n"
        "\t\t\tvmx->msr_ia32_feature_control = FEAT_CTL_LOCKED;\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tif (!is_vmx_feature_control_msr_valid(vmx, msr_info))\n"
        "\t\t\treturn 1;",
        "vmx.c vmx_set_msr MSR_IA32_FEAT_CTL",
    )

    text = replace_once(
        text,
        "\tvmx->msr_ia32_feature_control_valid_bits = FEAT_CTL_LOCKED;",
        "\tvmx->msr_ia32_feature_control_valid_bits = FEAT_CTL_LOCKED;\n"
        "\tif (vmx_feat_ctl_locked)\n"
        "\t\tvmx->msr_ia32_feature_control = FEAT_CTL_LOCKED;",
        "vmx.c __vmx_vcpu_reset msr_ia32_feature_control",
    )

    text = replace_once(
        text,
        "static int handle_vmx_instruction(struct kvm_vcpu *vcpu)\n"
        "{\n"
        "\tkvm_queue_exception(vcpu, UD_VECTOR);\n"
        "\treturn 1;\n"
        "}",
        "static int handle_vmx_instruction(struct kvm_vcpu *vcpu)\n"
        "{\n"
        "\tif (vmx_feat_ctl_locked &&\n"
        f"\t    {exit_reason_expr} == EXIT_REASON_VMON &&\n"
        f"\t    {has_vmx_expr} &&\n"
        "\t    kvm_is_cr4_bit_set(vcpu, X86_CR4_VMXE)) {\n"
        "\t\tkvm_inject_gp(vcpu, 0);\n"
        "\t\treturn 1;\n"
        "\t}\n"
        "\tkvm_queue_exception(vcpu, UD_VECTOR);\n"
        "\treturn 1;\n"
        "}",
        "vmx.c handle_vmx_instruction",
    )

    text = replace_once(
        text,
        "\t/* CPUID 0x1 */\n"
        "\tif (nested)\n"
        "\t\tkvm_cpu_cap_set(X86_FEATURE_VMX);",
        "\t/* CPUID 0x1 */\n"
        "\tif (nested || vmx_feat_ctl_locked)\n"
        "\t\tkvm_cpu_cap_set(X86_FEATURE_VMX);",
        "vmx.c vmx_set_cpu_caps VMX",
    )
    files[rel] = text


def apply_patch_3(env: KernelEnv, files: Dict[str, str]) -> None:
    # 1. arch/x86/include/asm/kvm_host.h
    kh_rel = "arch/x86/include/asm/kvm_host.h"
    kh = files[kh_rel]
    if "tsc_slew_debt" not in kh:
        kh = replace_once(
            kh,
            "\tu64 l1_tsc_scaling_ratio;\n"
            "\tu64 tsc_scaling_ratio; /* current scaling ratio */",
            "\tu64 l1_tsc_scaling_ratio;\n"
            "\tu64 tsc_scaling_ratio; /* current scaling ratio */\n"
            "\tu64 tsc_exit_start;\n"
            "\tu64 tsc_last_comp_tsc;\n"
            "\tu64 tsc_slew_debt;\n"
            "\tu32 tsc_jitter_state;\n"
            "\tbool tsc_comp_pending;",
            "kvm_host.h struct kvm_vcpu_arch TSC comp fields",
        )
        files[kh_rel] = kh

    # 2. arch/x86/kvm/x86.h
    xh_rel = "arch/x86/kvm/x86.h"
    xh = files[xh_rel]
    if "kvm_tsc_comp_apply" not in xh:
        prot_and = (
            " &&\n\t    !vcpu->arch.guest_tsc_protected"
            if env.has_guest_tsc_protected
            else ""
        )
        prot_or = (
            " || vcpu->arch.guest_tsc_protected"
            if env.has_guest_tsc_protected
            else ""
        )
        helpers = (
            "\n\n"
            "static inline u32 kvm_tsc_comp_jitter(struct kvm_vcpu *vcpu)\n"
            "{\n"
            "\tu32 x = vcpu->arch.tsc_jitter_state;\n"
            "\n"
            "\tif (unlikely(!x))\n"
            "\t\tx = (u32)rdtsc() | 1U;\n"
            "\tx ^= x << 13;\n"
            "\tx ^= x >> 17;\n"
            "\tx ^= x << 5;\n"
            "\tvcpu->arch.tsc_jitter_state = x;\n"
            "\treturn x;\n"
            "}\n"
            "\n"
            "static inline void kvm_tsc_comp_record_exit(struct kvm_vcpu *vcpu,\n"
            "\t\t\t\t\t    bool should_comp)\n"
            "{\n"
            f"\tif (should_comp && !is_guest_mode(vcpu){prot_and}) {{\n"
            "\t\tvcpu->arch.tsc_exit_start = rdtsc_ordered();\n"
            "\t\tvcpu->arch.tsc_comp_pending = true;\n"
            "\t} else {\n"
            "\t\tvcpu->arch.tsc_comp_pending = false;\n"
            "\t}\n"
            "}\n"
            "\n"
            "static inline bool kvm_tsc_comp_apply(struct kvm_vcpu *vcpu, u32 hw_overhead)\n"
            "{\n"
            "\tu64 now;\n"
            "\n"
            f"\tif (is_guest_mode(vcpu){prot_or}) {{\n"
            "\t\tvcpu->arch.tsc_comp_pending = false;\n"
            "\t\treturn false;\n"
            "\t}\n"
            "\n"
            "\tnow = rdtsc_ordered();\n"
            "\n"
            "\tif (vcpu->arch.tsc_comp_pending) {\n"
            "\t\tu64 elapsed = (now > vcpu->arch.tsc_exit_start) ?\n"
            "\t\t\t      (now - vcpu->arch.tsc_exit_start) : 0;\n"
            "\t\tu64 fake_cost = 35ULL + (kvm_tsc_comp_jitter(vcpu) % 20ULL);\n"
            "\t\tu64 total_cost = elapsed + hw_overhead;\n"
            "\n"
            "\t\tvcpu->arch.tsc_comp_pending = false;\n"
            "\n"
            "\t\tif (total_cost > fake_cost) {\n"
            "\t\t\tu64 sub = min_t(u64, total_cost - fake_cost, 500000ULL);\n"
            "\t\t\tu64 max_debt = (u64)vcpu->arch.virtual_tsc_khz * 100ULL;\n"
            "\n"
            "\t\t\tif (vcpu->arch.tsc_scaling_ratio !=\n"
            "\t\t\t    kvm_caps.default_tsc_scaling_ratio)\n"
            "\t\t\t\tsub = mul_u64_u64_shr(sub,\n"
            "\t\t\t\t\t\t      vcpu->arch.tsc_scaling_ratio,\n"
            "\t\t\t\t\t\t      kvm_caps.tsc_scaling_ratio_frac_bits);\n"
            "\n"
            "\t\t\tif (!max_debt)\n"
            "\t\t\t\tmax_debt = 300000000ULL;\n"
            "\n"
            "\t\t\tif (vcpu->arch.tsc_slew_debt < max_debt) {\n"
            "\t\t\t\tif (vcpu->arch.tsc_slew_debt + sub > max_debt)\n"
            "\t\t\t\t\tsub = max_debt - vcpu->arch.tsc_slew_debt;\n"
            "\t\t\t\tvcpu->arch.l1_tsc_offset -= sub;\n"
            "\t\t\t\tvcpu->arch.tsc_offset -= sub;\n"
            "\t\t\t\tvcpu->arch.tsc_slew_debt += sub;\n"
            "\t\t\t\tvcpu->arch.tsc_last_comp_tsc = now;\n"
            "\t\t\t\treturn true;\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t\treturn false;\n"
            "\t}\n"
            "\n"
            "\tif (vcpu->arch.tsc_slew_debt &&\n"
            "\t    now > vcpu->arch.tsc_last_comp_tsc &&\n"
            "\t    (now - vcpu->arch.tsc_last_comp_tsc) >= 100000ULL) {\n"
            "\t\tu64 quiet = now - vcpu->arch.tsc_last_comp_tsc;\n"
            "\t\tu64 step = min3(vcpu->arch.tsc_slew_debt, quiet >> 4, 50000ULL);\n"
            "\n"
            "\t\tif (step) {\n"
            "\t\t\tvcpu->arch.l1_tsc_offset += step;\n"
            "\t\t\tvcpu->arch.tsc_offset += step;\n"
            "\t\t\tvcpu->arch.tsc_slew_debt -= step;\n"
            "\t\t\tvcpu->arch.tsc_last_comp_tsc = now;\n"
            "\t\t\treturn true;\n"
            "\t\t}\n"
            "\t}\n"
            "\n"
            "\treturn false;\n"
            "}"
        )
        if "adjust_tsc_offset_host(" in xh:
            xh = regex_replace_once(
                xh,
                r"(static inline void adjust_tsc_offset_host\(struct kvm_vcpu \*vcpu, s64 adjustment\)\n\{.*?\n\})",
                lambda m: m.group(1) + helpers,
                "x86.h adjust_tsc_offset_host",
                flags=re.S,
            )
        else:
            idx = xh.rfind("#endif")
            if idx == -1:
                raise RuntimeError("Could not find #endif in arch/x86/kvm/x86.h")
            xh = xh[:idx] + helpers.lstrip("\n") + "\n\n" + xh[idx:]
        files[xh_rel] = xh

    # 3. arch/x86/kvm/x86.c
    xc_rel = "arch/x86/kvm/x86.c"
    xc = files[xc_rel]
    if "tsc_jitter_state" not in xc:
        if "#include <linux/random.h>" not in xc:
            xc = replace_once(
                xc,
                "#include <linux/smp.h>",
                "#include <linux/smp.h>\n#include <linux/random.h>",
                "x86.c include random.h",
            )
        xc = replace_once(
            xc,
            "\tvcpu->arch.l1_tsc_offset = l1_offset;",
            "\tvcpu->arch.l1_tsc_offset = l1_offset;\n"
            "\tvcpu->arch.tsc_slew_debt = 0;\n"
            "\tvcpu->arch.tsc_comp_pending = false;",
            "x86.c kvm_vcpu_write_tsc_offset reset slew debt",
        )
        xc = replace_once(
            xc,
            "\tvcpu->arch.last_vmentry_cpu = -1;",
            "\tvcpu->arch.last_vmentry_cpu = -1;\n"
            "\tvcpu->arch.tsc_jitter_state = get_random_u32() ?: 0x9e3779b9U;",
            "x86.c kvm_arch_vcpu_create jitter seed",
        )
        files[xc_rel] = xc

    # 4. arch/x86/kvm/vmx/vmx.c
    vmx_rel = "arch/x86/kvm/vmx/vmx.c"
    vmx = files[vmx_rel]
    if "tsc_compensate" not in vmx:
        exit_reason_expr = (
            "vt_get_exit_reason(vcpu)"
            if env.has_vt_get_exit_reason
            else "to_vmx(vcpu)->exit_reason"
        )
        failed_vmentry_expr = (
            "vt_get_exit_reason(vcpu).failed_vmentry"
            if env.has_vt_get_exit_reason
            else "vmx->exit_reason.failed_vmentry"
        )
        if "module_param(vmx_feat_ctl_locked, bool, 0444);" in vmx:
            vmx = replace_once(
                vmx,
                "module_param(vmx_feat_ctl_locked, bool, 0444);",
                "module_param(vmx_feat_ctl_locked, bool, 0444);\n\n"
                "static bool __read_mostly tsc_compensate = true;\n"
                "module_param(tsc_compensate, bool, 0644);\n\n"
                "static unsigned int __read_mostly tsc_exit_hw_overhead = 200;\n"
                "module_param(tsc_exit_hw_overhead, uint, 0644);",
                "vmx.c tsc_compensate params after vmx_feat_ctl_locked",
            )
        else:
            vmx = regex_replace_once(
                vmx,
                r"(module_param\(nested, bool, [^)]+\);)",
                lambda m: (
                    m.group(1)
                    + "\n\n"
                    "static bool __read_mostly tsc_compensate = true;\n"
                    "module_param(tsc_compensate, bool, 0644);\n\n"
                    "static unsigned int __read_mostly tsc_exit_hw_overhead = 200;\n"
                    "module_param(tsc_exit_hw_overhead, uint, 0644);"
                ),
                "vmx.c tsc_compensate params after nested",
            )

        vmx = regex_replace_once(
            vmx,
            r"((?:static )?fastpath_t vmx_vcpu_run\()",
            lambda m: (
                "static inline bool vmx_exit_needs_tsc_comp(struct kvm_vcpu *vcpu)\n"
                "{\n"
                "\tif (!READ_ONCE(tsc_compensate))\n"
                "\t\treturn false;\n"
                "\n"
                f"\tswitch ({exit_reason_expr}.basic) {{\n"
                "\tcase EXIT_REASON_CPUID:\n"
                "\tcase EXIT_REASON_MSR_READ:\n"
                "\tcase EXIT_REASON_XSETBV:\n"
                "\tcase EXIT_REASON_INVD:\n"
                "\t\treturn true;\n"
                "\tdefault:\n"
                "\t\treturn false;\n"
                "\t}\n"
                "}\n\n"
                + m.group(1)
            ),
            "vmx.c vmx_exit_needs_tsc_comp helper",
        )

        vmx = regex_replace_once(
            vmx,
            r"(\tkvm_wait_lapic_expire\(vcpu\);\n\n\t/\* The actual VMENTER/EXIT is in the \.noinstr\.text section\. \*/\n\tvmx_vcpu_enter_exit\(vcpu, [^\n]+\);)",
            lambda m: (
                "\tkvm_wait_lapic_expire(vcpu);\n\n"
                "\tif ((READ_ONCE(tsc_compensate) || vcpu->arch.tsc_slew_debt) &&\n"
                "\t    kvm_tsc_comp_apply(vcpu, READ_ONCE(tsc_exit_hw_overhead)))\n"
                "\t\tvmcs_write64(TSC_OFFSET, vcpu->arch.tsc_offset);\n\n"
                + m.group(1).split("\tkvm_wait_lapic_expire(vcpu);\n\n", 1)[1]
                + "\n\n"
                "\tkvm_tsc_comp_record_exit(vcpu,\n"
                f"\t\t!vmx->fail && !{failed_vmentry_expr} &&\n"
                "\t\tvmx_exit_needs_tsc_comp(vcpu));"
            ),
            "vmx.c vmx_vcpu_run TSC hooks",
        )
        files[vmx_rel] = vmx

    # 5. arch/x86/kvm/svm/svm.c
    svm_rel = "arch/x86/kvm/svm/svm.c"
    svm = files[svm_rel]
    if "tsc_compensate" not in svm:
        svm = regex_replace_once(
            svm,
            r"(module_param\(tsc_scaling, int, [^)]+\);)",
            lambda m: (
                m.group(1)
                + "\n\n"
                "static bool __read_mostly tsc_compensate = true;\n"
                "module_param(tsc_compensate, bool, 0644);\n\n"
                "static unsigned int __read_mostly tsc_exit_hw_overhead = 200;\n"
                "module_param(tsc_exit_hw_overhead, uint, 0644);"
            ),
            "svm.c tsc_compensate params",
        )

        svm = regex_replace_once(
            svm,
            r"(static __no_kcsan fastpath_t svm_vcpu_run\()",
            lambda m: (
                "static inline bool svm_exit_needs_tsc_comp(struct vcpu_svm *svm)\n"
                "{\n"
                "\tif (!READ_ONCE(tsc_compensate))\n"
                "\t\treturn false;\n"
                "\n"
                "\tswitch (svm->vmcb->control.exit_code) {\n"
                "\tcase SVM_EXIT_CPUID:\n"
                "\tcase SVM_EXIT_XSETBV:\n"
                "\tcase SVM_EXIT_INVD:\n"
                "\t\treturn true;\n"
                "\tcase SVM_EXIT_MSR:\n"
                "\t\treturn svm->vmcb->control.exit_info_1 == 0;\n"
                "\tdefault:\n"
                "\t\treturn false;\n"
                "\t}\n"
                "}\n\n"
                + m.group(1)
            ),
            "svm.c svm_exit_needs_tsc_comp helper",
        )

        record_cond = (
            "!svm_is_vmrun_failure(svm->vmcb->control.exit_code) &&\n\t\tsvm_exit_needs_tsc_comp(svm)"
            if env.has_svm_is_vmrun_failure
            else "svm_exit_needs_tsc_comp(svm)"
        )
        svm = regex_replace_once(
            svm,
            r"(\tsvm_vcpu_enter_exit\(vcpu, [^\n]+\);\n)",
            lambda m: (
                "\tif ((READ_ONCE(tsc_compensate) || vcpu->arch.tsc_slew_debt) &&\n"
                "\t    kvm_tsc_comp_apply(vcpu, READ_ONCE(tsc_exit_hw_overhead))) {\n"
                "\t\tsvm->vmcb01.ptr->control.tsc_offset = vcpu->arch.l1_tsc_offset;\n"
                "\t\tsvm->vmcb->control.tsc_offset = vcpu->arch.tsc_offset;\n"
                "\t\tvmcb_mark_dirty(svm->vmcb, VMCB_INTERCEPTS);\n"
                "\t}\n\n"
                + m.group(1)
                + "\n\tkvm_tsc_comp_record_exit(vcpu,\n"
                f"\t\t{record_cond});\n"
            ),
            "svm.c svm_vcpu_run TSC hooks",
        )
        files[svm_rel] = svm


def apply_patch_4(env: KernelEnv, files: Dict[str, str]) -> None:
    ensure_kvm_guest_has_hypervisor(files)

    rel = env.msrs_rel
    text = files[rel]
    if "MSR_IA32_TEMPERATURE_TARGET:" in text:
        return

    if env.has_msrs_c and "#include <linux/ktime.h>" not in text:
        text = replace_once(
            text,
            "#include <linux/kvm_host.h>",
            "#include <linux/ktime.h>\n#include <linux/kvm_host.h>",
            "msrs.c include ktime.h",
        )

    set_guard = (
        "\n"
        "\tif (!msr_info->host_initiated && !kvm_guest_has_hypervisor(vcpu)) {\n"
        "\t\tif ((msr >= 0x4b564d00 && msr <= 0x4b564dff) ||\n"
        "\t\t    msr == MSR_KVM_WALL_CLOCK || msr == MSR_KVM_SYSTEM_TIME ||\n"
        "\t\t    (msr >= 0x40000000 && msr <= 0x400000ff))\n"
        "\t\t\treturn 1;\n"
        "\t}\n"
    )
    text = regex_replace_once(
        text,
        r"(int kvm_set_msr_common\(struct kvm_vcpu \*vcpu, struct msr_data \*msr_info\)\n\{\n\tu32 msr = msr_info->index;\n\tu64 data = msr_info->data;\n)",
        lambda m: m.group(1) + set_guard,
        f"{rel} kvm_set_msr_common paravirt guard",
    )

    text = regex_replace_once(
        text,
        r"(int kvm_set_msr_common\(struct kvm_vcpu \*vcpu, struct msr_data \*msr_info\).*?case MSR_F15H_EX_CFG:\n\t\tbreak;)",
        lambda m: m.group(1).replace(
            "case MSR_F15H_EX_CFG:\n\t\tbreak;",
            "case MSR_F15H_EX_CFG:\n"
            "\tcase MSR_IA32_THERM_STATUS:\n"
            "\tcase MSR_IA32_PACKAGE_THERM_STATUS:\n"
            "\tcase MSR_IA32_MPERF:\n"
            "\tcase MSR_IA32_APERF:\n"
            "\t\tbreak;",
            1,
        ),
        f"{rel} kvm_set_msr_common telemetry write cases",
        flags=re.S,
    )

    get_guard = (
        "\tu32 msr = msr_info->index;\n"
        "\n"
        "\tif (!msr_info->host_initiated && !kvm_guest_has_hypervisor(vcpu)) {\n"
        "\t\tif ((msr >= 0x4b564d00 && msr <= 0x4b564dff) ||\n"
        "\t\t    msr == MSR_KVM_WALL_CLOCK || msr == MSR_KVM_SYSTEM_TIME ||\n"
        "\t\t    (msr >= 0x40000000 && msr <= 0x400000ff))\n"
        "\t\t\treturn 1;\n"
        "\t}\n\n"
    )
    text = replace_once(
        text,
        "int kvm_get_msr_common(struct kvm_vcpu *vcpu, struct msr_data *msr_info)\n"
        "{\n"
        "\tswitch (msr_info->index) {",
        "int kvm_get_msr_common(struct kvm_vcpu *vcpu, struct msr_data *msr_info)\n"
        "{\n"
        + get_guard
        + "\tswitch (msr_info->index) {",
        f"{rel} kvm_get_msr_common paravirt guard",
    )

    rapl_replacement = (
        "\tcase MSR_F15H_EX_CFG:\n"
        "\t\tmsr_info->data = 0;\n"
        "\t\tbreak;\n"
        "\tcase MSR_RAPL_POWER_UNIT:\n"
        "\t\t/* Power: 1/2^3 W, Energy: 1/2^14 J (61.035 uJ), Time: 1/2^10 s */\n"
        "\t\tmsr_info->data = (10ULL << 16) | (14ULL << 8) | 3ULL;\n"
        "\t\tbreak;\n"
        "\tcase MSR_PKG_ENERGY_STATUS:\t/* Total package (~30 W) */\n"
        "\t\tmsr_info->data = (u32)(ktime_get_boottime_ns() >> 11);\n"
        "\t\tbreak;\n"
        "\tcase MSR_PP0_ENERGY_STATUS:\t/* Power plane 0 (core, ~22 W) */\n"
        "\t\tmsr_info->data = (u32)(((ktime_get_boottime_ns() >> 12) * 3) >> 1);\n"
        "\t\tbreak;\n"
        "\tcase MSR_DRAM_ENERGY_STATUS:\t/* DRAM controller (~3.7 W) */\n"
        "\t\tmsr_info->data = (u32)(ktime_get_boottime_ns() >> 14);\n"
        "\t\tbreak;\n"
        "\tcase MSR_PP1_ENERGY_STATUS:\t/* Power plane 1 (uncore, ~1.9 W) */\n"
        "\t\tmsr_info->data = (u32)(ktime_get_boottime_ns() >> 15);\n"
        "\t\tbreak;\n"
        "\tcase MSR_IA32_TEMPERATURE_TARGET:\n"
        "\t\t/* TjMax = 100 C in bits [23:16] */\n"
        "\t\tmsr_info->data = 100ULL << 16;\n"
        "\t\tbreak;\n"
        "\tcase MSR_IA32_THERM_STATUS: {\n"
        "\t\t/* Digital readout = TjMax (100 C) - temp (38..45 C), valid bit set */\n"
        "\t\tu64 temp = 38ULL + (((ktime_get_boottime_ns() >> 30) +\n"
        "\t\t\t\t     vcpu->vcpu_id) & 7ULL);\n"
        "\t\tu64 readout = 100ULL - temp;\n"
        "\n"
        "\t\tmsr_info->data = BIT_ULL(31) | BIT_ULL(27) | (readout << 16);\n"
        "\t\tbreak;\n"
        "\t}\n"
        "\tcase MSR_IA32_PACKAGE_THERM_STATUS: {\n"
        "\t\tu64 temp = 40ULL + ((ktime_get_boottime_ns() >> 30) & 7ULL);\n"
        "\t\tu64 readout = 100ULL - temp;\n"
        "\n"
        "\t\tmsr_info->data = readout << 16;\n"
        "\t\tbreak;\n"
        "\t}\n"
        "\tcase MSR_IA32_MPERF:\n"
        "\tcase MSR_IA32_APERF: {\n"
        "\t\tu64 guest_tsc = kvm_scale_tsc(rdtsc(),\n"
        "\t\t\t\t\t      vcpu->arch.tsc_scaling_ratio) +\n"
        "\t\t\t\tvcpu->arch.tsc_offset;\n"
        "\n"
        "\t\tmsr_info->data = (msr_info->index == MSR_IA32_APERF) ?\n"
        "\t\t\t\t (guest_tsc + (guest_tsc >> 4)) : guest_tsc;\n"
        "\t\tbreak;\n"
        "\t}"
    )

    text = regex_replace_once(
        text,
        r"\tcase MSR_F15H_EX_CFG:\n\t/\*.*?\*/\n\tcase MSR_RAPL_POWER_UNIT:\n\tcase MSR_PP0_ENERGY_STATUS:[^\n]*\n\tcase MSR_PP1_ENERGY_STATUS:[^\n]*\n\tcase MSR_PKG_ENERGY_STATUS:[^\n]*\n\tcase MSR_DRAM_ENERGY_STATUS:[^\n]*\n\t\tmsr_info->data = 0;\n\t\tbreak;",
        rapl_replacement,
        f"{rel} kvm_get_msr_common RAPL/telemetry block",
        flags=re.S,
    )
    files[rel] = text


def apply_patch_5(env: KernelEnv, files: Dict[str, str]) -> None:
    ensure_kvm_guest_has_hypervisor(files)

    # 1. arch/x86/kvm/x86.c
    xc_rel = "arch/x86/kvm/x86.c"
    xc = files[xc_rel]
    if "!vcpu->arch.pv_cpuid.features" not in xc:
        xc = regex_replace_once(
            xc,
            r"(int kvm_emulate_hypercall\(struct kvm_vcpu \*vcpu\)\n\{.*?)(\tif \(kvm_xen_hypercall_enabled\(vcpu->kvm\)\)\n\t\treturn kvm_xen_hypercall\(vcpu\);\n\n\tif \(kvm_hv_hypercall_enabled\(vcpu\)\)\n\t\treturn kvm_hv_hypercall\(vcpu\);\n)",
            lambda m: (
                m.group(1)
                + "\tif (!kvm_guest_has_hypervisor(vcpu)) {\n"
                "\t\tkvm_queue_exception(vcpu, UD_VECTOR);\n"
                "\t\treturn 1;\n"
                "\t}\n\n"
                + m.group(2)
                + "\n\tif (!vcpu->arch.pv_cpuid.features) {\n"
                "\t\tkvm_queue_exception(vcpu, UD_VECTOR);\n"
                "\t\treturn 1;\n"
                "\t}\n"
            ),
            "x86.c kvm_emulate_hypercall #UD injection",
            flags=re.S,
        )

        xc = replace_once(
            xc,
            "\t/*\n"
            "\t * If the quirk is disabled, synthesize a #UD and let the guest pick up\n"
            "\t * the pieces.\n"
            "\t */\n"
            "\tif (!kvm_check_has_quirk(vcpu->kvm, KVM_X86_QUIRK_FIX_HYPERCALL_INSN)) {",
            "\t/*\n"
            "\t * If the quirk is disabled or hypervisor/paravirt is hidden, synthesize\n"
            "\t * a #UD without patching guest memory.\n"
            "\t */\n"
            "\tif (!kvm_check_has_quirk(vcpu->kvm, KVM_X86_QUIRK_FIX_HYPERCALL_INSN) ||\n"
            "\t    !kvm_guest_has_hypervisor(vcpu) ||\n"
            "\t    (!vcpu->arch.pv_cpuid.features &&\n"
            "\t     !kvm_hv_hypercall_enabled(vcpu) &&\n"
            "\t     !kvm_xen_hypercall_enabled(vcpu->kvm))) {",
            "x86.c emulator_fix_hypercall #UD guard",
        )
        files[xc_rel] = xc

    # 2. arch/x86/kvm/vmx/vmx.c
    vmx_rel = "arch/x86/kvm/vmx/vmx.c"
    vmx = files[vmx_rel]
    if "Fold and clear any hardware-recorded pending #DB" not in vmx:
        new_db_block = (
            "\tif (ex->vector == DB_VECTOR) {\n"
            "\t\tif ((vmx_get_rflags(vcpu) & X86_EFLAGS_TF) &&\n"
            "\t\t    vmx_get_interrupt_shadow(vcpu)) {\n"
            "\t\t\tvmcs_writel(GUEST_PENDING_DBG_EXCEPTIONS,\n"
            "\t\t\t\t    vmcs_readl(GUEST_PENDING_DBG_EXCEPTIONS) | DR6_BS);\n"
            "\t\t} else if (!vmx_get_interrupt_shadow(vcpu)) {\n"
            "\t\t\t/*\n"
            "\t\t\t * Fold and clear any hardware-recorded pending #DB\n"
            "\t\t\t * (e.g. from MOV/POP SS with TF=1 before an emulated\n"
            "\t\t\t * CPUID) so VM-Entry does not deliver a duplicate #DB\n"
            "\t\t\t * after the injected one.\n"
            "\t\t\t */\n"
            "\t\t\tunsigned long pending_dbg =\n"
            "\t\t\t\tvmcs_readl(GUEST_PENDING_DBG_EXCEPTIONS);\n"
            "\n"
            "\t\t\tif (pending_dbg) {\n"
            "\t\t\t\tif (ex->has_payload)\n"
            "\t\t\t\t\tex->payload |= pending_dbg;\n"
            "\t\t\t\tvmcs_writel(GUEST_PENDING_DBG_EXCEPTIONS, 0);\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}"
        )
        old_db_block = (
            "\tif (ex->vector == DB_VECTOR &&\n"
            "\t    (vmx_get_rflags(vcpu) & X86_EFLAGS_TF) &&\n"
            "\t    vmx_get_interrupt_shadow(vcpu))\n"
            "\t\tvmcs_writel(GUEST_PENDING_DBG_EXCEPTIONS,\n"
            "\t\t\t    vmcs_readl(GUEST_PENDING_DBG_EXCEPTIONS) | DR6_BS);"
        )
        if old_db_block in vmx:
            vmx = replace_once(
                vmx, old_db_block, new_db_block, "vmx.c vmx_inject_exception DB block"
            )
        else:
            vmx = regex_replace_once(
                vmx,
                r"((?:static )?void vmx_inject_exception\(struct kvm_vcpu \*vcpu\)\n\{.*?\n)(\tkvm_deliver_exception_payload\(vcpu, ex\);)",
                lambda m: m.group(1) + new_db_block + "\n\n" + m.group(2),
                "vmx.c vmx_inject_exception insert DB block",
                flags=re.S,
            )
        files[vmx_rel] = vmx


def apply_patch_6(env: KernelEnv, files: Dict[str, str]) -> None:
    ensure_kvm_guest_has_hypervisor(files)

    svm_rel = "arch/x86/kvm/svm/svm.c"
    svm = files[svm_rel]
    if "svm_recalc_gp_intercept(" in svm:
        return

    sev_expr = (
        "is_sev_guest(vcpu)" if env.has_is_sev_guest else "sev_guest(vcpu->kvm)"
    )

    gp_helper = (
        "static void svm_recalc_gp_intercept(struct kvm_vcpu *vcpu)\n"
        "{\n"
        "\tstruct vcpu_svm *svm = to_svm(vcpu);\n"
        "\tbool intercept;\n"
        "\n"
        "\t/*\n"
        "\t * Never intercept #GP for SEV guests, as KVM cannot decrypt guest\n"
        "\t * memory to inspect the faulting instruction.\n"
        "\t */\n"
        f"\tif ({sev_expr}) {{\n"
        "\t\tclr_exception_intercept(svm, GP_VECTOR);\n"
        "\t\treturn;\n"
        "\t}\n"
        "\n"
        "\t/*\n"
        "\t * Intercept #GP when needed for VMware backdoor, for the nested SVM\n"
        "\t * #GP erratum (EFER.SVME=1), or when hypervisor presence is hidden and\n"
        "\t * guest EFER.SVME=0 so Ring-3 SVM instructions fault with #UD instead\n"
        "\t * of leaking hardware #GP(0) from VMCB's forced EFER.SVME=1.\n"
        "\t */\n"
        "\tintercept = enable_vmware_backdoor ||\n"
        "\t\t    ((vcpu->arch.efer & EFER_SVME) ?\n"
        "\t\t     svm_gp_erratum_intercept :\n"
        "\t\t     !kvm_guest_has_hypervisor(vcpu));\n"
        "\n"
        "\tif (intercept)\n"
        "\t\tset_exception_intercept(svm, GP_VECTOR);\n"
        "\telse\n"
        "\t\tclr_exception_intercept(svm, GP_VECTOR);\n"
        "}\n\n"
    )

    svm = replace_once(
        svm,
        "int svm_set_efer(struct kvm_vcpu *vcpu, u64 efer)\n",
        gp_helper + "int svm_set_efer(struct kvm_vcpu *vcpu, u64 efer)\n",
        "svm.c insert svm_recalc_gp_intercept before svm_set_efer",
    )

    svm = regex_replace_once(
        svm,
        r"(int svm_set_efer\(struct kvm_vcpu \*vcpu, u64 efer\).*?)\n\t\t\t/\* #GP intercept is still needed for vmware backdoor \*/\n\t\t\tif \(!enable_vmware_backdoor\)\n\t\t\t\tclr_exception_intercept\(svm, GP_VECTOR\);\n",
        lambda m: m.group(1) + "\n",
        "svm.c svm_set_efer remove old clr GP_VECTOR",
        flags=re.S,
    )

    svm = regex_replace_once(
        svm,
        r"(int svm_set_efer\(struct kvm_vcpu \*vcpu, u64 efer\).*?)\n\n\t\t\t/\*\n\t\t\t \* Never intercept #GP for SEV guests,[^\n]*\n\t\t\t \* decrypt guest memory to workaround the erratum\.\n\t\t\t \*/\n\t\t\tif \(svm_gp_erratum_intercept && ![^\n]+\)\n\t\t\t\tset_exception_intercept\(svm, GP_VECTOR\);\n\t\t\}\n(\n?)",
        lambda m: m.group(1) + "\n\t\t}\n\n\t\tsvm_recalc_gp_intercept(vcpu);\n",
        "svm.c svm_set_efer call svm_recalc_gp_intercept",
        flags=re.S,
    )

    if "\tif (kvm_need_rdpmc_intercept(vcpu))" in svm:
        svm = replace_once(
            svm,
            "\tif (kvm_need_rdpmc_intercept(vcpu))",
            "\tsvm_recalc_gp_intercept(vcpu);\n\n\tif (kvm_need_rdpmc_intercept(vcpu))",
            "svm.c svm_recalc_instruction_intercepts call svm_recalc_gp_intercept",
        )
    else:
        svm = regex_replace_once(
            svm,
            r"(static void svm_recalc_instruction_intercepts\([^)]+\)\n\{.*?\n)(\})",
            lambda m: m.group(1) + "\n\tsvm_recalc_gp_intercept(vcpu);\n" + m.group(2),
            "svm.c svm_recalc_instruction_intercepts append svm_recalc_gp_intercept",
            flags=re.S,
        )

    if env.has_svm_decoded_helper:
        svm = replace_once(
            svm,
            "\tBUILD_BUG_ON(!SVM_EXIT_VMRUN || !SVM_EXIT_VMLOAD || !SVM_EXIT_VMSAVE);\n"
            "\n"
            "\tswitch (ctxt->modrm) {\n"
            "\tcase 0xd8: /* VMRUN */\n"
            "\t\treturn SVM_EXIT_VMRUN;\n"
            "\tcase 0xda: /* VMLOAD */\n"
            "\t\treturn SVM_EXIT_VMLOAD;\n"
            "\tcase 0xdb: /* VMSAVE */\n"
            "\t\treturn SVM_EXIT_VMSAVE;\n"
            "\tdefault:\n"
            "\t\tbreak;\n"
            "\t}",
            "\tBUILD_BUG_ON(!SVM_EXIT_VMRUN || !SVM_EXIT_VMLOAD || !SVM_EXIT_VMSAVE ||\n"
            "\t\t     !SVM_EXIT_STGI || !SVM_EXIT_CLGI || !SVM_EXIT_SKINIT ||\n"
            "\t\t     !SVM_EXIT_INVLPGA);\n"
            "\n"
            "\tswitch (ctxt->modrm) {\n"
            "\tcase 0xd8: /* VMRUN */\n"
            "\t\treturn SVM_EXIT_VMRUN;\n"
            "\tcase 0xda: /* VMLOAD */\n"
            "\t\treturn SVM_EXIT_VMLOAD;\n"
            "\tcase 0xdb: /* VMSAVE */\n"
            "\t\treturn SVM_EXIT_VMSAVE;\n"
            "\tcase 0xdc: /* STGI */\n"
            "\t\treturn SVM_EXIT_STGI;\n"
            "\tcase 0xdd: /* CLGI */\n"
            "\t\treturn SVM_EXIT_CLGI;\n"
            "\tcase 0xde: /* SKINIT */\n"
            "\t\treturn SVM_EXIT_SKINIT;\n"
            "\tcase 0xdf: /* INVLPGA */\n"
            "\t\treturn SVM_EXIT_INVLPGA;\n"
            "\tdefault:\n"
            "\t\tbreak;\n"
            "\t}",
            "svm.c svm_get_decoded_instr_exit_code extend SVM opcodes",
        )
        svm = replace_once(
            svm,
            "/*\n"
            " * #GP handling code. Note that #GP can be triggered under the following two\n"
            " * cases:\n"
            " *   1) SVM VM-related instructions (VMRUN/VMSAVE/VMLOAD) that trigger #GP on\n"
            " *      some AMD CPUs when EAX of these instructions are in the reserved memory\n"
            " *      regions (e.g. SMM memory on host).\n"
            " *   2) VMware backdoor\n"
            " */\n"
            "static int gp_interception(struct kvm_vcpu *vcpu)\n"
            "{\n"
            "\tstruct vcpu_svm *svm = to_svm(vcpu);\n"
            "\tu32 error_code = svm->vmcb->control.exit_info_1;\n"
            "\tu64 svm_exit_code;\n"
            "\n"
            "\t/* Both #GP cases have zero error_code */\n"
            "\tif (error_code)\n"
            "\t\tgoto reinject;",
            "/*\n"
            " * #GP handling code. Note that #GP can be triggered under the following cases:\n"
            " *   1) SVM VM-related instructions (VMRUN/VMSAVE/VMLOAD) that trigger #GP on\n"
            " *      some AMD CPUs when EAX of these instructions are in the reserved memory\n"
            " *      regions (e.g. SMM memory on host).\n"
            " *   2) SVM instructions (VMRUN/VMLOAD/VMSAVE/STGI/CLGI/SKINIT/INVLPGA)\n"
            " *      executed at CPL > 0 while guest EFER.SVME=0 (hardware forces SVME=1 in\n"
            " *      the VMCB and raises #GP(0) instead of #UD).\n"
            " *   3) VMware backdoor\n"
            " */\n"
            "static int gp_interception(struct kvm_vcpu *vcpu)\n"
            "{\n"
            "\tstruct vcpu_svm *svm = to_svm(vcpu);\n"
            "\tu32 error_code = svm->vmcb->control.exit_info_1;\n"
            "\tu64 svm_exit_code;\n"
            "\n"
            "\t/* Handled #GP cases all have zero error_code */\n"
            "\tif (error_code)\n"
            "\t\tgoto reinject;\n"
            "\n"
            "\t/* Do not inspect RIP if #GP occurred while vectoring another event. */\n"
            "\tif (svm->vmcb->control.exit_int_info & SVM_EXITINTINFO_VALID)\n"
            "\t\tgoto reinject;",
            "svm.c gp_interception vectoring guard",
        )
        svm = replace_once(
            svm,
            "\t\tif (!page_address_valid(vcpu, kvm_rax_read(vcpu)))\n"
            "\t\t\tgoto reinject;",
            "\t\tif ((svm_exit_code == SVM_EXIT_VMRUN ||\n"
            "\t\t     svm_exit_code == SVM_EXIT_VMLOAD ||\n"
            "\t\t     svm_exit_code == SVM_EXIT_VMSAVE) &&\n"
            "\t\t    !page_address_valid(vcpu, kvm_rax_read(vcpu)))\n"
            "\t\t\tgoto reinject;",
            "svm.c gp_interception restrict page_address_valid",
        )
    else:
        svm = replace_once(
            svm,
            "\tSVM_INSTR_VMLOAD,\n"
            "\tSVM_INSTR_VMSAVE,\n"
            "};",
            "\tSVM_INSTR_VMLOAD,\n"
            "\tSVM_INSTR_VMSAVE,\n"
            "\tSVM_INSTR_STGI,\n"
            "\tSVM_INSTR_CLGI,\n"
            "\tSVM_INSTR_SKINIT,\n"
            "\tSVM_INSTR_INVLPGA,\n"
            "};",
            "svm.c legacy svm_instr enum extend",
        )
        svm = replace_once(
            svm,
            "\tcase 0xdb: /* VMSAVE */\n"
            "\t\treturn SVM_INSTR_VMSAVE;\n",
            "\tcase 0xdb: /* VMSAVE */\n"
            "\t\treturn SVM_INSTR_VMSAVE;\n"
            "\tcase 0xdc: /* STGI */\n"
            "\t\treturn SVM_INSTR_STGI;\n"
            "\tcase 0xdd: /* CLGI */\n"
            "\t\treturn SVM_INSTR_CLGI;\n"
            "\tcase 0xde: /* SKINIT */\n"
            "\t\treturn SVM_INSTR_SKINIT;\n"
            "\tcase 0xdf: /* INVLPGA */\n"
            "\t\treturn SVM_INSTR_INVLPGA;\n",
            "svm.c legacy svm_instr_opcode extend",
        )
        svm = regex_replace_once(
            svm,
            r"(static int gp_interception\(struct kvm_vcpu \*vcpu\).*?\tif \(error_code\)\n\t\tgoto reinject;\n)",
            lambda m: (
                m.group(1)
                + "\n\t/* Do not inspect RIP if #GP occurred while vectoring another event. */\n"
                "\tif (svm->vmcb->control.exit_int_info & SVM_EXITINTINFO_VALID)\n"
                "\t\tgoto reinject;\n"
            ),
            "svm.c legacy gp_interception vectoring guard",
            flags=re.S,
        )
        svm = replace_once(
            svm,
            "\t} else {\n"
            "\t\t/* All SVM instructions expect page aligned RAX */\n"
            "\t\tif (svm->vmcb->save.rax & ~PAGE_MASK)\n"
            "\t\t\tgoto reinject;\n"
            "\n"
            "\t\treturn emulate_svm_instr(vcpu, opcode);\n"
            "\t}",
            "\t} else {\n"
            "\t\tif (!(vcpu->arch.efer & EFER_SVME)) {\n"
            "\t\t\tkvm_queue_exception(vcpu, UD_VECTOR);\n"
            "\t\t\treturn 1;\n"
            "\t\t}\n"
            "\n"
            "\t\tif (opcode >= SVM_INSTR_STGI)\n"
            "\t\t\tgoto reinject;\n"
            "\n"
            "\t\t/* VMRUN/VMLOAD/VMSAVE expect page aligned RAX */\n"
            "\t\tif (svm->vmcb->save.rax & ~PAGE_MASK)\n"
            "\t\t\tgoto reinject;\n"
            "\n"
            "\t\treturn emulate_svm_instr(vcpu, opcode);\n"
            "\t}",
            "svm.c legacy gp_interception EFER.SVME=0 #UD conversion",
        )

    files[svm_rel] = svm


def apply_patch_7(env: KernelEnv, files: Dict[str, str]) -> None:
    ensure_kvm_guest_has_hypervisor(files)

    # 1. arch/x86/kvm/emulate.c
    emul_rel = "arch/x86/kvm/emulate.c"
    emul = files[emul_rel]
    if "Priv | PrivUD | EmulateOnUD" not in emul:
        emul = regex_replace_once(
            emul,
            r"I\(SrcNone \| Priv \| EmulateOnUD,\s+em_hypercall\),",
            "I(SrcNone | Priv | PrivUD | EmulateOnUD, em_hypercall),",
            "emulate.c group7_rm0 VMCALL PrivUD",
        )
        files[emul_rel] = emul

    # 2. arch/x86/kvm/x86.c
    xc_rel = "arch/x86/kvm/x86.c"
    xc = files[xc_rel]
    export_macro = (
        "EXPORT_SYMBOL_FOR_KVM_INTERNAL"
        if env.has_kvm_internal_export
        else "EXPORT_SYMBOL_GPL"
    )
    fep_type = "int"
    m_fep = re.search(
        r"static (bool|int) __read_mostly force_emulation_prefix;\n"
        r"module_param\(force_emulation_prefix, (bool|int), ([^)]+)\);",
        xc,
    )
    if m_fep:
        fep_type = m_fep.group(1)
        xc = replace_once(
            xc,
            m_fep.group(0),
            f"{m_fep.group(1)} __read_mostly force_emulation_prefix;\n"
            f"module_param(force_emulation_prefix, {m_fep.group(2)}, {m_fep.group(3)});\n"
            f"{export_macro}(force_emulation_prefix);",
            "x86.c export force_emulation_prefix",
        )
        files[xc_rel] = xc
    else:
        m_existing = re.search(
            r"\b(bool|int) __read_mostly force_emulation_prefix;", xc
        )
        if m_existing:
            fep_type = m_existing.group(1)

    # 3. arch/x86/kvm/x86.h
    xh_rel = "arch/x86/kvm/x86.h"
    xh = files[xh_rel]
    if "force_emulation_prefix;" not in xh:
        xh = replace_once(
            xh,
            "extern bool enable_vmware_backdoor;",
            f"extern bool enable_vmware_backdoor;\nextern {fep_type} force_emulation_prefix;",
            "x86.h extern force_emulation_prefix",
        )
        files[xh_rel] = xh

    # 4. arch/x86/kvm/svm/svm.c
    svm_rel = "arch/x86/kvm/svm/svm.c"
    svm = files[svm_rel]
    if "svm_recalc_ud_intercept(" not in svm:
        sev_expr = (
            "is_sev_guest(vcpu)" if env.has_is_sev_guest else "sev_guest(vcpu->kvm)"
        )
        ud_helper = (
            "static void svm_recalc_ud_intercept(struct kvm_vcpu *vcpu)\n"
            "{\n"
            "\tstruct vcpu_svm *svm = to_svm(vcpu);\n"
            "\n"
            f"\tif ({sev_expr}) {{\n"
            "\t\tclr_exception_intercept(svm, UD_VECTOR);\n"
            "\t\treturn;\n"
            "\t}\n"
            "\n"
            "\t/*\n"
            "\t * When hypervisor presence is hidden on a same-vendor AMD guest whose\n"
            "\t * host natively supports MOVBE and RDPID (and forced emulation prefix\n"
            "\t * is disabled), no #UD instruction emulation is needed.  Clearing the\n"
            "\t * #UD intercept lets hardware deliver #UD natively without a VM-Exit.\n"
            "\t */\n"
            "\tif (!kvm_guest_has_hypervisor(vcpu) &&\n"
            "\t    guest_cpuid_is_amd_compatible(vcpu) &&\n"
            "\t    boot_cpu_has(X86_FEATURE_MOVBE) &&\n"
            "\t    boot_cpu_has(X86_FEATURE_RDPID) &&\n"
            "\t    !READ_ONCE(force_emulation_prefix))\n"
            "\t\tclr_exception_intercept(svm, UD_VECTOR);\n"
            "\telse\n"
            "\t\tset_exception_intercept(svm, UD_VECTOR);\n"
            "}\n\n"
        )
        anchor_comment = (
            "/* Evaluate instruction intercepts that depend on guest CPUID features. */\n"
            "static void svm_recalc_instruction_intercepts("
        )
        if anchor_comment in svm:
            svm = replace_once(
                svm,
                anchor_comment,
                ud_helper + anchor_comment,
                "svm.c insert svm_recalc_ud_intercept",
            )
        else:
            svm = replace_once(
                svm,
                "static void svm_recalc_instruction_intercepts(",
                ud_helper + "static void svm_recalc_instruction_intercepts(",
                "svm.c insert svm_recalc_ud_intercept fallback",
            )

        if "\tsvm_recalc_gp_intercept(vcpu);\n\n\tif (kvm_need_rdpmc_intercept(vcpu))" in svm:
            svm = replace_once(
                svm,
                "\tsvm_recalc_gp_intercept(vcpu);\n\n\tif (kvm_need_rdpmc_intercept(vcpu))",
                "\tsvm_recalc_gp_intercept(vcpu);\n"
                "\tsvm_recalc_ud_intercept(vcpu);\n\n"
                "\tif (kvm_need_rdpmc_intercept(vcpu))",
                "svm.c call svm_recalc_ud_intercept after gp",
            )
        elif "\tif (kvm_need_rdpmc_intercept(vcpu))" in svm:
            svm = replace_once(
                svm,
                "\tif (kvm_need_rdpmc_intercept(vcpu))",
                "\tsvm_recalc_ud_intercept(vcpu);\n\n\tif (kvm_need_rdpmc_intercept(vcpu))",
                "svm.c call svm_recalc_ud_intercept before rdpmc",
            )
        else:
            svm = regex_replace_once(
                svm,
                r"(static void svm_recalc_instruction_intercepts\([^)]+\)\n\{.*?\n)(\})",
                lambda m: m.group(1) + "\tsvm_recalc_ud_intercept(vcpu);\n" + m.group(2),
                "svm.c append svm_recalc_ud_intercept",
                flags=re.S,
            )
        files[svm_rel] = svm


def apply_patch_8(env: KernelEnv, files: Dict[str, str]) -> None:
    has_svm_expr = (
        "guest_cpu_cap_has(vcpu, X86_FEATURE_SVM)"
        if env.has_guest_cpu_cap_has
        else "guest_cpuid_has(vcpu, X86_FEATURE_SVM)"
    )
    has_rdpru_expr = (
        "guest_cpu_cap_has(vcpu, X86_FEATURE_RDPRU)"
        if env.has_guest_cpu_cap_has
        else "guest_cpuid_has(vcpu, X86_FEATURE_RDPRU)"
    )

    # 1. arch/x86/kvm/cpuid.c
    cpuid_rel = "arch/x86/kvm/cpuid.c"
    cpuid = files[cpuid_rel]
    if "X86_FEATURE_RDPRU" not in cpuid:
        if env.has_vendor_f_cpuid:
            cpuid = replace_once(
                cpuid,
                "\t\tF(CLZERO),\n"
                "\t\tF(XSAVEERPTR),\n"
                "\t\tF(WBNOINVD),",
                "\t\tF(CLZERO),\n"
                "\t\tF(XSAVEERPTR),\n"
                "\t\tVENDOR_F(RDPRU),\n"
                "\t\tF(WBNOINVD),",
                "cpuid.c CPUID_8000_0008_EBX VENDOR_F(RDPRU)",
            )

        cpuid = regex_replace_once(
            cpuid,
            r"(case 0x80000008: \{.*?\n)\t\tentry->edx = 0;\n",
            lambda m: (
                m.group(1)
                + "\t\tif (kvm_cpu_cap_has(X86_FEATURE_RDPRU))\n"
                "\t\t\tentry->edx &= GENMASK(23, 16);\n"
                "\t\telse\n"
                "\t\t\tentry->edx = 0;\n"
            ),
            "cpuid.c 0x80000008 preserve RdpruMaxInput in EDX[23:16]",
            flags=re.S,
        )

    if "function == 0x8000000a" not in cpuid:
        patch1_block = (
            "\tif (!exact_only &&\n"
            "\t    function >= 0x40000000 && function <= 0x4fffffff &&\n"
            "\t    !kvm_guest_has_hypervisor(vcpu))\n"
            "\t\tentry = NULL;\n"
            "\telse\n"
            "\t\tentry = kvm_find_cpuid_entry_index(vcpu, function, index);"
        )
        if patch1_block in cpuid:
            cpuid = replace_once(
                cpuid,
                patch1_block,
                "\tif (!exact_only &&\n"
                "\t    ((function >= 0x40000000 && function <= 0x4fffffff &&\n"
                "\t      !kvm_guest_has_hypervisor(vcpu)) ||\n"
                "\t     (function == 0x8000000a &&\n"
                f"\t      !{has_svm_expr})))\n"
                "\t\tentry = NULL;\n"
                "\telse\n"
                "\t\tentry = kvm_find_cpuid_entry_index(vcpu, function, index);",
                "cpuid.c kvm_cpuid zero disabled 0x8000000A (with patch 1)",
            )
        else:
            cpuid = replace_once(
                cpuid,
                "\tentry = kvm_find_cpuid_entry_index(vcpu, function, index);\n"
                "\texact = !!entry;",
                "\tif (!exact_only && function == 0x8000000a &&\n"
                f"\t    !{has_svm_expr})\n"
                "\t\tentry = NULL;\n"
                "\telse\n"
                "\t\tentry = kvm_find_cpuid_entry_index(vcpu, function, index);\n"
                "\texact = !!entry;",
                "cpuid.c kvm_cpuid zero disabled 0x8000000A (standalone)",
            )
    files[cpuid_rel] = cpuid

    # 2. arch/x86/kvm/svm/svm.c
    svm_rel = "arch/x86/kvm/svm/svm.c"
    svm = files[svm_rel]
    if "X86_FEATURE_RDPRU" not in svm:
        rdpru_param = (
            "\n\nstatic bool __ro_after_init rdpru = true;\n"
            "module_param(rdpru, bool, 0444);"
        )
        if "module_param(pml, bool, 0444);" in svm:
            svm = replace_once(
                svm,
                "module_param(pml, bool, 0444);",
                "module_param(pml, bool, 0444);" + rdpru_param,
                "svm.c rdpru module_param after pml",
            )
        elif "module_param(vnmi," in svm:
            svm = regex_replace_once(
                svm,
                r"(module_param\(vnmi, (?:bool|int), [^)]+\);)",
                lambda m: m.group(1) + rdpru_param,
                "svm.c rdpru module_param after vnmi",
            )
        else:
            svm = regex_replace_once(
                svm,
                r"(module_param\(vgif, (?:bool|int), [^)]+\);)",
                lambda m: m.group(1) + rdpru_param,
                "svm.c rdpru module_param fallback",
            )

        svm = regex_replace_once(
            svm,
            r"(\tif \(kvm_cpu_cap_has\(X86_FEATURE_RDTSCP\)\) \{\n\t\tif \([^\n]+X86_FEATURE_RDTSCP\)\)\n\t\t\tsvm_clr_intercept\(svm, INTERCEPT_RDTSCP\);\n\t\telse\n\t\t\tsvm_set_intercept\(svm, INTERCEPT_RDTSCP\);\n\t\})",
            lambda m: (
                m.group(1)
                + "\n\n"
                "\tif (kvm_cpu_cap_has(X86_FEATURE_RDPRU)) {\n"
                f"\t\tif ({has_rdpru_expr})\n"
                "\t\t\tsvm_clr_intercept(svm, INTERCEPT_RDPRU);\n"
                "\t\telse\n"
                "\t\t\tsvm_set_intercept(svm, INTERCEPT_RDPRU);\n"
                "\t}"
            ),
            "svm.c svm_recalc_instruction_intercepts INTERCEPT_RDPRU",
        )

        svm = replace_once(
            svm,
            "\t/* CPUID 0x80000008 */\n",
            "\t/* CPUID 0x80000008 */\n"
            "\tif (rdpru)\n"
            "\t\tkvm_cpu_cap_check_and_set(X86_FEATURE_RDPRU);\n",
            "svm.c svm_set_cpu_caps X86_FEATURE_RDPRU",
        )
        files[svm_rel] = svm


def apply_patch_9(env: KernelEnv, files: Dict[str, str]) -> None:
    ensure_kvm_guest_has_hypervisor(files)

    sev_expr = (
        "is_sev_guest(vcpu)" if env.has_is_sev_guest else "sev_guest(vcpu->kvm)"
    )

    # 1. arch/x86/kvm/svm/svm.h
    svmh_rel = "arch/x86/kvm/svm/svm.h"
    svmh = files[svmh_rel]
    if "cpuid_passthrough_eligible" not in svmh:
        if "\n\t/* Guest GIF value, used when vGIF is not enabled */\n" in svmh:
            svmh = replace_once(
                svmh,
                "\n\t/* Guest GIF value, used when vGIF is not enabled */\n",
                "\tbool cpuid_passthrough_eligible;\n"
                "\tbool cpuid_passthrough_active;\n"
                "\n\t/* Guest GIF value, used when vGIF is not enabled */\n",
                "svm.h struct vcpu_svm cpuid_passthrough fields",
            )
        else:
            svmh = replace_once(
                svmh,
                "\tbool guest_state_loaded;\n",
                "\tbool guest_state_loaded;\n"
                "\tbool cpuid_passthrough_eligible;\n"
                "\tbool cpuid_passthrough_active;\n",
                "svm.h struct vcpu_svm cpuid_passthrough fields fallback",
            )
        files[svmh_rel] = svmh

    # 2. arch/x86/kvm/svm/svm.c
    svm_rel = "arch/x86/kvm/svm/svm.c"
    svm = files[svm_rel]
    if "cpuid_passthrough" not in svm:
        param_block = (
            "\n\nstatic bool __read_mostly cpuid_passthrough;\n"
            "module_param(cpuid_passthrough, bool, 0644);"
        )
        if "module_param(rdpru, bool, 0444);" in svm:
            svm = replace_once(
                svm,
                "module_param(rdpru, bool, 0444);",
                "module_param(rdpru, bool, 0444);" + param_block,
                "svm.c cpuid_passthrough param after rdpru",
            )
        elif "module_param(pml, bool, 0444);" in svm:
            svm = replace_once(
                svm,
                "module_param(pml, bool, 0444);",
                "module_param(pml, bool, 0444);" + param_block,
                "svm.c cpuid_passthrough param after pml",
            )
        elif "module_param(vnmi," in svm:
            svm = regex_replace_once(
                svm,
                r"(module_param\(vnmi, (?:bool|int), [^)]+\);)",
                lambda m: m.group(1) + param_block,
                "svm.c cpuid_passthrough param after vnmi",
            )
        else:
            svm = regex_replace_once(
                svm,
                r"(module_param\(vgif, (?:bool|int), [^)]+\);)",
                lambda m: m.group(1) + param_block,
                "svm.c cpuid_passthrough param fallback",
            )

        helpers = (
            "static inline bool svm_want_cpuid_passthrough(struct kvm_vcpu *vcpu)\n"
            "{\n"
            "\tstruct vcpu_svm *svm = to_svm(vcpu);\n"
            "\n"
            "\treturn READ_ONCE(cpuid_passthrough) &&\n"
            "\t       svm->cpuid_passthrough_eligible &&\n"
            "\t       !is_guest_mode(vcpu) &&\n"
            "\t       !cpuid_fault_enabled(vcpu) &&\n"
            "\t       is_long_mode(vcpu);\n"
            "}\n"
            "\n"
            "static inline void svm_sync_cpuid_passthrough(struct kvm_vcpu *vcpu)\n"
            "{\n"
            "\tstruct vcpu_svm *svm = to_svm(vcpu);\n"
            "\tbool want = svm_want_cpuid_passthrough(vcpu);\n"
            "\n"
            "\tif (unlikely(want != svm->cpuid_passthrough_active)) {\n"
            "\t\tsvm->cpuid_passthrough_active = want;\n"
            "\t\tif (want)\n"
            "\t\t\tsvm_clr_intercept(svm, INTERCEPT_CPUID);\n"
            "\t\telse\n"
            "\t\t\tsvm_set_intercept(svm, INTERCEPT_CPUID);\n"
            "\t}\n"
            "}\n\n"
        )
        anchor_comment = (
            "/* Evaluate instruction intercepts that depend on guest CPUID features. */\n"
            "static void svm_recalc_instruction_intercepts("
        )
        if anchor_comment in svm:
            svm = replace_once(
                svm,
                anchor_comment,
                helpers + anchor_comment,
                "svm.c insert cpuid_passthrough helpers",
            )
        else:
            svm = replace_once(
                svm,
                "static void svm_recalc_instruction_intercepts(",
                helpers + "static void svm_recalc_instruction_intercepts(",
                "svm.c insert cpuid_passthrough helpers fallback",
            )

        recalc_block = (
            f"\tsvm->cpuid_passthrough_eligible = !kvm_guest_has_hypervisor(vcpu) &&\n"
            f"\t\t\t\t\t  !{sev_expr};\n"
            "\tsvm_sync_cpuid_passthrough(vcpu);\n"
        )
        if "\tsvm_recalc_ud_intercept(vcpu);\n\n\tif (kvm_need_rdpmc_intercept(vcpu))" in svm:
            svm = replace_once(
                svm,
                "\tsvm_recalc_ud_intercept(vcpu);\n\n\tif (kvm_need_rdpmc_intercept(vcpu))",
                "\tsvm_recalc_ud_intercept(vcpu);\n\n"
                + recalc_block
                + "\n\tif (kvm_need_rdpmc_intercept(vcpu))",
                "svm.c svm_recalc_instruction_intercepts cpuid_passthrough after ud",
            )
        elif "\tif (kvm_need_rdpmc_intercept(vcpu))" in svm:
            svm = replace_once(
                svm,
                "\tif (kvm_need_rdpmc_intercept(vcpu))",
                recalc_block + "\n\tif (kvm_need_rdpmc_intercept(vcpu))",
                "svm.c svm_recalc_instruction_intercepts cpuid_passthrough before rdpmc",
            )
        else:
            svm = regex_replace_once(
                svm,
                r"(static void svm_recalc_instruction_intercepts\([^)]+\)\n\{.*?\n)(\})",
                lambda m: m.group(1) + "\n" + recalc_block + m.group(2),
                "svm.c svm_recalc_instruction_intercepts append cpuid_passthrough",
                flags=re.S,
            )

        svm = replace_once(
            svm,
            "\n\tsvm_set_intercept(svm, INTERCEPT_CPUID);\n",
            "\n\tsvm_set_intercept(svm, INTERCEPT_CPUID);\n"
            "\tsvm->cpuid_passthrough_active = false;\n",
            "svm.c init_vmcb reset cpuid_passthrough_active",
        )

        if "\tsvm_hv_update_vp_id(svm->vmcb, vcpu);\n" in svm:
            svm = replace_once(
                svm,
                "\tsvm_hv_update_vp_id(svm->vmcb, vcpu);\n",
                "\tsvm_hv_update_vp_id(svm->vmcb, vcpu);\n\n"
                "\tsvm_sync_cpuid_passthrough(vcpu);\n",
                "svm.c svm_vcpu_run sync cpuid_passthrough after hv_vp_id",
            )
        else:
            svm = replace_once(
                svm,
                "\tclgi();\n",
                "\tsvm_sync_cpuid_passthrough(vcpu);\n\n"
                "\tclgi();\n",
                "svm.c svm_vcpu_run sync cpuid_passthrough before clgi",
            )
        files[svm_rel] = svm

    # 3. arch/x86/kvm/svm/nested.c
    nested_rel = "arch/x86/kvm/svm/nested.c"
    nested = files[nested_rel]
    if "Never allow L1 CPUID passthrough" not in nested:
        if "vmcb02->control.intercepts[i] |=" in nested:
            nested = regex_replace_once(
                nested,
                r"(\tfor \(i = 0; i < MAX_INTERCEPT; i\+\+\)\n\t\tvmcb02->control\.intercepts\[i\] \|= [^\n]+;\n)",
                lambda m: (
                    m.group(1)
                    + "\n\t/* Never allow L1 CPUID passthrough to leak into nested L2 guests. */\n"
                    "\tvmcb_set_intercept(&vmcb02->control, INTERCEPT_CPUID);\n"
                ),
                "nested.c nested_vmcb02_recalc_intercepts force INTERCEPT_CPUID",
            )
        else:
            nested = regex_replace_once(
                nested,
                r"(\tfor \(i = 0; i < MAX_INTERCEPT; i\+\+\)\n\t\tc->intercepts\[i\] \|= g->intercepts\[i\];\n)",
                lambda m: (
                    m.group(1)
                    + "\n\t/* Never allow L1 CPUID passthrough to leak into nested L2 guests. */\n"
                    "\tvmcb_set_intercept(c, INTERCEPT_CPUID);\n"
                ),
                "nested.c legacy recalc_intercepts force INTERCEPT_CPUID",
            )
        files[nested_rel] = nested


PATCH_FUNCS = {
    1: apply_patch_1,
    2: apply_patch_2,
    3: apply_patch_3,
    4: apply_patch_4,
    5: apply_patch_5,
    6: apply_patch_6,
    7: apply_patch_7,
    8: apply_patch_8,
    9: apply_patch_9,
}


def make_unified_diff(
    before: Dict[str, str], after: Dict[str, str]
) -> str:
    chunks: List[str] = []
    for rel in sorted(after.keys()):
        if before[rel] == after[rel]:
            continue
        diff_lines = list(
            difflib.unified_diff(
                before[rel].splitlines(keepends=True),
                after[rel].splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                n=3,
            )
        )
        if diff_lines:
            chunks.append(f"diff --git a/{rel} b/{rel}\n" + "".join(diff_lines))
    return "".join(chunks)


def load_target_files(root: Path, env: KernelEnv) -> Dict[str, str]:
    rels = [
        "arch/x86/include/asm/kvm_host.h",
        "arch/x86/kvm/cpuid.h",
        "arch/x86/kvm/cpuid.c",
        "arch/x86/kvm/emulate.c",
        "arch/x86/kvm/x86.h",
        "arch/x86/kvm/x86.c",
        "arch/x86/kvm/vmx/vmx.c",
        "arch/x86/kvm/svm/svm.h",
        "arch/x86/kvm/svm/svm.c",
        "arch/x86/kvm/svm/nested.c",
    ]
    if env.has_msrs_c:
        rels.append("arch/x86/kvm/msrs.c")
    out: Dict[str, str] = {}
    for rel in rels:
        p = root / rel
        if not p.is_file():
            raise FileNotFoundError(f"Missing expected kernel file: {p}")
        out[rel] = p.read_text()
    return out


def parse_patch_list(raw: str) -> List[int]:
    nums = [int(x.strip()) for x in raw.split(",") if x.strip()]
    for n in nums:
        if n not in PATCH_FUNCS:
            raise ValueError(f"Invalid patch number: {n} (expected 1..9)")
    return nums


def main() -> int:
    parser = argparse.ArgumentParser(
        description="BarelyMetal KVM anti-detection modern-kernel patchset tool"
    )
    parser.add_argument(
        "kernel_dir", type=Path, help="Path to target Linux kernel source tree"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="Dry-run all patches in memory and verify clean matching",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply patches directly to the target kernel tree",
    )
    mode.add_argument(
        "--emit-patch",
        type=Path,
        metavar="FILE",
        help="Generate a single combined unified diff .patch for this kernel",
    )
    mode.add_argument(
        "--emit-series",
        type=Path,
        metavar="DIR",
        help="Generate numbered 0001..0009 .patch files and a series file",
    )
    parser.add_argument(
        "--patches",
        default="1,2,3,4,5,6,7,8,9",
        help="Comma-separated subset of patches to process (default: 1,2,3,4,5,6,7,8,9)",
    )
    args = parser.parse_args()

    root = args.kernel_dir.resolve()
    env = KernelEnv(root)
    selected = parse_patch_list(args.patches)
    orig = load_target_files(root, env)
    cur = dict(orig)

    per_patch_diffs: List[Tuple[int, str]] = []
    for num in selected:
        before = dict(cur)
        PATCH_FUNCS[num](env, cur)
        diff = make_unified_diff(before, cur)
        per_patch_diffs.append((num, diff))

    if args.check:
        changed = sum(1 for k in cur if cur[k] != orig[k])
        print(f"[OK] {root} ({env.summary()})")
        print(f"[OK] Verified {len(selected)} patches cleanly across {changed} files.")
        return 0

    if args.apply:
        written = 0
        for rel, content in cur.items():
            if content != orig[rel]:
                (root / rel).write_text(content)
                written += 1
        print(f"[OK] Applied {len(selected)} patches ({written} files modified) to {root}")
        print(f"     Detected layout: {env.summary()}")
        return 0

    if args.emit_patch:
        combined = make_unified_diff(orig, cur)
        args.emit_patch.parent.mkdir(parents=True, exist_ok=True)
        args.emit_patch.write_text(combined)
        print(f"[OK] Wrote combined patch ({len(combined.splitlines())} lines) to {args.emit_patch}")
        print(f"     Detected layout: {env.summary()}")
        return 0

    if args.emit_series:
        out_dir = args.emit_series
        out_dir.mkdir(parents=True, exist_ok=True)
        series_lines: List[str] = []
        for num, diff in per_patch_diffs:
            fname, subject, body = PATCH_META[num]
            header = f"Subject: [PATCH {num}/{len(per_patch_diffs)}] {subject}\n\n{body}\n---\n"
            (out_dir / fname).write_text(header + diff)
            series_lines.append(fname)
        (out_dir / "series").write_text("\n".join(series_lines) + "\n")
        print(f"[OK] Wrote {len(series_lines)} patch files + series to {out_dir}")
        print(f"     Detected layout: {env.summary()}")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
