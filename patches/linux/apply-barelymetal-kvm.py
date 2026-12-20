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
            "rdtsc() across exit handling and subtracting (elapsed + hw_overhead -\n"
            "fake_native_cost) directly from the vCPU's hardware TSC_OFFSET while\n"
            "keeping l1_tsc_offset/tsc_offset synchronized.\n"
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

        self.has_guest_tsc_protected = "guest_tsc_protected" in kvm_host
        self.has_vt_get_exit_reason = "vt_get_exit_reason" in vmx_c
        self.has_guest_cpu_cap_has = "guest_cpu_cap_has" in cpuid_h
        self.has_svm_is_vmrun_failure = "svm_is_vmrun_failure" in svm_c

    def summary(self) -> str:
        return (
            f"msrs_file={self.msrs_rel}, "
            f"vt_get_exit_reason={self.has_vt_get_exit_reason}, "
            f"guest_tsc_protected={self.has_guest_tsc_protected}, "
            f"guest_cpu_cap_has={self.has_guest_cpu_cap_has}, "
            f"svm_is_vmrun_failure={self.has_svm_is_vmrun_failure}"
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
            "\t\tvcpu->arch.tsc_exit_start = rdtsc();\n"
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
            "\tnow = rdtsc();\n"
            "\n"
            "\tif (vcpu->arch.tsc_comp_pending) {\n"
            "\t\tu64 elapsed = (now > vcpu->arch.tsc_exit_start) ?\n"
            "\t\t\t      (now - vcpu->arch.tsc_exit_start) : 0;\n"
            "\t\tu64 fake_cost = 35ULL + (kvm_tsc_comp_jitter(vcpu) % 20ULL);\n"
            "\t\tu64 total_cost = elapsed + hw_overhead;\n"
            "\n"
            "\t\tvcpu->arch.tsc_comp_pending = false;\n"
            "\t\tvcpu->arch.tsc_last_comp_tsc = now;\n"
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
                "\tif (!tsc_compensate)\n"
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
                "\tif ((tsc_compensate || vcpu->arch.tsc_slew_debt) &&\n"
                "\t    kvm_tsc_comp_apply(vcpu, tsc_exit_hw_overhead))\n"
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
                "\tif (!tsc_compensate)\n"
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
            r"(\tkvm_wait_lapic_expire\(vcpu\);\n)(.*?\n\tsvm_vcpu_enter_exit\(vcpu, [^\n]+\);\n(?:\n\tif \(!cpu_feature_enabled\(X86_FEATURE_V_SPEC_CTRL\)\)\n\t\tx86_spec_ctrl_restore_host\([^\n]+\);\n)?)",
            lambda m: (
                m.group(1)
                + "\n\tif ((tsc_compensate || vcpu->arch.tsc_slew_debt) &&\n"
                "\t    kvm_tsc_comp_apply(vcpu, tsc_exit_hw_overhead)) {\n"
                "\t\tsvm->vmcb01.ptr->control.tsc_offset = vcpu->arch.l1_tsc_offset;\n"
                "\t\tsvm->vmcb->control.tsc_offset = vcpu->arch.tsc_offset;\n"
                "\t\tvmcb_mark_dirty(svm->vmcb, VMCB_INTERCEPTS);\n"
                "\t}\n"
                + m.group(2)
                + "\n\tkvm_tsc_comp_record_exit(vcpu,\n"
                f"\t\t{record_cond});\n"
            ),
            "svm.c svm_vcpu_run TSC hooks",
            flags=re.S,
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


PATCH_FUNCS = {
    1: apply_patch_1,
    2: apply_patch_2,
    3: apply_patch_3,
    4: apply_patch_4,
    5: apply_patch_5,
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
        "arch/x86/kvm/x86.h",
        "arch/x86/kvm/x86.c",
        "arch/x86/kvm/vmx/vmx.c",
        "arch/x86/kvm/svm/svm.c",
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
            raise ValueError(f"Invalid patch number: {n} (expected 1..5)")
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
        help="Generate numbered 0001..0005 .patch files and a series file",
    )
    parser.add_argument(
        "--patches",
        default="1,2,3,4,5",
        help="Comma-separated subset of patches to process (default: 1,2,3,4,5)",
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
