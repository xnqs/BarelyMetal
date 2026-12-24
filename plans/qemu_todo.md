# QEMU (`xnqs/qemu`) — VMAware Remediation Plan & TODO

> **Target Repo:** `/home/robert/gitrepos/xnqs/qemu`
> **VMAware Detections Owned:** `ACPI device signatures`, `PCI vendor/device ID`, `firmware`, `system timers`, (and verifying no CPUID leaks for `CPUID signatures` / `instruction capabilities`)
> **Host/Guest Context:** AMD Ryzen 5 6600H (`AuthenticAMD`, Zen 3+) host running Windows 11 (`pc-q35-11.1`) with VFIO GPU passthrough + custom BarelyMetal OVMF + patched Linux KVM.
> **Existing Patches to Preserve:** Do **not** regress `fw_cfg` `"ASUS"` / `"ASUS CFG"` + `0xFFFE` lock, `ALASKA`/`A M I   `/`AMI ` ACPI headers, removed `WAET` & `FWCF` (`QEMU0002`), `0x1043:0x8694` PCI subsystem IDs, Samsung 980 PRO NVMe/SMART, Logitech/NEC/SanDisk USB, or SMBIOS Type 17 DDR5 defaults.

---

## P0 — Strip QEMU ACPI AML Signatures (`ACPI device signatures`, `firmware`)

- [ ] **Remove QEMU `DBUG` method and `DBGB` I/O region (`0x0402`) from DSDT**
  - **Files:** `hw/i386/acpi-build.c` (search for `DBUG`, `DBGB`, `0x0402`, `build_dbg_aml` / `build_dsdt`)
  - **Why:** VMAware scans compiled DSDT AML bytecode directly for QEMU's synthetic `DBUG` method and `DBGB` debug port (`0x402`) field. Both `ACPI device signatures` and `firmware` flag these strings.
  - **Action:** Remove/gate `build_dbg_aml()` and strip any remaining callers invoking `DBUG(...)` inside DSDT/SSDT AML builders.
- [ ] **Audit and sanitize QEMU synthetic DSDT devices & hotplug / SMI AML**
  - **Files:** `hw/i386/acpi-build.c`, `hw/acpi/pcihp.c`, `hw/acpi/cpu.c`, `hw/acpi/memory_hotplug.c`
  - **Why:** VMAware scans ACPI device nodes (`_HID`, `_UID`, resource reservations, `PRES`, `SMIC`, hotplug slots, virtual DRAM controller nodes) for QEMU-only topologies.
  - **Action:**
    - Audit the generated DSDT via `iasl -d` against a test boot.
    - Strip or neutralize QEMU-specific SMI/resource reservation strings and unused CPU/memory/PCI hotplug AML blocks when hotplug is disabled (`-global ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off`).
    - Ensure zero occurrences of `QEMU`, `BOCHS`, `BXPC`, `REDHAT`, `RH`, `DBUG`, `DBGB`, `FWCF` remain anywhere in compiled ACPI tables.
- [ ] **Normalize MADT Interrupt Source Overrides (ISOs)**
  - **Files:** `hw/i386/acpi-common.c` (`build_madt`) / `hw/i386/acpi-build.c`
  - **Why:** VMAware fingerprints QEMU's default MADT ISO pattern (specifically the extra PCI link IRQ 5/9/10/11 overrides QEMU appends alongside IRQ 0→GSI 2 and IRQ 9 SCI).
  - **Action:** Inspect the ISO entries emitted in `build_madt()` and align them with standard physical UEFI/AMI MADT output (IRQ 0→GSI 2 edge/default + IRQ 9 SCI level/low, omitting QEMU's synthetic legacy PCI link overrides where safe for Q35+Windows).

---

## P0 — Sanitize Emulated PCI Vendor/Device IDs (`PCI vendor/device ID`)

- [ ] **Replace Red Hat (`0x1B36`) Vendor/Device IDs on PCIe bridges & controllers (Intel + AMD compatible!)**
  - **Files:**
    - `hw/pci-bridge/gen_pcie_root_port.c` (`PCI_VENDOR_ID_REDHAT` `0x1B36` / `PCI_DEVICE_ID_REDHAT_PCIE_RP` `0x000C`)
    - `hw/pci-bridge/pcie_pci_bridge.c` (`0x1B36:0x000E`, if bridge is ever needed)
    - `hw/usb/hcd-xhci-pci.c` (`qemu-xhci` `0x1B36:0x000D`, if `nec-xhci` or VFIO USB isn't used)
    - `include/hw/pci/pci_ids.h`
  - **Why:** Even after removing VirtIO devices from XML, `pcie-root-port` (`1B36:000C`) and `qemu-xhci` (`1B36:000D`) expose Red Hat's PCI Vendor ID (`0x1B36`), which VMAware flags immediately.
  - **Cross-Vendor Requirement (Intel + AMD):** Do **not** hardcode AMD VID/DIDs unconditionally (that would cause an Intel CPU + AMD PCIe Root Port mismatch on Intel hosts). Either:
    - Expose configurable PCI `vendor-id` / `device-id` device properties (or auto-select based on the vCPU/host vendor: Intel default `0x8086:0x7A38` for Z790, AMD `0x1022:0x14B9` / `0x1483` when guest CPU is `AuthenticAMD`), while keeping `class_id = PCI_CLASS_BRIDGE_PCI` and realistic PCIe link speed/width defaults (`speed=16, width=16` or `speed=8, width=16`).
    - Verify Windows' built-in `pci.sys` binds cleanly (standard PCIe Root Port uses class code `0x060400`, not VID/DID).
- [ ] **Evaluate AMD CPU + Intel Q35 (`8086:29C0`) Host Bridge Mismatch (DO NOT break OVMF!)**
  - **Files:** `hw/pci-host/q35.c`, `hw/i386/pc_q35.c`, `include/hw/pci-host/q35.h`
  - **Why:** VMAware flags impossible vendor topologies — specifically an **AuthenticAMD CPU paired with an Intel Q35 (`8086:29C0`) host bridge** — while on **Intel hosts**, `0x8086:0x29C0` is Intel-consistent.
  - **CRITICAL WARNING (`OvmfPkg` coupling):** OVMF reads PCI `00:00.0` at early boot and hard-checks `INTEL_Q35_MCH_DEVICE_ID` (`0x29C0` in `OvmfPkg/Include/IndustryStandard/Q35MchIch9.h`) for SMRAM/TSEG, SMM, and PCIEXBAR setup. Changing `00:00.0` blindly in QEMU **will break OVMF boot on both Intel and AMD!**
  - **Action:**
    - First test VMAware *after* removing all `0x1AF4`/`0x1B36` devices to confirm whether `8086:29C0` + `AuthenticAMD` still triggers `PCI vendor/device ID`.
    - Only if it still triggers on AMD hosts: either keep `0x8086:0x29C0` during PEI/DXE and switch the PCI config space VID/DID on the `ExitBootServices` `fw_cfg` lock (`0xFFFE`) **only when the guest CPU is AMD**, OR coordinate any custom `00:00.0` ID with OVMF's `Q35MchIch9.h` (and never alter it on Intel guests).

---

## P1 — Fix Emulated HPET Frequency & ACPI Identity (`system timers`)

- [ ] **Fix QEMU HPET period (100 MHz → 14.31818 MHz) and Vendor ID (Intel + AMD compatible!)**
  - **Files:** `include/hw/timer/hpet.h`, `hw/timer/hpet.c`, `hw/i386/acpi-build.c` (`build_hpet` & DSDT `HPET` device)
  - **Why:** QEMU hardcodes HPET `HPET_CLK_PERIOD = 10000000` fs (100 MHz — no physical PC has a 100 MHz HPET; real Intel and AMD boards use **14.31818 MHz** = `69841279` fs), Vendor ID `0x8086`, and `HPET_MIN_TICK = 0x0080`. VMAware's `system timers` check also inspects QEMU's HPET DSDT `_STA` AML structure.
  - **Action:**
    - Update `HPET_CLK_PERIOD` to `69841279` (14.31818 MHz — works for **both Intel and AMD**) and make sure tick/counter math in `hw/timer/hpet.c` stays accurate (no drift/overflow).
    - Keep HPET `event_timer_block_id` vendor ID **vendor-matched** (`0x8086` on Intel guests, `0x1022` on AMD guests — or configurable via a property; do not hardcode `0x1022` on Intel) and set a realistic `min_tick`.
    - Audit DSDT `HPET` device `_STA` / `_CRS` AML against a real motherboard DSDT so it doesn't match VMAware's QEMU HPET structural heuristic.
    - *(Note: Also test `<timer name="hpet" present="no"/>` in libvirt XML to see if omitting HPET altogether clears `system timers` on AMD.)*

---

## P1 — Scrub Remaining Default SMBIOS Strings (`firmware`)

- [ ] **Remove `"pc-q35-*"` / `"Standard PC (Q35 + ICH9, 2009)"` from default SMBIOS Type 1/2/3/4**
  - **Files:** `hw/i386/pc_q35.c`, `hw/smbios/smbios.c`, `hw/i386/fw_cfg.c`
  - **Why:** Without an explicit `-smbios file=...` binary dump, QEMU injects `mc->desc` / machine name (`pc-q35-11.1`) into SMBIOS Type 1 Product/Version and generic strings into Type 3/4.
  - **Action:**
    - Ensure Type 0, 1, 2, 3, 4 defaults contain realistic ASUS/AMD (or ASUS Z790) strings with zero `QEMU`, `pc-q35`, `Standard PC`, `Bochs`, or `Red Hat` substrings.
    - Still recommend passing a sanitized physical `/sys/firmware/dmi/tables/DMI` dump via `-smbios file=...` in libvirt XML for full Type 7/8/9/19/26-28 parity.

---

## P2 — CPUID / Feature Passthrough Audit (`CPUID signatures`, `instruction capabilities`)

- [ ] **Verify QEMU doesn't mask native AMD features under `-cpu host,kvm=off,-hypervisor`**
  - **Files:** `target/i386/cpu.c`, `target/i386/kvm/kvm.c`
  - **Action:**
    - Check how QEMU handles `X86_FEATURE_RDPRU` (`0x80000008:EBX[4]`), `CLZERO`, `STIBP`, `WBNOINVD`, and `MONITOR`/`MWAIT` under `host-passthrough` when paired with the kernel's `RDPRU` patch.
    - Confirm QEMU does **not** populate any `0x40000000`–`0x400000FF` KVM/Hyper-V CPUID leaves when `kvm=off` and `hypervisor=off` are set.

---

## Verification Checklist (QEMU)

- [ ] Build succeeds cleanly (`ninja -C build qemu-system-x86_64`).
- [ ] Cold-boot Windows 11 guest with cleaned libvirt XML (no `virtio-serial`, `spicevmc`, `memballoon`, `ivshmem`, `usb-tablet`, `52:54:00` MAC).
- [ ] Dump guest ACPI tables (e.g., `acpidump` / RWEverything) and decompile with `iasl -d`:
  - Confirm **zero** matches for `DBUG`, `DBGB`, `QEMU`, `BOCHS`, `BXPC`, `FWCF`, `WAET`.
  - Confirm `MADT` ISOs and `HPET` frequency/ID look bare-metal.
- [ ] Inspect guest PCI devices (`Get-PnpDevice -Class System,USB,Display` / Device Manager):
  - Confirm **zero** `VEN_1AF4` or `VEN_1B36` devices.
- [ ] Re-run `vmaware --all --verbose` and confirm `ACPI device signatures`, `PCI vendor/device ID`, `firmware`, and `system timers` clear.

---

## Out of Scope for QEMU (Delegated Elsewhere)
- AMD `#GP` → `#UD` SVM exception fix, `VMCALL` `PrivUD` fix, `RDPRU` intercept clearing, and `TSC_OFFSET` compensation → **Kernel (`kernel_todo.md`)**.
- TPM PCR 0 OVMF firmware-blob bounds & `swtpm` manufacturer ID → **EDK2 (`edk2_todo.md`)**.
- Removing leftover virtual display drivers (`virtual GPUs`) and cleaning libvirt XML (`vcpupin`, HugePages, `tsc_compensate=1`) → **Host/Guest config**.
