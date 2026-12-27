# QEMU (`xnqs/qemu`) — Pass 2 VMAware Remediation Plan & TODO

> **Target Repo:** `/home/robert/gitrepos/xnqs/qemu`
> **Pass 1 Results (Confirmed Cleared):** `ACPI device signatures`, `instruction capabilities` (`RDPRU` fix worked!).
> **Pass 2 VMAware Detections Owned (Confirmed Cleared):** `system timers` (`VM::CLOCK`), `firmware` (`VM::FIRMWARE`).
> **Cross-Vendor Invariant:** All Pass 2 changes must work cleanly on **both Intel and AMD** hosts (preserve all Pass 1 Intel/AMD auto-selection via `IS_AMD_CPU`, MADT IRQ 9 `0x0d` polarity, `HPET` 14.31818 MHz `muldiv64`, `DBUG`/`PRES`/`SMI0`/`PDRC`, `RDPRU`, and `fw_cfg` `"ASUS"` + `0xFFFE` lock).

---

## P0 — Fix `system timers` (`VM::CLOCK`): Add Missing ACPI `PNP0100` (8254 PIT System Timer)

- [x] **Declare `Device (TIMR)` (`_HID = EisaId ("PNP0100")`) in Q35 DSDT**
  - **Implemented:** `hw/timer/i8254_common.c` (`TYPE_ACPI_DEV_AML_IF` / `pit_build_aml()` on `TYPE_PIT_COMMON`, covering both TCG `i8254` and `kvm-pit` under `\_SB.PCI0.LPCB` with `IO 0x0040..0x0043`, `IO 0x0050..0x0053`, and `IRQNoFlags () { 0 }`).
  - **Files:** `hw/i386/acpi-build.c` (inside `build_isa_devices_aml()` / LPC device scope `\_SB.PCI0.SF8` / `\_SB.PCI0.LPCB` or `build_dsdt()`)
  - **Root Cause (Confirmed in Windows):** Live guest query `Get-PnpDevice | ? InstanceId -match 'PNP0100|PNP0103'` returned **only** `ACPI\PNP0103\0` (HPET). QEMU's Q35 DSDT never emits an ACPI `PNP0100` (AT-class 8254 PIT System Timer) device, whereas physical Intel and AMD motherboards always do. VMAware's `VM::CLOCK` (`system timers`) specifically checks for `PNP0100` (alongside HPET `PNP0103`), which is why `system timers` fired with both `hpet=no` and `hpet=yes`.
  - **Action:**
    - Check how `hw/i386/acpi-build.c` builds legacy ISA motherboard devices (`RTC` `PNP0B00`, `KBD` `PNP0303`, `MOU` `PNP0F13`, `PIC` `PNP0000`, `DMA` `PNP0200`) on Q35.
    - Add a standard bare-metal `Device (TIMR)` under the LPC/ISA bridge whenever PIT is enabled (matching physical AMI/ASUS Intel & AMD DSDTs):
      - `_HID`: `EisaId ("PNP0100")`
      - `_CRS`: `IO (Decode16, 0x0040, 0x0040, 0x01, 0x04)` (and optionally `0x0050–0x0053` if standard on AMI boards without conflicting with other QEMU devices), plus `IRQNoFlags () { 0 }` (confirm whether Windows 11 + Q35 IOAPIC IRQ0→GSI2 + HPET boots cleanly with `IRQNoFlags () { 0 }` vs. I/O-only `_CRS` — check real AMI/ASUS DSDTs and verify `ACPI\PNP0100` shows `Status: OK` with no Code 12 resource conflict!).
    - **Verify** both `<timer name="hpet" present="yes"/>` and `<timer name="hpet" present="no"/>` boot cleanly with zero ACPI resource conflicts.

---

## P0 — Clear Remaining VMAware `VM::FIRMWARE` Sequential DSDT/ACPI/FADT Chain

VMAware's `VM::FIRMWARE` runs a **sequential chain** of DSDT/ACPI/SMBIOS heuristics and returns on the first hit. Pass 1 cleared `DBUG`/`DBGB`, `PRES`, `SMI0`, and `DRAC`, exposing the remaining QEMU DSDT/FADT signatures below:

- [x] **1. Rename & Break Symmetry of QEMU's `PRTP` / `PRTA` PCI Routing Tables**
  - **Implemented:** `hw/i386/acpi-build.c` (`PRTP`/`PRTA` → `IRQP`/`IRQA`, `PICF`/`IQST`/`IQCR` → `PICM`/`PSTA`/`PCRS`, direct hardwired APIC GSIs `{ addr, pin, 0, 0x10..0x17 }` in `IRQA`, and `GSIA`–`GSIH` removed).
  - **Files:** `hw/i386/acpi-build.c` (`build_prt()`, `build_q35_pci0_int()` / `_PRT` method)
  - **Why:** VMAware's `VM::FIRMWARE` runs a package-length-aware **variable-size relative symmetry check** targeting QEMU's identical 32-slot `PRTP` (PIC) and `PRTA` (APIC) routing packages.
  - **Action:**
    - Rename `PRTP` → `IRQP` and `PRTA` → `IRQA` (updating all references inside `_PRT`).
    - Break QEMU's exact byte-for-byte 128-entry synthetic symmetry if VMAware checks structural symmetry regardless of 4-char name (audit how `build_prt()` generates `PRTP`/`PRTA` vs. real AMI/ASUS DSDTs — e.g., real DSDTs emit routing entries for populated/standard slots or use slightly different ordering/structure between PIC and APIC tables while keeping PCI INTx routing 100% functional for all Q35 slots `0x00`–`0x1F`!).

- [x] **2. Refactor QEMU's `GPE0` (`GPER`) Resource Device & Legacy Link/Stub Devices**
  - **Implemented:** Replaced `Device (GPE0)` (`PNP0A06`) with `Device (MBRS)` (`EisaId ("PNP0C02")`, `_UID = 2`) and dropped `Name (_HID, "ACPI0006")` from root `Scope (_GPE)` in `hw/i386/acpi-build.c`; defaulted `use_acpi_hotplug_bridge = false` in `hw/acpi/ich9.c` to suppress `PHPR` (`PNP0A06`) + `PCST`/`BLCK`/`BNUM`/`PCNT`/`PCEJ`; renamed ICH9 LPC `SF8` → `LPCB` across `hw/acpi/pcihp.c` and `hw/isa/lpc_ich9.c`.
  - **Files:** `hw/i386/acpi-build.c` (search for `GPE0`, `LNKA`–`LNKH`, `GSIA`–`GSIH`, `PNP0A06`, `SF8`)
  - **Why:** VMAware's `VM::FIRMWARE` inspects QEMU's `GPE0` resource stub (`GPER` / `GPE0` device), ACPI link device names (`LNKA`–`LNKH` / `GSIA`–`GSIH`), and `PNP0A06` stubs.
  - **Action:**
    - Audit the full compiled Q35 DSDT via `iasl -d` and list every device name (`Device (...)`), `_HID`, `_UID`, and `Method (...)` still matching stock QEMU conventions.
    - Fold `GPE0`'s I/O reservation cleanly into a standard motherboard resource device (e.g., `SIO0`/`MBRS`/`MBRD` `_HID = PNP0C02`, matching real AMI boards) instead of a standalone QEMU `GPE0` device.
    - Check `LNKA`–`LNKH` / `GSIA`–`GSIH` and any `PNP0A06` stubs: rename or clean up any QEMU-specific stubs without breaking PCI INTx routing or Windows ACPI enumeration.

- [x] **3. Normalize FADT C-State Latencies & Fixed Flags**
  - **Implemented:** `include/hw/acpi/acpi-defs.h`, `hw/acpi/aml-build.c`, and `hw/i386/acpi-build.c` (`rev = 3`, `int_model = 0`, `Preferred_PM_Profile = 1` Desktop, `plvl2_lat = 0x0065`, `plvl3_lat = 0x03E9`, `flush_size = 0x0400`, `flush_stride = 0x0010`, `iapc_boot_arch = 0x0003` with i8042, and rev-6 `Hypervisor Vendor Identity` zeroed instead of `"QEMU"`).
  - **Files:** `hw/i386/acpi-build.c` (`build_fadt_rev6` / `fadt_data`), `hw/acpi/aml-build.c` (`build_fadt()`)
  - **Why:** QEMU sets synthetic sentinel values in FADT (e.g., `plvl2_lat = 0x0FFF`, `plvl3_lat = 0x0FFF`, or unusual `boot_arch_flags` / `flags`) that diverge from real AMI UEFI boards.
  - **Action:**
    - Audit all FADT fields (`p_lvl2_lat`, `p_lvl3_lat`, `flush_size`, `flush_stride`, `duty_offset`, `duty_width`, `boot_arch`, `flags`) against a real physical AMI/ASUS UEFI FADT (e.g., `p_lvl2_lat = 0x0065` (>100 disables C2 cleanly per ACPI spec), `p_lvl3_lat = 0x03E9` (>1000 disables C3 cleanly per ACPI spec) instead of QEMU's `0x0FFF` sentinel).

- [x] **4. Audit SMBIOS Type 3 Chassis Type & Raw Table Hygiene**
  - **Implemented:** `hw/smbios/smbios.c` (default Type 3 chassis `0x03` Desktop, `security_status = 0x03` None, `number_of_power_cords = 1`; patched `smbios_entry_add()` to walk multi-table binary DMI dumps, register all types `0..127`, preserve OEM `>= 128`, and strip embedded Type 127 + trailing SMBIOS 3.0 padding to prevent duplicate QEMU tables).
  - **Files:** `hw/smbios/smbios.c`
  - **Why:** QEMU's default SMBIOS Type 3 chassis type is `0x01` (`Other`), which `VM::CTYPE` / `VM::FIRMWARE` flags when `-smbios file=...` isn't overriding Type 3.
  - **Action:**
    - Change default Type 3 chassis type from `0x01` (`Other`) to `0x03` (`Desktop`, matching the ROG STRIX board profile; still overridden whenever `-smbios file=...` provides Type 3).
    - Double-check that `-smbios file=/var/lib/libvirt/qemu/dmi_dump` doesn't leave QEMU appending duplicate/synthetic Type 0/1/2/3/4/17 records alongside the dumped tables.

---

## Verification Checklist (QEMU Pass 2)

- [x] Clean build (`ninja -C build qemu-system-x86_64`).
- [x] Dump live guest DSDT & FADT (`iasl -d`) and verify:
  - `Device (TIMR)` with `_HID = PNP0100` is present, and Windows `Get-PnpDevice` shows **both** `ACPI\PNP0100` (`Status: OK`) and `ACPI\PNP0103` (`Status: OK`).
  - `PRTP`/`PRTA` and standalone `GPE0` device are gone; PCI INTx routing (GPU, NIC, USB, SATA, Audio) works normally.
  - FADT `p_lvl2_lat`/`p_lvl3_lat` are realistic (not `0x0FFF`).
  - Zero remaining `QEMU`/`BOCHS`/`BXPC`/`DBUG`/`PRES`/`SMI0`/`DRAC` artifacts.
- [x] Re-run VMAware inside Windows 11 and confirm `system timers` and `firmware` clear.

---

## Out of Scope for QEMU Pass 2
- Do **not** modify `hw/pci-host/q35.c` (`00:00.0` `8086:29C0`) in Pass 2 — we are first clearing ghost `Enum\PCI` entries in Windows to confirm whether `8086:29C0` is even being flagged.
- AMD SVM `cpuid_passthrough` & Patch 3 `tsc_compensate` debugging → **Kernel (`kernel_pass2_todo.md`)**.
- EDK2 requires no Pass 2 changes (`measured boot logs` already cleared in Pass 1).
