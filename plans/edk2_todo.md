# EDK2 / OVMF (`xnqs/edk2`) — VMAware Remediation Plan & TODO

> **Target Repo:** `/home/robert/gitrepos/xnqs/edk2` *(+ companion `swtpm`/`libtpms` host note)*
> **VMAware Detections Owned:** `measured boot logs` (`VM::TPM`), and any remaining UEFI/NVRAM/firmware artifacts under `firmware` (`VM::FIRMWARE`)
> **Existing Patches to Preserve:** Do **not** regress `QemuFwCfgLib` `"ASUS"` signatures, `ExitBootServices` `0xFFFE` `fw_cfg` lock, `PcdFirmwareVendor` (`American Megatrends Inc.`), `PcdAcpiDefaultOemId` (`ALASKA` / `A M I   ` / `AMI `), `LogoDxe`/`BGRT`, `SmbiosPlatformDxe` (`VirtualMachineSupported=0`), `VirtHstiDxe`, `QemuBootOrderLib` (`VMMBootOrder*` hidden), Secure Boot enrollment (`OVMF_VARS_SECBOOT.fd`), or `-D BUILD_SHELL=FALSE`.

---

## P0 — Fix OVMF Measured Boot Log Fingerprints (`measured boot logs` / `VM::TPM`)

VMAware's `VM::TPM` / `measured boot logs` reads the Windows TCG Measured Boot Log (`C:\Windows\Logs\MeasuredBoot\*.log` / `Tbsi_Get_TCG_Log`) and flags **three** OVMF + `swtpm` artifacts in **PCR 0** and the event log:

- [ ] **1. Eliminate Stock OVMF Hardcoded SEC/PEI/DXE Firmware Volume Bounds in PCR 0**
  - **Files:**
    - `SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c` (`MeasureMainBios()`, `MeasureFvImage()`, `FirmwareVolumeInfoPpiNotifyCallback()`)
    - `OvmfPkg/OvmfPkgX64.fdf` (`PEIFV` / `DXEFV` / `FVMAIN_COMPACT` layout & `PcdOvmfPeiMemFvBase` / `PcdOvmfDxeMemFvBase`)
    - `OvmfPkg/OvmfPkgX64.dsc` (`PcdTcgPfpMeasurementRevision`, `PcdOvmfPeiMemFvBase`, `PcdOvmfDxeMemFvBase`)
  - **Why:** Stock OVMF decompresses `PEIFV` and `DXEFV` to fixed low-RAM base addresses (`0x00820000` / `0x00900000` — below 16 MiB!) and `Tcg2Pei` logs those exact `(BlobBase, BlobLength)` pairs into PCR 0 via `EV_EFI_PLATFORM_FIRMWARE_BLOB` / `EV_EFI_PLATFORM_FIRMWARE_BLOB2` (`EV_POST_CODE`). Real physical UEFI firmware measures SPI flash blobs at high 32-bit flash MMIO addresses (`0xFFxxxxxx`, right below 4 GiB). VMAware explicitly checks PCR 0 firmware blob bounds for stock OVMF's low-memory `PEIFV`/`DXEFV` addresses!
  - **Action:**
    - Inspect the live guest TCG event log first (to record the exact `EV_EFI_PLATFORM_FIRMWARE_BLOB` / `EV_EFI_PLATFORM_FIRMWARE_BLOB2` / `EV_POST_CODE` entries currently being emitted into PCR 0).
    - In `SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c` (`MeasureFvImage()` / `MeasureMainBios()`), remap the logged `BlobBase` metadata (not the actual memory pointer being hashed!) from OVMF's low-RAM addresses (`0x820000`/`0x900000`) to realistic SPI flash MMIO addresses in `0xFF000000`–`0xFFFFFFFF` (e.g., matching a 16 MB or 32 MB AMI Aptio V SPI flash layout, contiguous below `0x100000000ULL`), and use realistic FV description strings (if `EV_EFI_PLATFORM_FIRMWARE_BLOB2` is used — never `"PEIFV"`/`"DXEFV"`/`"OVMF"`).
    - Verify that PCR 0's cryptographic hash chain remains 100% self-consistent (i.e., `Tpm2Extend` hashes the exact event data or FV bytes expected by Windows Measured Boot / `Tbsi_Get_TCG_Log` replay validation!).

- [ ] **2. Populate Realistic S-CRTM Version & Platform Manufacturer Metadata in PCR 0**
  - **Files:**
    - `SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c` (`MeasureCRTMVersion()`)
    - `OvmfPkg/OvmfPkgX64.dsc` (`PcdFirmwareVersionString`, `PcdTcgPfpMeasurementRevision`)
  - **Why:** VMAware inspects PCR 0 `EV_S_CRTM_VERSION` and platform GUIDs/manufacturer signatures; empty or stock-EDK2 CRTM version events are flagged.
  - **Action:**
    - Verify `MeasureCRTMVersion()` emits a non-empty, realistic AMI Aptio V / ASUS UEFI CRTM version string (or GUID matching real AMI firmware) in `EV_S_CRTM_VERSION`.
    - Check whether `EV_NO_ACTION` (`StartupLocality` = `0` or `3`, `Spec ID Event03`) and `EV_SEPARATOR` entries match physical Windows 11 UEFI boot logs.

- [ ] **3. Audit Entire TCG Event Log for Any Remaining Virtualization Strings**
  - **Files:**
    - `OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgCacheInit.c` (already changed `"QEMU FW CFG"` → `"ACPI FW CFG"`, verify no other `TpmMeasureAndLogData` calls leak `QEMU`/`OVMF`/`VirtIO`/`EDK`/`Bochs`)
    - `SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.c`
    - `OvmfPkg/Library/PlatformBootManagerLib/`
  - **Action:**
    - Grep the EDK2 tree (`OvmfPkg/`, `SecurityPkg/`, `MdeModulePkg/`) for `TpmMeasureAndLogData`, `MeasureAndLogData`, `EV_EFI_ACTION`, `EV_PLATFORM_CONFIG_FLAGS`, and `EV_NONHOST_INFO` to ensure zero `QEMU` / `OVMF` / `EDK` / `VirtIO` / `Bochs` strings are measured into PCR 0–7.

---

## P1 — Audit UEFI Runtime Tables, Drivers & NVRAM (`firmware`)

- [ ] **Audit SMBIOS Type 0 / UEFI System Table / HSTI / Driver Names**
  - **Files:**
    - `OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c`
    - `OvmfPkg/VirtHstiDxe/`
    - `MdeModulePkg/MdeModulePkg.dec` & `OvmfPkg/OvmfPkgX64.dsc`
  - **Action:**
    - Verify `gST->FirmwareVendor` is `"American Megatrends Inc."` (no `"EDK II"`).
    - Verify SMBIOS Type 0 has `VirtualMachineSupported = 0`, realistic AMI Aptio V BIOS version/date/ROM size, and matches the target motherboard profile (note: if switching platform identity to an AMD Ryzen ASUS laptop/desktop board to match the 6600H host CPU, update `PcdFirmwareVersionString`, `PcdFirmwareReleaseDateString`, and `VirtHstiDxe` ID accordingly).
    - Audit `OVMF_VARS_SECBOOT.fd` / live guest UEFI variables (`Boot000x`, `BootOrder`, `DriverOrder`) to confirm zero `UEFI QEMU ...`, `UEFI Misc Device`, `EFI Internal Shell`, or `VMMBootOrder*` entries exist.

---

## P1 — Host Companion Task (Outside EDK2): `swtpm` / `libtpms`

- [ ] **Patch `libtpms` / `swtpm` TPM 2.0 Manufacturer & Vendor Strings** *(or pass through physical TPM)*
  - **Why:** Even with a clean OVMF PCR 0 log, `swtpm` / `libtpms` exposes `TPM_PT_MANUFACTURER = "IBM "` or `"SW  "` and software vendor strings (`TPM_PT_VENDOR_STRING_1..4`), which TPM/measured-boot detectors inspect.
  - **Action:**
    - Patch `libtpms` `TPM_PT_MANUFACTURER` → **`"IFX "`** (Infineon Optiga discrete SPI TPM — realistic on **both Intel and AMD** ASUS motherboards!) or `"NTC "` (Nuvoton), or match the host CPU (`"AMD "` on AMD / `"INTC"` on Intel), along with realistic `TPM_PT_VENDOR_STRING_*` + `TPM_PT_FIRMWARE_VERSION_1/2`, then rebuild `libtpms` / `swtpm` (or bind a host discrete TPM if supported).

---

## Build & Verification Checklist (EDK2)

- [ ] Rebuild OVMF with existing BarelyMetal flags:
  ```bash
  source edksetup.sh
  build -a X64 -t GCC -b RELEASE \
    -p OvmfPkg/OvmfPkgX64.dsc \
    -D SECURE_BOOT_ENABLE=TRUE \
    -D SMM_REQUIRE=TRUE \
    -D TPM2_ENABLE=TRUE \
    -D TPM2_CONFIG_ENABLE=TRUE \
    -D NETWORK_ENABLE=FALSE \
    -D BUILD_SHELL=FALSE
  ```
- [ ] Re-enroll Secure Boot keys into fresh `OVMF_VARS_SECBOOT.fd` if NVRAM layout changed, and copy fresh vars to `/var/lib/libvirt/qemu/nvram/win11-spoofed_VARS.fd`.
- [ ] Boot guest and dump the TCG Measured Boot Log (`C:\Windows\Logs\MeasuredBoot\` or `tpm2_eventlog` / `TBS` parser):
  - Confirm PCR 0 `EV_EFI_PLATFORM_FIRMWARE_BLOB*` base addresses are in SPI flash range (`0xFFxxxxxx`), **not** `0x820000`/`0x900000`.
  - Confirm `EV_S_CRTM_VERSION` is populated with realistic AMI/ASUS version info.
  - Confirm zero `QEMU`/`OVMF`/`EDK`/`VirtIO`/`Bochs` strings appear anywhere in the TCG log.
  - Confirm `Confirm-SecureBootUEFI` returns `True` and TPM PCR replay validates cleanly.
- [ ] Re-run `vmaware --all --verbose` and confirm `measured boot logs` clears.

---

## Out of Scope for EDK2 (Delegated Elsewhere)
- ACPI `DSDT`/`MADT`/`HPET` and PCI Vendor/Device IDs (`1B36`/`1AF4`/`8086:29C0`) → **QEMU (`qemu_todo.md`)**.
- AMD `SVM_EXCEPTIONS`, `KVM_INTERCEPTION`, `RDPRU`, `CPUID`, and `TSC_OFFSET` compensation → **Kernel (`kernel_todo.md`)**.
