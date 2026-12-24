# OVMF (EDK2) & SeaBIOS Firmware Anti-Detection Guide

This guide covers all **UEFI (EDK2 / OVMF)** and **SeaBIOS** modifications required to pair with the patched QEMU build in this repository.

> [!IMPORTANT]
> Because QEMU's [`fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvram/fw_cfg.c#L59) was patched to use **`"ASUS"`** and **`0x4153555320434647ULL` (`"ASUS CFG"`)**, stock OVMF and SeaBIOS binaries will **not** detect `fw_cfg` until patched with the matching signatures below.

---

## 1. EDK2 / OVMF Source Patches (Recommended — UEFI)

### A. Match Patched QEMU `fw_cfg` Signatures
- [x] **`OvmfPkg/Library/QemuFwCfgLib/`** ([`QemuFwCfgSec.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgSec.c#L48), [`QemuFwCfgPei.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgPei.c#L89), [`QemuFwCfgDxe.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgDxe.c#L73), [`QemuFwCfgMmioPei.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgMmioPei.c#L219), [`QemuFwCfgMmioDxe.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgMmioDxe.c#L220)):
  - Replaced all 4-byte `SIGNATURE_32 ('Q', 'E', 'M', 'U')` checks with **`SIGNATURE_32 ('A', 'S', 'U', 'S')`**.
  - Sanitized TPM event log string in [`QemuFwCfgCacheInit.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgCacheInit.c#L19) (`"QEMU FW CFG"` -> `"ACPI FW CFG"`).
  - *(Note: EDK2 detects DMA via the `FW_CFG_F_DMA` revision bit rather than probing the 8-byte `"QEMU CFG"` DMA register signature, so no 8-byte signature constant exists in EDK2.)*
- [x] *(Optional Advanced)*: Implemented `ExitBootServices` `fw_cfg` I/O port-lock across both repos:
  - **EDK2**: [`OvmfPkg/Include/IndustryStandard/QemuFwCfg.h`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Include/IndustryStandard/QemuFwCfg.h#L44) (`FW_CFG_IO_LOCK_SELECTOR = 0xFFFE`) & [`OvmfPkg/PlatformDxe/Platform.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/PlatformDxe/Platform.c#L957-L971) (`OnExitBootServicesLockFwCfg` registered on `gEfiEventExitBootServicesGuid` at `TPL_CALLBACK`).
  - **QEMU**: [`include/hw/nvram/fw_cfg.h`](file:///home/robert/gitrepos/xnqs/qemu/include/hw/nvram/fw_cfg.h#L71) & [`hw/nvram/fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvram/fw_cfg.c#L269-L600) (`bool locked`, cleared on `fw_cfg_reset()`, returning bare-metal floating `0xFF`s across `0x510`/`0x511`/`0x514` and dropping writes once locked).

### B. Replace Firmware Vendor, Version & ACPI/SMBIOS Strings
- [x] **[`OvmfPkg/OvmfPkgX64.dsc`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/OvmfPkgX64.dsc#L706-L715)** and **[`MdeModulePkg/MdeModulePkg.dec`](file:///home/robert/gitrepos/xnqs/edk2/MdeModulePkg/MdeModulePkg.dec#L1979-L2229)**:
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVendor`: `L"EDK II"` -> **`L"American Megatrends Inc."`**
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVersionString`: **`L"2503"`** (ASUS ROG STRIX Z790-E BIOS)
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareReleaseDateString`: **`L"07/17/2024"`**
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemId`: **`"ALASKA"`** (6 bytes)
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemTableId`: **`0x20202049204D2041`** (`"A M I   "`, 8 bytes)
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultCreatorId`: **`0x20494D41`** (`"AMI "`, 4 bytes)
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdTcgPfpMeasurementRevision`: **`105`** (TCG PFP 1.05 — `Spec ID Event03` `specErrata = 105`, `EV_EFI_PLATFORM_FIRMWARE_BLOB2`, `EV_EFI_HANDOFF_TABLES2`)
- [x] **Sanitize `QEMU` / `Bochs` / `OVMF` / `Virtio` Strings in Drivers**:
  - [`OvmfPkg/QemuVideoDxe/Driver.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/QemuVideoDxe/Driver.c#L47-L71) & [`ComponentName.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/QemuVideoDxe/ComponentName.c#L31-L36): Renamed `"QEMU ..."` video driver and adapter names to generic PCI/VGA names.
  - [`OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c#L22-L80): Cleared SMBIOS Type 0 `VirtualMachineSupported` bit (`0x1C` -> `0x0D`), populated realistic AMI Aptio V 5.27 BIOS characteristics/32 MB extended ROM size, and updated fallback release date (`07/17/2024`).
  - [`OvmfPkg/VirtHstiDxe/QemuQ35.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/VirtHstiDxe/QemuQ35.c#L21-L65), [`QemuPC.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/VirtHstiDxe/QemuPC.c#L21), [`QemuCommon.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/VirtHstiDxe/QemuCommon.c#L29): Replaced `"OVMF (Qemu Q35)"`/`"OVMF (Qemu PC)"` HSTI implementation IDs with platform-neutral **`"ASUS ROG STRIX"`** (works across both Intel and AMD hosts) and sanitized flash error strings.
  - [`OvmfPkg/SioBusDxe/ComponentName.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/SioBusDxe/ComponentName.c#L16) & [`OvmfPkg/PlatformDxe/Platform.uni`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/PlatformDxe/Platform.uni#L22-L24): Replaced `"OVMF"` driver/UI strings.
  - [`OvmfPkg/Library/QemuBootOrderLib/QemuBootOrderLib.c`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/Library/QemuBootOrderLib/QemuBootOrderLib.c#L1803-L1809): Dropped `EFI_VARIABLE_RUNTIME_ACCESS` from `VMMBootOrderNNNN` so it is not exposed to the guest OS at runtime.
  - [`MdeModulePkg/Library/UefiBootManagerLib/BmBootDescription.c`](file:///home/robert/gitrepos/xnqs/edk2/MdeModulePkg/Library/UefiBootManagerLib/BmBootDescription.c#L984-L994): Replaced `"Misc Device"` fallback with `"Device"` (so `Boot####` entries measured into PCR 1 format as `"UEFI Device"` instead of `"UEFI Misc Device"`).
  - `OvmfPkg/Virtio*Dxe/` (`Virtio10Dxe`, `VirtioBlkDxe`, `VirtioFsDxe`, `VirtioGpuDxe`, `VirtioInputDxe`, `VirtioNetDxe`, `VirtioPciDeviceDxe`, `VirtioRngDxe`, `VirtioScsiDxe`, `VirtioSerialDxe`): Sanitized `ComponentName` driver and controller names (`"Virtio ..."` / `"Red Hat Virtio ..."` -> generic `"PCI ..."` names).

### C. OEM Boot Logo (`LogoDxe`) & `BGRT` ACPI Table
- [x] Replaced the TianoCore splash image ([`MdeModulePkg/Logo/Logo.bmp`](file:///home/robert/gitrepos/xnqs/edk2/MdeModulePkg/Logo/Logo.bmp)) with the custom BarelyMetal BMP boot logo (256×256, 24-bit Windows 3.x BMP).
- [x] Verified `MdeModulePkg/Universal/Acpi/BootGraphicsResourceTableDxe/BootGraphicsResourceTableDxe.inf` and `MdeModulePkg/Logo/LogoDxe.inf` are included in [`OvmfPkgX64.dsc`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/OvmfPkgX64.dsc#L949-L1034) and [`OvmfPkgX64.fdf`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/OvmfPkgX64.fdf#L268-L274) and build with the `ALASKA` / `A M I   ` / `AMI ` ACPI header PCDs.

### D. Compile OVMF with Secure Boot, SMM & TPM 2.0
- [x] Built from EDK2 root (note: current EDK2 uses `-t GCC` instead of the removed `GCC5` tag, `-D BUILD_SHELL=FALSE` strips `EFI Internal Shell`, and `-D TPM1_ENABLE=FALSE` omits unused TPM 1.2 `TcgPei`/`TcgDxe` drivers):
  ```bash
  make -C BaseTools -j$(nproc)
  source edksetup.sh
  build -a X64 -t GCC -b RELEASE \
    -p OvmfPkg/OvmfPkgX64.dsc \
    -D SECURE_BOOT_ENABLE=TRUE \
    -D SMM_REQUIRE=TRUE \
    -D TPM2_ENABLE=TRUE \
    -D TPM1_ENABLE=FALSE \
    -D NETWORK_ENABLE=FALSE \
    -D BUILD_SHELL=FALSE
  ```
- [x] Verified outputs: `Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd` (3.5 MB) and `OVMF_VARS.fd` (528 KB), plus binary checks confirming `"ASUS"` `fw_cfg` signatures, AMI/ASUS strings, `ALASKA`/`A M I   `/`AMI ` BGRT headers, `PcdTcgPfpMeasurementRevision = 105`, non-OVMF FV GUIDs, absence of `TcgPei`/`TcgDxe`/`Shell`, and live QEMU boot smoke test.

### E. Secure Boot Key Enrollment & NVRAM Hygiene
- [x] Enrolled genuine Microsoft 2011 + 2023 `KEK`/`db` certificates (`Microsoft Corporation KEK CA 2011`, `Microsoft Corporation KEK 2K CA 2023`, `Microsoft Windows Production PCA 2011`, `Microsoft Corporation UEFI CA 2011`, `Microsoft UEFI CA 2023`, `Microsoft Option ROM UEFI CA 2023`, `Windows UEFI CA 2023`), an ASUS-styled OEM `PK` (`ASUSTeK MotherBoard SW Key Certificate`), and official Microsoft amd64 `dbx` (`DBXUpdate.bin`, 21,292 bytes) into `Build/OvmfX64/RELEASE_GCC/FV/OVMF_VARS_SECBOOT.fd` via [`enroll_secureboot_vars.py`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/EnrollDefaultKeys/enroll_secureboot_vars.py), verified preserved across a live QEMU SMM+Secure Boot POST (`SecureBootEnable=1`, `CustomMode=0`).
- [ ] Verify UEFI NVRAM boot entries (`efibootmgr -v` on Linux or `GetFirmwareEnvironmentVariable` on Windows) after OS install read **`Windows Boot Manager`** or **`Samsung SSD 980 PRO 1TB`** — never `UEFI QEMU HARDDISK QM00001` or `UEFI Misc Device`. *(Live pre-OS NVRAM check already confirmed zero `EFI Internal Shell`, `VMMBootOrder*`, or `QEMU` entries.)*

### F. Harden TCG 2.0 Measured Boot Logs (PCR 0 / `StartupLocality` / FV GUIDs)
- [x] **Remap Low-RAM OVMF FV `BlobBase` Bounds into SPI Flash MMIO** ([`SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c`](file:///home/robert/gitrepos/xnqs/edk2/SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c#L699-L742)):
  - Added `RemapFvBlobBaseForLog()` in `MeasureFvImage()` so stock OVMF low-RAM decompressed FV addresses (`PEIFV` at `0x00830000` size `0x0D0000`, `DXEFV` at `0x00900000` size `0xE80000`) are logged into PCR 0 at realistic high 32-bit SPI flash MMIO addresses (**`0xFFEC0000`** and **`0xFF040000`**) below 4 GiB.
  - Leaves `FvDataBase`, `FvLength`, and `mMeasuredBaseFvInfo` (`gMeasuredFvHobGuid`) untouched so PCR 0 cryptographic replay and `DxeTpm2MeasureBootLib` deduplication stay 100% consistent.
- [x] **Emit `StartupLocality = 0` `EV_NO_ACTION` HOB** ([`SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c`](file:///home/robert/gitrepos/xnqs/edk2/SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.c#L1125-L1132) & [`Tcg2Pei.inf`](file:///home/robert/gitrepos/xnqs/edk2/SecurityPkg/Tcg/Tcg2Pei/Tcg2Pei.inf#L69)):
  - Publishes `gTpm2StartupLocalityHobGuid` (`0`) in `PeimEntryMP()` so `Tcg2Dxe` emits the standard `EV_NO_ACTION` `StartupLocality` event after `Spec ID Event03` (matching `swtpm` Locality 0 initialization).
- [x] **TCG PFP Rev `105` & Fresh Non-OVMF FV Name GUIDs** ([`OvmfPkg/OvmfPkgX64.dsc`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/OvmfPkgX64.dsc#L715) & [`OvmfPkg/OvmfPkgX64.fdf`](file:///home/robert/gitrepos/xnqs/edk2/OvmfPkg/OvmfPkgX64.fdf#L68-L401)):
  - Set `PcdTcgPfpMeasurementRevision|105` (`Spec ID Event03` `specErrata = 105`, `EV_EFI_PLATFORM_FIRMWARE_BLOB2`, `EV_EFI_HANDOFF_TABLES2`).
  - Replaced stock OVMF `FvNameGuid`s for `SECFV`, `PEIFV`, `DXEFV`, and `FVMAIN_COMPACT` with freshly generated random GUIDs so `EV_EFI_PLATFORM_FIRMWARE_BLOB2` never logs stock OVMF FV GUIDs.
  - Verified `MeasureCRTMVersion()` emits `EV_S_CRTM_VERSION` with `L"2503"` (`PcdFirmwareVersionString`).

---

## 2. SeaBIOS (Legacy BIOS — Only If Needed)

> [!WARNING]
> Prefer **OVMF (UEFI)** over SeaBIOS for modern Windows 10/11 anti-detection (UEFI is required for Secure Boot, `BGRT`, and modern motherboard consistency). Only patch SeaBIOS if you have a specific legacy boot requirement.

- [ ] **Match Patched QEMU `fw_cfg` Signatures** (`src/fw/paravirt.c` & `src/fw/paravirt.h`):
  - Change `QEMU_CFG_SIGNATURE` (`"QEMU"`) to **`"ASUS"`**.
  - Change `QEMU_CFG_DMA_SIGNATURE` (`0x51454d5520434647ULL`) to **`0x4153555320434647ULL`** (`"ASUS CFG"`).
- [ ] **Replace SeaBIOS / Bochs / QEMU Strings**:
  - `src/config.h`: Update `CONFIG_APPNAME6` (`"ALASKA"`) and `CONFIG_APPNAME4` (`"AMI "`).
  - `src/fw/biostables.c` & `src/fw/smbios.c`: Replace `"SeaBIOS"`, `"Bochs"`, and `"QEMU"` fallback strings with `"American Megatrends Inc."` / `"ASUSTeK COMPUTER INC."`.
  - `src/fw/paravirt.c` / `src/fw/coreboot.c`: Audit `dprintf` / SMBIOS / ACPI strings for `"QEMU"` and `"BOCHS"`.
- [ ] **Build**:
  ```bash
  make -j$(nproc)
  ```
  and point QEMU to the built `out/bios.bin` (`-bios /path/to/bios.bin`).

---

## 3. Firmware Verification Checklist

- [ ] Boot guest and inspect `EnumSystemFirmwareTables('ACPI', ...)` / `/sys/firmware/acpi/tables/`:
  - Confirm `OEMID = ALASKA`, `OEM Table ID = A M I   `, `Creator ID = AMI `.
  - Confirm `WAET` is **absent** and `BGRT` is **present**.
  - Confirm `QEMU0002` (`FWCF`) is **absent** from `DSDT`.
- [ ] Inspect UEFI variables and Secure Boot state (`Confirm-SecureBootUEFI` -> `True`).
- [ ] Inspect the guest TCG Measured Boot Log (`C:\Windows\Logs\MeasuredBoot\*.log` / `Tbsi_Get_TCG_Log`):
  - Confirm `Spec ID Event03` reports `specErrata = 105`, followed by `StartupLocality = 0` (`EV_NO_ACTION`) and `EV_S_CRTM_VERSION = "2503"`.
  - Confirm PCR 0 `EV_EFI_PLATFORM_FIRMWARE_BLOB2` entries report SPI flash MMIO bases (`0xFFEC0000` / `0xFF040000`, never `0x00830000` / `0x00900000`) with non-OVMF FV GUIDs, and PCR 0 replay validates cleanly.
  - Confirm zero `QEMU` / `OVMF` / `EDK` / `VirtIO` / `Bochs` strings appear anywhere in PCR 0–7.
- [ ] Probe I/O port `0x510` / `0x511` from a ring-0 test tool to verify `"QEMU"` is no longer returned.
