# OVMF (EDK2) & SeaBIOS Firmware Anti-Detection Guide

This guide covers all **UEFI (EDK2 / OVMF)** and **SeaBIOS** modifications required to pair with the patched QEMU build in this repository.

> [!IMPORTANT]
> Because QEMU's [`fw_cfg.c`](file:///home/robert/gitrepos/xnqs/qemu/hw/nvram/fw_cfg.c#L59) was patched to use **`"ASUS"`** and **`0x4153555320434647ULL` (`"ASUS CFG"`)**, stock OVMF and SeaBIOS binaries will **not** detect `fw_cfg` until patched with the matching signatures below.

---

## 1. EDK2 / OVMF Source Patches (Recommended — UEFI)

### A. Match Patched QEMU `fw_cfg` Signatures
- [ ] **`OvmfPkg/Library/QemuFwCfgLib/QemuFwCfgLib.c`** (and `QemuFwCfgSecLib.c` / `QemuFwCfgPeiLib.c` / `QemuFwCfgDxeLib.c` depending on your EDK2 revision):
  - Replace the 4-byte `FW_CFG_SIGNATURE` check (`"QEMU"` / `{'Q', 'E', 'M', 'U'}`) with **`"ASUS"`** (`{'A', 'S', 'U', 'S'}`).
  - Replace the 8-byte DMA signature constant (`0x51454d5520434647ULL` / `"QEMU CFG"`) with **`0x4153555320434647ULL`** (`"ASUS CFG"`).
- [ ] *(Optional Advanced)*: Add an `ExitBootServices` event callback in `OvmfPkg` if you later add a QEMU I/O port trap to disable `fw_cfg` ports (`0x510`/`0x511`/`0x514`) after UEFI hands off to the OS.

### B. Replace Firmware Vendor, Version & ACPI/SMBIOS Strings
- [ ] **`OvmfPkg/OvmfPkgX64.dsc`** and **`MdeModulePkg/MdeModulePkg.dec`**:
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVendor`: `L"EDK II"` -> **`L"American Megatrends Inc."`**
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVersionString`: set to a realistic ASUS BIOS version (e.g., `L"2503"`).
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemId`: **`"ALASKA"`** (6 bytes)
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemTableId`: **`0x20202049204D2041ULL`** (`"A M I   "`, 8 bytes)
  - `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultCreatorId`: **`0x20494D41`** (`"AMI "`, 4 bytes)
- [ ] **Sanitize `QEMU` / `Bochs` / `OVMF` Strings in Drivers**:
  - `OvmfPkg/QemuVideoDxe/Driver.c` & `ComponentName.c`: Rename `"QEMU Cirrus/Bochs/QXL"` driver strings (even though you should use VFIO GPU passthrough rather than emulated video).
  - `OvmfPkg/Library/PlatformBootManagerLib/BdsPlatform.c` & `OvmfPkg/SmbiosPlatformDxe/`: Audit for `"QEMU"`, `"OVMF"`, `"TianoCore"`, `"EDK II"`, or `"Bochs"` strings.

### C. OEM Boot Logo (`LogoDxe`) & `BGRT` ACPI Table
- [ ] Replace the TianoCore splash image (`MdeModulePkg/Logo/Logo.bmp`) with a real ASUS / ROG OEM BMP logo.
- [ ] Ensure `MdeModulePkg/Universal/Acpi/BootGraphicsResourceTableDxe/BootGraphicsResourceTableDxe.inf` and `MdeModulePkg/Logo/LogoDxe.inf` are included in `OvmfPkgX64.dsc` and `OvmfPkgX64.fdf` so Windows sees a valid **`BGRT`** ACPI table at boot.

### D. Compile OVMF with Secure Boot, SMM & TPM 2.0
- [ ] Build from EDK2 root:
  ```bash
  source edksetup.sh
  build -a X64 -t GCC5 -b RELEASE \
    -p OvmfPkg/OvmfPkgX64.dsc \
    -D SECURE_BOOT_ENABLE=TRUE \
    -D SMM_REQUIRE=TRUE \
    -D TPM2_ENABLE=TRUE \
    -D TPM2_CONFIG_ENABLE=TRUE \
    -D NETWORK_ENABLE=FALSE
  ```
- [ ] Outputs: `Build/OvmfX64/RELEASE_GCC5/FV/OVMF_CODE.fd` and `OVMF_VARS.fd`.

### E. Secure Boot Key Enrollment & NVRAM Hygiene
- [ ] Enroll genuine Microsoft (`Microsoft Corporation KEK CA 2011`, `Microsoft Windows Production PCA 2011`, `Microsoft Corporation UEFI CA 2011`) + OEM `PK` and current `dbx` into `OVMF_VARS.fd` (e.g., via `virt-fw-vars` or UEFI setup).
- [ ] Verify UEFI NVRAM boot entries (`efibootmgr -v` on Linux or `GetFirmwareEnvironmentVariable` on Windows) read **`Windows Boot Manager`** or **`Samsung SSD 980 PRO 1TB`** — never `UEFI QEMU HARDDISK QM00001` or `UEFI Misc Device`.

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
- [ ] Probe I/O port `0x510` / `0x511` from a ring-0 test tool to verify `"QEMU"` is no longer returned.
