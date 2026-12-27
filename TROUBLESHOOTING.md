# Troubleshooting

Common issues encountered when running Windows guests on the BarelyMetal KVM/QEMU/OVMF stack, their root causes, and verified fixes.

---

## 1. Windows "Your device needs to be repaired" when booting / similar errors

This is most probably caused by a QEMU/EDK2 mismatch, due to the `fw-cfg` patches. As such, it is imperative that you are using matching BarelyMetal patched versions of both QEMU and EDK2.

## 2. NVIDIA Laptop / Mobile GPU Error Code 43 When Hiding Hyper-V (`-hypervisor`)

### Symptoms
- Your passthrough NVIDIA **Laptop / Mobile GPU** (e.g., RTX 3050 / 3060 / 3070 / 40-series Mobile) works cleanly on an unspoofed VM with Hyper-V enlightenments enabled, **without** a VBIOS dump or special quirks.
- As soon as you disable the hypervisor CPUID bit (`<feature policy="disable" name="hypervisor"/>`), remove `<hyperv>`, or spoof `<vendor_id>` away from `"Microsoft Hv"`, the GPU fails in Device Manager with **Error Code 43**.
- Looking Glass also stops working as a downstream effect (DXGI Desktop Duplication cannot capture when the GPU is in Code 43 and `<video><model type="none"/></video>` is set).
- **Diagnostic signature inside Windows:**
  - **Device Manager → Display adapters → GPU → Properties → Details → Problem status** reads **`00000000`** (not a non-zero `NTSTATUS` hardware/timeout error).
  - **Event Viewer → System** has **no** `nvlddmkm` error and **no** `Kernel-PnP` Event ID `411`.
  - Temporarily re-enabling `hypervisor=require` **plus** an unspoofed `"Microsoft Hv"` leaf with any non-zero `CPUID 0x40000003:EAX` feature bit (such as `hypervclock` or `vapic`/`vpindex`/`synic`) makes Code 43 disappear immediately; changing `vendor_id` away from `"Microsoft Hv"` brings Code 43 right back.

### Root Cause
This is the **inverse** of the pre-2021 desktop GeForce Code 43 check:

1. Modern `nvlddmkm.sys` only enters its **VM passthrough mode** when all three conditions hold:
   - `CPUID.01H:ECX[31] == 1` (`hypervisor` present bit)
   - `CPUID 0x40000000 == "Microsoft Hv"` (unspoofed)
   - `CPUID 0x40000003:EAX != 0` (at least one Hyper-V partition feature bit set; note that `<relaxed state="on"/>` alone leaves `0x40000003:EAX == 0`)
2. When running in VM passthrough mode, `nvlddmkm.sys` skips bare-metal laptop platform checks.
3. The moment you hide the hypervisor (`-hypervisor`) or change `vendor_id`, `nvlddmkm.sys` enters **bare-metal laptop mode** for mobile PCI device IDs and expects a physical laptop's **ACPI Battery (`PNP0C0A`) + AC Adapter (`ACPI0003`)** subsystem to manage mobile power states / Dynamic Boost.
4. Because a standard QEMU/KVM guest exposes no ACPI battery, `nvlddmkm.sys` loads cleanly and then voluntarily flags `PNP_DEVICE_FAILED` (`Problem status: 00000000`, Code 43).

### Fix: Inject an ACPI Battery + AC Adapter SSDT
Keep `<feature policy="disable" name="hypervisor"/>` with no `<hyperv>` or `hypervclock`, and inject the included ASUS/AMI-branded [`ssdt-battery.dsl`](./ssdt-battery.dsl) ACPI table (`ALASKA` / `A M I   ` OEM headers, `BAT0` + `ADP1`):

1. **Install `iasl` (ACPICA) if you don't already have it:**
   ```bash
   # Arch Linux
   sudo pacman -S acpica

   # Debian / Ubuntu
   sudo apt install acpica-tools

   # Fedora
   sudo dnf install acpica-tools
   ```
2. **Compile [`ssdt-battery.dsl`](./ssdt-battery.dsl) and copy the generated `.aml` where libvirt/QEMU can read it:**
   ```bash
   iasl ssdt-battery.dsl
   sudo cp ssdt-battery.aml /var/lib/libvirt/qemu/ssdt-battery.aml
   sudo chmod 644 /var/lib/libvirt/qemu/ssdt-battery.aml
   ```
3. **Add the `-acpitable` argument in your libvirt domain XML (`virsh edit <vm>`):**
   - Ensure the opening `<domain>` tag declares the `qemu` namespace:
     ```xml
     <domain type="kvm" xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0">
     ```
   - Append the `<qemu:commandline>` block right before `</domain>`:
     ```xml
     <qemu:commandline>
       <qemu:arg value="-acpitable"/>
       <qemu:arg value="file=/var/lib/libvirt/qemu/ssdt-battery.aml"/>
     </qemu:commandline>
     ```
4. **Power off the VM completely** (not just a Windows restart) and start it again. Windows should show a battery indicator in the system tray and initialize the mobile NVIDIA GPU with no Code 43.

---

## 3. Looking Glass Stops Working After Hardening

1. **Downstream of GPU Code 43:** Looking Glass Host captures via DXGI Desktop Duplication, which requires an active WDDM GPU driver. Resolve any GPU Code 43 first (see Section 1 above).
2. **IVSHMEM PCI Subsystem ID mismatch on fresh driver installs:**
   - The patched QEMU build replaces the default Red Hat PCI subsystem ID (`0x1AF4:0x1100`) with ASUS (`0x1043:0x8694`), changing the `ivshmem-plain` Hardware ID from `PCI\VEN_1AF4&DEV_1110&SUBSYS_11001AF4&REV_01` to `SUBSYS_86941043`.
   - The signed `virtio-win` `ivshmem.inf` explicitly matches `SUBSYS_11001AF4`, so on a fresh Windows install it may appear as an unmatched `PCI standard RAM Controller`.
   - **Workaround (testing only):** Manually bind the signed `IVSHMEM Device` driver via Device Manager (*Update Driver → Browse → Let me pick*), or override `subsystem_vendor_id`/`subsystem_id` back to `0x1af4`/`0x1100` on the `ivshmem` device class in QEMU. For final bare-metal parity, remove `ivshmem` entirely and use a physical monitor or HDMI/DP EDID dummy plug (see [kvm_antidetection_checklist.md](./kvm_antidetection_checklist.md#7-pci--pcie-bus-subsystem-ids--vfio-passthrough)).
3. **SPICE input stops working (`"You have connected SPICE to the wrong guest. Input will not function until this is corrected"`) when loading a raw SMBIOS DMI dump (`-smbios file=...`):**
   - **Root Cause:** Looking Glass validates that its SPICE session matches the VM it is capturing over IVSHMEM by comparing two UUIDs:
     - **Guest UUID (IVSHMEM):** Read by the Looking Glass Host inside the VM from the **SMBIOS Type 1 (System Information)** table.
     - **SPICE UUID (QEMU):** Advertised by QEMU's SPICE server from libvirt's domain `<uuid>` (`-uuid`).
     - Passing a raw host DMI dump via `<qemu:arg value="-smbios"/><qemu:arg value="file=/var/lib/libvirt/qemu/dmi_dump"/>` injects the host's physical Type 1 UUID into the guest instead of libvirt's `<uuid>`, causing the two UUIDs to disagree and Looking Glass to disable SPICE input.
   - **Fix A — Patch the Type 1 UUID inside `dmi_dump` to match your VM's `<uuid>` (recommended for full DMI dumps):**
     Keeps all extra physical SMBIOS tables (Types 7–9, 22, 26–28, 41, OEM 128+) while preserving your VM's existing libvirt `<uuid>`.
     ```bash
     # 1. Find your exact VM name and back up the DMI dump
     virsh -c qemu:///system list --all
     sudo cp /var/lib/libvirt/qemu/dmi_dump /var/lib/libvirt/qemu/dmi_dump.bak

     # 2. Replace win11 with your actual VM name (no angle brackets)
     VM_NAME="win11"
     VM_UUID=$(virsh -c qemu:///system domuuid "$VM_NAME")
     HOST_UUID=$(sudo dmidecode -s system-uuid)

     # 3. Verify neither UUID is empty, then patch the SMBIOS 2.6+ mixed-endian UUID bytes
     echo "VM_UUID:   $VM_UUID"
     echo "HOST_UUID: $HOST_UUID"
     sudo python3 -c "
     import uuid, pathlib
     p = pathlib.Path('/var/lib/libvirt/qemu/dmi_dump')
     data = bytearray(p.read_bytes())
     old = uuid.UUID('$HOST_UUID').bytes_le
     new = uuid.UUID('$VM_UUID').bytes_le
     idx = data.find(old)
     assert idx != -1, 'Host UUID not found in dmi_dump (try .bytes instead of .bytes_le)'
     data[idx:idx+16] = new
     p.write_bytes(data)
     print(f'Patched UUID at offset {idx}')
     "
     ```
     *(If the assertion fails or Looking Glass still reports a mismatch on older/quirky OEM firmware, retry with big-endian `.bytes` instead of `.bytes_le`. Make sure `<smbios mode="host"/>` is **not** also set in `<os>`, as QEMU will refuse to boot when both `mode="host"` and `-smbios file=...` provide overlapping table types.)*
   - **Fix B — Match libvirt's `<uuid>` to the host's SMBIOS UUID:**
     If you prefer leaving `dmi_dump` unmodified (note that libvirt only allows one defined VM per `<uuid>`), export the XML, undefine while keeping UEFI NVRAM, replace `<uuid>` with `sudo dmidecode -s system-uuid | tr '[:upper:]' '[:lower:]'`, and redefine:
     ```bash
     virsh -c qemu:///system dumpxml <vm-name> > /tmp/vm.xml
     # Edit <uuid>...</uuid> in /tmp/vm.xml to match the lowercase host system-uuid
     virsh -c qemu:///system undefine <vm-name> --keep-nvram
     virsh -c qemu:///system define /tmp/vm.xml
     rm /tmp/vm.xml
     ```
   - **Fix C — Use libvirt `<smbios mode="host"/>` instead of `-smbios file=...`:**
     Remove the `-smbios file=...` QEMU arg and add `<smbios mode="host"/>` inside `<os>`. Libvirt forwards host SMBIOS Types 0, 1, 2, 3, and 11 while intentionally skipping the host UUID (`skip_uuid`), keeping SPICE and the guest UUID in sync automatically. On BarelyMetal's patched QEMU, Types 4 (CPU) and 17 (RAM) still use sanitized ASUS/Intel/AMD/Samsung defaults, though additional raw host-only tables (Types 7–9, 22 battery, 26–28, 41, OEM 128+) are not passed through.

---

## 4. Spoofed VM Refuses to Boot When `kvm_amd.cpuid_passthrough=1` (AMD SVM)

### Symptoms
- A hardened VM with `<feature policy="disable" name="hypervisor"/>` hangs or fails to boot during OVMF / early Windows initialization when `/sys/module/kvm_amd/parameters/cpuid_passthrough` is set to `1` (`Y`) before VM startup.
- Unspoofed VMs (which keep the hypervisor CPUID bit enabled) continue booting normally on the same host.

### Root Cause
1. Patch 9 gates `cpuid_passthrough` on `!kvm_guest_has_hypervisor(vcpu)`, so unspoofed VMs ignore the parameter entirely.
2. On a spoofed VM, OVMF enters 64-bit long mode (`is_long_mode(vcpu) == true`) early in UEFI DXE—*before* `winload.efi` and `ntoskrnl` finish SMP bring-up, APIC/x2APIC enumeration, `XSAVE`, and CPU feature initialization.
3. Clearing `INTERCEPT_CPUID` during cold boot exposes raw host physical APIC IDs and unfiltered host CPUID feature bits prematurely, causing OVMF or early Windows boot to hang.
4. Once Windows reaches the desktop, flipping `cpuid_passthrough=1` at runtime is safe and clears both VMAware's cross-core `timing anomalies` (`VM::TIMER`) and `CPUID signatures`.

### Fix: Automate `cpuid_passthrough` with the BarelyMetal Libvirt Hook
Keep `cpuid_passthrough=0` as the default in `/etc/modprobe.d/kvm.conf` and install [`hooks/qemu`](./hooks/qemu):

1. **Install the libvirt QEMU hook:**
   ```bash
   sudo install -Dm 0755 hooks/qemu /etc/libvirt/hooks/qemu
   sudo systemctl restart libvirtd   # or: sudo systemctl restart virtqemud
   ```
   - On **`prepare/begin`**, **`stopped/end`**, and **`release/end`**, the hook cancels any pending timer and resets `cpuid_passthrough=0` so cold boots always start cleanly.
   - On **`started/begin`**, the hook spawns a detached background timer (`BOOT_DELAY_SECONDS=45` by default, bound to the exact QEMU PID) that flips `cpuid_passthrough=1` once Windows has booted.
   - By default it matches `win11-spoofed` **and** auto-detects any domain XML containing `<feature policy="disable" name="hypervisor"/>`. Edit `TARGET_VMS`, `BOOT_DELAY_SECONDS`, or `AUTO_ENABLE` at the top of `/etc/libvirt/hooks/qemu` if needed (set `AUTO_ENABLE=0` if you prefer enabling `1` manually via [`hooks/cpuid-passthrough-ctl.sh`](./hooks/cpuid-passthrough-ctl.sh)).
   - Safe on Intel hosts and unpatched kernels (exits `0` immediately if `/sys/module/kvm_amd/parameters/cpuid_passthrough` does not exist).
2. **Watch hook activity:**
   ```bash
   journalctl -t barelymetal-hook -f
   ```
3. **Important caveat — In-guest Windows Restart (`Start → Restart`):**
   - An in-guest warm reboot keeps the same QEMU PID alive and does **not** invoke libvirt hooks, leaving `cpuid_passthrough=1` during OVMF reset and hanging reboot.
   - Always use **Shut Down** instead of **Restart** (so libvirt fires `stopped`/`release` and resets `cpuid_passthrough=0`), **or** flip it off from the host right before clicking Restart:
     ```bash
     sudo ./hooks/cpuid-passthrough-ctl.sh off
     ```
4. **Stability tip (1:1 vCPU pinning):**
   - Pin guest vCPUs 1:1 to physical cores/SMT sibling pairs via `<cputune><vcpupin .../></cputune>` so raw host `CPUID` APIC IDs align with each vCPU's virtual APIC ID while `cpuid_passthrough=1` is active.

---

## 5. Residual VMAware & PAFish Detections After Hardening

### A. `virtual GPUs` (`VM::GPU`) and `PCI vendor/device ID` (`VM::PCI_VM`)
Two common culprits can keep `virtual GPUs` or `PCI vendor/device ID` firing even after switching to `<video><model type="none"/></video>` and removing `virtio-serial`, `spicevmc`, `memballoon`, and `ivshmem-plain`:

1. **Live `VEN_1AF4` HDA Audio Codec from `<sound model="ich9">`:**
   - Stock QEMU's `hw/audio/hda-codec.c` hardcodes Red Hat's `0x1AF4` vendor ID and `0x1AF40022` subsystem ID, exposing an **active (`Status: OK`)** `HDAUDIO\FUNC_01&VEN_1AF4&DEV_0022&SUBSYS_1AF40022&REV_1001` device inside Windows!
   - **Fix:** Remove `<sound model="ich9">` / `<audio id="1" type="none"/>` from your domain XML (your passthrough GPU already provides HDMI/DP audio), **or** rebuild BarelyMetal QEMU (`hw/audio/hda-codec.c` & `hda-codec-common.h` now spoof Realtek `0x10EC` / ASUS `0x10438694`), then purge the old `VEN_1AF4` ghost entry below.
2. **Ghost Windows Registry devices & Looking Glass Virtual Display Drivers:**
   - Windows permanently retains removed/re-addressed PCI, ACPI, SCSI, and Display hardware as hidden `Status: Unknown` ghost entries (`SUBSYS_11001AF4`, `VEN_1AF4`, `VEN_1B36`, `VEN_1234`, `MFG_QEMU`, `ACPI\QEMU0002`, `SCSI\*QEMU*`, ghost `Microsoft Basic Display Adapter`), and any Looking Glass **Virtual Display Driver (VDD / IddSampleDriver)** directly triggers `virtual GPUs`.

Run in an **Admin PowerShell** inside Windows to audit and safely clean all non-present (`Status -eq 'Unknown'`) ghost devices:

```powershell
# 1. Inspect all Display adapters (present + hidden) and Display class registry keys
Get-PnpDevice -Class Display | Format-Table Status,FriendlyName,InstanceId -AutoSize
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\00*" -ErrorAction SilentlyContinue |
  Select-Object PSChildName,DriverDesc,ProviderName,MatchingDeviceId

# 2. Check for any live or ghost virtual/QEMU devices (including HDAUDIO VEN_1AF4)
Get-PnpDevice | Where-Object { $_.InstanceId -match 'SUBSYS_11001AF4|VEN_1AF4|VEN_1B36|VEN_1234|QEMU' } |
  Format-Table Status,Class,FriendlyName,InstanceId -AutoSize

# 3. Remove all non-present (Unknown) ghost virtual/QEMU devices
Get-PnpDevice | Where-Object {
  $_.Status -eq 'Unknown' -and $_.InstanceId -match 'SUBSYS_11001AF4|VEN_1AF4|VEN_1B36|VEN_1234|QEMU'
} | ForEach-Object { pnputil /remove-device $_.InstanceId }
```

For full **`0/84`** parity, uninstall any Virtual Display Driver (use a physical monitor or HDMI/DP EDID dummy plug), remove ghost `Microsoft Basic Display Adapter` entries (Device Manager → *View → Show hidden devices*), or perform a fresh Windows install once your PCI/firmware layout is finalized.

### B. `system timers` (`VM::CLOCK`) — Keep HPET Enabled with Patched QEMU
With BarelyMetal QEMU Pass 1+2 (`HPET` at 14.31818 MHz + `TIMR` `PNP0100` PIT in DSDT), keep **`<timer name="hpet" present="yes"/>`** in `<clock>`. Disabling HPET (`present="no"`) hides `ACPI\PNP0103`, causing `VM::CLOCK` to flag a missing bare-metal timer. Verify inside Windows that both timers are present and healthy:

```powershell
Get-PnpDevice | Where-Object { $_.InstanceId -match "PNP0100|PNP0103" } | Format-Table Status,FriendlyName,InstanceId -AutoSize
```

### C. PAFish `"Checking operating system uptime using GetTickCount()..."`
This is **not** a hypervisor or timer leak. PAFish flags any Windows session with uptime under **12 minutes** (`GetTickCount() < 720000` ms) as a generic anti-sandbox heuristic. Leave the VM running for 12+ minutes and re-run PAFish—the check will pass cleanly.

---

## 6. Quick Diagnostic Reference

When isolating VFIO/GPU or KVM issues between a stock VM and a hardened VM:

- **Check whether a Code 43 is a hardware/PnP fault vs. a voluntary driver abort:**
  - Inside Windows: **Device Manager → GPU → Properties → Details → Problem status** (`00000000` = driver loaded and self-aborted; non-zero `NTSTATUS` = PnP/BAR/timeout failure) and **Event Viewer → System → `Kernel-PnP` Event ID `411`**.
- **Check host kernel logs for VFIO BAR/reset or `ignore_msrs=0` faults:**
  ```bash
  dmesg | grep -iE 'vfio|kvm|rdmsr|wrmsr|bar' | tail -n 40
  ```
- **Check BarelyMetal KVM module parameters & libvirt hook logs (AMD host; use `kvm_intel` on Intel hosts):**
  ```bash
  grep . /sys/module/kvm/parameters/ignore_msrs \
         /sys/module/kvm_amd/parameters/{tsc_compensate,tsc_exit_hw_overhead,rdpru,cpuid_passthrough} 2>/dev/null
  journalctl -t barelymetal-hook -n 20 --no-pager
  ```
- **Toggle runtime `cpuid_passthrough` or `tsc_compensate` without rebooting the host:**
  ```bash
  sudo ./hooks/cpuid-passthrough-ctl.sh status   # or: on | off
  echo 0 | sudo tee /sys/module/kvm_amd/parameters/tsc_compensate
  ```
  Always perform a full VM power-off and cold start after XML or module parameter changes.
