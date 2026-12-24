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

---

## 4. Quick Diagnostic Reference

When isolating VFIO/GPU or KVM issues between a stock VM and a hardened VM:

- **Check whether a Code 43 is a hardware/PnP fault vs. a voluntary driver abort:**
  - Inside Windows: **Device Manager → GPU → Properties → Details → Problem status** (`00000000` = driver loaded and self-aborted; non-zero `NTSTATUS` = PnP/BAR/timeout failure) and **Event Viewer → System → `Kernel-PnP` Event ID `411`**.
- **Check host kernel logs for VFIO BAR/reset or `ignore_msrs=0` faults:**
  ```bash
  dmesg | grep -iE 'vfio|kvm|rdmsr|wrmsr|bar' | tail -n 40
  ```
- **Rule out KVM TSC timing compensation at runtime (no host reboot required):**
  ```bash
  # Disable temporarily (use kvm_intel on Intel hosts)
  echo 0 | sudo tee /sys/module/kvm_amd/parameters/tsc_compensate
  ```
  Always perform a full VM power-off and cold start after XML or module parameter changes.
