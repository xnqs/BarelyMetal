# BarelyMetalView — Stealth Out-of-Band Display Transport (`xnqs/BarelyMetalView`)

**BarelyMetalView** is a zero-`ivshmem`, zero-socket, zero-kernel-driver display viewer for the BarelyMetal KVM/QEMU stack. It delivers sub-millisecond frames and an independent hardware cursor plane from a VFIO Windows guest to a Linux host (Wayland & X11) by having the host read a lock-free ring buffer directly out of QEMU's shared guest RAM backing (`PROT_READ` only).

> [!NOTE]
> **Status:** **Phase 1, Phase 2 & Phase 3 (Direct Native NVENC/AMF + Zero-Copy DMA-BUF + WGC/NvFBC) live-verified on Windows 11 VFIO (`0/84` VMAware, `~0.7%` host & guest CPU, 50 Mbps HEVC `p3` inside 1 × 2 MiB page)** — Supports both universal **Raw BGRA/NV12** and **Single-Page 2 MiB Hardware H.264/HEVC** via **direct native NVIDIA NVENC (`nvEncodeAPI64.dll`)** & **direct native AMD AMF (`amfrt64.dll`)** (direct BGRA input, zero `VideoProcessorBlt`, `ULTRA_LOW_LATENCY`, Cyclic Intra-Refresh, `--preset p1..p7`, plus Media Foundation HW MFT fallback for Intel QSV) and Linux FFmpeg VA-API **zero-copy DMA-BUF → EGLImage** / NVDEC decode, DXGI/WGC/NvFBC capture backends, instant idle-attach settling IDR, early-boot `LocalSystem` Secure Desktop service (Logon/Lock/`Ctrl+Alt+Del`/UAC), smooth in-game frame pacing, and idle dark-blue starfield HUD. See [`plans/view_todo.md`](./plans/view_todo.md).
> **Target Repository:** [`xnqs/BarelyMetalView`](https://github.com/xnqs/BarelyMetalView) (`/home/robert/gitrepos/xnqs/BarelyMetalView`)

---

## 1. Design Goals & Anti-Detection Profile

| Property | BarelyMetalView | Stock Looking Glass (`ivshmem` + SPICE) |
| :--- | :--- | :--- |
| **Virtual PCI Devices** | **None** (zero `1AF4:1110`) | Red Hat `1AF4:1110` (`ivshmem-plain`) |
| **Windows Kernel Drivers** | **None** (Secure Boot + HVCI + DSE ON) | `virtio-win` `ivshmem.sys` |
| **Network Sockets / Channels** | **None** (zero UDP/TCP/SPICE/`vioserial`) | SPICE channel / clipboard / input |
| **Host Writes to Guest RAM** | **Never** (`PROT_READ` MMU-enforced) | Shared read/write memory |
| **Static Magic Strings in RAM** | **None** (random per-boot nonce + 192-bit `mix64` invariant) | Static `LGMP` / IVSHMEM header signatures |
| **VM-Exits / Hypercalls** | **None** (adaptive vblank-aligned host polling on housekeeping core) | Optional interrupts / SPICE I/O |
| **GPU Vendor Support** | **NVIDIA, AMD, Intel** (Phase 1 Raw BGRA/NV12; Phase 2 D3D12 Video / NVENC / AMF) | DXGI (all vendors) |
| **Input Strategy** | Paired with QEMU **`evdev` (`input-linux`)** → spoofed USB HID / PS/2 | SPICE input (`spice-vdagent`) |

---

## 2. Repository Structure (`xnqs/BarelyMetalView`)

A single repository keeps the binary wire protocol as a single source of truth while allowing Host (Linux) and Guest (Windows) targets to build independently:

```text
BarelyMetalView/
├── CMakeLists.txt
├── cmake/
│   └── mingw-w64-x86_64.cmake      # Optional Linux -> Windows cross-compile toolchain
├── protocol/
│   ├── include/bmv/
│   │   ├── protocol.h              # Shared C11/C++20 ABI structs, enums, static_asserts, mix64 invariant
│   │   └── seqlock.hpp             # Lock-free acquire/release & bounded snapshot-then-validate helpers
│   └── tests/
│       └── test_protocol.cpp       # Layout, ABI, ring scatter-gather, and seqlock tests (ASan/UBSan)
├── guest/                          # Windows 10/11 C++20 producer
│   ├── CMakeLists.txt
│   └── src/
│       ├── bmv_guest.manifest      # asInvoker + PerMonitorV2 DPI awareness
│       ├── bmv_guest.rc            # Embedded VS_VERSION_INFO + manifest resource
│       ├── com_ptr.hpp             # Lightweight RAII ComPtr (MinGW + MSVC compatible)
│       ├── main.cpp                # Headless producer lifecycle + clean header zeroing on exit
│       ├── mem_ring.hpp/.cpp       # 2 MiB MEM_LARGE_PAGES allocator + automatic 4 KiB fallback
│       ├── dxgi_capture.hpp/.cpp   # IDXGIOutputDuplication (default) + WGC/NvFBC dispatch, paced capture, Secure Desktop, 250/60 Hz cursor
│       ├── wgc_backend.hpp/.cpp    # [Phase 3] Free-threaded Windows.Graphics.Capture backend (dynamic WinRT, Win11 borderless, DXGI Secure Desktop fallback)
│       ├── nvfbc_backend.hpp/.cpp  # [Phase 3] Opt-in dynamic NvFBC64.dll backend (Quadro/Workstation/vGPU + graceful DXGI fallback)
│       ├── hw_encoder.hpp/.cpp     # [Phase 2/3] Vendor auto-dispatch facade (Native NVENC / Native AMF / MF HW MFT fallback) -> single 2 MiB Chunk 0 ring
│       ├── nvenc_encoder.hpp/.cpp  # [Phase 3] Direct native NVIDIA nvEncodeAPI64.dll (direct BGRA, P1..P7 ULTRA_LOW_LATENCY, CIR)
│       ├── amf_encoder.hpp/.cpp    # [Phase 3] Direct native AMD amfrt64.dll (direct BGRA, ULTRA_LOW_LATENCY, CIR)
│       ├── nv12_convert.hpp/.cpp   # Vendor-agnostic D3D11 compute shader BGRA -> NV12 + staging readback
│       └── service.hpp/.cpp        # LocalSystem Session 0 -> Console Session worker (Logon/Lock/Ctrl+Alt+Del/UAC)
├── third_party/                    # MIT-licensed header-only upstream NVENC 12.1 & AMD AMF headers (dynamically loaded)
└── host/                           # Linux C++20 viewer (Wayland + X11)
    ├── CMakeLists.txt
    ├── src/
    │   ├── dmabuf_frame.hpp        # [Phase 3] Move-only RAII DRM PRIME DMA-BUF + AVFrame ref holder
    │   ├── gl_loader.hpp           # Minimal OpenGL 3.3 Core proc loader via SDL_GL_GetProcAddress
    │   ├── main.cpp                # CLI (--vm/--pid/--file, --fullscreen/--borderless, --sw-decode, --no-dmabuf) + in-order drain
    │   ├── ram_scanner.hpp/.cpp    # PROT_READ mmap of QEMU memfd/file + 2 MiB / 4 KiB invariant scan
    │   ├── frame_reader.hpp/.cpp   # Seqlock frame (latest raw / in-order encoded) + odd/even cursor reader
    │   ├── video_decoder.hpp/.cpp  # [Phase 2/3] Low-latency FFmpeg VA-API (DMA-BUF export) / NVDEC / CPU H.264 & HEVC decoder
    │   └── renderer.hpp/.cpp       # SDL3 EGL/GL3.3 Core (DMA-BUF EGLImage zero-copy, PBOs, GLsync fence, BGRA/NV12 + XOR cursor + starfield HUD)
    └── tests/
        └── test_host_pipeline.cpp  # End-to-end 2 MiB, 4 KiB migration, cursor seqlock, and single-page inline ring tests
```

---

## 3. Memory Architecture & Wire Protocol (`v1`)

### A. Guest Memory Backing (No 1 GiB HugePages & No `SeLockMemoryPrivilege` Required)
- **Host side:** Works with standard **4 KiB `memfd`** (`<memoryBacking><source type="memfd"/><access mode="shared"/></memoryBacking>`), **2 MiB**, or **1 GiB** `hugetlbfs` backing files. Host maps the backing file **`PROT_READ`** only.
- **Guest side (`--pages auto|2m|4k`, default `auto`):**
  - **2 MiB mode (`MEM_LARGE_PAGES`):** Tried first when `SeLockMemoryPrivilege` is granted and Windows has contiguous 2 MiB free runs (`< 1 ms` host scan).
  - **Automatic 4 KiB fallback (fragmentation-proof & zero-privilege):** If Windows physical RAM is fragmented (`ERROR_NO_SYSTEM_RESOURCES` / `1450`) or `SeLockMemoryPrivilege` isn't granted, `bmv-guest` seamlessly falls back to standard 4 KiB `VirtualAlloc` + best-effort `VirtualLock` (`64 B` header + `4,032 B` payload per 4 KiB page; cursor slots in chunks `1..132`, frame ring in `133..N-1`). The host runs Pass 1 at 2 MiB stride (`< 1 ms`) and automatically falls back to Pass 2 at 4 KiB stride (`~40 ms` one-time scan with a 2-word pre-filter), validating every touched 4 KiB page's `session_id` & `chunk_index` on read to auto-heal if Windows ever migrates a page.

### B. Zero-Static-Signature Chunk Discovery
Every 2 MiB chunk begins with a 64-byte `bmv_chunk_header_t`:
- `nonce`: per-session random 64-bit value (`BCryptGenRandom`) salted per `chunk_index`.
- `sig1 = mix64(nonce ^ K1)`, `sig2 = mix64(sig1 ^ K2)`, `sig3 = mix64(sig2 ^ K3)` — a 192-bit mathematical invariant ($2^{-192}$ false-positive rate) with **zero static strings** in guest RAM.
- Host scans the backing file in **2 MiB steps** (8,192 checks for 16 GiB RAM → `< 1 ms`) to map `chunks[0 .. total_chunks - 1]`.

### C. Chunk 0 (Control + Cursor Plane + Phase 2 Encode Ring)
- `0x0000` (`64 B`): `bmv_chunk_header_t` (`role = CONTROL`)
- `0x0040` (`4032 B`): `bmv_control_block_t`
  - Cache-line-aligned atomic `frame_seq` and independent atomic `cursor_seq`
  - Active mode metadata (`width`, `height`, `refresh_mhz`, `format`, `slot_count`, `slot_bytes`)
  - 4 × `bmv_slot_desc_t` (`seq`, `width`, `height`, `stride_y`, `stride_uv`, `payload_bytes`, `timestamp_qpc`, `dirty_rect_count`, `dirty_rects[16]`, `format`, `flags`)
  - `bmv_cursor_state_t` (`x`, `y`, `visible`, `shape_seq`, `shape_type`, `shape_w`, `shape_h`, `shape_pitch`, `hot_x`, `hot_y`, `shape_bytes`)
  - `ext_reserved[256]`: zeroed extension block reserved for optional future audio ring (deferred past PoC)
- `0x1000` (`512 KiB`): Double-buffered cursor shape slots (`2 × 256 KiB`, supporting `COLOR`, `MONOCHROME` AND/XOR, and `MASKED_COLOR` XOR cursors)
- `0x81000` (`~1.5 MiB`): Reserved for **Phase 2** single-page hardware-encoded bitstream slots (`total_chunks == 1`)

### D. Data Chunks `1 .. N-1` (Phase 1 Raw BGRA / NV12)
- Each data chunk reserves `4096 B` for alignment + header (`BMV_CHUNK_DATA_OFFSET = 0x1000`), leaving `2,093,056 B` of 4 KiB-aligned payload space per chunk.
- **Target `1080p@120` footprints (quad-buffered, 4 slots):**
  - **Raw NV12 (`3.11 MB/frame`, `373 MB/s`):** 6 data chunks + 1 control chunk = **7 × 2 MiB (14 MiB)**
  - **Raw BGRA (`8.29 MB/frame`, `995 MB/s`):** 16 data chunks + 1 control chunk = **17 × 2 MiB (34 MiB)**

---

## 4. C++20 Memory-Safety Guardrails

1. **MMU-enforced `PROT_READ` on host:** A host viewer bug physically cannot mutate guest RAM.
2. **Copy-then-validate TOCTOU defense:** All metadata (`width`, `height`, `stride`, `payload_bytes`, `chunk_idx`, `cursor_*`, `dirty_rect_count`) is copied once into local stack variables and bounds-checked against hard compile-time limits (`MAX_WIDTH = 7680`, `MAX_HEIGHT = 4320`, `MAX_CURSOR_BYTES = 262144`, `slot_bytes`) before any offset calculation or `memcpy`.
3. **Seqlock wrap verification:** Host reads `s1 = atomic_load_acquire(frame_seq)`, copies slot bytes into a host staging buffer, then verifies `s2 = atomic_load_acquire(frame_seq)` satisfies `(s2 - s1) < (slot_count - 1)` before uploading to the GPU (discarding/retrying on overlap).
4. **RAII & Sanitizers:** Zero raw owning pointers, zero per-frame heap allocations, `std::span` everywhere, strict warnings (`-Wall -Wextra -Wpedantic -Wconversion -Werror`), and `ASan` + `UBSan` on protocol/host test suites.

---

## 5. Phased Roadmap

- **Phase 1 (PoC — Universal GPU Raw Transport, `1080p@120` + Cursor):**
  - Shared `protocol.h` + unit tests (`ASan`/`UBSan`)
  - Windows Guest DXGI Desktop Duplication producer (`RAW_BGRA` + D3D11 compute `RAW_NV12`) + independent hardware cursor plane
  - Linux Host `PROT_READ` scanner + SDL3 (Wayland & X11) + OpenGL 3.3 Core renderer with NV12 shader & hardware cursor compositing (`COLOR`, `MONOCHROME`, `MASKED_COLOR`)
  - End-to-end latency, CPU jitter, and VMAware / stealth verification
- **Phase 2 (Single-Page 2 MiB Hardware Encode — Completed & Live-Verified):**
  - Implemented unified D3D11 `VideoProcessor` (triple-buffered NV12 in VRAM, zero CPU pixel readback) + Media Foundation Hardware MFT (`H264_ANNEXB` / `HEVC_ANNEXB` across NVIDIA NVENC, AMD AMF, and Intel QSV) writing directly into Chunk 0's `~1.5 MiB` inline ring (`total_chunks == 1`, `4 × 384,000 B` slots).
  - Implemented Linux host low-latency FFmpeg **VA-API / NVDEC / CPU** decode with in-order ring draining, IDR keyframe gating, studio BT.709 limited-range shader path, immediate DXGI `ReleaseFrame()`, paced capture (`--max-fps`), and adaptive cursor polling (250 Hz desktop / 60 Hz hidden in-game) for smooth 3D gameplay.
- **Phase 3 (Completed & Live-Verified — Zero-Copy & Native Silicon Optimization):**
  - **Direct Native NVENC (`nvEncodeAPI64.dll`) + AMD AMF (`amfrt64.dll`) (Completed & Live-Verified — `p3` @ 50 Mbps HEVC):** Dynamic `LoadLibraryW` backends (vendored MIT header-only NVENC 12.1 & GPUOpen AMF headers, zero static vendor DLL imports) auto-dispatched via `DXGI_ADAPTER_DESC::VendorId` (`--encoder auto|nvenc|amf|mf`, `--preset p1..p7`, `--no-intra-refresh`). Feeds DXGI BGRA directly into encoder silicon (eliminating `ID3D11VideoProcessor` / `VideoProcessorBlt`), enabling `ULTRA_LOW_LATENCY`, tight VBV, Cyclic Intra-Refresh (CIR), 250 ms idle settling IDR (instant zero-movement host attach & self-healing after window switches), dropped-frame retry, `75%` vblank wakeup, interactive Console QuickEdit deadlock protection, and host 4-slot ring off-by-one + buffered IDR attach scan (keeping Media Foundation HW MFT as automatic fallback for Intel QSV / older drivers).
  - **Host Zero-Copy VA-API → OpenGL DMA-BUF Interop (Completed & Live-Verified — `~0.7%` Host CPU):** Export decoded VA-API surfaces directly via `vaExportSurfaceHandle` (`DRM_PRIME_2`, separate `R8`/`GR88` layers with DRM modifiers) → `eglCreateImageKHR` → `glEGLImageTargetTexture2DOES` on both Wayland & X11 (`SDL_HINT_VIDEO_FORCE_EGL=1` with automatic GLX/PBO fallback), with `u_uv_scale`/`u_uv_max` macroblock-alignment cropping and `GLsync`-synchronized surface retirement.
  - **Optional Capture Backends (`WGC` / `NvFBC` — Completed & Live-Verified):** Implemented `--capture wgc` (free-threaded `Windows.Graphics.Capture`, dynamic `combase.dll`/`d3d11.dll` WinRT resolution, Win11 border removal, native cursor with separate cursor plane suppression, automatic DXGI fallback on Secure Desktop) and opt-in `--capture nvfbc` (dynamic `NvFBC64.dll` loader with optional `-DBMV_NVFBC_SDK_DIR` official SDK support and graceful DXGI fallback on consumer GeForce GPUs). DXGI remains default for lowest latency and decoupled hardware cursor plane.
  - **Optional Audio Transport Evaluation:** Decide whether to keep audio on QEMU `ich9-intel-hda` → PipeWire/PulseAudio or enable an optional WASAPI loopback PCM ring via `ext_reserved`.

---

## 6. Quick Libvirt / QEMU Shared Memory Setup

Add shared `memfd` backing to your domain XML (no `ivshmem` and no 1 GiB static hugepages required):

```xml
<memoryBacking>
  <source type="memfd"/>
  <access mode="shared"/>
</memoryBacking>
```

- **Permissions note:** To let `bmv-host` open `/proc/<qemu-pid>/fd/<memfd>` as your desktop user without `root`, either run QEMU as your desktop user in `/etc/libvirt/qemu.conf` (`user = "<your-user>"`) or use an explicit `memory-backend-file` in `/dev/shm` / `/dev/hugepages` with group read permission (`chmod 640`) and pass `--file <path>`.
- **Windows guest (Recommended — Early-Boot Service):** Copy `bmv-guest.exe` to `C:\Program Files\BarelyMetalView\bmv-guest.exe` and run once from an Administrator PowerShell:
  ```powershell
  # Recommended: single-page 2 MiB HW encode (NVIDIA NVENC / AMD AMF / Intel QSV)
  & "C:\Program Files\BarelyMetalView\bmv-guest.exe" --install-service --format hevc --bitrate 25 --gop 30
  # Or raw uncompressed NV12:
  & "C:\Program Files\BarelyMetalView\bmv-guest.exe" --install-service --format nv12
  ```
  Installs & starts `BMVDisplaySvc` (`LocalSystem`, `SERVICE_AUTO_START`), capturing **User Selection / Logon**, **Lock Screen**, **`Ctrl+Alt+Del`**, and **UAC** via `OpenInputDesktop()`/`SetThreadDesktop()` while reusing the same `MemRing` across desktop switches (preserving boot-time 2 MiB `MEM_LARGE_PAGES`). Remove anytime with `--uninstall-service`.
- **Windows guest (Interactive):** Run `bmv-guest.exe --format nv12` (or `--format bgra`) directly with zero privileges required (automatic `2 MiB → 4 KiB` fallback).
- **Linux host:** Run `./build-host-release/host/bmv-host --vm <domain> --pin-core <housekeeping-cpu>` (add `--borderless` or press `Shift+F11` on X11 if needed).

