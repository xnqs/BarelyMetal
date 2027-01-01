# BarelyMetalView (`xnqs/BarelyMetalView`) — Implementation Plan & TODO

> **Target Repo:** `/home/robert/gitrepos/xnqs/BarelyMetalView` *(single repo: `protocol/`, `guest/`, `host/`)*
> **Language & Stack:** C/C++20, CMake, Windows D3D11/DXGI (guest), Linux `mmap(PROT_READ)` + SDL3 + OpenGL 3.3 Core (host, Wayland & X11)
> **Phase 1 Target:** `1080p@120` Raw **BGRA** & **NV12** (universal NVIDIA/AMD/Intel) + independent **hardware cursor plane** (`COLOR`, `MONOCHROME`, `MASKED_COLOR`)
> **Deferred to Phase 2+:** Single-page 2 MiB hardware encode (`ID3D12VideoEncoder` / dynamic NVENC + AMF), optional audio ring (keep audio on QEMU `ich9-intel-hda` during PoC)
> **Architecture Reference:** [`barelymetal_view.md`](../barelymetal_view.md)

---

## P0 — Repository Bootstrap, Wire Protocol & Safety Test Harness

- [x] **Initialize `xnqs/BarelyMetalView` repository & CMake layout** *(Completed: [`CMakeLists.txt`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/CMakeLists.txt), [`cmake/mingw-w64-x86_64.cmake`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/cmake/mingw-w64-x86_64.cmake), `.gitignore`, [`README.md`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/README.md); verified GCC 16.2.1 Linux Release + ASan/UBSan & MinGW-w64 GCC 16.2.0 Windows cross-compile)*
  - **Files:** `CMakeLists.txt`, `cmake/mingw-w64-x86_64.cmake`, `.gitignore`, `README.md`
  - **Action:**
    - Configure top-level CMake with independent options: `-DBMV_BUILD_HOST=ON/OFF`, `-DBMV_BUILD_GUEST=ON/OFF`, `-DBMV_BUILD_TESTS=ON/OFF`.
    - Enable strict compiler flags (`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` on GCC/Clang; `/W4 /WX` on MSVC) and `-DBMV_ENABLE_SANITIZERS=ON` (`-fsanitize=address,undefined`) for protocol and host tests.
    - Verify cross-compilation toolchain (`x86_64-w64-mingw32-g++`) or native MSVC build path for `guest/`.

- [x] **Define binary wire protocol ([`protocol/include/bmv/protocol.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/protocol/include/bmv/protocol.h))**
  - **Action:**
    - Define fixed-width, packed/explicitly padded C11/C++20 structs with `static_assert(sizeof(...) == ...)` and `static_assert(offsetof(...) == ...)`:
      - `bmv_chunk_header_t` (64 B): `nonce`, `sig1`, `sig2`, `sig3`, `version`, `chunk_index`, `total_chunks`, `role`, `session_id`, `header_crc`
      - `bmv_mix64(uint64_t)` + three compile-time non-ASCII mixing constants (`K1`, `K2`, `K3`) and `bmv_verify_chunk_header()`
      - `bmv_format_t`: `BMV_FMT_RAW_BGRA`, `BMV_FMT_RAW_NV12`, `BMV_FMT_H264_ANNEXB` *(Phase 2)*, `BMV_FMT_HEVC_ANNEXB` *(Phase 2)*
      - `bmv_cursor_type_t`: `BMV_CURSOR_MONOCHROME`, `BMV_CURSOR_COLOR`, `BMV_CURSOR_MASKED_COLOR`
      - `bmv_slot_desc_t`, `bmv_cursor_state_t`, `bmv_control_block_t` (with cache-line-aligned `frame_seq` and `cursor_seq`, plus `ext_reserved[256]` for future audio/extensions)
    - Define hard safety bounds (`BMV_MAX_WIDTH = 7680`, `BMV_MAX_HEIGHT = 4320`, `BMV_MAX_SLOTS = 4`, `BMV_MAX_CHUNKS = 64`, `BMV_MAX_CURSOR_BYTES = 262144`, `BMV_CHUNK_SIZE = 2 MiB`, `BMV_CHUNK_DATA_OFFSET = 4096`).

- [x] **Implement lock-free seqlock & scatter-gather helpers ([`protocol/include/bmv/seqlock.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/protocol/include/bmv/seqlock.hpp))**
  - **Action:**
    - Provide `bmv::ring_write()` (guest writer across 2 MiB chunk payloads) and `bmv::ring_read()` (host `PROT_READ` reader across 2 MiB chunk payloads with strict bounds validation).
    - Implement copy-then-validate snapshot readers for `bmv_slot_desc_t` and `bmv_cursor_state_t` to eliminate TOCTOU hazards.

- [x] **Write protocol & ring-buffer unit tests ([`protocol/tests/test_protocol.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/protocol/tests/test_protocol.cpp))** *(Verified passing under both `Release` and `ASan` + `UBSan`)*
  - **Action:**
    - Verify `mix64` invariant pass/reject behavior, chunk scatter/gather across 2 MiB boundaries (including odd widths/strides), quad-buffer seqlock tear detection, cursor double-buffer switching, and malformed/out-of-bounds header rejection under `ASan` + `UBSan`.

---

## P1 — Windows Guest Producer (`guest/`)

- [x] **Implement `2 MiB` / `4 KiB` auto-fallback ring allocator ([`guest/src/mem_ring.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/mem_ring.hpp), [`guest/src/mem_ring.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/mem_ring.cpp))** *(Added automatic 4 KiB fallback after hitting Windows physical RAM fragmentation `err=1450` on `MEM_LARGE_PAGES`; works with zero `SeLockMemoryPrivilege` required)*
  - **Action:**
    - Query `GetLargePageMinimum()` and enable `SeLockMemoryPrivilege` on the process token (print clear diagnostic instructions for `secpol.msc` if missing).
    - Allocate Chunk 0 (Control + 2×256 KiB Cursor Shape buffers) + Data Chunks `1..N-1` sized for active resolution/format (`1080p` quad-buffered: 7 chunks NV12 / 17 chunks BGRA).
    - Generate per-session `session_id` + per-chunk `nonce` via `BCryptGenRandom()`, stamp data headers before Chunk 0 with `release` fence.
    - Register `SetConsoleCtrlHandler` to `SecureZeroMemory()` Chunk 0 + data chunk headers on clean exit or resolution reallocation.

- [x] **Implement DXGI Desktop Duplication & hardware cursor extractor ([`guest/src/dxgi_capture.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.hpp), [`guest/src/dxgi_capture.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.cpp))**
  - **Action:**
    - Create D3D11 device + `IDXGIOutputDuplication` (wrapped in lightweight RAII [`ComPtr<T>`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/com_ptr.hpp) compatible with both MSVC and MinGW).
    - Handle `DXGI_ERROR_WAIT_TIMEOUT` (idle screen → zero work), `DXGI_ERROR_ACCESS_LOST` (UAC, lock screen, fullscreen mode switch, resolution change → clean teardown & re-init with new `session_id` and chunk count).
    - Extract hardware cursor updates independently of frame pixels (`FrameInfo.LastMouseUpdateTime != 0`) into double-buffered Chunk 0 slots (`shape_seq & 1`).
    - Record up to 16 DXGI dirty rects per frame in `bmv_slot_desc_t`.

- [x] **Implement BGRA staging readback & D3D11 compute BGRA → NV12 converter ([`guest/src/nv12_convert.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/nv12_convert.hpp), [`guest/src/nv12_convert.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/nv12_convert.cpp))**
  - **Action:**
    - Support `--format bgra` (direct GPU → staging texture copy, 4:4:4 crisp desktop text) and `--format nv12` (default for 1080p@120+: full-range BT.709 D3D11 `cs_5_0` compute shader outputting Y + interleaved UV planes).
    - Tightly pack mapped planes into `slot = next_seq % slot_count` via `bmv::ring_write()`, populate `bmv_slot_desc_t`, issue `release` fence, and publish `frame_seq`.

- [x] **Guest CLI & stealth hygiene ([`guest/src/main.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/main.cpp))** *(Cross-compiled standalone `build-guest/guest/bmv-guest.exe` verified with `objdump -p`: zero Winsock/network DLLs, zero MinGW runtime DLLs, strictly inbox `ADVAPI32`/`bcrypt`/`d3d11`/`D3DCOMPILER_47`/`dxgi`/`KERNEL32`/`USER32`/UCRT)*
  - **Action:**
    - Support CLI flags: `--format nv12|bgra`, `--adapter <idx>`, `--output <idx>`, `--slots 2..4`, `--no-cursor`.
    - Audited PE imports: zero Winsock/network DLLs (`ws2_32.dll` not linked), zero kernel drivers, zero `OpenProcess`/debug privileges, zero static strings in ring memory.

---

## P2 — Linux Host Viewer (`host/`)

- [x] **Implement `PROT_READ` guest RAM opener & 2 MiB scanner ([`host/src/ram_scanner.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/ram_scanner.hpp), [`host/src/ram_scanner.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/ram_scanner.cpp))**
  - **Action:**
    - Support `--file <path>`, `--pid <qemu-pid>`, and `--vm <domain>` (`/run/libvirt/qemu/<domain>.pid`).
    - Strictly `mmap(..., PROT_READ, MAP_SHARED, fd, 0)` with `MADV_RANDOM`.
    - Scan 2 MiB boundaries for `bmv_verify_chunk_header()`, assemble `chunks[0 .. total_chunks - 1]`, and automatically re-scan on session exit/resize.

- [x] **Implement lock-free seqlock reader & adaptive vblank polling ([`host/src/frame_reader.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/frame_reader.hpp), [`host/src/frame_reader.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/frame_reader.cpp))** *(Verified end-to-end against scattered 2 MiB chunks in [`host/tests/test_host_pipeline.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/tests/test_host_pipeline.cpp) under both `Release` and `ASan` + `UBSan`)*
  - **Action:**
    - Read `frame_seq` and `cursor_seq` independently with `memory_order_acquire`.
    - Copy-then-validate all metadata fields against compile-time bounds before reading payload bytes into host staging buffers.
    - Verify `s2 - s1 < slot_count - 1` after frame copy and cursor double-buffer wrap checks.
    - Adaptive vblank-aligned `clock_nanosleep` (`<= 500 us`) + `--pin-core <cpu>` (`pthread_setaffinity_np`).

- [x] **Implement SDL3 + OpenGL 3.3 Core renderer (Wayland + X11) ([`host/src/renderer.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/renderer.hpp), [`host/src/renderer.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/renderer.cpp), [`host/src/gl_loader.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/gl_loader.hpp), [`host/src/main.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/main.cpp))** *(Built cleanly in both `Release` and `ASan`+`UBSan` against SDL3 3.4.22)*
  - **Action:**
    - Initialize SDL3 OpenGL 3.3 Core window with automatic Wayland/X11 selection, aspect-ratio letterboxing, `F11`/`Alt+Enter` borderless fullscreen, and immediate swap interval (`--vsync` optional).
    - Single-pass GLSL 330 Core shader supporting `RAW_BGRA`, full-range BT.709 `RAW_NV12`, and all 3 DXGI hardware cursor plane modes (`COLOR` alpha, `MONOCHROME` 1-bpp AND/XOR, `MASKED_COLOR` bitwise XOR).

---

## P3 — Integration, Verification & Host/Guest Setup Docs

- [x] **Document libvirt / QEMU `memfd` shared memory configuration** *(Added to [`BarelyMetalView/README.md`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/README.md) & [`barelymetal_view.md`](../barelymetal_view.md))*
  - **Action:**
    - Add exact libvirt XML snippet (`<memoryBacking><source type="memfd"/><access mode="shared"/></memoryBacking>` + permissions/group notes) and raw QEMU `-object memory-backend-memfd,...,share=on` snippet to `BarelyMetalView/README.md` and [`barelymetal_view.md`](../barelymetal_view.md).
    - Confirm zero regression in QEMU/OVMF/KVM behavior when `share=on` is enabled.

- [x] **End-to-end verification on BarelyMetal Windows 11 guest** *(Verified live in both `nv12` and `bgra` modes on X11 `radeonsi` in 4 KiB auto-fallback mode, including UAC/resolution-change recovery, seamless zero-flash 4 KiB page-migration rescan, odd/even `cursor_seq` seqlock over text/I-beam cursors, 1000 Hz `GetCursorPos` guest thread + `PerMonitorV2` DPI manifest, double-buffered GL PBOs, and 1-frame-in-flight `GLsync` fence + swap coalescing + `--borderless`/`Shift+F11` fixing X11 fullscreen cursor latency)*
  - **Action:**
    - Verified both **BGRA** and **NV12** modes on live Windows 11 VFIO guest + X11 host (`AMD Radeon 660M`).
    - Verified hardware cursor plane transitions (arrow ↔ I-beam over text) + low-latency fullscreen & borderless presentation.
    - Verified graceful recovery across Windows resolution switches (`1080p` ↔ `720p`), UAC secure desktop (`E_ACCESSDENIED`), and guest producer restarts.
    - *(Follow-up when testing on 120 Hz / Wayland setups: verify `1080p@120` + native Wayland driver path.)*

- [x] **Stealth & Anti-Detection Verification** *(Confirmed **0/84 in VMAware** while `BarelyMetalView` is actively streaming live!)*
  - **Action:**
    - Run **VMAware** (`vmaware --all`), **Al-Khaser**, and **Pafish** inside the guest while `BarelyMetalView` is actively streaming at `1080p@120` → confirm **0 regressions** (0/84 VMAware verified!).
    - Confirm via Process Hacker / TCPView / Device Manager: zero network sockets opened by guest producer, zero `1AF4` PCI devices, zero extra kernel drivers, Secure Boot + HVCI enabled.

- [x] **Early-boot Windows Service & Secure Desktop capture ([`guest/src/service.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/service.hpp), [`guest/src/service.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/service.cpp), [`guest/src/dxgi_capture.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.cpp), [`guest/src/mem_ring.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/mem_ring.hpp))**
  - **Action:**
    - Added `--install-service`, `--uninstall-service`, `--service`, `--worker`, and `--service-name` (`BMVDisplaySvc`, `LocalSystem`, `SERVICE_AUTO_START`, restart-on-failure recovery).
    - Session 0 service duplicates its `LocalSystem` token into `WTSGetActiveConsoleSessionId()` and supervises `bmv-guest.exe --worker` across `SERVICE_CONTROL_SESSIONCHANGE` (Logon / Fast User Switching / Logoff) with a cross-session `Global\` graceful-stop event.
    - Attached both DXGI capture thread and 1000 Hz cursor thread to `OpenInputDesktop(MAXIMUM_ALLOWED)` + `SetThreadDesktop()` (with `UOI_NAME` idle desktop-switch detection) so **User Selection / Logon**, **Lock Screen**, **`Ctrl+Alt+Del`**, and **UAC Secure Desktop** are captured transparently.
    - Added `MemRing::matches()` to reuse the pinned 2 MiB `MEM_LARGE_PAGES` ring across desktop switches when resolution is unchanged (zero host re-scan, zero black flash).
    - Cross-compiled cleanly with zero warnings and verified zero new DLL imports via `objdump -p`.

- [x] **Idle atmospheric starfield & `"Waiting for guest..."` HUD ([`host/src/renderer.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/renderer.cpp), [`host/src/main.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/main.cpp))**
  - **Action:**
    - Added 3-layer procedural GLSL 330 Core midnight-blue starfield (randomly dispersing pinpoint white stars with smooth fade-in/out & twinkle) rendered at 60 FPS while decoupled RAM scanning stays at 350 ms.
    - Added zero-dependency proportional 10 px bitmap glyph texture (`GL_R8`) for a bottom-left `"Waiting for guest..."` HUD with animated ellipsis, drop shadow, and pulsing status dot.

---

## P4 — Phase 2 & Future Extensions

- [x] **Single-Page 2 MiB Hardware Encode (`H264_ANNEXB` / `HEVC_ANNEXB`) & VA-API/NVDEC Decode** *(Implemented & live-verified smooth in-game on Windows 11 VFIO + AMD Radeon 660M VA-API host!)*
  - **Files:** [`guest/src/hw_encoder.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/hw_encoder.hpp), [`guest/src/hw_encoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/hw_encoder.cpp), [`guest/src/mem_ring.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/mem_ring.cpp), [`guest/src/dxgi_capture.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.cpp), [`host/src/video_decoder.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/video_decoder.hpp), [`host/src/video_decoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/video_decoder.cpp), [`host/src/frame_reader.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/frame_reader.cpp), [`host/src/renderer.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/renderer.cpp), [`host/tests/test_host_pipeline.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/tests/test_host_pipeline.cpp)
  - **Completed:**
    - Single-page 2 MiB inline Chunk 0 ring (`total_chunks == 1`, `4 × 384,000 B` slots = `1.536 MB <= BMV_INLINE_RING_SIZE`, verified in `test_single_page_2m_inline_encoded_ring` under `Release` & `ASan`+`UBSan`).
    - Universal NVIDIA NVENC / AMD AMF / Intel QSV guest encoder via D3D11 `VideoProcessor` (triple-buffered VRAM NV12 pool, zero CPU pixel readback) + Media Foundation Hardware MFT (`AVLowLatencyMode`, 0 B-frames, tight VBV CBR `--bitrate 25` default, `--gop 30` IDR cadence; only inbox `MFPlat.DLL` + `ole32.dll` added).
    - Linux host low-latency FFmpeg **VA-API** (`/dev/dri/renderD128` fallback) / **NVDEC** / slice-threaded CPU decoder with in-order encoded ring draining, IDR keyframe gating, and exact studio BT.709 limited-range NV12 → RGB shader conversion.
    - Eliminated guest-side 3D game jitter via immediate `dupl_->ReleaseFrame()` directly after copying into `vp_src_tex_`, pre-`AcquireNextFrame` high-res timer pacing (`--max-fps`), `IDXGIDevice::SetGPUThreadPriority(-1)`, and adaptive cursor polling (250 Hz desktop / 60 Hz hidden in-game).
- [x] **Direct Native Vendor Encoders (`nvEncodeAPI64.dll` for NVIDIA + `amfrt64.dll` for AMD, MF MFT fallback for Intel)** *(Implemented & live-verified great on Windows 11 VFIO NVIDIA at `p3` + `50 Mbps` HEVC inside a single 2 MiB page!)*
  - **Files:** [`third_party/nvenc/nvEncodeAPI.h`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/third_party/nvenc/nvEncodeAPI.h), [`third_party/amf/`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/third_party/amf), [`guest/src/nvenc_encoder.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/nvenc_encoder.hpp), [`guest/src/nvenc_encoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/nvenc_encoder.cpp), [`guest/src/amf_encoder.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/amf_encoder.hpp), [`guest/src/amf_encoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/amf_encoder.cpp), [`guest/src/hw_encoder.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/hw_encoder.hpp), [`guest/src/hw_encoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/hw_encoder.cpp), [`guest/src/dxgi_capture.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.cpp), [`guest/src/main.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/main.cpp), [`host/src/frame_reader.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/frame_reader.cpp), [`host/src/video_decoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/video_decoder.cpp)
  - **Completed:**
    - Vendored MIT-licensed header-only NVENC 12.1 (`FFmpeg/nv-codec-headers` `n12.1.14.0`) and GPUOpen AMF headers; dynamically loaded `nvEncodeAPI64.dll` and `amfrt64.dll` via `LoadLibraryW` with automatic `DXGI_ADAPTER_DESC::VendorId` dispatch (`0x10DE` → NVENC, `0x1002` → AMF, automatic MF HW MFT fallback for Intel/older drivers) and CLI overrides `--encoder auto|nvenc|amf|mf`, `--preset p1..p7` (default `p3`), and `--no-intra-refresh`.
    - Direct BGRA texture input (`NV_ENC_BUFFER_FORMAT_ARGB` / `AMF_SURFACE_BGRA`) with Studio BT.709 VUI/color profile matching `bmv-host`'s VA-API DMA-BUF shader, completely eliminating `ID3D11VideoProcessor` / `VideoProcessorBlt` on native paths.
    - Configured `ULTRA_LOW_LATENCY`, 0 B-frames, `CBR` + tight VBV (`160–260 KiB`), `zeroReorderDelay = 1`, `lowDelayKeyFrameScale = 1`, and Cyclic Intra-Refresh (CIR) + periodic attach IDRs (verified clean at 50 Mbps HEVC `p3` inside the 384 KiB single-page inline slots).
    - Added 250 ms idle settling IDR + dropped-frame retry + `<= 1.0 s` wall-clock IDR ceiling + `75%` vblank wakeup + interactive Console QuickEdit disable on guest, and fixed host 4-slot ring in-order drain off-by-one (`<= slot_count - 1`) + buffered IDR attach/recovery scan (instant idle attach with zero window moving, zero game-launch/window-switch freezes).
    - Verified zero new static PE DLL imports (`objdump -p`), `0` `__cxa_pure_virtual` devirtualizations, and `ctest` 2/2 passing in Release & `ASan`+`UBSan`.
- [x] **Host Zero-Copy VA-API → OpenGL DMA-BUF Interop (`vaExportSurfaceHandle` → `EGLImage`)** *(Implemented & live-verified butter-smooth at `~0.7%` host & guest CPU on AMD Radeon 660M `radeonsi` X11 EGL!)*
  - **Files:** [`host/src/dmabuf_frame.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/dmabuf_frame.hpp), [`host/src/video_decoder.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/video_decoder.hpp), [`host/src/video_decoder.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/video_decoder.cpp), [`host/src/renderer.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/renderer.hpp), [`host/src/renderer.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/renderer.cpp), [`host/src/gl_loader.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/gl_loader.hpp), [`host/src/main.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/src/main.cpp), [`host/CMakeLists.txt`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/host/CMakeLists.txt)
  - **Completed:**
    - Exported decoded VA-API surfaces directly via `vaExportSurfaceHandle` (`VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2` + `VA_EXPORT_SURFACE_SEPARATE_LAYERS` → `DRM_FORMAT_R8` Y + `DRM_FORMAT_GR88` UV with DRM format modifiers).
    - Imported directly into dedicated `GL_TEXTURE_2D` targets via `SDL_HINT_VIDEO_FORCE_EGL=1` (with automatic GLX/PBO fallback) + `eglCreateImageKHR(EGL_LINUX_DMA_BUF_EXT)` + `glEGLImageTargetTexture2DOES`, closing POSIX FDs immediately and retiring the previous frame's `EGLImage`s + `AVFrame` ref cleanly after `frame_fence_`.
    - Added `u_uv_scale` + `u_uv_max` edge clamping in the GLSL 330 Core shader to cleanly crop macroblock-aligned VA-API surfaces (e.g., `1920x1088` → `1920x1080`) with zero bottom-row linear bleed, plus `--no-dmabuf` CLI override.
    - Verified both Release and `ASan`+`UBSan` builds (`ctest` 2/2 passing) and live-verified `~0.7%` host CPU usage on X11 `radeonsi`.
- [x] **Optional Alternative Capture Backends (`--capture wgc` & opt-in `--capture nvfbc`)** *(Implemented & live-verified on Windows 11 VFIO — `--capture wgc` works cleanly and `--capture nvfbc` cleanly falls back to DXGI on consumer GeForce; `--capture dxgi` remains default for best latency & decoupled hardware cursor)*
  - **Files:** [`guest/src/wgc_backend.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/wgc_backend.hpp), [`guest/src/wgc_backend.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/wgc_backend.cpp), [`guest/src/nvfbc_backend.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/nvfbc_backend.hpp), [`guest/src/nvfbc_backend.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/nvfbc_backend.cpp), [`guest/src/dxgi_capture.hpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.hpp), [`guest/src/dxgi_capture.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/dxgi_capture.cpp), [`guest/src/main.cpp`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/src/main.cpp), [`guest/CMakeLists.txt`](file:///home/robert/gitrepos/xnqs/BarelyMetalView/guest/CMakeLists.txt)
  - **Completed:**
    - Implemented free-threaded `--capture wgc` (`CreateFreeThreaded`, 2-buffer pool, Win11 yellow border disabled, native cursor with separate cursor plane cleared to avoid double cursors, zero new static DLL imports, automatic DXGI fallback on `WinSta0\Winlogon`).
    - Implemented opt-in `--capture nvfbc` (`LoadLibraryW(L"NvFBC64.dll")` + optional `-DBMV_NVFBC_SDK_DIR` official SDK header support, explicit Quadro/Workstation entitlement diagnostic and automatic DXGI fallback on consumer GeForce GPUs).
    - Verified zero new static PE imports via `objdump -p` and moved external COM/NvFBC ABI interfaces into named external-linkage namespaces (`wgc_abi` / `nvfbc_abi`) to prevent GCC 16 `-O3` `__cxa_pure_virtual` devirtualization.
- [ ] **Optional Audio Transport Evaluation**
  - **Action:** Decide whether QEMU `ich9-intel-hda` → PipeWire/PulseAudio is sufficient or if an optional WASAPI loopback PCM ring should be exposed via `bmv_control_block_t::ext_reserved`.
