# Analysis: overlay_inner.exe

## Table of Contents

- [1. PE Metadata (pefile)](#1-pe-metadata-pefile)
- [2. `.vlizer` Section Analysis](#2-vlizer-section-analysis)
- [3. Categorized Meaningful Strings](#3-categorized-meaningful-strings)
- [4. File Paths (all unique, backslash / drive-letter)](#4-file-paths-all-unique-backslash-drive-letter)
- [5. IP Addresses, Hostnames, and URLs](#5-ip-addresses-hostnames-and-urls)
- [6. Registry Keys](#6-registry-keys)
- [7. DLL Names](#7-dll-names)
- [8. Summary — What This Binary Appears to Be](#8-summary-what-this-binary-appears-to-be)

---

- **File:** `overlay_inner.exe` — 31,316,116 bytes (29.87 MiB)
- **Strings file:** `overlay_inner.exe.strings.txt` — 2,121,261 bytes; 293,189 entries excl. header, 236,509 unique, 4,711 meaningful (len ≥8, non-hex, noise-filtered — see §3)
- **Method:** Python + `pefile` (sections/imports/resources/overlay), SHA/entropy per section, regex categorization of strings. Overlay XOR-decrypt derived in-script (see §1.3).

> **Headline structure:** a ~17.6 MiB mapped VMProtect-style image (`.text/.rdata/.data` + 11.8 MiB `.vlizer`) **plus 13,682,424 bytes of unmapped appended overlay** that XOR-decodes (repeating 4-byte key `FF D0 C7 DD`) to a complete PyInstaller/Python 3.11 onefile app (`UtilityHost.exe`). The outer native code is a licensing/HWID/anti-VM loader-guard (strings: `apiKey`, `hwid_info`, `key_exchange`, `netguard_*`, `risk_*`, `vmachine_*`); the inner Python app is most plausibly the overlay UI it launches after validation.

## 1. PE Metadata (pefile)

- **Machine:** `0x8664 (AMD64 (x64))`
- **TimeDateStamp:** `1793142547` (2026-10-27T23:09:07+00:00)
- **ImageBase:** `0x140000000`
- **AddressOfEntryPoint:** RVA `0xb21f0` → VA `0x1400b21f0` (in section `.text`)
- **Subsystem:** `3` (WINDOWS_CUI)
- **SizeOfImage:** `0x10db000` (17,674,240)
- **SizeOfHeaders:** `0x400`; **CheckSum:** `0x10d7b1c`; **DllCharacteristics:** `0x8120`; **Characteristics:** `0x23`
- **NumberOfSections:** 8; **NumberOfRvaAndSizes:** 16
- **TLS directory:** True; **Debug directory:** True
- **Overlay (pefile `get_overlay_data_start_offset()`):** `0x10d119c` (17,633,692) — appended data after last section, size 13,682,424 bytes (43.7% of file), entropy 7.998

### 1.1 Sections

| # | Name | VA (RVA) | Virtual Size | Raw Size | Raw Ptr | Characteristics | Flags | Entropy |
|---|---|---|---|---|---|---|---|---|
| 1 | `.text` | `0x1000` | `0xfc2b4` (1,032,884) | `0xfc400` (1,033,216) | `0x400` | `0x60000020` | CODE, EXECUTE, READ | 6.604 |
| 2 | `.rdata` | `0xfe000` | `0x2db7c` (187,260) | `0x2dc00` (187,392) | `0xfc800` | `0x40000040` | INITIALIZED_DATA, READ | 5.956 |
| 3 | `.data` | `0x12c000` | `0x458218` (4,555,288) | `0x455000` (4,542,464) | `0x12a400` | `0xc0000040` | INITIALIZED_DATA, READ, WRITE | 7.198 |
| 4 | `.pdata` | `0x585000` | `0x6654` (26,196) | `0x6800` (26,624) | `0x57f400` | `0x40000040` | INITIALIZED_DATA, READ | 5.978 |
| 5 | `.fptable` | `0x58c000` | `0x100` (256) | `0x200` (512) | `0x585c00` | `0xc0000040` | INITIALIZED_DATA, READ, WRITE | -0.000 |
| 6 | `.rsrc` | `0x58d000` | `0x1e0` (480) | `0x200` (512) | `0x585e00` | `0x40000040` | INITIALIZED_DATA, READ | 4.718 |
| 7 | `.reloc` | `0x58e000` | `0xb50` (2,896) | `0x0` (0) | `0x586000` | `0x42000040` | INITIALIZED_DATA, DISCARDABLE, READ | 0.000 |
| 8 | `.vlizer` | `0x58f000` | `0xb4b200` (11,842,048) | `0xb4b19c` (11,841,948) | `0x586000` | `0xe0000060` | CODE, INITIALIZED_DATA, EXECUTE, READ, WRITE | 6.150 |

Notes: `.reloc` has VirtualSize 0xB50 but RawSize 0 and BaseReloc directory is 0 — image is effectively fixed-base despite `.reloc` header. `.fptable` raw is zero-filled (entropy 0). `.data` is unusually large (4.5 MiB raw, entropy 7.20): it contains a second copy of most `.rdata` strings plus a large embedded blob (hundreds of X.509/CRL/OCSP URLs from DigiCert/Certum/Microsoft/Symantec/Verisign certificates — see §5 — and ImGui/game strings, §3). Exception directory (`0x10d33cc`, inside `.vlizer`) supplies runtime-function entries for the virtualized code.

**Data directories (non-zero):**

| # | Name | VirtualAddress | Size |
|---|---|---|---|
| 1 | `IMAGE_DIRECTORY_ENTRY_IMPORT` | `0x12a4ec` | 240 |
| 2 | `IMAGE_DIRECTORY_ENTRY_RESOURCE` | `0x58d000` | 480 |
| 3 | `IMAGE_DIRECTORY_ENTRY_EXCEPTION` | `0x10d33cc` | 28,104 |
| 6 | `IMAGE_DIRECTORY_ENTRY_DEBUG` | `0x117460` | 56 |
| 9 | `IMAGE_DIRECTORY_ENTRY_TLS` | `0x117600` | 40 |
| 10 | `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` | `0x117320` | 320 |
| 12 | `IMAGE_DIRECTORY_ENTRY_IAT` | `0xfe000` | 1,712 |

Import directory RVA `0x12a4ec` lies near the end of `.data` — consistent with VMProtect import hiding (real imports largely built/resolved at runtime).

### 1.2 Imports

**10 DLLs, 199 functions. Delay-load imports: none.** Note the extreme asymmetry: KERNEL32 carries 141 functions while USER32/WS2_32/WINHTTP/GDI+ carry only a handful each — the virtualized code resolves most APIs dynamically (`LoadLibraryA`/`GetProcAddress` are imported by KERNEL32) or via VM-protected import thunks, so this list is a *floor*, not the full API surface.

#### `ADVAPI32.dll` (18)

- `RegSetValueExA`
- `CryptReleaseContext`
- `CryptDestroyHash`
- `CryptGetHashParam`
- `CryptHashData`
- `CryptCreateHash`
- `CryptAcquireContextA`
- `GetUserNameA`
- `LookupPrivilegeValueA`
- `LookupPrivilegeValueW`
- `AdjustTokenPrivileges`
- `RegCloseKey`
- `RegQueryValueExA`
- `RegCreateKeyExA`
- `SystemFunction036`
- `OpenProcessToken`
- `RegOpenKeyExA`
- `RegDeleteValueA`

#### `GDI32.dll` (6)

- `DeleteDC`
- `DeleteObject`
- `BitBlt`
- `CreateCompatibleDC`
- `CreateCompatibleBitmap`
- `SelectObject`

#### `gdiplus.dll` (7)

- `GdipSaveImageToStream`
- `GdiplusStartup`
- `GdiplusShutdown`
- `GdipGetImageEncodersSize`
- `GdipGetImageEncoders`
- `GdipCreateBitmapFromHBITMAP`
- `GdipDisposeImage`

#### `IPHLPAPI.DLL` (2)

- `GetAdaptersInfo`
- `GetTcpTable2`

#### `KERNEL32.dll` (141)

- `WriteFile`
- `GetDriveTypeA`
- `GetVolumeInformationA`
- `WaitForSingleObject`
- `OpenProcess`
- `MultiByteToWideChar`
- `GetFileAttributesA`
- `Process32NextW`
- `K32GetModuleBaseNameW`
- `CreateFileA`
- `Process32FirstW`
- `GetCurrentProcess`
- `IsWow64Process`
- `GetComputerNameA`
- `GetModuleFileNameA`
- `GetExitCodeProcess`
- `OpenThread`
- `GetTickCount`
- `SetThreadContext`
- `VirtualFreeEx`
- `ReadProcessMemory`
- `VirtualAllocEx`
- `GetProcAddress`
- `GetThreadContext`
- `VirtualProtectEx`
- `CreateThread`
- `CloseHandle`
- `LoadLibraryA`
- `GetLastError`
- `Sleep`
- `GetExitCodeThread`
- `CreateToolhelp32Snapshot`
- `ResumeThread`
- `SuspendThread`
- `GetCurrentThreadId`
- `Thread32First`
- `Thread32Next`
- `GetProcessId`
- `RtlAddFunctionTable`
- `GetSystemInfo`
- `InitializeCriticalSection`
- `SetEndOfFile`
- `WriteConsoleW`
- `HeapSize`
- `CreateFileW`
- `GetFileAttributesExW`
- `GetProcessHeap`
- `SetStdHandle`
- `SetEnvironmentVariableW`
- `FreeEnvironmentStringsW`
- `GetEnvironmentStringsW`
- `GetOEMCP`
- `VirtualProtect`
- `WriteProcessMemory`
- `GetACP`
- `IsValidCodePage`
- `FindNextFileW`
- `FindFirstFileExW`
- `FindClose`
- `HeapReAlloc`
- `ReadConsoleW`
- `GetConsoleMode`
- `GetConsoleOutputCP`
- `FlushFileBuffers`
- `WaitForSingleObjectEx`
- `EnterCriticalSection`
- `LeaveCriticalSection`
- `InitializeCriticalSectionEx`
- `DeleteCriticalSection`
- `EncodePointer`
- `DecodePointer`
- `LocalFree`
- `WideCharToMultiByte`
- `LCMapStringEx`
- `ReleaseSRWLockExclusive`
- `AcquireSRWLockExclusive`
- `TryAcquireSRWLockExclusive`
- `WakeAllConditionVariable`
- `SleepConditionVariableSRW`
- `QueryPerformanceCounter`
- `QueryPerformanceFrequency`
- `GetSystemTimeAsFileTime`
- `GetTickCount64`
- `GetModuleHandleW`
- `GetStringTypeW`
- `GetCPInfo`
- `RtlCaptureContext`
- `RtlLookupFunctionEntry`
- `RtlVirtualUnwind`
- `UnhandledExceptionFilter`
- `SetUnhandledExceptionFilter`
- `TerminateProcess`
- `IsProcessorFeaturePresent`
- `GetCurrentProcessId`
- `InitializeSListHead`
- `IsDebuggerPresent`
- `GetStartupInfoW`
- `GetModuleHandleA`
- `GetFileSizeEx`
- `ReadFile`
- `GlobalMemoryStatusEx`
- `GetDiskFreeSpaceExA`
- `GetCurrentThread`
- `GlobalFree`
- `CreateProcessW`
- `Process32First`
- `Process32Next`
- `RtlUnwindEx`
- `RtlPcToFileHeader`
- `RaiseException`
- `SetLastError`
- `InitializeCriticalSectionAndSpinCount`
- `TlsAlloc`
- `TlsGetValue`
- `TlsSetValue`
- `TlsFree`
- `FreeLibrary`
- `LoadLibraryExW`
- `ExitThread`
- `FreeLibraryAndExitThread`
- `GetModuleHandleExW`
- `GetStdHandle`
- `GetModuleFileNameW`
- `ExitProcess`
- `GetCommandLineA`
- `GetCommandLineW`
- `HeapAlloc`
- `HeapFree`
- `FlsAlloc`
- `FlsGetValue`
- `FlsSetValue`
- `FlsFree`
- `CompareStringW`
- `LCMapStringW`
- `GetLocaleInfoW`
- `IsValidLocale`
- `GetUserDefaultLCID`
- `EnumSystemLocalesW`
- `GetFileType`
- `SetFilePointerEx`
- `RtlUnwind`

#### `ole32.dll` (6)

- `CoInitializeSecurity`
- `CoSetProxyBlanket`
- `CoCreateInstance`
- `CreateStreamOnHGlobal`
- `CoUninitialize`
- `CoInitializeEx`

#### `OLEAUT32.dll` (3)

- `SysFreeString`
- `SysAllocString`
- `VariantClear`

#### `USER32.dll` (11)

- `GetWindow`
- `GetWindowThreadProcessId`
- `MessageBoxA`
- `ReleaseDC`
- `GetDC`
- `GetSystemMetrics`
- `EnumDisplayDevicesA`
- `PostThreadMessageW`
- `IsWindowVisible`
- `GetTopWindow`
- `GetWindowTextA`

#### `WINHTTP.dll` (1)

- `WinHttpGetIEProxyConfigForCurrentUser`

#### `WS2_32.dll` (4)

- `setsockopt`
- `ntohs`
- `closesocket`
- `WSAStartup`

Key imported functions by capability (see §8):

- **Process/window enumeration & manipulation (KERNEL32/USER32):** `CreateToolhelp32Snapshot`, `Process32First(W)/Next(W)`, `OpenProcess`, `OpenThread`, `VirtualAllocEx`, `VirtualProtectEx`, `WriteProcessMemory`, `ReadProcessMemory`, `SetThreadContext`/`GetThreadContext`, `SuspendThread`/`ResumeThread`, `GetWindow`, `GetTopWindow`, `GetWindowTextA`, `GetWindowThreadProcessId`, `IsWindowVisible`, `EnumDisplayDevicesA`, `GetSystemMetrics`.
- **Screen capture (USER32/GDI32/GDI+):** `GetDC`/`ReleaseDC`, `BitBlt`, `CreateCompatibleDC/Bitmap`, `GdipCreateBitmapFromHBITMAP`, `GdipSaveImageToStream`, `GdipGetImageEncoders(Size)` — capture a window/screen DC to a bitmap and encode (PNG/JPEG) to a stream.
- **Fingerprinting/HWID (KERNEL32/ADVAPI32/IPHLPAPI/ole32):** `GetVolumeInformationA`, `GetDriveTypeA`, `GetComputerNameA`, `GetAdaptersInfo`, `GetTcpTable2`, `GetUserNameA`, `CryptAcquireContextA`/`CryptCreateHash`/`CryptHashData`/`CryptGetHashParam`/`CryptDestroyHash`/`CryptReleaseContext`, `SystemFunction036` (RtlGenRandom), registry `RegOpenKeyExA`/`RegQueryValueExA`/`RegCreateKeyExA`/`RegSetValueExA`/`RegDeleteValueA`, `CoCreateInstance`+`CoInitializeSecurity`+`CoSetProxyBlanket` (COM/WMI — corroborated by string `SELECT * FROM Win32_DiskDrive WHERE InterfaceType='USB'`), `AdjustTokenPrivileges`/`LookupPrivilegeValueA/W`/`OpenProcessToken` (enable `SeDebugPrivilege` — string present).
- **Networking (minimal static surface):** WS2_32 only `WSAStartup`, `setsockopt`, `ntohs`, `closesocket`; WINHTTP only `WinHttpGetIEProxyConfigForCurrentUser` (IE/proxy auto-detect). All other socket/HTTP calls must be resolved at runtime inside `.vlizer`.

### 1.3 Resources

1 resource entry: `RT_MANIFEST`×1.

| Type | ID | Lang | Size | RVA |
|---|---|---|---|---|
| `RT_MANIFEST` | `1` | 1033 | 381 | `0x58d060` |

Manifest (381 bytes, `asInvoker`, `uiAccess=false`):

```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>

<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>

  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">

    <security>

      <requestedPrivileges>

        <requestedExecutionLevel level='asInvoker' uiAccess='false' />

      </requestedPrivileges>

    </security>

  </trustInfo>

</assembly>
```

No icon/version resource in the outer PE. Exports: none. The `.rsrc` section (512 raw bytes) holds only this manifest.

### 1.4 Appended overlay → XOR-encrypted PyInstaller onefile (verified)

- Overlay offset `0x10d119c`, size 13,682,424 bytes, entropy 7.998 (≈random). No ZIP/RAR/7z signature; `MZ` substrings occur at the random rate (~200).
- Lag-4 autocorrelation is 5.3% (vs 0.39% random) and the commonest sliding 4-byte sequence is `FF D0 C7 DD` (4,579 occurrences) — a repeating 4-byte XOR key (commonest because encrypted zero-padding maps to the key itself).
- XOR-decrypting the whole overlay with key `FF D0 C7 DD` (phase aligned to overlay start) yields a valid PE starting `MZ 90 00 … This program cannot be run in DOS mode.` — **verified by parsing it with pefile**:
  - Machine `0x8664`, ImageBase `0x140000000`, Entry RVA `0xe770`, Subsystem 2 (GUI), SizeOfImage `0x62000`, TimeDateStamp `1796908825`
  - Its own overlay offset (end of its sections) is `370176` (370,176 bytes) — i.e. a 370,176-byte bootloader followed by its PyInstaller PKG archive.
  - Sections: `.text` VS 204800 raw 204800; `.rdata` VS 84308 raw 84480; `.data` VS 19192 raw 3584; `.pdata` VS 10092 raw 10240; `.fptable` VS 256 raw 512; `.rsrc` VS 63096 raw 63488; `.reloc` VS 1888 raw 2048.
  - Imports: `USER32.dll`(32); `COMCTL32.dll`(1); `KERNEL32.dll`(110); `ADVAPI32.dll`(4); `GDI32.dll`(3) — USER32 includes `CreateWindowExW`, `RegisterClassW`, `ShowWindow`, `GetMessageW`/`PeekMessageW`/`DispatchMessageW`, `MonitorFromPoint`/`GetMonitorInfoW`, `DialogBoxIndirectParamW` (a normal Win32 GUI message loop, typical PyInstaller bootloader + splash).
  - Version info: `CompanyName=UtilityHost Project`, `FileDescription=Background utility host`, `FileVersion=1.0.0.0`, `InternalName=UtilityHost`, `OriginalFilename=UtilityHost.exe`, `ProductName=UtilityHost`, `ProductVersion=1.0.0.0` — i.e. disguised/renamed PyInstaller bootloader resources.
  - PyInstaller cookie `MEI\x0c\x0b\x0a\x0b\x0e` at decrypted offset 13682272, pkg_len=13312184, toc_offset=13307360, toc_len=4736, py_version=311, python_lib=`python311.dll`. Trailing bytes after the cookie are XOR-encrypted zero padding (`FF D0 C7 DD` repeated in the raw file), confirming single-key XOR over the whole overlay.
  - Bootloader `.rdata` strings are stock PyInstaller (3.11-era): `PyInitConfig_*`, `PyMarshal_ReadObjectFromString`, `_PYI_ARCHIVE_FILE`, `_MEIPASS`, `Failed to extract %s: inflateInit() failed…`, Tcl/Tk splash strings, `inflate 1.3.2`.

**Conclusion for §1.4:** the outer loader carries an XOR-obfuscated PyInstaller onefile payload. The PKG archive (≈13.3 MiB after the bootloader) is zlib-compressed per-entry (decrypted entropy ≈7.99/MiB chunk), so the Python payload's own strings/logic are *not* visible in the supplied `.strings.txt` (which was generated over the encrypted overlay and therefore contains mostly random-byte noise from that region). Re-running strings on the XOR-decrypted copy is required to analyse the Python app.

## 2. `.vlizer` Section Analysis

- **VA:** `0x58f000` · **Virtual Size:** `0xb4b200` (11,842,048 bytes, 11.29 MiB) · **Raw Size:** `0xb4b19c` (11,841,948 bytes, 11.29 MiB = 37.8% of file, 67% of mapped image by raw size)
- **Raw Pointer:** `0x586000` (immediately after `.reloc` stub / `.rsrc`; its end `0x10d119c` is exactly the overlay start) · **Characteristics:** `0xe0000060` (CODE, INITIALIZED_DATA, EXECUTE, READ, WRITE)
- **Shannon entropy (raw data):** **6.150** / 8.0
- **Plaintext signatures:** 0 occurrences of `http` in the raw section (vs 593 in `.data`, which holds the certificate blobs) — virtualized code/data, not plain strings.

Entropy context (all sections):

| Section | Raw Size | Entropy |
|---|---|---|
| `.text` | 1,033,216 | 6.604 |
| `.rdata` | 187,392 | 5.956 |
| `.data` | 4,542,464 | 7.198 |
| `.pdata` | 26,624 | 5.978 |
| `.fptable` | 512 | -0.000 |
| `.rsrc` | 512 | 4.718 |
| `.reloc` | 0 | 0.000 |
| `.vlizer` | 11,841,948 | 6.150 |
| *(appended overlay, unmapped)* | *13,682,424* | *7.998* |

**Interpretation:** `.vlizer` is the **VMProtect** virtualization section name (VMProtect 3.x; other builds use `.vmp0/.vmp1`). Entropy 6.15 is the classic VMProtect profile — too structured to be AES/random (≈8) and too high/regular to be native x86 (≈6.0–6.5 for `.text` here) — because the original instructions are translated to a custom VM bytecode with a fixed opcode/operand structure, then a VM interpreter executes them at runtime. Consequences: (1) static disassembly of `.text` stubs will not reveal the real logic; (2) import calls, URLs, and crypto constants that live in virtualized functions are absent from static strings/imports (explaining the 4-function WS2_32 / 1-function WINHTTP stubs); (3) anti-debug/anti-VM checks and the XOR-decrypt-and-launch of the PyInstaller payload are plausibly inside the VM. `.vlizer` ends exactly where the XOR overlay begins — the protector placed its VM first, then the encrypted payload after the mapped image.

## 3. Categorized Meaningful Strings

Filter definition: unique strings from the strings file, length ≥8, not pure hex, containing an alphabetic run ≥3, symbol-density ≤35%, charset-table artefacts (`!"#$%…[\]^_``…`) excluded. Result: **4,711** of 236,509 unique (293189 total). Categories overlap. *Caveat:* the strings file was generated over the whole file including the XOR-encrypted PyInstaller archive (≈13.7 MiB of effectively random bytes) and the `.data` certificate blob, so a large fraction of raw hits are (a) X.509 CRL/OCSP URLs from embedded certificates, (b) random-byte pseudo-strings from the encrypted archive, (c) VM-bytecode ASCII artefacts. The high-signal native strings are concentrated in `.rdata` (187 KiB, entropy 5.96); §3.1 lists those themes explicitly.

Counts (meaningful set): paths 24 · URLs 57 · IPs 0 · hostnames 47 · registry 9 · DLL-strings 23 · config candidates 194 · error candidates 116 · crypto candidates 41 · network candidates 103. Full deduped path/IP/host/registry/DLL lists are in §4–§7.

### 3.1 High-signal themes (native `.rdata`/`.data` strings)

**Licensing / auth / key exchange** (19):

- ` 2016 Microsoft Corporation. All Rights Reserved.BoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosof`
- ` 2016 Microsoft Corporation. All Rights Reserved.VerdanaBoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterM`
- `"license`
- `"licenseA`
- `"licenseH`
- `"session_token":"`
- `"type":"get_key_info",`
- `"type":"validate_license",`
- `,"hwid_info":{`
- `[RISKDBG] validate_license risk_flags `
- `[SUCCESS] License Validated!`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] `
- `Invalid server public key format`
- `Invalid Server Public Key Size`
- `License Error: `
- `risk_restrict_mode_validate_license`
- `server_nonce_prefix`
- `session_token`
- `{"action":"key_exchange","apiKey":"`

**Risk scoring / netguard config** (44):

- ` risk_enabled=`
- `"risk_flH`
- `[RISKDBG] config risk_enabled=`
- `[RISKDBG] validate_license risk_flags `
- `net_points_clock_skew`
- `net_points_hosts_modified`
- `net_points_proxy_reg`
- `net_points_proxy_winhttp`
- `netguard_action`
- `netguard_allow_proxy`
- `netguard_clock_skew_threshold_sec`
- `netguard_enabled`
- `netguard_hosts_check`
- `netguard_hosts_max_entries`
- `PAPEL_DEBUG_RISK`
- `risk_actH`
- `risk_action_ban`
- `risk_action_close`
- `risk_action_restrict`
- `risk_action_warn`
- `risk_cooldown_seconds`
- `risk_decay_per_minute`
- `risk_enabled`
- `risk_enaH`
- `risk_enaI`
- `risk_mask_template`
- `risk_poiH`
- `risk_points_blacklist_hit`
- `risk_points_blacklist_process`
- `risk_points_blacklist_window`
- `risk_points_debugger`
- `risk_points_failed_login_burst`
- `risk_points_integrity_fail`
- `risk_points_multi_login`
- `risk_points_proxy_detected`
- `risk_restrict_mode_get_server_string`
- `risk_restrict_mode_validate_license`
- `risk_scoH`
- `risk_scoI`
- `risk_score_cap`
- … (4 more)

**Anti-VM / anti-debug** (28):

- `Blacklisted Process Found`
- `Blacklisted Process Found (Start#`
- `Blacklisted Window Found`
- `Blacklisted Window Found (Startup)`
- `Debugger/Tamper Flagged`
- `DebugPort Found`
- `PEB Debug Flag`
- `SeDebugPrivilege`
- `SOFTWARE\Oracle\VirtualBox Guest Additions`
- `SOFTWARE\VMware, Inc.\VMware Tools`
- `virtualbox`
- `vm_points_cpuid_hypervisor`
- `vm_points_files_vbox`
- `vm_points_files_vmware`
- `vm_points_mac_hyperv`
- `vm_points_mac_vbox`
- `vm_points_mac_vmware`
- `vm_points_reg_vbox_additions`
- `vm_points_reg_vmware_tools`
- `vm_points_vendor_bochs`
- `vm_points_vendor_microsoft`
- `vm_points_vendor_qemu`
- `vm_points_vendor_vbox`
- `vm_points_vendor_vmware`
- `vmachine_allow_hyperv`
- `vmachine_enabled`
- `vmachine_threshold`
- `vmachineH`

**Proxy / network guard** (18):

- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violatio`
- `[NETDBG] WinHTTP AutoDetect enabled (ignored as proxy)`
- `C:\Windows\System32\drivers\etc\hosts`
- `CoSetProxyBlanket`
- `Hosts Modified entries=`
- `net_points_hosts_modified`
- `net_points_proxy_reg`
- `net_points_proxy_winhttp`
- `netguard_allow_proxy`
- `netguard_hosts_check`
- `netguard_hosts_max_entries`
- `Proxy Detected (WinHTTP/IE)`
- `Proxy Enabled (Registry)`
- `ProxyEnable`
- `risk_points_proxy_detected`
- `securityhealthsednscrypt-proxy.eActive Debugger `
- `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- `WinHttpGetIEProxyConfigForCurrentUser`

**Process / injection (string literals)** (9):

- `[!] PsInitialSystemProcess export not found!`
- `[+] Found PsInitialSystemProcess export at: 0x%llX`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] `
- `PsInitialSystemProcess`
- `ReadProcessMemory`
- `Target process mapping allocation failed (ex) 0x%X`
- `Target process memory allocation failed (ex) 0x%X`
- `VirtualAllocEx`
- `WriteProcessMemory`

**Game / overlay UI (ImGui etc.)** (107):

- `      Tip: Good for Fast A hits`
- ` 2016 Microsoft Corporation. All Rights Reserved.BoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosof`
- ` 2016 Microsoft Corporation. All Rights Reserved.VerdanaBoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterM`
- `"license`
- `"licenseA`
- `"licenseH`
- `"type":"validate_license",`
- `%s: MouseButton %d %s`
- `%s: MousePos (%.1f, %.1f)`
- `%s: MousePos (-FLT_MAX, -FLT_MAX)`
- `%s: MouseWheel (%.1f, %.1f)`
- `( Tip: Aim slightly to the left off center and do 0 bounces for better clear )`
- `( Tip: Clears only the right side of top mid )`
- `( Tip: Have your team mates ready to shoot thru smoke )`
- `( Tip: Only use if you're smoked )`
- `(Tip: Aim at top middle of circle)`
- `[RISKDBG] validate_license risk_flags `
- `[SUCCESS] License Validated!`
- `C:\Windows\System32\drivers\VBoxMouse.sys`
- `C:\Windows\System32\drivers\vmmouse.sys`
- `GamepadBack`
- `GamepadDpadDown`
- `GamepadDpadLeft`
- `GamepadDpadRight`
- `GamepadDpadUp`
- `GamepadFaceDown`
- `GamepadFaceLeft`
- `GamepadFaceRight`
- `GamepadFaceUp`
- `GamepadL1`
- `GamepadL2`
- `GamepadL3`
- `GamepadLStickDown`
- `GamepadLStickLeft`
- `GamepadLStickRight`
- `GamepadLStickUp`
- `GamepadR1`
- `GamepadR2`
- `GamepadR3`
- `GamepadRStickDown`
- … (67 more)

### Paths (meaningful — full list §4) (24)

- `\SystemRoot\System32\drivers\nvvad86v.sys`
- `AWA\ATAXA\A_I`
- `b:\SaS%~h`
- `C:\ProgramData\q_debug.dat`
- `C:\Windows\System32\drivers\drx3.bak`
- `C:\Windows\System32\drivers\etc\hosts`
- `C:\Windows\System32\drivers\nvvad86v.sys`
- `C:\Windows\System32\drivers\VBoxGuest.sys`
- `C:\Windows\System32\drivers\VBoxMouse.sys`
- `C:\Windows\System32\drivers\VBoxSF.sys`
- `C:\Windows\System32\drivers\VBoxVideo.sys`
- `C:\Windows\System32\drivers\vm3dgl.dll`
- `C:\Windows\System32\drivers\vmhgfs.sys`
- `C:\Windows\System32\drivers\vmmouse.sys`
- `HARDWARE\DESCRIPTION\System\CentralProcessor\0`
- `minkernel\crts\ucrt\inc\corecrt_internal_strtox.h`
- `o\edl\gdn\ddm\fdo`
- `SOFTWARE\Microsoft\Cryptography`
- `SOFTWARE\Microsoft\IdentityCRL\ClockData`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
- `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- `SOFTWARE\Oracle\VirtualBox Guest Additions`
- `SOFTWARE\VMware, Inc.\VMware Tools`
- `Vq:\Uyf n`

### URLs / IPs (meaningful strings) (57)

Most URL-category hits are certificate CRL/OCSP URLs (DigiCert/Certum/Microsoft/Symantec/Verisign) from the `.data` X.509 blob, not application endpoints. The only application IP is `88.223.95.202` (§5).

- ` 2016 Microsoft Corporation. All Rights Reserved.BoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosoft supplied font. You may use this font t`
- ` 2016 Microsoft Corporation. All Rights Reserved.VerdanaBoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosoft supplied font. You may use this`
- `"http://cevcsca2021.ocsp-certum.com07`
- `#http://crl.verisign.com/pca3-g5.crl04`
- `#http://logo.verisign.com/vslogo.gif04`
- `$http://www.microsoft.com/Typography 0`
- `%http://repository.certum.pl/ctnca.cer09`
- `&http://repository.certum.pl/ctnca2.cer09`
- `+http://repository.certum.pl/cevcsca2021.cer0`
- `.http://www.digicert.com/ssl-cps-repository.htm0`
- `0http://cevcsca2021.crl.certum.pl/cevcsca2021.crl0w`
- `1http://crl3.digicert.com/EVCodeSigningSHA2-g1.crl07`
- `1http://crl4.digicert.com/EVCodeSigningSHA2-g1.crl0`
- `2http://crl3.digicert.com/DigiCertTrustedRootG4.crl0 `
- `2Terms of use at https://www.verisign.com/rpa (c)101.0,`
- `3http://www.microsoft.com/pkiops/docs/primarycps.htm0@`
- `4http://crl3.digicert.com/DigiCertAssuredIDRootCA.crl0`
- `5http://cacerts.digicert.com/DigiCertTrustedRootG4.crt0C`
- `7http://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt0E`
- `8http://www.microsoft.com/pki/certs/MicrosoftRootCert.crt0`
- `:http://crl3.digicert.com/DigiCertHighAssuranceEVRootCA.crl0@`
- `:http://crl4.digicert.com/DigiCertHighAssuranceEVRootCA.crl0`
- `<http://cacerts.digicert.com/DigiCertEVCodeSigningCA-SHA2.crt0{`
- `<http://www.microsoft.com/pki/certs/MicrosoftTimeStampPCA.crt0`
- `=http://cacerts.digicert.com/DigiCertHighAssuranceEVRootCA.crt0`
- `=http://www.microsoft.com/pki/certs/MicrosoftCodeVerifRoot.crt0`
- `?http://crl.microsoft.com/pki/crl/products/microsoftrootcert.crl0T`
- `Bhttp://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt0`
- `Chttp://crl.microsoft.com/pki/crl/products/MicrosoftTimeStampPCA.crl0X`
- `Chttp://www.microsoft.com/pkiops/crl/MicCodSigPCA2011_2011-07-08.crl0a`
- `chttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crl0`
- `Dhttp://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0`
- `Ehttp://www.microsoft.com/pkiops/certs/MicCodSigPCA2011_2011-07-08.crt0`
- `ehttp://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crt0`
- `http://crl.certum.pl/ctnca.crl0k`
- `http://crl.certum.pl/ctnca2.crl0l`
- `http://ocsp.digicert.com0]`
- `http://ocsp.digicert.com0A`
- `http://ocsp.digicert.com0C`
- `http://ocsp.digicert.com0H`
- `http://ocsp.digicert.com0I`
- `http://ocsp.verisign.com0`
- `http://sf.symcb.com/sf.crl0f`
- `http://sf.symcb.com/sf.crt0`
- `http://sf.symcd.com0&`
- `http://subca.ocsp-certum.com01`
- `http://subca.ocsp-certum.com02`
- `http://www.certum.pl/CPS0`
- `https://d.symcb.com/cps0%`
- `https://d.symcb.com/rpa0`
- `https://www.certum.pl/CPS0`
- `https://www.digicert.com/CPS0`
- `https://www.verisign.com/cps0*`
- `https://www.verisign.com/rpa0`
- `Ihttp://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl0^`
- `Nhttp://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl0 `
- `Qhttp://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt0_`

### Config keys / settings candidates (194)

Includes the loader's own JSON/config vocabulary: `risk_enabled`, `risk_score_cap`, `risk_decay_per_minute`, `risk_cooldown_seconds`, `risk_threshold_warn/restrict/close/ban`, `risk_action_*`, `netguard_enabled`, `netguard_clock_skew_threshold_sec`, `netguard_hosts_check/max_entries`, `vmachine_enabled/threshold/allow_hyperv`, `vm_points_*`, `net_points_*`, plus `apiKey`/`hwid_info`/`session_token` JSON fragments.

- `      Tip: Good for Fast A hits`
- ` 2016 Microsoft Corporation. All Rights Reserved.BoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosoft supplied font. You may use this font t`
- ` 2016 Microsoft Corporation. All Rights Reserved.VerdanaBoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosoft supplied font. You may use this`
- ` cooldown=`
- ` Order=%d`
- ` Sort=%d%c`
- ` threshold=`
- ` tQD8c:u0M`
- ` UserID=%08X`
- ` Visible=%d`
- ` Weight=%.4f`
- ` Width=%d`
- `.http://www.digicert.com/ssl-cps-repository.htm0`
- `0http://cevcsca2021.crl.certum.pl/cevcsca2021.crl0w`
- `0xH=c6SFB}`
- `1http://crl3.digicert.com/EVCodeSigningSHA2-g1.crl07`
- `1http://crl4.digicert.com/EVCodeSigningSHA2-g1.crl0`
- `2http://crl3.digicert.com/DigiCertTrustedRootG4.crl0 `
- `2Terms of use at https://www.verisign.com/rpa (c)101.0,`
- `2XsL:IjM\|`
- `3http://www.microsoft.com/pkiops/docs/primarycps.htm0@`
- `4http://crl3.digicert.com/DigiCertAssuredIDRootCA.crl0`
- `5http://cacerts.digicert.com/DigiCertTrustedRootG4.crt0C`
- `5SY:lHja`
- `6jTD=2M7H`
- `6RVsbG:,`
- `7http://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt0E`
- `8EBqJC:OUF8`
- `8http://www.microsoft.com/pki/certs/MicrosoftRootCert.crt0`
- `9ma:Aigx`
- `9Vgy:Vgy9V`
- `[MAINTENANCE] `
- `__crt_strtox::floating_point_value::as_double`
- `__crt_strtox::floating_point_value::as_float`
- `afbB: bnX`
- `Bhttp://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt0`
- `BUA=]mzSq`
- `Chttp://crl.microsoft.com/pki/crl/products/MicrosoftTimeStampPCA.crl0X`
- `Chttp://www.microsoft.com/pkiops/crl/MicCodSigPCA2011_2011-07-08.crl0a`
- `chttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crl0`
- `Collapsed=%d`
- `CreateToolhelp32Snapshot failed: 0x%X`
- `Ddu=apu}`
- `DEDXh0:f`
- `DEP2jwhn=!=`
- `dEXgxY=$`
- `Dhttp://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0`
- `DjEpP:AK`
- `dniW=dniWu`
- `Ehttp://www.microsoft.com/pkiops/certs/MicCodSigPCA2011_2011-07-08.crt0`
- `ehttp://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crt0`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] Cache data found. Auto-synci[*] Preparin`
- `FAIL: section %s not set as %lX`
- `fAuA:!B#`
- `FONTLAB:OTFEXPORT`
- `GetProcessId failed: 0x%X`
- `H-DNz=H-`
- `Hijack delivery failed: no thread accepted the redirect`
- `Hijack stub alloc failed: 0x%X`
- `Hijack stub RX flip failed: 0x%X`
- `Hijack stub write failed: 0x%X`
- `HoveredId: 0x%08X`
- `http://crl.certum.pl/ctnca.crl0k`
- `http://crl.certum.pl/ctnca2.crl0l`
- `http://ocsp.digicert.com0]`
- `http://ocsp.digicert.com0A`
- `http://ocsp.digicert.com0C`
- `http://ocsp.digicert.com0H`
- `http://ocsp.digicert.com0I`
- `http://ocsp.verisign.com0`
- `http://sf.symcb.com/sf.crl0f`
- `http://sf.symcb.com/sf.crt0`
- `http://sf.symcd.com0&`
- `http://subca.ocsp-certum.com01`
- `http://subca.ocsp-certum.com02`
- `http://www.certum.pl/CPS0`
- `https://d.symcb.com/cps0%`
- `https://d.symcb.com/rpa0`
- `https://www.certum.pl/CPS0`
- `https://www.digicert.com/CPS0`
- `https://www.verisign.com/cps0*`
- `https://www.verisign.com/rpa0`
- `hWaPxiL:Z`
- `Ihttp://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl0^`
- `imwS:D`b`
- `ios_base::badbit set`
- `ios_base::eofbit set`
- `ios_base::failbit set`
- `JmaFe=/a`
- `Kxb_3Hj=-`
- `mSY4KB:j`
- `nCipher DSE ESN:6BF6-2D52-92C11%0#`
- `Nhttp://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl0 `
- `Note: Aim couple pixels up above center`
- `Note: Bounces through the wall`
- `Note: Dart goes deep hookah`
- `Note: Fly towards the roof while holding Space`
- `Note: Goes through the wall`
- `Note: Good for free kills through top mid smoke`
- `Note: My personal favorite`
- `Note: Reveals through the wall`
- `Note: Then go to corner behind you`
- `Note: this is for fast B hits`
- `Note: This line up is weird`
- `Note: wait a bit before you shoot`
- `OeTQy=[va`
- `OpenProcess failed: 0x%X`
- `Order=%d%n`
- `OZ6pjR=*`
- `PCpUzpAm:q`
- `Pos=%d,%d`
- `Pos=%i,%i`
- `Qhttp://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt0_`
- `RefScale=%f`
- `RefScale=%g`
- `RFCoZ6:t`
- `RFZE:$yw`
- `rJcHFA=.`
- `rSgJ:R h`
- `rYL:~2(hM`
- `s threshold=`
- `Security Violation: Heartbeat Skipped`
- `Shellcode RX flip failed: 0x%X`
- `Size=%d,%d`
- `Size=%i,%i`
- `STA=mhmp9D`
- `taqz7A:jt`
- `tGC:~T1I`
- `TIP: After you shoot the arrow, run to mid, you can wallbang through door`
- `TIP: Aim at bottom of white circle`
- `Tip: Aim at the bottom of the white circle`
- `TIP: Aim slighly higher on circle of center`
- `Tip: Aim slightly below off center`
- `TIP: Aim slightly higher than center circle`
- `TIP: Aim slightly more left of center circle`
- `TIP: Aim slightly off center to the left`
- `Tip: Aim slightly off center to the left for better scan`
- `TIP: Aim slightly to the left off center`
- `TIP: Aim slightly to the right of circle center`
- `Tip: Aim slightly up from center circle`
- `Tip: Aim to the left of the circle`
- `TIP: Can aim slightly bit to the left of center to reveal a bit of site`
- `Tip: Can also scan Bottom Mid if you do 0 bounces`
- `Tip: Can offset it with 2 bounces`
- `TIP: Come to the middle of this half wall, jump & tap W to position correctly`
- `Tip: Could use 1 or 2 Bounces.`
- `Tip: Do 2 bounces if you want deeper info`
- `TIP: Do the line up, Peek out and shoot`
- `TIP: Dont adjust after full charging`
- `Tip: For Second dart instantly jump up, turn right, tap W`
- … (44 more truncated; see §4–§7 for complete path/URL/IP/registry/DLL lists)

### Error messages (candidates) (116)

- `!This program cannot be run in DOS mode.`
- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violation reported to PapelShip Dash>`
- `( Warning: Doesn't cover back site )`
- `.?AV_com_error@@`
- `.?AV_Generic_error_category@std@@`
- `.?AV_Iostream_error_category2@std@@`
- `.?AV_System_error@std@@`
- `.?AVbad_exception@std@@`
- `.?AVerror_category@std@@`
- `.?AVexception@std@@`
- `.?AVfailure@ios_base@std@@`
- `.?AVinvalid_argument@std@@`
- `.?AVlength_error@std@@`
- `.?AVlogic_error@std@@`
- `.?AVruntime_error@std@@`
- `.?AVsystem_error@std@@`
- `[!] PsInitialSystemProcess export not found!`
- `bad exception`
- `connection aborted`
- `Connection Failed`
- `connection refused`
- `CreateToolhelp32Snapshot failed: 0x%X`
- `d Failed`
- `d FailedH`
- `delay_fail`
- `Driver %s failed (err %lu)`
- `Driver Error`
- `Encryption Failed`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] Cache data found. Auto-synci[*] Preparin`
- `Error checking USB status`
- `Exception in Handshake: `
- `executable format error`
- `FAIL: section %s not set as %lX`
- `Failed to get ntoskrnl.exe base address!`
- `failed_login_burst`
- `GetLastError`
- `GetProcessId failed: 0x%X`
- `Handshake Error: `
- `Hijack delivery failed: no thread accepted the redirect`
- `Hijack stub alloc failed: 0x%X`
- `Hijack stub RX flip failed: 0x%X`
- `Hijack stub write failed: 0x%X`
- `invalid argument`
- `Invalid file`
- `invalid hash bucket count`
- `Invalid Key Exchange Response`
- `Invalid platform`
- `invalid random_device value`
- `Invalid Response Structure`
- `invalid seek`
- `Invalid server nonce prefix`
- `Invalid server public key format`
- `Invalid Server Public Key Size`
- `invalid stoi argument`
- `invalid stoll argument`
- `invalid stoull argument`
- `invalid string position`
- `io error`
- `ios_base::failbit set`
- `iostream stream error`
- `Key Exchange Decrypt Failed`
- `Key Exchange Exception: `
- `Key Exchange Failed`
- `Key Exchange Failed: `
- `Key Exchange Recv Failed`
- `Key Exchange Send Failed`
- `Key Exchange Time Decrypt Failed`
- `libsodium initialization failed`
- `License Error: `
- `mask_network_error`
- `Memory shellcode allocation failed (ex) 0x%X`
- `NtRaiseHardError`
- `OpenProcess failed: 0x%X`
- `Outer Decrypt Failed`
- `permission denied`
- `Press ESC to abort picking.`
- `Process crashed, exit code: %d`
- `Product key derivation failed`
- `protocol error`
- `RaiseException`
- `Recv Failed / Empty`
- `risk_points_failed_login_burst`
- `risk_points_integrity_fail`
- `rk_errorH`
- `rk_errorH3X`
- `rk_errorH3Y`
- `Send Failed`
- `Session AEAD decrypt failed`
- `SetLastError`
- `SetUnhandledExceptionFilter`
- `Shellcode RX flip failed: 0x%X`
- `stream timeout`
- `Target process mapping allocation failed (ex) 0x%X`
- `Target process memory allocation failed (ex) 0x%X`
- `Time Decrypt Failed`
- `Timeout waiting for ThreadDllMain`
- `Unable to acquire necessary privilege.`
- `Unexpected Error`
- `UnhandledExceptionFilter`
- `unknown error`
- `Unknown exception`
- `Unknown Exception in Handshake`
- `v Failed`
- `v FailedI`
- `WARNING!: Can't clear HEADER`
- `WARNING: Aim at the top middle of the white circle`
- `WARNING: Exception support failed!`
- `Warning: Long travel time`
- `WARNING: Make sure you're standing in the correct spot`
- `Warning: Pixel perfect line up`
- `Warning: Pixel perfect, aim in the middle`
- `Warning: Takes a while to land`
- `WARNING: This lineup messes with a different lineup`
- `Warning: Very pixel perfect for sewer.`
- `Warning: Very unforgiving, have to aim perfectly on center`
- `X25519 shared secret computation failed`

### Crypto-related (candidates) (41)

Keyword set deliberately narrow (crypt/aes/rsa/sha/md5/bcrypt/encrypt/cipher/certificate/x509/key_exchange/nonce/session_token/apiKey/server public key) to limit false positives. Genuine hits include KERNEL/ADVAPI CryptoAPI imports and `Key Exchange … Failed`, `Invalid server public key format/size`, `server_nonce_prefix`, `Product key derivation failed`.

- `","client_nonce_prefix":"`
- `"encryptedPayload":{`
- `"nonce":H`
- `"nonce":I`
- `"session_token":"`
- `$Microsoft Root Certificate Authority`
- `$Microsoft Root Certificate Authority0`
- `)Microsoft Root Certificate Authority 20110`
- `,"nonce":"`
- `2DigiCert SHA256 RSA4096 Timestamp Responder 2025 10`
- `8DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1`
- `8DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA10`
- `[33m[Current SHA256]: `
- `CryptAcquireContextA`
- `CryptCreateHash`
- `CryptDestroyHash`
- `CryptGetHashParam`
- `CryptHashData`
- `CryptReleaseContext`
- `encryptedPayload`
- `Encryption Failed`
- `gh{GO:ARSAZL`
- `Invalid server nonce prefix`
- `Invalid server public key format`
- `Invalid Server Public Key Size`
- `Key Exchange Decrypt Failed`
- `Key Exchange Time Decrypt Failed`
- `nCipher DSE ESN:6BF6-2D52-92C11%0#`
- `Nhttp://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl0 `
- `Outer Decrypt Failed`
- `Qhttp://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt0_`
- `RAny use of this Certificate constitutes acceptance of the DigiCert CP/CPS and the Relying Party Agreement which limit liability and are incorporated herein by reference`
- `request_nonce`
- `securityhealthsednscrypt-proxy.eActive Debugger `
- `server_nonce_prefix`
- `Session AEAD decrypt failed`
- `session_token`
- `SOFTWARE\Microsoft\Cryptography`
- `Time Decrypt Failed`
- `U[ARSAZM`
- `{"action":"key_exchange","apiKey":"`

### Network-related (candidates) (103)

- ` 2016 Microsoft Corporation. All Rights Reserved.BoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosoft supplied font. You may use this font t`
- ` 2016 Microsoft Corporation. All Rights Reserved.VerdanaBoldMicrosoft:Verdana BoldVersion 5.33Verdana-BoldVerdana is a trademark of the Microsoft group of companies.Matthew CarterMicrosoft supplied font. You may use this`
- `"http://cevcsca2021.ocsp-certum.com07`
- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violation reported to PapelShip Dash>`
- `#http://crl.verisign.com/pca3-g5.crl04`
- `#http://logo.verisign.com/vslogo.gif04`
- `$http://www.microsoft.com/Typography 0`
- `%http://repository.certum.pl/ctnca.cer09`
- `&http://repository.certum.pl/ctnca2.cer09`
- `+http://repository.certum.pl/cevcsca2021.cer0`
- `.http://www.digicert.com/ssl-cps-repository.htm0`
- `0http://cevcsca2021.crl.certum.pl/cevcsca2021.crl0w`
- `1http://crl3.digicert.com/EVCodeSigningSHA2-g1.crl07`
- `1http://crl4.digicert.com/EVCodeSigningSHA2-g1.crl0`
- `2http://crl3.digicert.com/DigiCertTrustedRootG4.crl0 `
- `2Terms of use at https://www.verisign.com/rpa (c)101.0,`
- `3http://www.microsoft.com/pkiops/docs/primarycps.htm0@`
- `4http://crl3.digicert.com/DigiCertAssuredIDRootCA.crl0`
- `5http://cacerts.digicert.com/DigiCertTrustedRootG4.crt0C`
- `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$6pD>Lb';9Crc6tgXmKVeU2cD4Eo3R/2*>]b(MC;$jPfY.;h^`IWM9<Lh2TlS+f-s$o6Q<BWH`YiU.xfLq$N;$0iR/GX:U(jcW2p/W*q?-qmnUC`
- `7http://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt0E`
- `8http://www.microsoft.com/pki/certs/MicrosoftRootCert.crt0`
- `:http://crl3.digicert.com/DigiCertHighAssuranceEVRootCA.crl0@`
- `:http://crl4.digicert.com/DigiCertHighAssuranceEVRootCA.crl0`
- `<http://cacerts.digicert.com/DigiCertEVCodeSigningCA-SHA2.crt0{`
- `<http://www.microsoft.com/pki/certs/MicrosoftTimeStampPCA.crt0`
- `=http://cacerts.digicert.com/DigiCertHighAssuranceEVRootCA.crt0`
- `=http://www.microsoft.com/pki/certs/MicrosoftCodeVerifRoot.crt0`
- `?http://crl.microsoft.com/pki/crl/products/microsoftrootcert.crl0T`
- `[*] Waiting forSoftware\Windows[*] Connecting t@`
- `[NETDBG] WinHTTP AutoDetect enabled (ignored as proxy)`
- `already connected`
- `Bhttp://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt0`
- `C:\Windows\System32\drivers\etc\hosts`
- `c^TGCTDRdnSUXRIL`
- `Chttp://crl.microsoft.com/pki/crl/products/MicrosoftTimeStampPCA.crl0X`
- `Chttp://www.microsoft.com/pkiops/crl/MicCodSigPCA2011_2011-07-08.crl0a`
- `chttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crl0`
- `closesocket`
- `connection aborted`
- `connection already in progress`
- `Connection Failed`
- `connection refused`
- `connection reset`
- `CoSetProxyBlanket`
- `Dhttp://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0`
- `dWKug4HdNS`
- `Ehttp://www.microsoft.com/pkiops/certs/MicCodSigPCA2011_2011-07-08.crt0`
- `ehttp://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crt0`
- `GetConsoleOutputCP`
- `GetCPInfo`
- `GetTcpTable2`
- `Hosts Modified entries=`
- `http://crl.certum.pl/ctnca.crl0k`
- `http://crl.certum.pl/ctnca2.crl0l`
- `http://ocsp.digicert.com0]`
- `http://ocsp.digicert.com0A`
- `http://ocsp.digicert.com0C`
- `http://ocsp.digicert.com0H`
- `http://ocsp.digicert.com0I`
- `http://ocsp.verisign.com0`
- `http://sf.symcb.com/sf.crl0f`
- `http://sf.symcb.com/sf.crt0`
- `http://sf.symcd.com0&`
- `http://subca.ocsp-certum.com01`
- `http://subca.ocsp-certum.com02`
- `http://www.certum.pl/CPS0`
- `https://d.symcb.com/cps0%`
- `https://d.symcb.com/rpa0`
- `https://www.certum.pl/CPS0`
- `https://www.digicert.com/CPS0`
- `https://www.verisign.com/cps0*`
- `https://www.verisign.com/rpa0`
- `Ihttp://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl0^`
- `Key Exchange Recv Failed`
- `Key Exchange Send Failed`
- `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs4`
- `net_points_hosts_modified`
- `net_points_proxy_reg`
- `net_points_proxy_winhttp`
- `netguard_action`
- `netguard_allow_proxy`
- `netguard_clock_skew_threshold_sec`
- `netguard_enabled`
- `netguard_hosts_check`
- `netguard_hosts_max_entries`
- `Nhttp://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl0 `
- `not a socket`
- `not connected`
- `Proxy Detected (WinHTTP/IE)`
- `Proxy Enabled (Registry)`
- `ProxyEnable`
- `Qhttp://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt0_`
- `Recv Failed / Empty`
- `Reveal A Main To Connector`
- `risk_points_proxy_detected`
- `securityhealthsednscrypt-proxy.eActive Debugger `
- `Send FaiA`
- `Send FaiH`
- `Send Failed`
- `TCP locaH`
- `WINHTTP.dll`
- `WinHttpGetIEProxyConfigForCurrentUser`

### File extensions (meaningful strings, top 50)

| Extension | Count | Example |
|---|---|---|
| `.com` | 39 | `Dhttp://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0` |
| `.dll` | 23 | `ws2_32.dll` |
| `.crt` | 20 | `.CRT$XCA` |
| `.crl0` | 9 | `Dhttp://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0` |
| `.crt0` | 9 | `<http://cacerts.digicert.com/DigiCertEVCodeSigningCA-SHA2.crt0{` |
| `.sys` | 8 | `C:\Windows\System32\drivers\vmmouse.sys` |
| `.pl` | 8 | `http://crl.certum.pl/ctnca.crl0k` |
| `.text` | 5 | `.text$di` |
| `.idata` | 5 | `.idata$5` |
| `.rdata` | 5 | `.rdata$00` |
| `.exe` | 5 | `Failed to get ntoskrnl.exe base address!` |
| `.xx` | 5 | `?..-         -XXXXXXX-    X    -           X           -XXXXXXX          -          XXXXXXX-     XX          -` |
| `.exeh` | 4 | `smss.exeH` |
| `.rtc` | 4 | `.rtc$IAA` |
| `.1f` | 4 | `%s: MousePos (%.1f, %.1f)` |
| `.xxx` | 4 | `?..-         -XXXXXXX-    X    -           X           -XXXXXXX          -          XXXXXXX-     XX          -` |
| `.xxxx` | 4 | `?..-         -XXXXXXX-    X    -           X           -XXXXXXX          -          XXXXXXX-     XX          -` |
| `.symcb` | 4 | `http://sf.symcb.com/sf.crl0f` |
| `.col` | 3 | `?cbuffer vertexBuffer : register(b0)             {              float4x4 ProjectionMatrix;             };     ` |
| `.uv` | 3 | `?cbuffer vertexBuffer : register(b0)             {              float4x4 ProjectionMatrix;             };     ` |
| `.com1` | 3 | `www.digicert.com1+0)` |
| `.http` | 3 | `.http://www.digicert.com/ssl-cps-repository.htm0` |
| `.ocsp` | 3 | `http://subca.ocsp-certum.com01` |
| `.com0` | 3 | `http://ocsp.digicert.com0]` |
| `.dat` | 2 | `C:\ProgramData\q_debug.dat` |
| `.exei` | 2 | `smss.exeI` |
| `.pos` | 2 | `?cbuffer vertexBuffer : register(b0)             {              float4x4 ProjectionMatrix;             };     ` |
| `.htm0` | 2 | `.http://www.digicert.com/ssl-cps-repository.htm0` |
| `.cer09` | 2 | `%http://repository.certum.pl/ctnca.cer09` |
| `.tls` | 1 | `.tls$ZZZ` |
| `.xdata` | 1 | `.xdata$x` |
| `.data` | 1 | `.data$rs` |
| `.ini` | 1 | `imgui.ini` |
| `.txt` | 1 | `imgui_log.txt` |
| `.xxxxx` | 1 | `?..-         -XXXXXXX-    X    -           X           -XXXXXXX          -          XXXXXXX-     XX          -` |
| `.o0xgh` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.xflq` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.y5` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.ll` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.rs` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.iaqk` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.ph` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.73ri3` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.kk` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.loo` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.qb` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.ibn` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.lr` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.ryf` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |
| `.l56` | 1 | `7])#######hV0qs'/###[),##/l:$#Q6>##5[n42>c-TH`->>#/e>11NNV=Bv(*:.F?uu#(gRU.o0XGH`$vhLG1hxt9?W`#,5LsCp#-i>.r$<$` |

### Registry keys (meaningful — full list §6) (9)

- `[*] Waiting forSoftware\Windows[*] Connecting t@`
- `HARDWARE\DESCRIPTION\System\CentralProcessor\0`
- `MachineGuid`
- `SOFTWARE\Microsoft\Cryptography`
- `SOFTWARE\Microsoft\IdentityCRL\ClockData`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
- `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- `SOFTWARE\Oracle\VirtualBox Guest Additions`
- `SOFTWARE\VMware, Inc.\VMware Tools`

### Module names (meaningful strings containing `.dll` — full list §7) (23)

- `3ntdll.dll`
- `ADVAPI32.dll`
- `C:\Windows\System32\drivers\vm3dgl.dll`
- `D3DCOMPILER_43.dll`
- `GDI32.dll`
- `gdiplus.dll`
- `IMM32.dll`
- `IPHLPAPI.DLL`
- `kernel32.dll`
- `KERNEL32.dll`
- `mscoree.dll`
- `ntdll.dll`
- `ole32.dll`
- `OLEAUT32.dll`
- `USER32.dll`
- `WINHTTP.dll`
- `WS2_32.dll`
- `ws2_32.dll`
- `xinput1_1.dll`
- `xinput1_2.dll`
- `xinput1_3.dll`
- `xinput1_4.dll`
- `xinput9_1_0.dll`

## 4. File Paths (all unique, backslash / drive-letter)

Extracted as path *substrings* (`X:\…` or ≥2 `segment\` components, segment ≥2 chars) from all unique strings — this removes charset tables and single-backslash disassembly artefacts that a naive `contains('\')` rule produces (e.g. `!"#$%&'()*+,-./…[\]^_\``). Registry paths (`SOFTWARE\…`, `HARDWARE\…`) match the same syntax and are included here and in §6. **20 unique paths:**

- `C:\ProgramData\q_debug.dat`
- `C:\Windows\System32\drivers\drx3.bak`
- `C:\Windows\System32\drivers\etc\hosts`
- `C:\Windows\System32\drivers\nvvad86v.sys`
- `C:\Windows\System32\drivers\VBoxGuest.sys`
- `C:\Windows\System32\drivers\VBoxMouse.sys`
- `C:\Windows\System32\drivers\VBoxSF.sys`
- `C:\Windows\System32\drivers\VBoxVideo.sys`
- `C:\Windows\System32\drivers\vm3dgl.dll`
- `C:\Windows\System32\drivers\vmhgfs.sys`
- `C:\Windows\System32\drivers\vmmouse.sys`
- `HARDWARE\DESCRIPTION\System\CentralProcessor`
- `minkernel\crts\ucrt\inc\corecrt_internal_strtox.h`
- `SOFTWARE\Microsoft\Cryptography`
- `SOFTWARE\Microsoft\IdentityCRL\ClockData`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
- `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- `SOFTWARE\Oracle\VirtualBox Guest Additions`
- `SOFTWARE\VMware, Inc.\VMware Tools`
- `SystemRoot\System32\drivers\nvvad86v.sys`

## 5. IP Addresses, Hostnames, and URLs

### IP addresses (1 unique)

- `88.223.95.202`

Context (from raw binary, `.rdata` file offset `0x101050`, duplicated in `.data`): the IP sits immediately after the strings `Invalid server public key format` / `ROLL_NEXT_KEY` and a binary key blob, followed by the charset table `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz` — i.e. it is a hard-coded **auth/key-exchange server endpoint** used with the server-public-key handshake (`key_exchange`, `server_nonce_prefix`, `session_token`), *not* a certificate URL. No other IPv4 address appears anywhere in the file (in 236,509 unique strings).

### Hostnames (21 unique)

Extracted from URLs plus dotted domains with a known TLD and labels ≥2 chars. **All** are certificate-authority / Microsoft PKI hosts from the embedded X.509 blob (DigiCert, Certum, Microsoft, Symantec/Verisign) — e.g. `cacerts.digicert.com`, `crl3.digicert.com`, `ocsp.digicert.com`, `crl.certum.pl`, `www.microsoft.com`, `crl.microsoft.com`, `sf.symcb.com`. No application C2/auth hostname is present in plaintext; application traffic is addressed by the bare IP above (and any Python-side endpoints are inside the encrypted PyInstaller archive).

- `cacerts.digicert.com`
- `cevcsca2021.crl.certum.pl`
- `cevcsca2021.ocsp-certum.com`
- `crl.certum.pl`
- `crl.microsoft.com`
- `crl.verisign.com`
- `crl3.digicert.com`
- `crl4.digicert.com`
- `d.symcb.com`
- `logo.verisign.com`
- `obp.de`
- `ocsp.digicert.com`
- `ocsp.verisign.com`
- `repository.certum.pl`
- `sf.symcb.com`
- `sf.symcd.com`
- `subca.ocsp-certum.com`
- `www.certum.pl`
- `www.digicert.com`
- `www.microsoft.com`
- `www.verisign.com`

### URLs (56 unique)

All are PKI/CRL/OCSP/certificate-repository URLs from embedded X.509 certificates in `.data` (repeated many times — 593 `http` substrings in `.data`, 0 in `.vlizer`). Trailing single characters (`0`, `{`, `^`…) in some raw strings are ASN.1 length bytes bleeding into the strings-file extraction.

- `http://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt0E`
- `http://cacerts.digicert.com/DigiCertEVCodeSigningCA-SHA2.crt0{`
- `http://cacerts.digicert.com/DigiCertHighAssuranceEVRootCA.crt`
- `http://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt0_`
- `http://cacerts.digicert.com/DigiCertTrustedRootG4.crt0C`
- `http://cevcsca2021.crl.certum.pl/cevcsca2021.crl0w`
- `http://cevcsca2021.ocsp-certum.com07`
- `http://crl.certum.pl/ctnca.crl0k`
- `http://crl.certum.pl/ctnca2.crl0l`
- `http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl0^`
- `http://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl`
- `http://crl.microsoft.com/pki/crl/products/microsoftrootcert.crl0T`
- `http://crl.microsoft.com/pki/crl/products/MicrosoftTimeStampPCA.crl0X`
- `http://crl.verisign.com/pca3-g5.crl04`
- `http://crl3.digicert.com/DigiCertAssuredIDRootCA.crl`
- `http://crl3.digicert.com/DigiCertHighAssuranceEVRootCA.crl0@`
- `http://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl`
- `http://crl3.digicert.com/DigiCertTrustedRootG4.crl`
- `http://crl3.digicert.com/EVCodeSigningSHA2-g1.crl07`
- `http://crl4.digicert.com/DigiCertHighAssuranceEVRootCA.crl`
- `http://crl4.digicert.com/EVCodeSigningSHA2-g1.crl`
- `http://logo.verisign.com/vslogo.gif04`
- `http://ocsp.digicert.com`
- `http://ocsp.digicert.com0A`
- `http://ocsp.digicert.com0C`
- `http://ocsp.digicert.com0H`
- `http://ocsp.digicert.com0I`
- `http://ocsp.verisign.com`
- `http://repository.certum.pl/cevcsca2021.cer`
- `http://repository.certum.pl/ctnca.cer09`
- `http://repository.certum.pl/ctnca2.cer09`
- `http://sf.symcb.com/sf.crl0f`
- `http://sf.symcb.com/sf.crt`
- `http://sf.symcd.com0&`
- `http://subca.ocsp-certum.com01`
- `http://subca.ocsp-certum.com02`
- `http://www.certum.pl/CPS`
- `http://www.digicert.com/ssl-cps-repository.htm`
- `http://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt`
- `http://www.microsoft.com/pki/certs/MicrosoftCodeVerifRoot.crt`
- `http://www.microsoft.com/pki/certs/MicrosoftRootCert.crt`
- `http://www.microsoft.com/pki/certs/MicrosoftTimeStampPCA.crt`
- `http://www.microsoft.com/pkiops/certs/MicCodSigPCA2011_2011-07-08.crt`
- `http://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crt`
- `http://www.microsoft.com/pkiops/crl/MicCodSigPCA2011_2011-07-08.crl0a`
- `http://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crl`
- `http://www.microsoft.com/pkiops/docs/primarycps.htm0@`
- `http://www.microsoft.com/Typography`
- `http://www.microsoft.com/typography/fonts/`
- `http://www.microsoft.com/typography/fonts/NegritaVerdana`
- `https://d.symcb.com/cps0%`
- `https://d.symcb.com/rpa`
- `https://www.certum.pl/CPS`
- `https://www.digicert.com/CPS`
- `https://www.verisign.com/cps0*`
- `https://www.verisign.com/rpa`

## 6. Registry Keys

Pattern: `SOFTWARE\`, `HKEY_*`, `HKLM/HKCU/HKCR/HKU/HKCC\`, `HARDWARE\`, `System\CurrentControlSet`, `CurrentVersion\`, `ControlSet###\`, value name `MachineGuid` (case-insensitive, len ≥8). **9 unique:**

- `[*] Waiting forSoftware\Windows[*] Connecting t@`
- `HARDWARE\DESCRIPTION\System\CentralProcessor\0`
- `MachineGuid`
- `SOFTWARE\Microsoft\Cryptography`
- `SOFTWARE\Microsoft\IdentityCRL\ClockData`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
- `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- `SOFTWARE\Oracle\VirtualBox Guest Additions`
- `SOFTWARE\VMware, Inc.\VMware Tools`

Interpretation: `SOFTWARE\VMware, Inc.\VMware Tools` + `SOFTWARE\Oracle\VirtualBox Guest Additions` (+ driver files `C:\Windows\System32\drivers\vmmouse.sys`, `vmhgfs.sys` in §4, CPUID hypervisor bit and MAC OUI checks `vm_points_mac_vmware/vbox/hyperv`) = **anti-VM/sandbox detection**. `Software\Microsoft\Windows\CurrentVersion\Internet Settings` + value `ProxyEnable` = proxy detection. `SOFTWARE\Microsoft\Cryptography` / `IdentityCRL\ClockData` / `Windows NT\CurrentVersion` + `MachineGuid` + `HARDWARE\DESCRIPTION\System\CentralProcessor\0` (`ProcessorNameString`) = HWID/machine fingerprinting. One strings-file entry merges two adjacent strings (`[*] Waiting forSoftware\Windows[*] Connecting t@`) — an extraction artefact, not a real key.

## 7. DLL Names

**24 unique DLL names** (pefile imports ∪ `*.dll` string tokens ∪ delay-loads). Imported DLLs (10): `KERNEL32.dll`, `USER32.dll`, `ADVAPI32.dll`, `ole32.dll`, `OLEAUT32.dll`, `WS2_32.dll`, `IPHLPAPI.DLL`, `gdiplus.dll`, `WINHTTP.dll`, `GDI32.dll`. Delay-load: 0.

| DLL | Source |
|---|---|
| `3ntdll.dll` | string |
| `ADVAPI32.dll` | import, string |
| `D3DCOMPILER_43.dll` | string |
| `GDI32.dll` | import, string |
| `gdiplus.dll` | import, string |
| `HAL.dll` | string |
| `IMM32.dll` | string |
| `IPHLPAPI.DLL` | import, string |
| `kernel32.dll` | import, string |
| `KERNEL32.dll` | import, string |
| `mscoree.dll` | string |
| `ntdll.dll` | string |
| `ole32.dll` | import, string |
| `OLEAUT32.dll` | import, string |
| `USER32.dll` | import, string |
| `vm3dgl.dll` | string |
| `WINHTTP.dll` | import, string |
| `WS2_32.dll` | import, string |
| `ws2_32.dll` | import, string |
| `xinput1_1.dll` | string |
| `xinput1_2.dll` | string |
| `xinput1_3.dll` | string |
| `xinput1_4.dll` | string |
| `xinput9_1_0.dll` | string |

Module names (`.dll/.exe/.sys/.ocx/.drv` tokens from meaningful strings + imports, 34): `3ntdll.dll`, `ADVAPI32.dll`, `D3DCOMPILER_43.dll`, `dDiscord.exe`, `GDI32.dll`, `gdiplus.dll`, `HAL.dll`, `IMM32.dll`, `IPHLPAPI.DLL`, `kernel32.dll`, `KERNEL32.dll`, `mscoree.dll`, `ntdll.dll`, `ntoskrnl.exe`, `nvvad86v.sys`, `ole32.dll`, `OLEAUT32.dll`, `procfontdrvhost.exe`, `USER32.dll`, `VBoxGuest.sys`, `VBoxMouse.sys`, `VBoxSF.sys`, `VBoxVideo.sys`, `vm3dgl.dll`, `vmhgfs.sys`, `vmmouse.sys`, `WINHTTP.dll`, `WS2_32.dll`, `ws2_32.dll`, `xinput1_1.dll`, `xinput1_2.dll`, `xinput1_3.dll`, `xinput1_4.dll`, `xinput9_1_0.dll`.

## 8. Summary — What This Binary Appears to Be

### 8.1 Structure (verified, not speculation)

`overlay_inner.exe` (31,316,116 bytes) is a **two-stage loader**:
1. **Outer native stage (mapped image, 17.6 MiB, `SizeOfImage 0x10db000`):** x64 PE, **console subsystem (3)**, entry `0xB21F0` in `.text`, whose logic is mostly **VMProtect-virtualized** into the 11.8 MiB `.vlizer` section (entropy 6.15). Console UI fits the strings (`Enter your key:`, `[+] Found PID: …`, `[RISK]`, `[NETDBG]`). It carries a large `.data` (4.5 MiB) with the application's strings duplicated from `.rdata` plus embedded certificates, and a manifest-only `.rsrc`.
2. **Inner stage (appended overlay, 13,682,424 bytes at `0x10D119C`, entropy 7.998):** a **PyInstaller onefile** executable XOR-obfuscated with the repeating 4-byte key `FF D0 C7 DD`. Decrypted it is a valid x64 PE (`UtilityHost.exe`, “Background utility host”, v1.0.0.0) — a stock PyInstaller 3.11 bootloader (370,176 bytes; GUI message loop, Tcl/Tk splash, `python311.dll`) followed by its compressed PKG archive (MEI cookie at the tail). The outer stage must decrypt (XOR), extract, and launch/execute it — the exact handoff (drop-to-disk `%TEMP%\_MEI…` vs in-memory) needs dynamic confirmation.

### 8.2 What the outer (native) stage does — from imports

The import table given in the task (USER32, GDI+, WS2_32, WINHTTP, IPHLPAPI, ole32, ADVAPI32, GDI32) plus KERNEL32, read function-by-function (§1.2), describes a **licensing loader-guard for a windowed overlay**, not a generic app:

- **Find & attach to a target process/window:** toolhelp process enumeration, `OpenProcess`/`OpenThread`, window enumeration (`GetTopWindow`, `GetWindowTextA`, `GetWindowThreadProcessId`, `EnumDisplayDevicesA`), then — if/when validation passes — cross-process primitives are all imported: `VirtualAllocEx`, `WriteProcessMemory`, `ReadProcessMemory`, `VirtualProtectEx`, `SetThreadContext`/`GetThreadContext`, `SuspendThread`/`ResumeThread`. `SeDebugPrivilege` is enabled via `AdjustTokenPrivileges` (string + imports). This is the signature of code that **injects/maps into another process** (top matches the `.data` strings `PsInitialSystemProcess`, `Target process memory allocation failed (ex)`, `[+] Found PID: … auth server…`).
- **Capture the screen/window:** `GetDC` + `BitBlt`/`CreateCompatibleBitmap` (GDI32) and `GdipCreateBitmapFromHBITMAP`→`GdipSaveImageToStream` (GDI+) convert a captured DC/bitmap to an encoded image stream — used by overlay/cheat tools for screenshots/streaming or by anti-cheat guards for evidence capture. There are **no** `CreateWindowEx`/`RegisterClass` imports in the outer stage: the outer binary does not create its own overlay window — it finds *someone else's* window. Window creation lives in the inner PyInstaller GUI (and/or in virtualized code).
- **Fingerprint the machine (HWID):** volume serial (`GetVolumeInformationA`), drive type, computer/user name, CPU name/registry, `MachineGuid`, MAC addresses (`GetAdaptersInfo`), TCP table (`GetTcpTable2`), WMI via COM (`CoCreateInstance` + `CoSetProxyBlanket`; string `SELECT * FROM Win32_DiskDrive…`), hashed with CryptoAPI (`CryptCreateHash`/`CryptHashData`…). The hash + `MachineGuid` + MAC + disk serial set is the classic **HWID lock** for licence checks.
- **Talk to an auth server, minimally via static imports:** WS2_32 is reduced to `WSAStartup`/`setsockopt`/`ntohs`/`closesocket` and WINHTTP to a single proxy-query function — every real `connect/send/recv` and `WinHttpOpen/Connect/SendRequest` call is resolved at runtime from inside `.vlizer` (`LoadLibraryA`/`GetProcAddress` imported). The one hard-coded endpoint in plaintext is the IPv4 address `88.223.95.202` next to the server-public-key/nonce strings, with JSON fragments `{"action":"key_exchange","apiKey":"…"}`, `"hwid_info":{…}`, `"username":"…"`, `"type":"validate_license"`, `"session_token":"…"`, `get_key_info`, `get_server_string`.
- **Score the environment and refuse to run if it looks wrong:** a configurable risk engine (`risk_enabled`, `risk_score_cap`, decay/cooldown, `risk_threshold_warn/restrict/close/ban` → `risk_action_warn/restrict/close/ban`) fed by `netguard_*` (proxy via registry+WinHTTP/IE, hosts-file entries, clock skew), `vmachine_*`/`vm_points_*` (CPUID hypervisor bit, VMware/QEMU/Bochs vendor strings, VMware/VirtualBox registry keys, `vmmouse.sys`/`vmhgfs.sys` driver files, VMware/VBox/Hyper-V MAC OUIs), debugger/tamper checks (`PEB Debug Flag`, `DebugPort Found`, `IsDebuggerPresent`), and blacklist checks (`Blacklisted Process Found`, `risk_points_blacklist_window/process`, `risk_points_debugger`, `risk_points_integrity_fail`, `risk_points_multi_login`, `risk_points_failed_login_burst`). Banner strings read `[SECURITY] PAPEL…`, `ANTI ROUTE DETECTION SYSTEM`, `Proxy/Routing attempt detected… Security violation reported to Papel…` — the product/code-name in the strings is **Papel**.

### 8.3 What the inner (Python) stage likely is

A PyInstaller onefile (`UtilityHost.exe` in version resources, Python 3.11, Tcl/Tk splash) whose PKG archive is compressed — its Python logic is not in plaintext in this file. Given the outer stage validates a licence key, fingerprints the machine, scores VM/proxy/debug risk, and holds the process-injection/screenshot primitives, the inner app is most plausibly the **overlay UI/control panel** (`overlay_inner`): it draws the menu (the outer `.data` even contains Dear ImGui key/gamepad binding names — `Keypad0…9`, `GamepadFace*`, `MouseRight`, `Keybind` — and game-content strings such as `SubMachineGun_MP5_C`, `LightMachineGun_C`, `TIP: Lineup for wallbangs`, `Reveal A Lobby Wallbang`, which look like a game-cheat overlay's item/lineup database), while the native outer stage is its **protected loader/guard**.

### 8.4 Verdict & confidence

- **High confidence:** VMProtect-virtualized native loader + XOR-obfuscated PyInstaller payload; licence-key + HWID validation against `88.223.95.202` (key-exchange handshake with server public key/nonce); anti-VM/anti-debug/anti-proxy/anti-blacklist-process risk scoring with warn/restrict/close/ban actions; process/window enumeration with full cross-process memory/thread primitives; screen capture to image stream.
- **Medium confidence:** the payload ultimately renders/inject its overlay into a target (game) process — supported by the injection primitive set, `PsInitialSystemProcess`/PID strings, window-finding imports, ImGui/game strings in `.data`, and the filename; the precise injection mechanism (remote-thread vs thread-hijack vs driver — `PsInitialSystemProcess` hints at a kernel component) is inside `.vlizer` and cannot be confirmed statically.
- **Not established statically:** the Python payload's behaviour (needs XOR-decrypt → PyInstaller extraction → decompile the `.pyc` in the PYZ archive); any network indicator beyond `88.223.95.202` (all other hosts are PKI certificate hosts, §5); whether the outer binary drops the inner exe to disk or maps it in memory.
- **Maliciousness:** the combination (VMProtect + XOR-staged PyInstaller + HWID licensing + anti-VM/anti-debug + process injection + game-cheat content strings) is characteristic of **commercial cheat/overlay loaders** (e.g. the Papel-branded product named in the strings), which use exactly this protection stack to resist cracking and VM analysis. The same stack is also used by malware loaders, so behaviour should be confirmed dynamically in an isolated VM (no network egress to `88.223.95.202` except in a controlled sinkhole) before any execution outside a sandbox.

### 8.5 Recommended next steps

1. XOR-decrypt the overlay (`FF D0 C7 DD`), extract the PyInstaller PKG (`pyi-archive_viewer` / `pyinstxtractor`), decompile the PYZ `.pyc` (Python 3.11) — that is the real second-stage logic and any Python-side URLs/commands.
2. Dynamic run in an isolated VM: ProcMon (temp `_MEI*` extraction), Wireshark/forced-proxy capture to `88.223.95.202` (expect the `key_exchange` handshake), API monitor on `WriteProcessMemory`/`CreateRemoteThread`-equivalents to confirm injection.
3. Dump process memory after the VM initializes; re-run strings on the dump — VMProtect will have materialised the hidden imports/URLs that static analysis cannot see.

---
*Generated by `analyze_overlay*.py` (pefile). Outer PE: 8 sections, 10 import DLLs / 199 functions, entry `0xb21f0`. Strings: 236,509 unique / 4,711 meaningful. Overlay XOR key `FF D0 C7 DD` → PyInstaller onefile (MEI cookie at decrypted offset 13682272).*
