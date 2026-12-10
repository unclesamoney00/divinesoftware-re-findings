# IDC_protected.exe — PE & PapelShip Protection Analysis
> Generated from static analysis only: `pefile` PE parsing of `IDC_protected.exe` (and, for context, the byte-identical overlay payload) plus filtering of the supplied strings dump. No execution, disassembly, or network traffic was used. Strings that are ambiguous fragments are marked as such; inferences are labelled.

## Table of Contents

- [0. Methodology & string-filtering notes](#0-methodology-string-filtering-notes)
- [1. PE metadata](#1-pe-metadata)
- [2. Categorised meaningful strings](#2-categorised-meaningful-strings)
- [3. Required exact lists](#3-required-exact-lists)
- [4. Protection logic flow (inferred from strings + PE structure)](#4-protection-logic-flow-inferred-from-strings-pe-structure)
- [5. Summary counts](#5-summary-counts)

---

## 0. Methodology & string-filtering notes
- Binary: `IDC_protected.exe` (31,340,180 bytes, SHA-256 `972964cc75740f613db200e7133d52afb50f35c2e9f147898c3e8d6e534bc4e4`)
- Strings source: `IDC_protected.exe.strings.txt` — header `===== ASCII STRINGS (291854) =====`, header `===== UTF16 STRINGS (1527) =====`
- Total lines in strings file: **293,384**; unique non-empty strings (ASCII+UTF16 dump, stripped): **236,562**; UTF-16 unique: **621**
- Core protection cluster used as the primary source for categorised lists: strings-file lines **12853–13133** and the near-duplicate second copy at **37379–37717**, plus targeted whole-file anchors (driver loader, injector, USB/WMI, CPU-vendor, console prompt). After de-duplication: **366** core strings.
- Meaningful/categorised unique strings across all categories below (union, overlaps counted once): **256**.
- Noise filtered out: strings shorter than 4 chars, single chars, bare register names (`rax`, `r12d`, `xmm0`, …), pure punctuation/digits, hex blobs, charset/alphabet tables, locale-name tables, CRT/STL generic error boilerplate, and disassembly fragments. Overlapping immediate-operand artefacts (trailing `H`/`I` suffixes such as `risk_enaH`, `PAPEL_TIH`, `88.223.9H`, `log_onlyH9`) are excluded from categorised lists and only mentioned as artefacts where relevant.
- Most protection strings occur **twice** in the dump (two copies of the inner payload’s `.rdata` cluster), so frequencies of `x2` are expected; some (`mask_network_error`) occur 3–4× because copies overlap with a third fragment table.
- Several strings in the dump are **concatenated/truncated fragments** (adjacent literals with no separator in the extraction, or cut by a non-printable byte). They are quoted verbatim and flagged `[fragment]` / `[concatenated]`.
- Certificate blobs (DigiCert/Certum/VeriSign/Microsoft CRL/OCSP URLs, Verdana font licences) come from the Authenticode signature / embedded font of the inner payload, **not** from the PapelShip auth protocol. They are segregated into §3.4 notes and excluded from the protection categories.

## 1. PE metadata

### 1.1 `IDC_protected.exe` (outer stub — the file as delivered)
| Field | Value |
|---|---|
| File size | 31,340,180 bytes (0x1DE3694) |
| SHA-256 | `972964cc75740f613db200e7133d52afb50f35c2e9f147898c3e8d6e534bc4e4` |
| Machine | 0x8664 (AMD64 / x86-64) |
| Number of sections | 11 |
| Characteristics | 0x022E |
| TimeDateStamp | 2026-12-10 13:21:45 UTC (`1796908905` / 0x6B1AA769) |
| AddressOfEntryPoint (RVA) | 0x1030 → VA 0x140001030 |
| ImageBase | 0x140000000 |
| SizeOfImage | 0xF000 |
| SizeOfCode | 0x3200 |
| Subsystem | 2 (2 = Windows GUI) |
| DllCharacteristics | 0x160 (HIGH_ENTROPY_VA \| DYNAMIC_BASE/ASLR \| NX_COMPAT) |
| CheckSum (header) | 0x100BB |
| Overlay start (file offset) | 24064 (0x5E00) |
| Overlay size | 31,316,116 bytes |
| Exports | none |
| Delay-load imports | none (no delay-import directory) |
| Debug directory | absent |
| Rich header | absent |
| TLS callbacks (AddressOfCallBacks) | 0x140002420, 0x1400024d9 — TLS callbacks run **before** the entry point

#### Sections

| Section | VirtualAddress (RVA) | VirtualSize | SizeOfRawData | PointerToRawData | Characteristics | Entropy |
|---|---:|---:|---:|---:|---:|---:|
| `.text` | 0x1000 | 0x3010 | 0x3200 | 0x400 | 0x60000020 | 5.623 |
| `.data` | 0x5000 | 0xB0 | 0x200 | 0x3600 | 0xC0000040 | 0.602 |
| `.rdata` | 0x6000 | 0x6E8 | 0x800 | 0x3800 | 0x40000040 | 3.997 |
| `.eh_fram` | 0x7000 | 0x4 | 0x200 | 0x4000 | 0xC0000040 | 0.000 |
| `.pdata` | 0x8000 | 0x2AC | 0x400 | 0x4200 | 0x40000040 | 2.964 |
| `.xdata` | 0x9000 | 0x2CC | 0x400 | 0x4600 | 0x40000040 | 3.278 |
| `.bss` | 0xA000 | 0x1C0 | 0x0 | 0x0 | 0xC0000080 | 0.000 |
| `.idata` | 0xB000 | 0xB54 | 0xC00 | 0x4A00 | 0x40000040 | 3.931 |
| `.tls` | 0xC000 | 0x10 | 0x200 | 0x5600 | 0xC0000040 | 0.000 |
| `.rsrc` | 0xD000 | 0x2B0 | 0x400 | 0x5800 | 0x40000040 | 4.070 |
| `.reloc` | 0xE000 | 0x60 | 0x200 | 0x5C00 | 0x42000040 | 1.255 |

Notes: `.eh_fram` is a truncated section name (8-byte field). `.bss` has no raw data. All other raw sections are small (≤0x3200 bytes) — the 31 MB of payload is **not** in any section; it is the overlay (see §1.3). Entropy is unremarkable for a stub (max 5.623 in `.text`).

#### Imports (complete, from `pefile.DIRECTORY_ENTRY_IMPORT`)

**`KERNEL32.dll` — 29 imports**

- `CloseHandle`
- `CreateFileW`
- `CreateProcessW`
- `DeleteCriticalSection`
- `EnterCriticalSection`
- `FreeLibrary`
- `GetCurrentProcessId`
- `GetFileSizeEx`
- `GetLastError`
- `GetModuleFileNameW`
- `GetModuleHandleA`
- `GetProcAddress`
- `GetProcessHeap`
- `GetStartupInfoW`
- `GetTempPathW`
- `HeapAlloc`
- `HeapFree`
- `InitializeCriticalSection`
- `LeaveCriticalSection`
- `LoadLibraryA`
- `ReadFile`
- `SetFileInformationByHandle`
- `SetFilePointerEx`
- `SetUnhandledExceptionFilter`
- `Sleep`
- `TlsGetValue`
- `VirtualProtect`
- `VirtualQuery`
- `WriteFile`

**`api-ms-win-crt-environment-l1-1-0.dll` — 1 imports**

- `__p__wenviron`

**`api-ms-win-crt-heap-l1-1-0.dll` — 4 imports**

- `_set_new_mode`
- `calloc`
- `free`
- `malloc`

**`api-ms-win-crt-locale-l1-1-0.dll` — 1 imports**

- `_configthreadlocale`

**`api-ms-win-crt-math-l1-1-0.dll` — 1 imports**

- `__setusermatherr`

**`api-ms-win-crt-private-l1-1-0.dll` — 2 imports**

- `__C_specific_handler`
- `memcpy`

**`api-ms-win-crt-runtime-l1-1-0.dll` — 15 imports**

- `__p___argc`
- `__p___wargv`
- `__p__wcmdln`
- `_cexit`
- `_configure_wide_argv`
- `_crt_atexit`
- `_exit`
- `_set_app_type`
- `_initialize_wide_environment`
- `_initterm`
- `_initterm_e`
- `_set_invalid_parameter_handler`
- `abort`
- `exit`
- `signal`

**`api-ms-win-crt-stdio-l1-1-0.dll` — 6 imports**

- `__acrt_iob_func`
- `__p__commode`
- `__p__fmode`
- `__stdio_common_vfprintf`
- `fflush`
- `setvbuf`

**`api-ms-win-crt-string-l1-1-0.dll` — 3 imports**

- `strlen`
- `strncmp`
- `wcslen`

**Total static imports: 62**

Interpretation (static, from import names only): the stub imports exactly what a dropper/launcher needs — `GetTempPathW`, `CreateFileW`/`WriteFile`/`ReadFile`, `SetFileInformationByHandle`, `GetFileSizeEx`/`SetFilePointerEx` (copy/extract a file), `CreateProcessW`/`GetStartupInfoW` (launch it), `LoadLibraryA`/`GetProcAddress`/`GetModuleHandleA` (resolve the rest dynamically), `VirtualProtect`/`VirtualQuery` (patch/unpack in memory), heap/critical-section and CRT startup plumbing. It imports **no** networking, crypto, registry, window, or process-enumeration APIs — all protection behaviour lives in the payload (§1.3), whose strings dominate the dump.

#### Data directories (non-zero)
| # | Directory | RVA | Size |
|---:|---|---:|---:|
| 1 | `IMAGE_DIRECTORY_ENTRY_IMPORT` | 0xB000 | 2900 |
| 2 | `IMAGE_DIRECTORY_ENTRY_RESOURCE` | 0xD000 | 688 |
| 3 | `IMAGE_DIRECTORY_ENTRY_EXCEPTION` | 0x8000 | 684 |
| 5 | `IMAGE_DIRECTORY_ENTRY_BASERELOC` | 0xE000 | 96 |
| 9 | `IMAGE_DIRECTORY_ENTRY_TLS` | 0x60A0 | 40 |
| 12 | `IMAGE_DIRECTORY_ENTRY_IAT` | 0xB300 | 568 |

#### Manifest
```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3" >
 <asmv3:application>
  <asmv3:windowsSettings xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">
   <longPathAware>true</longPathAware>
  </asmv3:windowsSettings>
 </asmv3:application>
 <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
  <security>
   <requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
   </requestedPrivileges>
  </security>
 </trustInfo>
</assembly>
```
Requested level is `asInvoker` with `longPathAware=true` — despite protection strings demanding Administrator (§2.12/§4), the **outer stub does not self-elevate via manifest**.

### 1.2 Overlay payload identity
- Overlay offset **24064** in `IDC_protected.exe` begins with `MZ` and is **byte-identical** to the sibling file `overlay_inner.exe` (31,316,116 bytes, SHA-256 `c6c84774d0684e31a9e8f8ee04a79b95bc3d05a80adba89de36198407a7026f6`).
- Consequence: essentially every protection string in the dump comes from this inner PE, copied twice inside it, not from the 24 KB stub. Multi-copy duplication in §1.4 explains the `x2` frequencies.

### 1.3 `overlay_inner.exe` (payload PE — context for the strings)
| Field | Value |
|---|---|
| File size | 31,316,116 bytes |
| Machine | 0x8664 (AMD64) |
| Number of sections | 8 |
| TimeDateStamp | 2026-10-27 23:09:07 UTC (`1793142547` / 0x6AE12F13) |
| AddressOfEntryPoint (RVA) | 0xB21F0 → VA 0x1400B21F0 |
| ImageBase | 0x140000000 |
| SizeOfImage | 0x10DB000 |
| Subsystem | 3 (3 = Windows console) |
| DllCharacteristics | 0x8120 (HIGH_ENTROPY_VA \| DYNAMIC_BASE \| NX_COMPAT \| TERMINAL_SERVER_AWARE) |
| Overlay start / size | 17633692 / 13,682,424 bytes |
| Rich header | present |
| Debug directory | present (Type D/E entries; characteristic of a protected/packed build, content not decoded here) |
| TLS callbacks | 0x140001000, 0x1400c0ffc, 0x1400d6df0, 0x1400b7e2c

| Section | VirtualAddress (RVA) | VirtualSize | SizeOfRawData | PointerToRawData | Characteristics | Entropy |
|---|---:|---:|---:|---:|---:|---:|
| `.text` | 0x1000 | 0xFC2B4 | 0xFC400 | 0x400 | 0x60000020 | 6.604 |
| `.rdata` | 0xFE000 | 0x2DB7C | 0x2DC00 | 0xFC800 | 0x40000040 | 5.956 |
| `.data` | 0x12C000 | 0x458218 | 0x455000 | 0x12A400 | 0xC0000040 | 7.198 |
| `.pdata` | 0x585000 | 0x6654 | 0x6800 | 0x57F400 | 0x40000040 | 5.978 |
| `.fptable` | 0x58C000 | 0x100 | 0x200 | 0x585C00 | 0xC0000040 | 0.000 |
| `.rsrc` | 0x58D000 | 0x1E0 | 0x200 | 0x585E00 | 0x40000040 | 4.718 |
| `.reloc` | 0x58E000 | 0xB50 | 0x0 | 0x586000 | 0x42000040 | 0.000 |
| `.vlizer` | 0x58F000 | 0xB4B200 | 0xB4B19C | 0x586000 | 0xE0000060 | 6.150 |

Notable: `.vlizer` is an ~11.5 MB **read/write/execute** section (`0xE0000060`) — consistent with a virtualising/protecting packer section (name suggests a “virtualizer”). `.data` entropy 7.198 indicates packed/encrypted blobs (the bulk of the 31 MB is a mixture of packed code, embedded game data — Valorant shock-dart lineups — and duplicated `.rdata` string clusters). This file is the actual application (console UI, ImGui overlay strings such as `imgui.ini`, `imgui_impl_win32`, `imgui_impl_dx11`, process-injection and kernel-driver loader strings) wrapped by the PapelShip protection layer analysed below.

#### Inner static imports (summary counts; key names shown)
- `KERNEL32.dll` (141): `WriteFile`, `GetDriveTypeA`, `GetVolumeInformationA`, `WaitForSingleObject`, `OpenProcess`, `MultiByteToWideChar`, `GetFileAttributesA`, `Process32NextW`, `K32GetModuleBaseNameW`, `CreateFileA`, `Process32FirstW`, `GetCurrentProcess`, `IsWow64Process`, `GetComputerNameA`, `GetModuleFileNameA`, `GetExitCodeProcess`, `OpenThread`, `GetTickCount`, `SetThreadContext`, `VirtualFreeEx`, `ReadProcessMemory`, `VirtualAllocEx`, `GetProcAddress`, `GetThreadContext`, `VirtualProtectEx`, `CreateThread`, `CloseHandle`, `LoadLibraryA`, `GetLastError`, `Sleep`, `GetExitCodeThread`, `CreateToolhelp32Snapshot`, `ResumeThread`, `SuspendThread`, `GetCurrentThreadId`, `Thread32First`, `Thread32Next`, `GetProcessId`, `RtlAddFunctionTable`, `GetSystemInfo`, `InitializeCriticalSection`, `SetEndOfFile`, `WriteConsoleW`, `HeapSize`, `CreateFileW`, `GetFileAttributesExW`, `GetProcessHeap`, `SetStdHandle`, `SetEnvironmentVariableW`, `FreeEnvironmentStringsW`, `GetEnvironmentStringsW`, `GetOEMCP`, `VirtualProtect`, `WriteProcessMemory`, `GetACP`, `IsValidCodePage`, `FindNextFileW`, `FindFirstFileExW`, `FindClose`, `HeapReAlloc`, `ReadConsoleW`, `GetConsoleMode`, `GetConsoleOutputCP`, `FlushFileBuffers`, `WaitForSingleObjectEx`, `EnterCriticalSection`, `LeaveCriticalSection`, `InitializeCriticalSectionEx`, `DeleteCriticalSection`, `EncodePointer`, `DecodePointer`, `LocalFree`, `WideCharToMultiByte`, `LCMapStringEx`, `ReleaseSRWLockExclusive`, `AcquireSRWLockExclusive`, `TryAcquireSRWLockExclusive`, `WakeAllConditionVariable`, `SleepConditionVariableSRW`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`, `GetSystemTimeAsFileTime`, `GetTickCount64`, `GetModuleHandleW`, `GetStringTypeW`, `GetCPInfo`, `RtlCaptureContext`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `UnhandledExceptionFilter`, `SetUnhandledExceptionFilter`, `TerminateProcess`, `IsProcessorFeaturePresent`, `GetCurrentProcessId`, `InitializeSListHead`, `IsDebuggerPresent`, `GetStartupInfoW`, `GetModuleHandleA`, `GetFileSizeEx`, `ReadFile`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExA`, `GetCurrentThread`, `GlobalFree`, `CreateProcessW`, `Process32First`, `Process32Next`, `RtlUnwindEx`, `RtlPcToFileHeader`, `RaiseException`, `SetLastError`, `InitializeCriticalSectionAndSpinCount`, `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, `TlsFree`, `FreeLibrary`, `LoadLibraryExW`, `ExitThread`, `FreeLibraryAndExitThread`, `GetModuleHandleExW`, `GetStdHandle`, `GetModuleFileNameW`, `ExitProcess`, `GetCommandLineA`, `GetCommandLineW`, `HeapAlloc`, `HeapFree`, `FlsAlloc`, `FlsGetValue`, `FlsSetValue`, `FlsFree`, `CompareStringW`, `LCMapStringW`, `GetLocaleInfoW`, `IsValidLocale`, `GetUserDefaultLCID`, `EnumSystemLocalesW`, `GetFileType`, `SetFilePointerEx`, `RtlUnwind`
- `USER32.dll` (11): `GetWindow`, `GetWindowThreadProcessId`, `MessageBoxA`, `ReleaseDC`, `GetDC`, `GetSystemMetrics`, `EnumDisplayDevicesA`, `PostThreadMessageW`, `IsWindowVisible`, `GetTopWindow`, `GetWindowTextA`
- `ADVAPI32.dll` (18): `RegSetValueExA`, `CryptReleaseContext`, `CryptDestroyHash`, `CryptGetHashParam`, `CryptHashData`, `CryptCreateHash`, `CryptAcquireContextA`, `GetUserNameA`, `LookupPrivilegeValueA`, `LookupPrivilegeValueW`, `AdjustTokenPrivileges`, `RegCloseKey`, `RegQueryValueExA`, `RegCreateKeyExA`, `SystemFunction036`, `OpenProcessToken`, `RegOpenKeyExA`, `RegDeleteValueA`
- `ole32.dll` (6): `CoInitializeSecurity`, `CoSetProxyBlanket`, `CoCreateInstance`, `CreateStreamOnHGlobal`, `CoUninitialize`, `CoInitializeEx`
- `OLEAUT32.dll` (3): `SysFreeString`, `SysAllocString`, `VariantClear`
- `WS2_32.dll` (4): `setsockopt`, `ntohs`, `closesocket`, `WSAStartup`
- `IPHLPAPI.DLL` (2): `GetAdaptersInfo`, `GetTcpTable2`
- `gdiplus.dll` (7): `GdipSaveImageToStream`, `GdiplusStartup`, `GdiplusShutdown`, `GdipGetImageEncodersSize`, `GdipGetImageEncoders`, `GdipCreateBitmapFromHBITMAP`, `GdipDisposeImage`
- `WINHTTP.dll` (1): `WinHttpGetIEProxyConfigForCurrentUser`
- `GDI32.dll` (6): `DeleteDC`, `DeleteObject`, `BitBlt`, `CreateCompatibleDC`, `CreateCompatibleBitmap`, `SelectObject`

Total static imports: **199**

Relevant inner import groups (static): `KERNEL32` process/thread/memory APIs (`OpenProcess`, `ReadProcessMemory`, `WriteProcessMemory`, `VirtualAllocEx`, `CreateToolhelp32Snapshot`, `Process32FirstW/NextW`, `GetThreadContext/SetThreadContext`, `SuspendThread/ResumeThread`, `CreateProcessW`, `IsDebuggerPresent`, `GetTickCount64`, `QueryPerformanceCounter`), `USER32` window enumeration (`FindWindow`-class: `GetWindowTextA`, `GetTopWindow`, `IsWindowVisible`, `GetWindowThreadProcessId`), `ADVAPI32` registry + token privileges (`RegOpenKeyExA`, `RegQueryValueExA`, `AdjustTokenPrivileges`, `LookupPrivilegeValueA/W`, CryptoAPI hash), `IPHLPAPI` (`GetAdaptersInfo` for MACs, `GetTcpTable2`), `WINHTTP` (`WinHttpGetIEProxyConfigForCurrentUser` only — the rest of networking is resolved dynamically via `GetProcAddress`, hence the many bare API-name strings), `GDI32`/`gdiplus` (screenshots: `BitBlt`, `GdipSaveImageToStream`), `WS2_32` (`WSAStartup`, `closesocket`, `setsockopt`, `ntohs` statically; `connect/send/recv` etc. dynamically). Many more API names appear as bare strings (see §4.1) because they are resolved at runtime.

### 1.4 Strings-dump statistics
- ASCII strings: **291,854** (header), UTF-16LE strings: **1,527**.
- Lines in supplied `.strings.txt`: **293,384**; unique stripped strings: **236,562**.
- The protection cluster at lines ~12853–13133 re-appears at ~37379–37717 (with a few extra strings only in the second copy: CPU vendors `GenuineIntel`/`AuthenticAMD`, `SECURITY_BREACH_`, firewall/`PapelShip_Block_` fragments, concatenated process-name whitelist fragments, `delay_fail`, `return_empty_ok`, `risk_restrict_mode_get_server_string`). De-duplication therefore halves the raw hit counts for most keys below.
- UTF-16 strings are almost entirely CRT locale tables (`LC_COLLATE`, weekday/month names, `en-US`, `zh-CN`, …) plus import-name fragments. Protection-relevant UTF-16 finds: `kernel32.dll, ntdll.dll, kernel32, kernelbase, ntdll, ROOT\CIMV2, DeviceID, dDiscord.exe, C:\Windows\System32\drivers\nvvad86v.sys, C:\Windows\System32\drivers\drx3.bak, 3ntdll.dll, minkernel\crts\ucrt\inc\corecrt_internal_strtox.h` (see §2.10/§4.1).

## 2. Categorised meaningful strings
Counts are unique strings per category (categories overlap: e.g. `risk_points_debugger` appears in Risk, Anti-debug and Config). Order is first appearance in the strings file. Backtick-quoted verbatim; `[fragment]`/`[concatenated]` are analyst annotations.

### 2.1 Authentication / key exchange (57 unique)
Hardcoded server public key (base64 SPKI, 32-byte): `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=`. Domain-separation prefixes `PAPEL_AUTH_V2|` / `PAPEL_PROD_V2|` and `ROLL_NEXT_KEY` suggest key rolling. `K7mP9nQ2vR8xW4yB6tC5zA3sD1fG0hJ7` (32 chars) sits next to `API Hook Detected:` / `q_debug.dat` in the cluster — role is **not** determinable from strings alone (do not assume it is a key).
- `X25519 shared secret computation failed`
- `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=`
- `Invalid server public key format`
- `PAPEL_PROD_V2|`
- `ROLL_NEXT_KEY`
- `libsodium initialization failed`
- `{"apiKey":"`
- `"encryptedPayload":{`
- `"iv":"`
- `"content":"`
- `"signature":"`
- `Replay/Out-of-order counter`
- `Counter jump too large`
- `Session AEAD decrypt failed`
- `{"type":"heartbeat","timestamp":`
- `,"nonce":"`
- `,"client_version":"`
- `,"hwid_info":{`
- `"cpu_id":"`
- `"computer_name":"`
- `"username":"`
- `"windows_version":"`
- `"windows_build":"`
- `"pc_specs":`
- `"country":"UNKNOWN"`
- `encryptedPayload`
- `MachineGuid`
- `{"cpu":"`
- `","ram":"`
- `","gpu":"`
- `","disk":"`
- `"type":"validate_license",`
- `Encryption Failed`
- `request_nonce`
- `session_token`
- `session_ttl_seconds`
- `"type":"get_key_info",`
- `"type":"report_detection",`
- `"computer_info":{`
- `"action_taken":"`
- `","client_nonce_prefix":"`
- `","client_public":"`
- `{"action":"key_exchange","apiKey":"`
- `server_nonce_prefix`
- `Invalid Key Exchange Response`
- `Protocol v2 required`
- `Invalid server nonce prefix`
- `PAPEL_AUTH_V2|`
- `Invalid Server Public Key Size`
- `prod_enc`
- `prod_mac`
- `Product key derivation failed`
- `K7mP9nQ2vR8xW4yB6tC5zA3sD1fG0hJ7`
- `[SECURITY] PAPEL"process_name":"`
- `risk_restrict_mode_get_server_string`
- `"type":"get_server_string",`
- `"session_token":"`

### 2.2 NetGuard / network (27 unique)
WinHTTP AutoDetect is explicitly **ignored** as proxy (`[NETDBG] WinHTTP AutoDetect enabled (ignored as proxy)`); only explicit proxy modes count. `netguard_action` presumably selects the response when a NetGuard check fails.
- `ws2_32.dll`
- `closesocket`
- `WSACleanup`
- `netguard_enabled`
- `netguard_clock_skew_threshold_sec`
- `net_points_clock_skew`
- `Clock Skew Detected skew=`
- `netguard_action`
- `[NET]`
- `netguard_allow_proxy`
- `net_points_proxy_reg`
- `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- `ProxyEnable`
- `Proxy Enabled (Registry)`
- `risk_points_proxy_detected`
- `net_points_proxy_winhttp`
- `explicit`
- `[NETDBG] WinHTTP AutoDetect enabled (ignored as proxy)`
- `Proxy Detected (WinHTTP/IE)`
- `netguard_hosts_check`
- `netguard_hosts_max_entries`
- `net_points_hosts_modified`
- `Hosts Modified entries=`
- `SOFTWARE\Microsoft\IdentityCRL\ClockData`
- `PapelShip_Block_" dir=out action=block protocol=.`
- `netsh advfirewall firewall add r*`
- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violation reported to PapelShip Dash>`

### 2.3 Risk engine (67 unique)
Score lifecycle strings: `risk_score_cap` (cap), `risk_decay_per_minute`/`decay_per_min=` (decay), `risk_cooldown_seconds`/`cooldown=`/`cooldown_skip` (per-stage cooldown), thresholds `warn < restrict < close < ban` mapped via `risk_action_*`. Action vocabulary found in strings: `log_only`, `silent_flag`, `close_app`, `bsod`, plus config fragments `ban_on_d…` `[fragment]`. `bsod` sits among the action names next to `[NET]`/`[RISK]` and the cluster also contains `RtlAdjustPrivilege` + `NtRaiseHardError` (hard-error/BSOD primitive) — a `bsod` risk action is therefore **inferred** (string-level evidence only).
- `bsod`
- `risk_enabled`
- `silent_flag`
- `net_points_clock_skew`
- `risk_score_cap`
- `risk_decay_per_minute`
- `risk_cooldown_seconds`
- `risk_threshold_warn`
- `risk_threshold_restrict`
- `risk_threshold_close`
- `risk_threshold_ban`
- `log_only`
- `risk_action_warn`
- `risk_action_restrict`
- `close_app`
- `risk_action_close`
- `risk_action_ban`
- `stage=`
- `score=`
- `[RISK]`
- `net_points_proxy_reg`
- `risk_points_proxy_detected`
- `net_points_proxy_winhttp`
- `net_points_hosts_modified`
- `risk_mask_template`
- `[RISKDBG] config risk_enabled=`
- `th_warn=`
- `th_restrict=`
- `th_close=`
- `th_ban=`
- `cooldown=`
- `decay_per_min=`
- `risk_points_integrity_fail`
- `vm_points_cpuid_hypervisor`
- `vm_points_vendor_vmware`
- `vm_points_vendor_vbox`
- `vm_points_vendor_qemu`
- `vm_points_vendor_bochs`
- `vm_points_vendor_microsoft`
- `vm_points_reg_vmware_tools`
- `vm_points_reg_vbox_additions`
- `vm_points_files_vmware`
- `vm_points_files_vbox`
- `vm_points_mac_vmware`
- `vm_points_mac_vbox`
- `vm_points_mac_hyperv`
- `[RISKDBG] vm_trigger score=`
- `risk_enabled=`
- `risk_points_blacklist_window`
- `risk_points_blacklist_hit`
- `detection_response`
- `risk_points_blacklist_process`
- `risk_points_debugger`
- `risk_restrict_mode_validate_license`
- `PAPEL_DEBUG_RISK`
- `DEBUG_RISK`
- `[RISKDBG] event pts=`
- `last_stage=`
- `can_enforce=`
- `reason=`
- `[RISKDBG] cooldown_skip stage=`
- `risk_points_multi_login`
- `risk_points_failed_login_burst`
- `failed_login_burst`
- `[RISKDBG] validate_license risk_flags`
- `pts=`
- `risk_restrict_mode_get_server_string`

### 2.4 VM detection (35 unique)
Vendor/registry/file/MAC/CPUID signals each have a `vm_points_*` weight; the sum (`score=`) is compared to `vmachine_threshold`, with `vmachine_allow_hyperv` as an exemption toggle. Specific MAC OUI prefixes are **not** present as strings (presumably numeric constants in code).
- `vmachine_enabled`
- `vmachine_threshold`
- `vmachine_allow_hyperv`
- `vm_points_cpuid_hypervisor`
- `vm_points_vendor_vmware`
- `vm_points_vendor_vbox`
- `vm_points_vendor_qemu`
- `vm_points_vendor_bochs`
- `vm_points_vendor_microsoft`
- `vm_points_reg_vmware_tools`
- `vm_points_reg_vbox_additions`
- `vm_points_files_vmware`
- `vm_points_files_vbox`
- `vm_points_mac_vmware`
- `vm_points_mac_vbox`
- `vm_points_mac_hyperv`
- `microsoft`
- `hyperv`
- `virtualbox`
- `qemu`
- `bochs`
- `SOFTWARE\VMware, Inc.\VMware Tools`
- `SOFTWARE\Oracle\VirtualBox Guest Additions`
- `C:\Windows\System32\drivers\vmmouse.sys`
- `C:\Windows\System32\drivers\vmhgfs.sys`
- `C:\Windows\System32\drivers\vm3dgl.dll`
- `C:\Windows\System32\drivers\VBoxMouse.sys`
- `C:\Windows\System32\drivers\VBoxGuest.sys`
- `C:\Windows\System32\drivers\VBoxSF.sys`
- `C:\Windows\System32\drivers\VBoxVideo.sys`
- `Virtual Machine Detected`
- `[RISKDBG] vm_trigger score=`
- `vm_action=`
- `GenuineIntel`
- `AuthenticAMD`

### 2.5 Integrity (13 unique)
Integrity is hash-authorisation based on the strings: the client computes its own SHA-256 and prints it for the operator to register in the PapelShip Dashboard. `integrity_check:true` appears as a JSON fragment (`"integrity_check":true`, once garbled as `rity_check":true"integrity_check#` `[fragment]`).
- `rity_check":true"integrity_check#`
- `Integrity Violation`
- `risk_points_integrity_fail`
- `PAPEL-0X-0C (VERSION_MISMATCH)`
- `[31m[!] INTEGRITY MISMATCH DETECTED`
- `[33m[Current SHA256]:`
- `[36mUpdate this in your PapelShip Dashboard to authorize this binary.`
- `Integrity`
- `prod_enc`
- `prod_mac`
- `VERSION MISMATCH`
- `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs4`
- `"integrity_check":true`

### 2.6 Anti-debug / tamper (17 unique)
Three named checks are explicit strings: `Hardware Breakpoint`, `PEB Debug Flag`, `DebugPort Found`, plus `IsDebuggerPresent` (import) and `API Hook Detected:`. `NtRaiseHardError`/`RtlAdjustPrivilege` (ntdll) are the privilege/hard-error primitives in the same cluster. `PAPEL_DEBUG_RISK`/`DEBUG_RISK` look like risk-event names for the debugger category.
- `SeDebugPrivilege`
- `Hardware Breakpoint`
- `PEB Debug Flag`
- `DebugPort Found`
- `Debugger/Tamper Flagged`
- `risk_points_debugger`
- `RtlAdjustPrivilege`
- `NtRaiseHardError`
- `C:\ProgramData\q_debug.dat`
- `q_debug.dat`
- `API Hook Detected:`
- `PAPEL_DEBUG_RISK`
- `DEBUG_RISK`
- `IsDebuggerPresent`
- `Unable to acquire necessary privilege.`
- `SECURITY_BREACH_`
- `securityhealthsednscrypt-proxy.eActive Debugger`

### 2.7 License / session (19 unique)
`session_token` + `session_ttl_seconds` + `request_nonce` + heartbeat form the session loop. `info_text` is the payload of `get_key_info` (server-supplied text shown to the user).
- `Session AEAD decrypt failed`
- `{"type":"heartbeat","timestamp":`
- `Session Expired`
- `The session has ended. Please log in again.`
- `risk_restrict_mode_validate_license`
- `Security Violation: Heartbeat Skipped`
- `"type":"validate_license",`
- `session_token`
- `session_ttl_seconds`
- `License Error:`
- `"type":"get_key_info",`
- `info_text`
- `risk_points_multi_login`
- `risk_points_failed_login_burst`
- `failed_login_burst`
- `[RISKDBG] validate_license risk_flags`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] Cache data found. Auto-synci[*] Preparing fiThis application must be run froPlease unplug yo`
- `[SUCCESS] License Validated!`
- `"session_token":"`

### 2.8 Blacklist (13 unique)
No hardcoded blacklist titles/names were found — the blacklist itself is almost certainly server-supplied (`get_server_string`). What *is* hardcoded are the response strings/config keys and a **whitelist fragment** of process names that is concatenated in the dump: `system idle procfontdrvhost.exe…` `[concatenated]`, `startmenuexperietextinputhost.exruntimebroker.exsearchindexer.ex…` `[concatenated]`, `securityhealthsednscrypt-proxy.eActive Debugger …` `[concatenated]` — read as fragments of: System Idle Process, fontdrvhost.exe, StartMenuExperienceHost.exe, TextInputHost.exe, RuntimeBroker.exe, SearchIndexer.exe, SecurityHealth…, crypt-proxy…(?). Treat the exact whitelist membership as unproven.
- `Blacklisted Window Found (Startup)`
- `risk_points_blacklist_window`
- `risk_points_blacklist_hit`
- `detection_response`
- `risk_points_blacklist_process`
- `Blacklisted Window Found`
- `Blacklisted Process Found`
- `Blacklisted Process Found (Start#`
- `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs4`
- `[SECURITY] PAPEL"process_name":"`
- `system idle procfontdrvhost.exe`
- `startmenuexperietextinputhost.exruntimebroker.exsearchindexer.ex`
- `securityhealthsednscrypt-proxy.eActive Debugger`

### 2.9 Maintenance (6 unique)
Single server-controlled state: `maintenance` + `message` fields render `[MAINTENANCE] System is under maintenance.` `mask_maintenance=` is the masking template variant (see Risk).
- `mask_maintenance=`
- `maintenance`
- `message`
- `System is under maintenance.`
- `[MAINTENANCE]`
- `[MAINTENANCE] System is under maintenance.`

### 2.10 Paths / files (17 unique)
See also the exact `C:\` list in §3.3. `.dll` names such as `ws2_32.dll`, `WINHTTP.dll`, `IPHLPAPI.DLL`, `gdiplus.dll` are the protection layer’s dynamically-loaded libraries; `nvvad86v.sys`/`drx3.bak` belong to the inner payload’s driver component (see §4.1).
- `ws2_32.dll`
- `C:\Windows\System32\drivers\etc\hosts`
- `C:\Windows\System32\drivers\vmmouse.sys`
- `C:\Windows\System32\drivers\vmhgfs.sys`
- `C:\Windows\System32\drivers\vm3dgl.dll`
- `C:\Windows\System32\drivers\VBoxMouse.sys`
- `C:\Windows\System32\drivers\VBoxGuest.sys`
- `C:\Windows\System32\drivers\VBoxSF.sys`
- `C:\Windows\System32\drivers\VBoxVideo.sys`
- `ntdll.dll`
- `C:\ProgramData\q_debug.dat`
- `q_debug.dat`
- `Failed to get ntoskrnl.exe base address!`
- `[+] ntoskrnl.exe base: 0x%llX`
- `\SystemRoot\System32\drivers\nvvad86v.sys`
- `C:\Windows\System32\drivers\nvvad86v.sys`
- `C:\Windows\System32\drivers\drx3.bak`

### 2.11 Error messages — protection-specific (61 unique)
Generic CRT/STL errors (`bad allocation`, `vector too long`, locale errors, socket errno text, …) are excluded here; they are library boilerplate, counted ~hundreds in the raw dump. Inner-payload/injector errors are kept at the end of this list and summarised in §4.1.
- `X25519 shared secret computation failed`
- `Invalid server public key format`
- `libsodium initialization failed`
- `[SECURITY] Violation Detected:`
- `Replay/Out-of-order counter`
- `Counter jump too large`
- `Session AEAD decrypt failed`
- `Connection Failed`
- `Send Failed`
- `Recv Failed / Empty`
- `Time Decrypt Failed`
- `Outer Decrypt Failed`
- `Invalid Response Structure`
- `Clock Skew Detected skew=`
- `Proxy Detected (WinHTTP/IE)`
- `Handshake Error:`
- `Unknown Exception in Handshake`
- `Exception in Handshake:`
- `Not Initialized`
- `Key Exchange Failed`
- `Integrity Violation`
- `Virtual Machine Detected`
- `PAPEL-0X-0C (VERSION_MISMATCH)`
- `Session Expired`
- `[31m[!] INTEGRITY MISMATCH DETECTED`
- `[33m[Current SHA256]:`
- `Security Violation: Heartbeat Skipped`
- `Encryption Failed`
- `License Error:`
- `Key Exchange Send Failed`
- `Key Exchange Recv Failed`
- `Key Exchange Time Decrypt Failed`
- `Key Exchange Decrypt Failed`
- `Key Exchange Failed:`
- `Invalid Key Exchange Response`
- `Invalid server nonce prefix`
- `Invalid Server Public Key Size`
- `Product key derivation failed`
- `API Hook Detected:`
- `invalid stoll argument`
- `VERSION MISMATCH`
- `Unexpected Error`
- `invalid stoi argument`
- `CreateToolhelp32Snapshot failed: 0x%X`
- `GetProcessId failed: 0x%X`
- `Target process memory allocation failed (ex) 0x%X`
- `Memory shellcode allocation failed (ex) 0x%X`
- `Shellcode RX flip failed: 0x%X`
- `Target process mapping allocation failed (ex) 0x%X`
- `Hijack stub alloc failed: 0x%X`
- `Hijack delivery failed: no thread accepted the redirect`
- `Error checking USB status`
- `OpenProcess failed: 0x%X`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] Cache data found. Auto-synci[*] Preparing fiThis application must be run froPlease unplug yo`
- `Unable to acquire necessary privilege.`
- `Please run as Administrator.`
- `Failed to get ntoskrnl.exe base address!`
- `Driver %s failed (err %lu)`
- `Driver Error`
- `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs4`
- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violation reported to PapelShip Dash>`

### 2.12 UI / console messages (30 unique)
ANSI colour fragments (`[31m`, `[33m`, `[36m`, `[41;97m`) are kept verbatim — they style the console banners. The long `Enter your key: …` line is several adjacent console literals concatenated in the extraction; its constituent fragments are: `Enter your key: `, `[+] Found PID: %o`, `auth server...`, `[-] AUTH_DENIED:`, `[-] Login Failed`, `Press ENTER to …`, `[+] Secure conne…`, `[+] Key validate…`, `[+] Cache data found. Auto-synci…`, `[*] Preparing fi…`, `This application must be run fro…`, `Please unplug yo…` — quoted whole below.
- `[SECURITY] Violation Detected:`
- `[RISK]`
- `[NET]`
- `[NETDBG] WinHTTP AutoDetect enabled (ignored as proxy)`
- `System is under maintenance.`
- `[MAINTENANCE]`
- `[RISKDBG] config risk_enabled=`
- `[RISKDBG] vm_trigger score=`
- `First Open Screenshot`
- `The session has ended. Please log in again.`
- `[31m[!] INTEGRITY MISMATCH DETECTED`
- `[33m[Current SHA256]:`
- `[36mUpdate this in your PapelShip Dashboard to authorize this binary.`
- `[RISKDBG] event pts=`
- `[RISKDBG] cooldown_skip stage=`
- `[MAINTENANCE] System is under maintenance.`
- `[RISKDBG] validate_license risk_flags`
- `Hijack delivered, waiting for ThreadDllMain...`
- `Timeout waiting for ThreadDllMain`
- `Enter your key: [+] Found PID: %o auth server...d628176cf6d0eff1pk_00000093_0149[-] AUTH_DENIED:[-] Login FailedPress ENTER to ection establishe[+] Secure conne[+] Key validate[+] Cache data found. Auto-synci[*] Preparing fiThis application must be run froPlease unplug yo`
- `[*] Waiting forSoftware\Windows[*] Connecting t@`
- `Please run as Administrator.`
- `[+] ntoskrnl.exe base: 0x%llX`
- `[!] No export directory found`
- `[+] Found PsInitialSystemProcess export at: 0x%llX`
- `[!] PsInitialSystemProcess export not found!`
- `[SUCCESS] License Validated!`
- `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs4`
- `[SECURITY] PAPEL"process_name":"`
- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violation reported to PapelShip Dash>`

## 3. Required exact lists

### 3.1 All unique `PAPEL-0X-XX` codes (15)
Sorted. Presence in strings does **not** prove each code is reachable; codes are quoted as string literals. Missing in the observed set: `00, 0A, 0B, 0D, 0E, 0F, 15+` (not found — may exist as comparands in code or in server config).
- `PAPEL-0X-01`
- `PAPEL-0X-02`
- `PAPEL-0X-03`
- `PAPEL-0X-04`
- `PAPEL-0X-05`
- `PAPEL-0X-06`
- `PAPEL-0X-07`
- `PAPEL-0X-08`
- `PAPEL-0X-09`
- `PAPEL-0X-0C`
- `PAPEL-0X-10`
- `PAPEL-0X-11`
- `PAPEL-0X-12`
- `PAPEL-0X-13`
- `PAPEL-0X-14`

All `PAPEL*`/`Papel*` strings (27 unique, including artefacts):

- `PAPEL_TIH`
- `PAPEL_PRH`
- `PAPEL-0XH`
- `PAPEL_PROD_V2|`
- `PAPEL-0X-07`
- `PAPEL-0X-01`
- `PAPEL-0X-02`
- `PAPEL-0X-04`
- `PAPEL-0X-05`
- `PAPEL-0X-06`
- `PAPEL-0X-03`
- `PAPEL-0X-0C (VERSION_MISMATCH)`
- `[36mUpdate this in your PapelShip Dashboard to authorize this binary.`
- `PAPEL-0X-10`
- `PAPEL-0X-14`
- `PAPEL-0X-12`
- `PAPEL-0X-13`
- `PAPEL-0X-09`
- `PAPEL-0X-08`
- `PAPEL_AUTH_V2|`
- `PAPEL-0X-11`
- `PAPEL_DEBUG_RISK`
- `PAPEL_TII`
- `PAPEL-0X`
- `PapelShip_Block_" dir=out action=block protocol=.`
- `[SECURITY] PAPEL"process_name":"`
- `#                                ANTI ROUTE DETECTION SYSTEM    #  [FATAL ERROR]: Proxy/Routing attempt detected#  Critical network ports are being manipulated.#  Security violation reported to PapelShip Dash>`

Artefacts `PAPEL_TIH`, `PAPEL_PRH`, `PAPEL_TII`, `PAPEL-0XH` `[fragment]` are overlapping-byte artefacts of the same literals (trailing immediate byte glued on), not additional codes.

### 3.2 All config keys (67 underscore keys + embedded JSON fields)
Filter: plausible identifiers (`^[a-z][a-z0-9_]{4,55}$`, vowel-bearing) that are server-config vocabulary — either frequency ≥2 with a known config word stem, a known `risk_/netguard_/net_points_/vm_/vmachine_/mask_/session_/prod_` prefix, or manually verified in the protection cluster. Random underscore tokens from packed data (e.g. `oa_esolc1`, reversed fragments of `close_app`/`log_only`/`delay_fail`/`mask_…`) and operand-glued artefacts (`log_onlyH9`, `risk_enaH`) were excluded — they are the same keys seen through overlapping bytes, not distinct keys. `detection_responkiller_whitelist` `[concatenated]` appears to be `detection_response` + `killer_whitelist` glued together; both halves are listed as keys below where independently attested (`detection_response` clean; `killer_whitelist` only inside the concatenation — flagged).

#### Underscore config keys (67)

- `close_app`
- `delay_fail`
- `detection_response`
- `failed_login_burst`
- `info_text`
- `log_only`
- `mask_network_error`
- `mask_update_required`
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
- `prod_enc`
- `prod_mac`
- `request_nonce`
- `return_empty_ok`
- `risk_action_ban`
- `risk_action_close`
- `risk_action_restrict`
- `risk_action_warn`
- `risk_cooldown_seconds`
- `risk_decay_per_minute`
- `risk_enabled`
- `risk_mask_template`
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
- `risk_score_cap`
- `risk_threshold_ban`
- `risk_threshold_close`
- `risk_threshold_restrict`
- `risk_threshold_warn`
- `server_nonce_prefix`
- `session_token`
- `session_ttl_seconds`
- `silent_flag`
- `startup_screenshot`
- `take_first_open_screenshot`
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

#### Embedded JSON field names containing `_` (from `"field":` fragments, 19 total; 18 not already listed above)

- `action_taken`
- `client_nonce_prefix`
- `client_public`
- `client_version`
- `computer_info`
- `computer_name`
- `cpu_id`
- `get_key_info`
- `get_server_string`
- `hwid_info`
- `integrity_check`
- `key_exchange`
- `pc_specs`
- `process_name`
- `report_detection`
- `validate_license`
- `windows_build`
- `windows_version`

#### Known non-underscore config/JSON names attested in the protection cluster (9)

- `config`
- `settings`
- `status`
- `timestamp`
- `message`
- `value`
- `allow`
- `explicit`
- `bsod`

Plus the concatenated fragment `killer_whitelist` (only inside `detection_responkiller_whitelist`) and config fragments `ban_on_d…` `[fragment]` (presumably `ban_on_<something>`).

### 3.3 All `C:\` paths (11)
- `C:\ProgramData\q_debug.dat`
- `C:\Windows\System32\drivers\VBoxGuest.sys`
- `C:\Windows\System32\drivers\VBoxMouse.sys`
- `C:\Windows\System32\drivers\VBoxSF.sys`
- `C:\Windows\System32\drivers\VBoxVideo.sys`
- `C:\Windows\System32\drivers\drx3.bak`
- `C:\Windows\System32\drivers\etc\hosts`
- `C:\Windows\System32\drivers\nvvad86v.sys`
- `C:\Windows\System32\drivers\vm3dgl.dll`
- `C:\Windows\System32\drivers\vmhgfs.sys`
- `C:\Windows\System32\drivers\vmmouse.sys`

Three further raw hits containing `C:\` were rejected as coincidence fragments of packed data (`p=.c:\`, `C:\"`, `` bH9`=C:\n ``) — they are not valid paths.

### 3.4 All IP addresses and hostnames

#### IP addresses (1)

- `88.223.95.202`
- The only full IPv4 literal in the entire dump is the auth endpoint. `88.223.9H` is a truncated artefact of the same literal, not a second host. **No port is present as a string** (`88.223.95.202:<port>` does not occur), and there is no `ws://`/`wss://` endpoint and no `.onion` address.

#### Hostnames (22)

- `88.223.95.202`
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
- `ocsp.digicert.com`
- `ocsp.verisign.com`
- `repository.certum.pl`
- `schemas.microsoft.com`
- `sf.symcb.com`
- `sf.symcd.com`
- `subca.ocsp-certum.com`
- `www.certum.pl`
- `www.digicert.com`
- `www.microsoft.com`
- `www.verisign.com`

Hostnames above are cleaned of trailing ASN.1 artefacts glued on in the certificate blobs (e.g. `ocsp.digicert.com0A` → `ocsp.digicert.com`); the URL list below is quoted verbatim including those artefacts.

All `http(s)://` URLs (58 unique) are Authenticode/certificate infrastructure URLs from the inner payload’s signature/font data, **not** PapelShip endpoints:

- `http://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt0E`
- `http://cacerts.digicert.com/DigiCertEVCodeSigningCA-SHA2.crt0`
- `http://cacerts.digicert.com/DigiCertHighAssuranceEVRootCA.crt0`
- `http://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt0_`
- `http://cacerts.digicert.com/DigiCertTrustedRootG4.crt0C`
- `http://cevcsca2021.crl.certum.pl/cevcsca2021.crl0w`
- `http://cevcsca2021.ocsp-certum.com07`
- `http://crl.certum.pl/ctnca.crl0k`
- `http://crl.certum.pl/ctnca2.crl0l`
- `http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl0^`
- `http://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0`
- `http://crl.microsoft.com/pki/crl/products/MicrosoftTimeStampPCA.crl0X`
- `http://crl.microsoft.com/pki/crl/products/microsoftrootcert.crl0T`
- `http://crl.verisign.com/pca3-g5.crl04`
- `http://crl3.digicert.com/DigiCertAssuredIDRootCA.crl0`
- `http://crl3.digicert.com/DigiCertHighAssuranceEVRootCA.crl0@`
- `http://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl0`
- `http://crl3.digicert.com/DigiCertTrustedRootG4.crl0`
- `http://crl3.digicert.com/EVCodeSigningSHA2-g1.crl07`
- `http://crl4.digicert.com/DigiCertHighAssuranceEVRootCA.crl0`
- `http://crl4.digicert.com/EVCodeSigningSHA2-g1.crl0`
- `http://logo.verisign.com/vslogo.gif04`
- `http://ocsp.digicert.com0`
- `http://ocsp.digicert.com0A`
- `http://ocsp.digicert.com0C`
- `http://ocsp.digicert.com0H`
- `http://ocsp.digicert.com0I`
- `http://ocsp.verisign.com0`
- `http://repository.certum.pl/cevcsca2021.cer0`
- `http://repository.certum.pl/ctnca.cer09`
- `http://repository.certum.pl/ctnca2.cer09`
- `http://schemas.microsoft.com/SMI/2016/WindowsSettings`
- `http://sf.symcb.com/sf.crl0f`
- `http://sf.symcb.com/sf.crt0`
- `http://sf.symcd.com0&`
- `http://subca.ocsp-certum.com01`
- `http://subca.ocsp-certum.com02`
- `http://www.certum.pl/CPS0`
- `http://www.digicert.com/ssl-cps-repository.htm0`
- `http://www.microsoft.com/Typography`
- `http://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt0`
- `http://www.microsoft.com/pki/certs/MicrosoftCodeVerifRoot.crt0`
- `http://www.microsoft.com/pki/certs/MicrosoftRootCert.crt0`
- `http://www.microsoft.com/pki/certs/MicrosoftTimeStampPCA.crt0`
- `http://www.microsoft.com/pkiops/certs/MicCodSigPCA2011_2011-07-08.crt0`
- `http://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crt0`
- `http://www.microsoft.com/pkiops/crl/MicCodSigPCA2011_2011-07-08.crl0a`
- `http://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crl0`
- `http://www.microsoft.com/pkiops/docs/primarycps.htm0@`
- `http://www.microsoft.com/typography/fonts/`
- `http://www.microsoft.com/typography/fonts/NegritaVerdana`
- `https://d.symcb.com/cps0%`
- `https://d.symcb.com/rpa0`
- `https://www.certum.pl/CPS0`
- `https://www.digicert.com/CPS0`
- `https://www.verisign.com/cps0*`
- `https://www.verisign.com/rpa`
- `https://www.verisign.com/rpa0`

### 3.5 All file names (extensions `.exe/.dll/.sys/.dat/.bak/.ini/.txt`, 45 unique)
- `ADVAPI32.dll`
- `D3DCOMPILER_43.dll`
- `GDI32.dll`
- `HAL.dll`
- `IMM32.dll`
- `IPHLPAPI.DLL`
- `KERNEL32.dll`
- `OLEAUT32.dll`
- `USER32.dll`
- `VBoxGuest.sys`
- `VBoxMouse.sys`
- `VBoxSF.sys`
- `VBoxVideo.sys`
- `WINHTTP.dll`
- `WS2_32.dll`
- `api-ms-win-crt-environment-l1-1-0.dll`
- `api-ms-win-crt-heap-l1-1-0.dll`
- `api-ms-win-crt-locale-l1-1-0.dll`
- `api-ms-win-crt-math-l1-1-0.dll`
- `api-ms-win-crt-private-l1-1-0.dll`
- `api-ms-win-crt-runtime-l1-1-0.dll`
- `api-ms-win-crt-stdio-l1-1-0.dll`
- `api-ms-win-crt-string-l1-1-0.dll`
- `cmd.exe`
- `drx3.bak`
- `gdiplus.dll`
- `imgui.ini`
- `imgui_log.txt`
- `kernel32.dll`
- `libgcc_s_dw2-1.dll`
- `mscoree.dll`
- `ntdll.dll`
- `ntoskrnl.exe`
- `nvvad86v.sys`
- `ole32.dll`
- `q_debug.dat`
- `vm3dgl.dll`
- `vmhgfs.sys`
- `vmmouse.sys`
- `ws2_32.dll`
- `xinput1_1.dll`
- `xinput1_2.dll`
- `xinput1_3.dll`
- `xinput1_4.dll`
- `xinput9_1_0.dll`

## 4. Protection logic flow (inferred from strings + PE structure)
PapelShip is a commercial licensing/anti-tamper SDK (“PapelShip Dashboard” authorises binaries) wrapped around a console game-cheat/injector payload (Dear ImGui overlay, Valorant shock-dart lineup data, kernel-driver loader and thread-hijack injector — inner-payload context in §4.1). The flow below is reconstructed **from strings only**; step ordering is the natural reading of the cluster layout in `.rdata`, not a disassembly trace.
- **1. Stub drop & launch.** The 24 KB outer stub (imports: `GetTempPathW`, `CreateFileW`/`WriteFile`, `SetFileInformationByHandle`, `CreateProcessW`, `LoadLibraryA`/`GetProcAddress`, `VirtualProtect`) extracts the 31 MB overlay PE to a temp file and launches it. The payload is packed/virtualised (`.vlizer` RWX section, TLS callbacks before the entry point in both PEs).
- **2. Elevation & early anti-debug.** The payload demands Administrator (`Please run as Administrator.`, `Unable to acquire necessary privilege.`, `SeDebugPrivilege`, `RtlAdjustPrivilege`) even though both manifests say `asInvoker`. Early checks named in strings: `IsDebuggerPresent`, `PEB Debug Flag`, `DebugPort Found`, `Hardware Breakpoint`, `API Hook Detected:`. A hit is funnelled into the risk engine as `risk_points_debugger` / `Debugger/Tamper Flagged` / `SECURITY_BREACH_`, optionally silently (`silent_flag`, `log_only`) so the user sees nothing while the server is notified (`report_detection`).
- **3. Binary integrity authorisation.** The client SHA-256-hashes itself. On mismatch it prints `[31m[!] INTEGRITY MISMATCH DETECTED`, `[33m[Current SHA256]: …`, `[36mUpdate this in your PapelShip Dashboard to authorize this binary.` (`PAPEL-0X-0C (VERSION_MISMATCH)`). A config flag `"integrity_check":true` gates this; failures score `risk_points_integrity_fail` / `Integrity Violation`. Product binding uses `PAPEL_PROD_V2|` with `prod_enc`/`prod_mac` and `ROLL_NEXT_KEY`.
- **4. Fingerprint / HWID collection.** Before/at auth the client assembles `hwid_info`/`computer_info`: `cpu_id` (CPUID vendor `GenuineIntel`/`AuthenticAMD`, `ProcessorNameString`, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`), `MachineGuid` (`SOFTWARE\Microsoft\Cryptography`), `computer_name`, `username`, `windows_version`/`windows_build` (`RtlGetVersion`, `DisplayVersion`), `pc_specs` (`cpu`/`ram`/`gpu`/`disk`), `country:"UNKNOWN"` (placeholder — geo is presumably server-side), MACs via `GetAdaptersInfo`, and — in the inner payload — a WMI USB-disk check (`SELECT * FROM Win32_DiskDrive WHERE InterfaceType='USB'`, `ROOT\CIMV2`).
- **5. VM scoring (vmachine).** If `vmachine_enabled`, signals add `vm_points_*`: CPUID hypervisor bit, CPU vendor strings (`vmware`/`vbox`/`qemu`/`bochs`/`microsoft`), registry keys `SOFTWARE\VMware, Inc.\VMware Tools` and `SOFTWARE\Oracle\VirtualBox Guest Additions`, driver files `vmmouse.sys`, `vmhgfs.sys`, `vm3dgl.dll`, `VBoxMouse.sys`, `VBoxGuest.sys`, `VBoxSF.sys`, `VBoxVideo.sys` (all under `C:\Windows\System32\drivers\`), and MAC OUI classes (`vm_points_mac_vmware/vbox/hyperv`, prefixes not in strings). Score ≥ `vmachine_threshold` (with `vmachine_allow_hyperv` exemption) emits `[RISKDBG] vm_trigger score=… risk_enabled=… vm_action=…` / `Virtual Machine Detected` into the risk engine rather than a hard exit.
- **6. Blacklist scan (startup + periodic).** Window titles (`GetWindowTextA`/`FindWindowA`-class imports) and processes (`CreateToolhelp32Snapshot`, `Process32FirstW/NextW`) are compared against a **server-supplied** blacklist (no titles hardcoded; fetched via `get_server_string`). Hits add `risk_points_blacklist_window` / `risk_points_blacklist_process` / `risk_points_blacklist_hit`, can trigger `detection_response`, and — at startup/first-open — a screenshot (`startup_screenshot`, `take_first_open_screenshot`, `First Open Screenshot`; GDI+/GDI capture imports) attached to the detection report. Concatenated process-name fragments suggest a small hardcoded allowlist of Windows system processes (§2.8).
- **7. NetGuard pre-flight (network hygiene).** Gated by `netguard_enabled`, three checks run before/with the session, each with a `netguard_action` response and `net_points_*` score contribution: (a) **clock skew** — client time vs server `timestamp`, tolerance `netguard_clock_skew_threshold_sec` (`net_points_clock_skew`, `Clock Skew Detected skew=…`; `SOFTWARE\Microsoft\IdentityCRL\ClockData` is read in the same cluster); (b) **proxy** — registry `Software\Microsoft\Windows\CurrentVersion\Internet Settings` `ProxyEnable` (`net_points_proxy_reg`, `Proxy Enabled (Registry)`) and `WinHttpGetIEProxyConfigForCurrentUser` explicit mode (`net_points_proxy_winhttp`, `Proxy Detected (WinHTTP/IE)`; AutoDetect explicitly ignored), suppressible via `netguard_allow_proxy`, scored as `risk_points_proxy_detected`; (c) **hosts file** — entry count of `C:\Windows\System32\drivers\etc\hosts` vs `netguard_hosts_max_entries` (`net_points_hosts_modified`, `Hosts Modified entries=… max=`). The separate `ANTI ROUTE DETECTION SYSTEM` banner (`Proxy/Routing attempt detected … Security violation reported to PapelShip Dash…` `[fragment]`) plus `netsh advfirewall firewall add r…` / `PapelShip_Block_… dir=out action=block protocol=…` `[fragments]` indicate an additional response path that adds an outbound Windows-Firewall block rule.
- **8. Auth handshake v2 (`key_exchange`).** TCP to the hardcoded endpoint `88.223.95.202` (no hostname/port in strings). The client sends `{"action":"key_exchange","apiKey":"…","client_public":"…","client_nonce_prefix":"…","v":"…"}` (`1.0.0`). The server key is pinned: base64 SPKI `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=`. libsodium computes the X25519 shared secret (`X25519 shared secret computation failed` on error); `PAPEL_AUTH_V2|` is the protocol domain string. Responses are `encryptedPayload{iv,content,signature}` AEAD envelopes (`Session AEAD decrypt failed`, `Outer Decrypt Failed`, `Time Decrypt Failed`, `Encryption Failed`, `Invalid Response Structure`, `Invalid Key Exchange Response`, `Protocol v2 required`, `Invalid server nonce prefix`, `Invalid Server Public Key Size`, `server_nonce_prefix` validation, `Replay/Out-of-order counter` + `Counter jump too large` anti-replay). Failures surface as `Key Exchange Send/Recv/Time Decrypt/Decrypt Failed`, `Handshake Error: …`, `Unknown Exception in Handshake`. Console fragments: `[+] Secure conne…`, `auth server...`, `[*] Connecting t…`.
- **9. Server config & session establishment.** The authorised session returns encrypted `config`/`settings` (fields `status`, `message`, `value`, `timestamp`, `info_text`): `session_token` with `session_ttl_seconds` and a fresh `request_nonce` per round-trip. All risk/netguard/vm weights, thresholds, actions, `silent_flag`, `log_only`, `close_app`, `bsod`, screenshot toggles and mask templates (§2.3) are server-driven — the binary ships no numeric defaults as strings except `threshold`/`score`/`pts` log formats. `get_key_info` fetches display text (`info_text`); `get_server_string` fetches arbitrary strings (blacklist entries, mask text) so they never appear in the binary. `C:\ProgramData\q_debug.dat` is a local file in the same cluster (debug/risk cache — exact role unproven).
- **10. License validation & heartbeat loop.** Interactive path: `Enter your key:` → `validate_license` (`"type":"validate_license",` + `timestamp` + nonce + HWID) → `[SUCCESS] License Validated!` / `License Error:`. While running, `{"type":"heartbeat","timestamp":…,"nonce":"…","client_version":"…","hwid_info":{…}}` is sent periodically; skipping it is itself a violation (`Security Violation: Heartbeat Skipped`). Session end (`Session Expired`, `The session has ended. Please log in again.`) or failed-login bursts feed the risk engine; in `restrict` stage the client may switch to `risk_restrict_mode_validate_license` (re-validate instead of trusting the cached token) or `risk_restrict_mode_get_server_string`. Repeated failures score `risk_points_multi_login` / `risk_points_failed_login_burst` (`failed_login_burst`).
- **11. Risk-engine enforcement.** Every detector above emits weighted events (`risk_points_*`: proxy, integrity_fail, blacklist_window/hit/process, debugger, multi_login, failed_login_burst; `net_points_*`; `vm_points_*`). The engine (debug strings `[RISKDBG] config risk_enabled=… th_warn=… th_restrict=… th_close=… th_ban=… cooldown=… decay_per_min=… cap=…`, `[RISKDBG] event pts=… last_stage=… can_enforce=… reason=…`, `[RISKDBG] cooldown_skip stage=…`) accumulates a capped score (`risk_score_cap`), decays it (`risk_decay_per_minute`), enforces cooldown between stage changes (`risk_cooldown_seconds`), and maps warn → restrict → close → ban (`risk_threshold_*` → `risk_action_warn/restrict/close/ban` with values like `log_only`, `close_app`, `bsod`, `silent_flag`) to staged responses. `risk_mask_template` + `mask_network_error` / `mask_maintenance=` / `mask_update_required` let the server **disguise** enforcement as a network error, maintenance window, or forced update, denying the user actionable feedback. `allow` / `delay_fail` / `return_empty_ok` `[fragments; role inferred]` look like restrict-mode fallbacks (allow through / delay failure / return empty success).
- **12. Detection reporting.** Enforced (and silent) detections are reported as `"type":"report_detection",` with `"computer_info":{…}`, `"action_taken":"…"`, `"screenshot":null` (or a captured PNG via `GdipSaveImageToStream`), `[SECURITY] PAPEL"process_name":"…` and `[SECURITY] Violation Detected: …` log lines, and `detection_response` handling.
- **13. Maintenance & version gating.** Server fields `maintenance`/`message` short-circuit to `[MAINTENANCE] System is under maintenance.` Version skew (`PAPEL-0X-0C (VERSION_MISMATCH)`, `VERSION MISMATCH`, `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs…` `[concatenated]`, `mask_update_required`) forces an update flow. `Unexpected Error` is the generic catch-all shown to the user.

### 4.1 Inner-payload (non-PapelShip) context — for completeness
The following strings belong to the protected application itself, **not** to the PapelShip layer, and are listed so their absence from §2 is explained: kernel-driver loader (`Failed to get ntoskrnl.exe base address!`, `[+] ntoskrnl.exe base: 0x%llX`, `PsInitialSystemProcess`, `Driver %s failed (err %lu)`, `SCM open`, `service create/start`, `\SystemRoot\System32\drivers\nvvad86v.sys`, `nvvad_Wave`, `C:\Windows\System32\drivers\drx3.bak`); manual-map/thread-hijack injector (`Memory shellcode allocation failed…`, `Hijack stub … failed`, `Hijack delivered, waiting for ThreadDllMain...`, `Shellcode CreateThread returned NULL`, `Timeout waiting for ThreadDllMain`, `Target process mapping allocation failed…`, section-clearing warnings); ImGui overlay (`imgui.ini`, `imgui_log.txt`, `imgui_impl_win32`, `imgui_impl_dx11`, hundreds of `VK_*`/nav debug literals) and the embedded Valorant shock-dart lineup database (Sova lineups, agents `Viper`/`Yoru`/`Fade`/`Gekko`/`Harbor`/`Clove`/`Vyse`/`Tejo`, map callouts). A few console fragments (`[+] Found PID: %o`, `Please unplug yo…`) straddle the loader/auth boundary in the concatenated prompt string (§2.12) and cannot be cleanly attributed from strings alone.

## 5. Summary counts
| Item | Count |
|---|---:|
| Outer PE static imports | 62 |
| Inner PE static imports | 199 |
| Unique strings (dump) | 236,562 |
| Core protection cluster (deduped) | 366 |
| Categorised meaningful (union) | 256 |
| §2 Authentication / key exchange | 57 |
| §2 NetGuard / network | 27 |
| §2 Risk engine | 67 |
| §2 VM detection | 35 |
| §2 Integrity | 13 |
| §2 Anti-debug / tamper | 17 |
| §2 License / session | 19 |
| §2 Blacklist | 13 |
| §2 Maintenance | 6 |
| §2 Paths / files | 17 |
| Error messages (protection) | 61 |
| UI/messages | 30 |
| PAPEL-0X-XX codes | 15 |
| Config keys (underscore) | 67 |
| `C:\` paths | 11 |
| IP addresses | 1 |
| Hostnames | 22 |

---
*End of report. All quoted strings are verbatim from `IDC_protected.exe.strings.txt` unless marked `[fragment]`/`[concatenated]`/`[inferred]`.*
