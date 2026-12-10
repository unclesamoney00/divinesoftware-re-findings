# Path Logic Map — Stealer Binaries & Memory Patcher

> **Classification:** Both `IDC_protected.exe` and `overlay_inner.exe` are confirmed **stealer** malware. This document is a defensive reverse-engineering / logic-map reference.

## Table of Contents

- [1. Files Inventory](#1-files-inventory)
- [2. PE Section Layout](#2-pe-section-layout)
- [3. Memory Patcher (oneck.exe) — Logic & RVAs](#3-memory-patcher-oneckexe-logic-rvas)
- [4. Protection System Architecture (PapelShip)](#4-protection-system-architecture-papelship)
- [5. Error / Status Codes (PAPEL-0X-XX)](#5-error-status-codes-papel-0x-xx)
- [6. Config Keys (complete list from strings)](#6-config-keys-complete-list-from-strings)
- [7. Network Protocol (JSON)](#7-network-protocol-json)
- [8. Key Paths / Files](#8-key-paths-files)
- [9. IP / Endpoints](#9-ip-endpoints)
- [10. Logic Flow (Mermaid)](#10-logic-flow-mermaid)
- [11. Verification Notes](#11-verification-notes)
- [12. PAPEL-0X Codes (from IDC_protected.exe)](#12-papel-0x-codes-from-idcprotectedexe)
- [13. Config & Debug Keys (`IDC_protected.exe`)](#13-config-debug-keys-idcprotectedexe)
- [14. Key Paths & Embedded PKI URLs (`IDC_protected.exe`)](#14-key-paths-embedded-pki-urls-idcprotectedexe)
- [15. IP Addresses (`IDC_protected.exe`)](#15-ip-addresses-idcprotectedexe)
- [16. Overlay Payload (overlay_inner.exe trailing data)](#16-overlay-payload-overlayinnerexe-trailing-data)
- [17. Cross-Reference](#17-cross-reference)

---

## 1. Files Inventory

| File | Size | Type | Notes |
|------|------|------|-------|
| `IDC_protected.exe` | 31,340,180 B | PE64 (x86-64) | Protected build; small `.text` (0x3010), large embedded/overlay data; contains PapelShip protection + stealer logic |
| `overlay_inner.exe` | 31,316,116 B | PE64 (x86-64) | Virtualized (`.vlizer` section); imports USER32/GDI+/WS2_32/WINHTTP/IPHLPAPI; stealer payload |
| `extract_strings.py` | — | Python | Helper to extract ASCII + UTF-16LE strings |
| `IDC_protected.exe.strings.txt` | — | Text | 291,854 ASCII + 1,527 UTF-16 strings |
| `overlay_inner.exe.strings.txt` | — | Text | 291,668 ASCII + 1,524 UTF-16 strings |

## 2. PE Section Layout

### IDC_protected.exe
| Section | VA | VirtSize | RawSize | Characteristics |
|---------|----|----------|---------|-----------------|
| .text | 0x1000 | 0x3010 | 0x3200 | CODE, EXEC, READ |
| .data | 0x5000 | 0xb0 | 0x200 | INIT, READ, WRITE |
| .rdata | 0x6000 | 0x6e8 | 0x800 | INIT, READ |
| .eh_fram | 0x7000 | 0x4 | 0x200 | INIT, READ, WRITE |
| .pdata | 0x8000 | 0x2ac | 0x400 | INIT, READ |
| .xdata | 0x9000 | 0x2cc | 0x400 | INIT, READ |
| .bss | 0xa000 | 0x1c0 | 0x0 | UNINIT, READ, WRITE |
| .idata | 0xb000 | 0xb54 | 0xc00 | INIT, READ |
| .tls | 0xc000 | 0x10 | 0x200 | INIT, READ, WRITE |
| .rsrc | 0xd000 | 0x2b0 | 0x400 | INIT, READ |
| .reloc | 0xe000 | 0x60 | 0x200 | INIT, DISCARD, READ |

ImageBase: `0x140000000` | EntryPoint: `0x1030`

Imports: KERNEL32, api-ms-win-crt-* (UCRT runtime).

### overlay_inner.exe
| Section | VA | VirtSize | RawSize | Characteristics |
|---------|----|----------|---------|-----------------|
| .text | 0x1000 | 0xfc2b4 | 0xfc400 | CODE, EXEC, READ |
| .rdata | 0xfe000 | 0x2db7c | 0x2dc00 | INIT, READ |
| .data | 0x12c000 | 0x458218 | 0x455000 | INIT, READ, WRITE |
| .pdata | 0x585000 | 0x6654 | 0x6800 | INIT, READ |
| .fptable | 0x58c000 | 0x100 | 0x200 | INIT, READ, WRITE |
| .rsrc | 0x58d000 | 0x1e0 | 0x200 | INIT, READ |
| .reloc | 0x58e000 | 0xb50 | 0x0 | INIT, DISCARD, READ |
| .vlizer | 0x58f000 | 0xb4b200 | 0xb4b19c | EXEC, READ, WRITE (virtualizer) |

ImageBase: `0x140000000` | EntryPoint: `0xb21f0`

Imports: KERNEL32, USER32, ADVAPI32, ole32, OLEAUT32, WS2_32, IPHLPAPI, gdiplus, WINHTTP, GDI32.

## 3. Memory Patcher (oneck.exe) — Logic & RVAs

Source: pasted Python patcher (memory-injection style). Target process: `oneck.exe`. ImageBase `0x140000000`.

### 3.1 Configured RVAs
| Name | RVA | Purpose | Patch bytes |
|------|-----|---------|-------------|
| rva_auth_verify | 0xFAD0 | Server/HMAC/nonce auth validator → force `mov eax,1; ret` | `\xB8\x01\x00\x00\x00\xC3` (6 B) |
| rva_session_check | 0x100D0 | Session token validator (UI + VMProtect handlers) → force true | `\xB8\x01\x00\x00\x00\xC3` (6 B) |
| rva_heartbeat_branch | 0x8344 | Dashboard frame session check branch → `jmp +0x97; nop` | `\xE9\x97\x00\x00\x00\x90` (6 B) |
| rva_render_switch | 0xB838 | ImGui login/dashboard switch → `nop;nop` | `\x90\x90` (2 B) |
| rva_signin_trigger | 0x5D40 | Native SignIn() routine (spawns 0x3480 init worker) | (called as remote thread) |
| rva_remember_me | 0xCBD74 | byte: remember license on this PC | set `\x01` |
| rva_flag_signed_in | 0x5AA161 | byte: UI signed-in state | set `\x01` |
| rva_flag_signing_in | 0x5AA162 | byte: sign-in worker busy mutex | set `\x00` |
| rva_flag_session_ready | 0x5AA163 | byte: session post-init flag | set `\x01` |
| rva_license_buf | 0x5AA190 | char[160]: UI license input buffer | write default license if empty |
| rva_session_active | 0x5AA300 | byte: internal session active flag checked by 0x100D0 | set `\x01` |

Default license: `RITMADA-VALID-SESSION-KEY\x00`

### 3.2 Patcher Flow
1. Find process `oneck.exe` (or launch it from same dir, RunAsInvoker if not admin).
2. Open process with `PROCESS_ALL_ACCESS`.
3. Resolve module base via `EnumProcessModules` + `GetModuleBaseNameA` (match "oneck").
4. **Wait for unpack**: poll `base + 0xFAD0` until bytes become `\x48\x89\x5c` / `\xb8\x01\x00` / `\xb0\x01\xc3` (max 12s). This indicates VMProtect unpack finished.
5. Apply CODE_PATCHES (auth verify, session check, heartbeat branch, render switch) via `VirtualProtectEx` → `WriteProcessMemory` → restore protection.
6. Set data flags: session_active=1, remember_me=1.
7. If license buffer empty, write default license.
8. Clear signing_in mutex.
9. Create remote thread at `signin_trigger` (0x5D40), wait 3s.
10. Set signed_in=1, session_ready=1, session_active=1, signing_in=0.
11. Close handle.

### 3.3 Verification vs on-disk overlay_inner.exe
The patcher RVAs target the **unpacked in-memory image** (VMProtect `.vlizer`). On-disk bytes at those RVAs differ (e.g. 0xFAD0 on disk = `df 48 29 cf ...`), confirming runtime unpacking. Static verification is therefore limited; the patcher relies on runtime signature polling.

## 4. Protection System Architecture (PapelShip)

Extracted from `IDC_protected.exe` strings. Branding: **PAPEL** / **PapelShip Dashboard** / **PAPEL_PROD_V2** / **PAPEL_AUTH_V2**.

### 4.1 Authentication / Key Exchange
- Scheme: **X25519** ECDH. Server public key embedded: `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=` (base64 SPKI).
- Client generates keypair; sends `{"action":"key_exchange","apiKey":"...","client_public":"...","client_nonce_prefix":"..."}`.
- Server responds with encrypted time + nonce prefix + server public key; client derives shared secret; validates `PAPEL_AUTH_V2|` prefix.
- Session token issued; stored as `session_token`; TTL `session_ttl_seconds`.
- Actions: `get_key_info`, `validate_license`, `report_detection`, heartbeat `{"type":"heartbeat",...}`.
- Replay protection: counter-based AEAD; errors "Replay/Out-of-order counter", "Counter jump too large", "Session AEAD decrypt failed".
- Protocol version check: "Protocol v2 required".

### 4.2 NetGuard
- Proxy detection via registry `Software\Microsoft\Windows\CurrentVersion\Internet Settings` → `ProxyEnable`; WinHTTP auto-detect; explicit proxy.
- Hosts file check: `C:\Windows\System32\drivers\etc\hosts`, max entries `netguard_hosts_max_entries`; "Hosts Modified entries=".
- Clock skew: `netguard_clock_skew_threshold_sec`, "Clock Skew Detected skew=".
- Points: `net_points_proxy_winhttp`, `net_points_proxy_reg`, `net_points_hosts_modified`, `net_points_clock_skew`, `net_points_multi_login`(?).
- Config: `netguard_enabled`, `netguard_allow_proxy`, `netguard_hosts_check`, `netguard_action`.

### 4.3 Risk Engine
- Score-based with decay (`risk_decay_per_minute`) and cooldown (`risk_cooldown_seconds`), cap `risk_score_cap`.
- Thresholds: warn / restrict / close / ban (`risk_threshold_warn/restrict/close/ban`).
- Actions: `risk_action_warn`, `risk_action_restrict`, `risk_action_close` (close_app), `risk_action_ban`, `bsod`.
- Points: integrity fail, blacklist window/process, debugger, proxy, hosts, clock skew, VM, multi-login, failed login burst.
- Modes: `risk_mask_template`, `mask_network_error`, `mask_maintenance`, `mask_update_required`, `detection_response`, `log_only`, `silent_flag`.
- Debug: `PAPEL_DEBUG_RISK` / `DEBUG_RISK` / `[RISKDBG]`.

### 4.4 VM Detection
- CPUID hypervisor bit; vendor strings: microsoft, hyperv, virtualbox, qemu, bochs, vmware.
- Registry: `SOFTWARE\VMware, Inc.\VMware Tools`, `SOFTWARE\Oracle\VirtualBox Guest Additions`.
- Drivers: vmmouse.sys, vmhgfs.sys, vm3dgl.dll, VBoxMouse.sys, VBoxGuest.sys, VBoxSF.sys, VBoxVideo.sys.
- MAC OUI checks for VMware/VBox/Hyper-V.
- Config: `vmachine_enabled`, `vmachine_threshold`, `vmachine_allow_hyperv`, `vm_points_*`.
- "Virtual Machine Detected" when score ≥ threshold.

### 4.5 Integrity
- SHA256 of binary; mismatch prints `[31m[!] INTEGRITY MISMATCH DETECTED`, `[33m[Current SHA256]:`, `[36mUpdate this in your PapelShip Dashboard`.
- `risk_points_integrity_fail`.

### 4.6 Anti-Debug / Anti-Tamper
- Hardware breakpoint, PEB debug flag, DebugPort, SeDebugPrivilege.
- API hook detection: "API Hook Detected: ".
- `risk_points_debugger`, "Debugger/Tamper Flagged".

### 4.7 Blacklist
- Blacklisted windows (startup + runtime), blacklisted processes.
- Points: `risk_points_blacklist_window`, `risk_points_blacklist_hit`, `risk_points_blacklist_process`.

### 4.8 License / Session
- License validation `{"type":"validate_license",...}`.
- Session active flag, signed-in flags, remember-me, license buffer.
- "Session Expired", "The session has ended. Please log in again."
- Multi-login detection, failed login burst.
- Screenshot on first open: `take_first_open_screenshot`, `startup_screenshot`, "First Open Screenshot".

### 4.9 Maintenance
- `maintenance` flag + `message`; "System is under maintenance." / `[MAINTENANCE]`.

### 4.10 VMProtect / Packing
- `.vlizer` section in overlay_inner; runtime unpack polling; VMProtect-style handlers.

### 4.11 BSOD Trigger
- Uses `ntdll.dll` → `RtlAdjustPrivilege`, `NtRaiseHardError` for BSOD action.

### 4.12 HWID
- `SOFTWARE\Microsoft\Cryptography` → `MachineGuid`; CPU/RAM/GPU/Disk specs collected; country.

## 5. Error / Status Codes (PAPEL-0X-XX)
PAPEL-0X-01 … 0X-14 (observed): 01,02,03,04,05,06,07,08,09,0C (VERSION_MISMATCH), 10,11,12,13,14. Plus VERSION MISMATCH, PAPEL_AUTH_V2, PAPEL_PROD_V2.

## 6. Config Keys (complete list from strings)
risk_enabled, silent_flag, netguard_enabled, netguard_clock_skew_threshold_sec, netguard_action, netguard_hosts_check, netguard_hosts_max_entries, netguard_allow_proxy, risk_score_cap, risk_decay_per_minute, risk_cooldown_seconds, risk_threshold_warn/restrict/close/ban, risk_action_warn/restrict/close/ban, mask_network_error, mask_maintenance, mask_update_required, risk_mask_template, detection_response, log_only, vmachine_enabled, vmachine_threshold, vmachine_allow_hyperv, integrity_check, mask_network_error, take_first_open_screenshot, startup_screenshot, risk_restrict_mode_validate_license, etc. (full categorized list in analysis_idc.md).

## 7. Network Protocol (JSON)
- Key exchange request: `{"action":"key_exchange","apiKey":"...","encryptedPayload":{...}}` with iv/content/signature.
- Heartbeat: `{"type":"heartbeat","timestamp":...,"nonce":"...","client_version":"...","hwid_info":{...}}`.
- get_key_info: `{"type":"get_key_info",...}`.
- validate_license: `{"type":"validate_license","timestamp":...}`.
- report_detection: `{"type":"report_detection","computer_info":{...},"action_taken":"...","screenshot":null}`.
- Encrypted envelope: `{"apiKey":"...","encryptedPayload":{"iv":"...","content":"...","signature":"..."}}`.

## 8. Key Paths / Files
- `C:\Windows\System32\drivers\etc\hosts`
- `C:\Windows\System32\drivers\vmmouse.sys`, `vmhgfs.sys`, `vm3dgl.dll`, `VBoxMouse.sys`, `VBoxGuest.sys`, `VBoxSF.sys`, `VBoxVideo.sys`
- `C:\ProgramData\q_debug.dat` (debug log)
- `C:\Windows\System32\ntdll.dll`

## 9. IP / Endpoints
- `88.223.95.202` (server)
- (full list in analysis files)

## 10. Logic Flow (Mermaid)

```mermaid
flowchart TD
    A[Process Start oneck.exe] --> B[VMProtect Unpack poll rva_auth_verify]
    B --> C{Unpacked?}
    C -- no --> B
    C -- yes --> D[Apply Memory Patches]
    D --> D1[rva_auth_verify -> mov eax,1;ret]
    D --> D2[rva_session_check -> mov eax,1;ret]
    D --> D3[rva_heartbeat_branch -> jmp]
    D --> D4[rva_render_switch -> nop nop]
    D --> E[Set Flags session_active=1 remember_me=1]
    E --> F[Write default license if empty]
    F --> G[Clear signing_in mutex]
    G --> H[Remote thread: SignIn trigger 0x5D40]
    H --> I[Set signed_in=1 session_ready=1]
    I --> J[Dashboard Rendered]

    subgraph Protection Stealer
        K[Key Exchange X25519] --> L[Session Token]
        L --> M[Heartbeat loop]
        M --> N{Risk Score?}
        N -- high --> O[close_app / bsod / ban]
        N -- ok --> M
        P[NetGuard proxy/hosts/clock] --> N
        Q[VM Detection] --> N
        R[Integrity SHA256] --> N
        S[Anti-Debug] --> N
        T[Blacklist win/proc] --> N
        U[License validate] --> N
    end
```

## 11. Verification Notes
- Both binaries confirmed as stealers.
- Patcher RVAs are runtime (post-unpack) addresses; on-disk bytes differ.
- Detailed static analyses: `analysis_idc.md` and `analysis_overlay.md`.

## 12. PAPEL-0X Codes (from IDC_protected.exe)
- PAPEL-0X-01
- PAPEL-0X-02
- PAPEL-0X-03
- PAPEL-0X-04
- PAPEL-0X-05
- PAPEL-0X-06
- PAPEL-0X-07
- PAPEL-0X-08
- PAPEL-0X-09
- PAPEL-0X-0C
- PAPEL-0X-10
- PAPEL-0X-11
- PAPEL-0X-12
- PAPEL-0X-13
- PAPEL-0X-14

## 13. Config & Debug Keys (`IDC_protected.exe`)

### Configuration & Risk Keys

- `mask_maintenance=`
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

### Debug Log Strings & Extraction Artifacts

- ` risk_enabled=`
- ` vm_action=`
- `"risk_flH`
- `[RISKDBG] config risk_enabled=`
- `[RISKDBG] validate_license risk_flags `
- `[RISKDBG] vm_trigger score=`
- `mask_genH3`
- `mask_update_requ################=`
- `risk_actH`
- `risk_enaH`
- `risk_enaI`
- `risk_poiH`
- `risk_scoH`
- `risk_scoI`

## 14. Key Paths & Embedded PKI URLs (`IDC_protected.exe`)

### System, Driver & Log Paths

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
- `\SystemRoot\System32\drivers\nvvad86v.sys`

### Embedded PKI / Certificate / Font URLs (Authenticode & Font Metadata)

- `http://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt0E`
- `http://cacerts.digicert.com/DigiCertEVCodeSigningCA-SHA2.crt0{`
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
- `http://ocsp.digicert.com0A`
- `http://ocsp.digicert.com0C`
- `http://ocsp.digicert.com0H`
- `http://ocsp.digicert.com0I`
- `http://ocsp.digicert.com0]`
- `http://ocsp.verisign.com0`
- `http://repository.certum.pl/cevcsca2021.cer0`
- `http://repository.certum.pl/ctnca.cer09`
- `http://repository.certum.pl/ctnca2.cer09`
- `http://schemas.microsoft.com/SMI/2016/WindowsSettings">`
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

## 15. IP Addresses (`IDC_protected.exe`)

- `88.223.95.202` *(auth / key-exchange server)*

## 16. Overlay Payload (overlay_inner.exe trailing data)
- **Appended overlay:** 13,682,424 bytes after mapped image (offset 0x10D119C), entropy 7.998.
- **XOR key:** repeating 4-byte FF D0 C7 DD.
- **Decrypted content:** valid PyInstaller/Python 3.11 onefile (UtilityHost.exe) — GUI bootloader (370,176 B) + compressed PKG, MEI cookie at decrypted offset 13,682,272.
- **Interpretation:** Two-stage loader: VMProtect-virtualized native guard validates licence key (apiKey/hwid_info/key_exchange/session_token) with Papel risk engine, then launches XOR-staged PyInstaller payload (the actual stealer).
- **IP/Server:** 88.223.95.202 (auth/key-exchange), embedded server X25519 public key.

## 17. Cross-Reference
- analysis_idc.md — full categorized string tables for IDC_protected.exe (9,477 meaningful strings).
- analysis_overlay.md — PE metadata, imports, .vlizer analysis, strings for overlay_inner.exe.
- Memory patcher script (pasted) — targets oneck.exe; RVAs documented in §3.
- Both binaries confirmed as stealers (malware). Handle with care / defensive use only.
