# Yol Mantık Haritası — Stealer İkili Dosyaları ve Bellek Yamalayıcı (Memory Patcher)

> **Sınıflandırma:** Hem `IDC_protected.exe` hem de `overlay_inner.exe` doğrulanmış **stealer** (bilgi hırsızı) zararlı yazılımlarıdır. Bu belge savunma amaçlı tersine mühendislik ve mantık haritası referansıdır.

## İçindekiler

- [1. Dosya Envanteri](#1-dosya-envanteri)
- [2. PE Bölüm Yerleşimi (Section Layout)](#2-pe-bölüm-yerleşimi-section-layout)
- [3. Bellek Yamalayıcı (`oneck.exe`) — Mantık ve RVA’lar](#3-bellek-yamalayıcı-oneckexe--mantık-ve-rvalar)
- [4. Koruma Sistemi Mimarisi (PapelShip)](#4-koruma-sistemi-mimarisi-papelship)
- [5. Hata / Durum Kodları (`PAPEL-0X-XX`)](#5-hata--durum-kodları-papel-0x-xx)
- [6. Yapılandırma Anahtarları (String Dökümünden Tam Liste)](#6-yapılandırma-anahtarları-string-dökümünden-tam-liste)
- [7. Ağ Protokolü (JSON)](#7-ağ-protokolü-json)
- [8. Kritik Yollar / Dosyalar](#8-kritik-yollar--dosyalar)
- [9. IP / Uç Noktalar](#9-ip--uç-noktalar)
- [10. Mantık Akışı (Mermaid)](#10-mantık-akışı-mermaid)
- [11. Doğrulama Notları](#11-doğrulama-notları)
- [12. `PAPEL-0X` Kodları (`IDC_protected.exe`)](#12-papel-0x-kodları-idc_protectedexe)
- [13. Yapılandırma ve Hata Ayıklama Anahtarları (`IDC_protected.exe`)](#13-yapılandırma-ve-hata-ayıklama-anahtarları-idc_protectedexe)
- [14. Kritik Yollar ve Gömülü PKI URL’leri (`IDC_protected.exe`)](#14-kritik-yollar-ve-gömülü-pki-urlleri-idc_protectedexe)
- [15. IP Adresleri (`IDC_protected.exe`)](#15-ip-adresleri-idc_protectedexe)
- [16. Overlay Yükü (`overlay_inner.exe` Sonuna Eklenen Veri)](#16-overlay-yükü-overlay_innerexe-sonuna-eklenen-veri)
- [17. Çapraz Referanslar](#17-çapraz-referanslar)

---

## 1. Dosya Envanteri

| Dosya | Boyut | Tür | Notlar |
|------|------|------|-------|
| `IDC_protected.exe` | 31,340,180 B | PE64 (x86-64) | Korumalı derleme; küçük `.text` (`0x3010`), büyük gömülü/overlay verisi; PapelShip koruması + stealer mantığı içerir |
| `overlay_inner.exe` | 31,316,116 B | PE64 (x86-64) | Sanallaştırılmış (`.vlizer` bölümü); `USER32`/`GDI+`/`WS2_32`/`WINHTTP`/`IPHLPAPI` içe aktarır; stealer yükü |
| `extract_strings.py` | — | Python | ASCII + UTF-16LE string’lerini çıkarmak için yardımcı betik |
| `IDC_protected.exe.strings.txt` | — | Text | 291.854 ASCII + 1.527 UTF-16 string |
| `overlay_inner.exe.strings.txt` | — | Text | 291.668 ASCII + 1.524 UTF-16 string |

## 2. PE Bölüm Yerleşimi (Section Layout)

### IDC_protected.exe
| Bölüm | VA | Sanal Boyut (VirtSize) | Ham Boyut (RawSize) | Özellikler (Characteristics) |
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

İçe Aktarımlar (Imports): `KERNEL32`, `api-ms-win-crt-*` (UCRT çalışma zamanı).

### overlay_inner.exe
| Bölüm | VA | Sanal Boyut (VirtSize) | Ham Boyut (RawSize) | Özellikler (Characteristics) |
|---------|----|----------|---------|-----------------|
| .text | 0x1000 | 0xfc2b4 | 0xfc400 | CODE, EXEC, READ |
| .rdata | 0xfe000 | 0x2db7c | 0x2dc00 | INIT, READ |
| .data | 0x12c000 | 0x458218 | 0x455000 | INIT, READ, WRITE |
| .pdata | 0x585000 | 0x6654 | 0x6800 | INIT, READ |
| .fptable | 0x58c000 | 0x100 | 0x200 | INIT, READ, WRITE |
| .rsrc | 0x58d000 | 0x1e0 | 0x200 | INIT, READ |
| .reloc | 0x58e000 | 0xb50 | 0x0 | INIT, DISCARD, READ |
| .vlizer | 0x58f000 | 0xb4b200 | 0xb4b19c | EXEC, READ, WRITE (sanallaştırıcı / virtualizer) |

ImageBase: `0x140000000` | EntryPoint: `0xb21f0`

İçe Aktarımlar (Imports): `KERNEL32`, `USER32`, `ADVAPI32`, `ole32`, `OLEAUT32`, `WS2_32`, `IPHLPAPI`, `gdiplus`, `WINHTTP`, `GDI32`.

## 3. Bellek Yamalayıcı (`oneck.exe`) — Mantık ve RVA’lar

Kaynak: Python bellek yamalayıcı (bellek enjeksiyonu tarzı). Hedef işlem: `oneck.exe`. ImageBase: `0x140000000`.

### 3.1 Yapılandırılmış RVA’lar
| Ad | RVA | Amaç | Yama Baytları |
|------|-----|---------|-------------|
| rva_auth_verify | 0xFAD0 | Sunucu/HMAC/nonce kimlik doğrulayıcısı → `mov eax,1; ret` zorlaması | `\xB8\x01\x00\x00\x00\xC3` (6 B) |
| rva_session_check | 0x100D0 | Oturum belirteci (session token) doğrulayıcısı (UI + VMProtect işleyicileri) → `true` zorlaması | `\xB8\x01\x00\x00\x00\xC3` (6 B) |
| rva_heartbeat_branch | 0x8344 | Pano çerçevesi oturum kontrolü dallanması → `jmp +0x97; nop` | `\xE9\x97\x00\x00\x00\x90` (6 B) |
| rva_render_switch | 0xB838 | ImGui giriş/pano geçişi → `nop; nop` | `\x90\x90` (2 B) |
| rva_signin_trigger | 0x5D40 | Yerel `SignIn()` yordamı (`0x3480` başlatma iş parçacığını başlatır) | (uzak iş parçacığı olarak çağrılır) |
| rva_remember_me | 0xCBD74 | `byte`: bu bilgisayarda lisansı hatırla | `\x01` olarak ayarla |
| rva_flag_signed_in | 0x5AA161 | `byte`: UI oturum açık durumu | `\x01` olarak ayarla |
| rva_flag_signing_in | 0x5AA162 | `byte`: oturum açma çalışanı meşguliyet muteksi | `\x00` olarak ayarla |
| rva_flag_session_ready | 0x5AA163 | `byte`: oturum başlatma sonrası bayrağı | `\x01` olarak ayarla |
| rva_license_buf | 0x5AA190 | `char[160]`: UI lisans giriş tamponu | boşsa varsayılan lisansı yaz |
| rva_session_active | 0x5AA300 | `byte`: `0x100D0` tarafından kontrol edilen dahili oturum aktif bayrağı | `\x01` olarak ayarla |

Varsayılan lisans: `RITMADA-VALID-SESSION-KEY\x00`

### 3.2 Yamalayıcı Akışı
1. `oneck.exe` işlemini bul (veya aynı dizinden başlat; yönetici değilse `RunAsInvoker` kullan).
2. İşlemi `PROCESS_ALL_ACCESS` yetkisiyle aç.
3. `EnumProcessModules` + `GetModuleBaseNameA` ile modül taban adresini çöz (`"oneck"` eşleşmesi).
4. **Açılmayı (unpack) bekle:** `base + 0xFAD0` adresini baytlar `\x48\x89\x5c` / `\xb8\x01\x00` / `\xb0\x01\xc3` olana kadar yokla (en fazla 12 sn). Bu, VMProtect açılımının tamamlandığını gösterir.
5. `CODE_PATCHES` yamalarını (kimlik doğrulama, oturum kontrolü, heartbeat dallanması, render geçişi) `VirtualProtectEx` → `WriteProcessMemory` → korumayı geri yükleme adımlarıyla uygula.
6. Veri bayraklarını ayarla: `session_active = 1`, `remember_me = 1`.
7. Lisans tamponu boşsa varsayılan lisansı yaz.
8. `signing_in` muteksini temizle.
9. `signin_trigger` (`0x5D40`) adresinde uzak iş parçacığı (`CreateRemoteThread`) oluştur, 3 sn bekle.
10. `signed_in = 1`, `session_ready = 1`, `session_active = 1`, `signing_in = 0` olarak ayarla.
11. İşlem tutamacını (handle) kapat.

### 3.3 Diskteki `overlay_inner.exe` ile Doğrulama Karşılaştırması
Yamalayıcı RVA’ları **bellekte açılmış görüntüyü** (VMProtect `.vlizer`) hedefler. Diskteki bu RVA’lardaki baytlar farklıdır (örn. diskte `0xFAD0` = `df 48 29 cf ...`), bu da çalışma zamanında açılma (runtime unpacking) yapıldığını doğrular. Bu nedenle statik doğrulama sınırlıdır; yamalayıcı çalışma zamanı imza yoklamasına güvenir.

## 4. Koruma Sistemi Mimarisi (PapelShip)

`IDC_protected.exe` string’lerinden çıkarılmıştır. Markalama: **PAPEL** / **PapelShip Dashboard** / `PAPEL_PROD_V2` / `PAPEL_AUTH_V2`.

### 4.1 Kimlik Doğrulama / Anahtar Değişimi (Key Exchange)
- Şema: **X25519** ECDH. Gömülü sunucu açık anahtarı: `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=` (base64 SPKI).
- İstemci anahtar çifti üretir ve `{"action":"key_exchange","apiKey":"...","client_public":"...","client_nonce_prefix":"..."}` gönderir.
- Sunucu şifrelenmiş zaman + nonce öneki + sunucu açık anahtarı ile yanıt verir; istemci paylaşılan sırrı türetir ve `PAPEL_AUTH_V2|` önekini doğrular.
- Oturum belirteci (`session_token`) üretilir ve `session_ttl_seconds` yaşam süresiyle saklanır.
- Eylemler: `get_key_info`, `validate_license`, `report_detection`, heartbeat `{"type":"heartbeat",...}`.
- Yeniden oynatma (replay) koruması: sayaç tabanlı AEAD; hatalar: `"Replay/Out-of-order counter"`, `"Counter jump too large"`, `"Session AEAD decrypt failed"`.
- Protokol sürüm kontrolü: `"Protocol v2 required"`.

### 4.2 NetGuard (Ağ Koruması)
- Kayıt defteri (`Software\Microsoft\Windows\CurrentVersion\Internet Settings` → `ProxyEnable`), WinHTTP otomatik algılama ve açık vekil sunucu (explicit proxy) üzerinden proxy tespiti.
- Hosts dosyası kontrolü: `C:\Windows\System32\drivers\etc\hosts`, azami kayıt `netguard_hosts_max_entries`; `"Hosts Modified entries="`.
- Saat kayması (Clock skew): `netguard_clock_skew_threshold_sec`, `"Clock Skew Detected skew="`.
- Puanlar: `net_points_proxy_winhttp`, `net_points_proxy_reg`, `net_points_hosts_modified`, `net_points_clock_skew`, `net_points_multi_login`(?).
- Yapılandırma: `netguard_enabled`, `netguard_allow_proxy`, `netguard_hosts_check`, `netguard_action`.

### 4.3 Risk Motoru (Risk Engine)
- Azalma (`risk_decay_per_minute`), bekleme süresi (`risk_cooldown_seconds`) ve üst sınır (`risk_score_cap`) içeren puan tabanlı yapı.
- Eşikler: uyarı / kısıtlama / kapatma / yasaklama (`risk_threshold_warn/restrict/close/ban`).
- Eylemler: `risk_action_warn`, `risk_action_restrict`, `risk_action_close` (`close_app`), `risk_action_ban`, `bsod`.
- Puan kaynakları: bütünlük hatası, kara listedeki pencere/işlem, hata ayıklayıcı (debugger), proxy, hosts, saat kayması, sanal makine (VM), çoklu giriş, başarısız giriş patlaması.
- Modlar: `risk_mask_template`, `mask_network_error`, `mask_maintenance`, `mask_update_required`, `detection_response`, `log_only`, `silent_flag`.
- Hata ayıklama: `PAPEL_DEBUG_RISK` / `DEBUG_RISK` / `[RISKDBG]`.

### 4.4 Sanal Makine (VM) Tespiti
- CPUID hypervisor biti; üretici string’leri: `microsoft`, `hyperv`, `virtualbox`, `qemu`, `bochs`, `vmware`.
- Kayıt defteri: `SOFTWARE\VMware, Inc.\VMware Tools`, `SOFTWARE\Oracle\VirtualBox Guest Additions`.
- Sürücüler: `vmmouse.sys`, `vmhgfs.sys`, `vm3dgl.dll`, `VBoxMouse.sys`, `VBoxGuest.sys`, `VBoxSF.sys`, `VBoxVideo.sys`.
- VMware/VBox/Hyper-V için MAC OUI kontrolleri.
- Yapılandırma: `vmachine_enabled`, `vmachine_threshold`, `vmachine_allow_hyperv`, `vm_points_*`.
- `score ≥ threshold` olduğunda `"Virtual Machine Detected"` tetiklenir.

### 4.5 Bütünlük Kontrolü (Integrity)
- İkili dosyanın SHA-256 özeti; uyuşmazlıkta `[31m[!] INTEGRITY MISMATCH DETECTED`, `[33m[Current SHA256]:`, `[36mUpdate this in your PapelShip Dashboard` yazdırılır.
- `risk_points_integrity_fail`.

### 4.6 Hata Ayıklama ve Kurcalama Önleme (Anti-Debug / Anti-Tamper)
- Donanım kesme noktası (Hardware Breakpoint), PEB hata ayıklama bayrağı, `DebugPort`, `SeDebugPrivilege`.
- API kanca (hook) tespiti: `"API Hook Detected: "`.
- `risk_points_debugger`, "Debugger/Tamper Flagged".

### 4.7 Kara Liste (Blacklist)
- Kara listedeki pencereler (başlangıç + çalışma zamanı) ve kara listedeki işlemler.
- Puanlar: `risk_points_blacklist_window`, `risk_points_blacklist_hit`, `risk_points_blacklist_process`.

### 4.8 Lisans / Oturum
- Lisans doğrulama: `{"type":"validate_license",...}`.
- Oturum aktif bayrağı, oturum açık bayrakları, beni hatırla, lisans tamponu.
- "Session Expired", "The session has ended. Please log in again."
- Çoklu oturum açma tespiti, başarısız giriş patlaması.
- İlk açılışta ekran görüntüsü: `take_first_open_screenshot`, `startup_screenshot`, `"First Open Screenshot"`.

### 4.9 Bakım Modu
- `maintenance` bayrağı + `message`; `"System is under maintenance."` / `[MAINTENANCE]`.

### 4.10 VMProtect / Paketleme
- `overlay_inner` içinde `.vlizer` bölümü; çalışma zamanı açılma yoklaması; VMProtect tarzı işleyiciler.

### 4.11 BSOD Tetikleyici
- `bsod` eylemi için `ntdll.dll` → `RtlAdjustPrivilege`, `NtRaiseHardError` kullanır.

### 4.12 Donanım Kimliği (HWID)
- `SOFTWARE\Microsoft\Cryptography` → `MachineGuid`; CPU/RAM/GPU/Disk özellikleri ve ülke bilgisi toplanır.

## 5. Hata / Durum Kodları (`PAPEL-0X-XX`)
Gözlemlenen `PAPEL-0X-01` … `0X-14` kodları: `01`, `02`, `03`, `04`, `05`, `06`, `07`, `08`, `09`, `0C (VERSION_MISMATCH)`, `10`, `11`, `12`, `13`, `14`. Ayrıca `VERSION MISMATCH`, `PAPEL_AUTH_V2`, `PAPEL_PROD_V2`.

## 6. Yapılandırma Anahtarları (String Dökümünden Tam Liste)
risk_enabled, silent_flag, netguard_enabled, netguard_clock_skew_threshold_sec, netguard_action, netguard_hosts_check, netguard_hosts_max_entries, netguard_allow_proxy, risk_score_cap, risk_decay_per_minute, risk_cooldown_seconds, risk_threshold_warn/restrict/close/ban, risk_action_warn/restrict/close/ban, mask_network_error, mask_maintenance, mask_update_required, risk_mask_template, detection_response, log_only, vmachine_enabled, vmachine_threshold, vmachine_allow_hyperv, integrity_check, mask_network_error, take_first_open_screenshot, startup_screenshot, risk_restrict_mode_validate_license, etc. (tam kategorize edilmiş liste `analysis_idc.md` / `analysis_idc_tr.md` içindedir).

## 7. Ağ Protokolü (JSON)
- Anahtar değişimi (key exchange) isteği: `{"action":"key_exchange","apiKey":"...","encryptedPayload":{...}}` (`iv`/`content`/`signature` alanlarıyla).
- Heartbeat: `{"type":"heartbeat","timestamp":...,"nonce":"...","client_version":"...","hwid_info":{...}}`.
- get_key_info: `{"type":"get_key_info",...}`.
- validate_license: `{"type":"validate_license","timestamp":...}`.
- report_detection: `{"type":"report_detection","computer_info":{...},"action_taken":"...","screenshot":null}`.
- Şifreli zarf (encrypted envelope): `{"apiKey":"...","encryptedPayload":{"iv":"...","content":"...","signature":"..."}}`.

## 8. Kritik Yollar / Dosyalar
- `C:\Windows\System32\drivers\etc\hosts`
- `C:\Windows\System32\drivers\vmmouse.sys`, `vmhgfs.sys`, `vm3dgl.dll`, `VBoxMouse.sys`, `VBoxGuest.sys`, `VBoxSF.sys`, `VBoxVideo.sys`
- `C:\ProgramData\q_debug.dat` (hata ayıklama günlüğü)
- `C:\Windows\System32\ntdll.dll`

## 9. IP / Uç Noktalar
- `88.223.95.202` (sunucu)
- (tam liste analiz dosyalarındadır)

## 10. Mantık Akışı (Mermaid)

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

## 11. Doğrulama Notları
- Her iki ikili dosya da stealer (bilgi hırsızı) olarak doğrulanmıştır.
- Yamalayıcı RVA’ları çalışma zamanı (açılma sonrası) adresleridir; diskteki baytlar farklıdır.
- Ayrıntılı statik analizler: `analysis_idc.md` ve `analysis_overlay.md` (Türkçe sürümleri: `analysis_idc_tr.md` ve `analysis_overlay_tr.md`).

## 12. `PAPEL-0X` Kodları (`IDC_protected.exe`)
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

## 13. Yapılandırma ve Hata Ayıklama Anahtarları (`IDC_protected.exe`)

### Yapılandırma ve Risk Anahtarları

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

### Hata Ayıklama Günlüğü String’leri ve Çıkarma Artıkları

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

## 14. Kritik Yollar ve Gömülü PKI URL’leri (`IDC_protected.exe`)

### Sistem, Sürücü ve Günlük Yolları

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

### Gömülü PKI / Sertifika / Yazı Tipi URL’leri (Authenticode ve Font Üstverisi)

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

## 15. IP Adresleri (`IDC_protected.exe`)

- `88.223.95.202` *(kimlik doğrulama / anahtar değişimi sunucusu)*

## 16. Overlay Yükü (`overlay_inner.exe` Sonuna Eklenen Veri)
- **Eklenen overlay:** Eşlenmiş görüntüden sonra 13.682.424 bayt (ofset `0x10D119C`), entropi `7.998`.
- **XOR anahtarı:** tekrarlayan 4 baytlık `FF D0 C7 DD`.
- **Şifresi çözülmüş içerik:** geçerli PyInstaller / Python 3.11 onefile (`UtilityHost.exe`) — GUI önyükleyici (370.176 B) + sıkıştırılmış PKG, çözülmüş ofset `13.682.272`’de `MEI` çerezi.
- **Yorum:** İki aşamalı yükleyici: VMProtect ile sanallaştırılmış yerel koruma katmanı Papel risk motoruyla lisans anahtarını (`apiKey`/`hwid_info`/`key_exchange`/`session_token`) doğrular, ardından XOR ile gizlenmiş PyInstaller yükünü (asıl stealer) başlatır.
- **IP/Sunucu:** `88.223.95.202` (kimlik doğrulama / anahtar değişimi), gömülü sunucu X25519 açık anahtarı.

## 17. Çapraz Referanslar
- `analysis_idc.md` / `analysis_idc_tr.md` — `IDC_protected.exe` için tam kategorize edilmiş string tabloları ve PE analizi.
- `analysis_overlay.md` / `analysis_overlay_tr.md` — `overlay_inner.exe` için PE üstverisi, içe aktarımlar, `.vlizer` analizi ve string’ler.
- Bellek yamalayıcı betiği — `oneck.exe`’yi hedefler; RVA’lar §3’te belgelenmiştir.
- Her iki ikili dosya da stealer (zararlı yazılım) olarak doğrulanmıştır. Yalnızca savunma amaçlı ve dikkatli kullanın.
