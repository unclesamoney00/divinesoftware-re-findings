# `IDC_protected.exe` — PE ve PapelShip Koruma Analizi
> Yalnızca statik analizle üretilmiştir: `IDC_protected.exe` (ve bağlam için bayt düzeyinde birebir aynı olan overlay yükü) üzerinde `pefile` ile PE ayrıştırması ve sağlanan string dökümünün filtrelenmesi kullanılmıştır. Çalıştırma, disassembly veya ağ trafiği kullanılmamıştır. Belirsiz parçalar bu şekilde işaretlenmiş; çıkarımlar ayrıca belirtilmiştir.

## İçindekiler

- [0. Yöntem ve String Filtreleme Notları](#0-yöntem-ve-string-filtreleme-notları)
- [1. PE Üstverisi (Metadata)](#1-pe-üstverisi-metadata)
- [2. Kategorize Edilmiş Anlamlı String’ler](#2-kategorize-edilmiş-anlamlı-stringler)
- [3. Tam ve Kesin Listeler](#3-tam-ve-kesin-listeler)
- [4. Koruma Mantığı Akışı (String’ler + PE Yapısından Çıkarılan)](#4-koruma-mantığı-akışı-stringler--pe-yapısından-çıkarılan)
- [5. Özet Sayımlar](#5-özet-sayımlar)

---

## 0. Yöntem ve String Filtreleme Notları
- İkili dosya: `IDC_protected.exe` (31.340.180 bayt, SHA-256 `972964cc75740f613db200e7133d52afb50f35c2e9f147898c3e8d6e534bc4e4`)
- String kaynağı: `IDC_protected.exe.strings.txt` — başlık `===== ASCII STRINGS (291854) =====`, başlık `===== UTF16 STRINGS (1527) =====`
- String dosyasındaki toplam satır: **293.384**; benzersiz boş olmayan string (ASCII+UTF16 dökümü, kırpılmış): **236.562**; benzersiz UTF-16: **621**
- Kategorize edilmiş listeler için birincil kaynak olarak kullanılan çekirdek koruma kümesi: string dosyasındaki **12853–13133** satırları ve **37379–37717** konumundaki neredeyse birebir ikinci kopya ile tüm dosya genelindeki hedefli çapalar (sürücü yükleyici, enjektör, USB/WMI, CPU üreticisi, konsol istemi). Tekilleştirme sonrası: **366** çekirdek string.
- Aşağıdaki tüm kategorilerdeki anlamlı/kategorize edilmiş benzersiz string sayısı (birleşim, kesişimler bir kez sayılmıştır): **256**.
- Filtrelenen gürültü: 4 karakterden kısa string’ler, tek karakterler, çıplak yazmaç (register) adları (`rax`, `r12d`, `xmm0`, …), yalnızca noktalama/rakam içerenler, hex yığınları, karakter seti/alfabe tabloları, yerel ayar (locale) tabloları, genel CRT/STL hata kalıpları ve disassembly parçaları. Örtüşen anlık işlenen (immediate-operand) artıkları (`risk_enaH`, `PAPEL_TIH`, `88.223.9H`, `log_onlyH9` gibi sondaki `H`/`I` ekleri) kategorize edilmiş listelerden çıkarılmış, yalnızca ilgili yerlerde artık olarak anılmıştır.
- Koruma string’lerinin çoğu dökümde **iki kez** geçmektedir (iç yükün `.rdata` kümesinin iki kopyası), bu nedenle `x2` sıklıkları olağandır; bazıları (`mask_network_error`) üçüncü bir parça tablosuyla örtüştüğü için 3–4× görünür.
- Dökümdeki çeşitli string’ler **birleştirilmiş/kesilmiş parçalardır** (ayraç olmadan yan yana çıkan değişmezler veya yazdırılamayan bir baytla kesilenler). Bunlar birebir alıntılanmış ve `[fragment]` / `[concatenated]` olarak işaretlenmiştir.
- Sertifika yığınları (DigiCert/Certum/VeriSign/Microsoft CRL/OCSP URL’leri, Verdana yazı tipi lisansları) iç yükün Authenticode imzasından / gömülü yazı tipinden gelmektedir; PapelShip kimlik doğrulama protokolünden **değildir**. Bunlar §3.4 notlarına ayrılmış ve koruma kategorilerinden hariç tutulmuştur.

## 1. PE Üstverisi (Metadata)

### 1.1 `IDC_protected.exe` (Dış Stub — Teslim Edilen Dosya)
| Alan | Değer |
|---|---|
| Dosya boyutu | 31,340,180 bytes (0x1DE3694) |
| SHA-256 | `972964cc75740f613db200e7133d52afb50f35c2e9f147898c3e8d6e534bc4e4` |
| Makine (Machine) | 0x8664 (AMD64 / x86-64) |
| Bölüm sayısı | 11 |
| Özellikler (Characteristics) | 0x022E |
| Zaman Damgası (TimeDateStamp) | 2026-12-10 13:21:45 UTC (`1796908905` / 0x6B1AA769) |
| Giriş Noktası Adresi (AddressOfEntryPoint RVA) | 0x1030 → VA 0x140001030 |
| ImageBase | 0x140000000 |
| SizeOfImage | 0xF000 |
| SizeOfCode | 0x3200 |
| Alt Sistem (Subsystem) | 2 (2 = Windows GUI) |
| DllCharacteristics | 0x160 (HIGH_ENTROPY_VA \| DYNAMIC_BASE/ASLR \| NX_COMPAT) |
| Sağlama Toplamı (CheckSum - başlık) | 0x100BB |
| Overlay başlangıcı (dosya ofseti) | 24064 (0x5E00) |
| Overlay boyutu | 31,316,116 bytes |
| Dışa Aktarımlar (Exports) | yok |
| Gecikmeli Yükleme İçe Aktarımları | yok (delay-import dizini yok) |
| Hata Ayıklama Dizini (Debug) | yok |
| Rich başlığı | yok |
| TLS geri çağrıları (AddressOfCallBacks) | `0x140002420`, `0x1400024d9` — TLS geri çağrıları giriş noktasından **önce** çalışır

#### Bölümler (Sections)

| Section | VirtualAddress (RVA) | VirtualSize | SizeOfRawData | PointerToRawData | Özellikler (Characteristics) | Entropy |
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

Notlar: `.eh_fram` kesilmiş bir bölüm adıdır (8 baytlık alan). `.bss` ham veri içermez. Diğer tüm ham bölümler küçüktür (`≤0x3200` bayt) — 31 MB’lık yük herhangi bir bölümde **değildir**; overlay olarak eklenmiştir (bkz. §1.3). Entropi bir stub için olağandır (`.text` içinde en fazla `5.623`).

#### İçe Aktarımlar (Tam Liste, `pefile.DIRECTORY_ENTRY_IMPORT`)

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

**Toplam statik içe aktarım: 62**

Yorum (yalnızca içe aktarım adlarından statik çıkarım): stub tam olarak bir bırakıcı/başlatıcının (dropper/launcher) ihtiyaç duyduğu API’leri içe aktarır — `GetTempPathW`, `CreateFileW`/`WriteFile`/`ReadFile`, `SetFileInformationByHandle`, `GetFileSizeEx`/`SetFilePointerEx` (dosya kopyalama/çıkarma), `CreateProcessW`/`GetStartupInfoW` (çalıştırma), `LoadLibraryA`/`GetProcAddress`/`GetModuleHandleA` (geri kalanını çalışma zamanında dinamik çözme), `VirtualProtect`/`VirtualQuery` (bellekte yamalama/açma), yığın/kritik bölge ve CRT başlangıç altyapısı. **Hiçbir** ağ, kripto, kayıt defteri, pencere veya işlem numaralandırma API’si içe aktarmaz — tüm koruma davranışı, döküme hakim olan yükün (§1.3) içindedir.

#### Veri Dizinleri (Sıfır Olmayanlar)
| # | Dizin | RVA | Boyut |
|---:|---|---:|---:|
| 1 | `IMAGE_DIRECTORY_ENTRY_IMPORT` | 0xB000 | 2900 |
| 2 | `IMAGE_DIRECTORY_ENTRY_RESOURCE` | 0xD000 | 688 |
| 3 | `IMAGE_DIRECTORY_ENTRY_EXCEPTION` | 0x8000 | 684 |
| 5 | `IMAGE_DIRECTORY_ENTRY_BASERELOC` | 0xE000 | 96 |
| 9 | `IMAGE_DIRECTORY_ENTRY_TLS` | 0x60A0 | 40 |
| 12 | `IMAGE_DIRECTORY_ENTRY_IAT` | 0xB300 | 568 |

#### Bildirim (Manifest)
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
İstenen yetki düzeyi `asInvoker` ve `longPathAware=true` şeklindedir — koruma string’leri Yönetici (Administrator) yetkisi talep etse de (§2.12/§4), **dış stub manifest üzerinden kendini yükseltmez**.

### 1.2 Overlay Yükü Kimliği
- `IDC_protected.exe` içindeki **24064** ofsetindeki overlay `MZ` ile başlar ve kardeş dosya `overlay_inner.exe` (31.316.116 bayt, SHA-256 `c6c84774d0684e31a9e8f8ee04a79b95bc3d05a80adba89de36198407a7026f6`) ile **bayt düzeyinde birebir aynıdır**.
- Sonuç: Dökümdeki neredeyse her koruma string’i 24 KB’lık stub’dan değil, kendi içinde iki kez kopyalanmış olan bu iç PE dosyasından gelmektedir. §1.4’teki çoklu kopyalama `x2` sıklıklarını açıklar.

### 1.3 `overlay_inner.exe` (Yük PE — String’ler İçin Bağlam)
| Alan | Değer |
|---|---|
| Dosya boyutu | 31,316,116 bytes |
| Makine (Machine) | 0x8664 (AMD64) |
| Bölüm sayısı | 8 |
| Zaman Damgası (TimeDateStamp) | 2026-10-27 23:09:07 UTC (`1793142547` / 0x6AE12F13) |
| Giriş Noktası Adresi (AddressOfEntryPoint RVA) | 0xB21F0 → VA 0x1400B21F0 |
| ImageBase | 0x140000000 |
| SizeOfImage | 0x10DB000 |
| Alt Sistem (Subsystem) | 3 (3 = Windows console) |
| DllCharacteristics | 0x8120 (HIGH_ENTROPY_VA \| DYNAMIC_BASE \| NX_COMPAT \| TERMINAL_SERVER_AWARE) |
| Overlay start / size | 17633692 / 13,682,424 bytes |
| Rich header | present |
| Debug directory | present (Type D/E entries; characteristic of a protected/packed build, content not decoded here) |
| TLS callbacks | 0x140001000, 0x1400c0ffc, 0x1400d6df0, 0x1400b7e2c

| Section | VirtualAddress (RVA) | VirtualSize | SizeOfRawData | PointerToRawData | Özellikler (Characteristics) | Entropy |
|---|---:|---:|---:|---:|---:|---:|
| `.text` | 0x1000 | 0xFC2B4 | 0xFC400 | 0x400 | 0x60000020 | 6.604 |
| `.rdata` | 0xFE000 | 0x2DB7C | 0x2DC00 | 0xFC800 | 0x40000040 | 5.956 |
| `.data` | 0x12C000 | 0x458218 | 0x455000 | 0x12A400 | 0xC0000040 | 7.198 |
| `.pdata` | 0x585000 | 0x6654 | 0x6800 | 0x57F400 | 0x40000040 | 5.978 |
| `.fptable` | 0x58C000 | 0x100 | 0x200 | 0x585C00 | 0xC0000040 | 0.000 |
| `.rsrc` | 0x58D000 | 0x1E0 | 0x200 | 0x585E00 | 0x40000040 | 4.718 |
| `.reloc` | 0x58E000 | 0xB50 | 0x0 | 0x586000 | 0x42000040 | 0.000 |
| `.vlizer` | 0x58F000 | 0xB4B200 | 0xB4B19C | 0x586000 | 0xE0000060 | 6.150 |

Dikkat çekici nokta: `.vlizer`, ~11,5 MB boyutunda **okuma/yazma/çalıştırma (RWX)** özelliğine sahip (`0xE0000060`) bir bölümdür — sanallaştırıcı/koruyucu bir paketleyici bölümüyle tutarlıdır (adı bir “virtualizer”a işaret eder). `.data` entropisinin `7.198` olması paketlenmiş/şifrelenmiş yığınları gösterir (31 MB’lık hacmin büyük kısmı paketlenmiş kod, gömülü oyun verileri — Valorant shock-dart lineup verileri — ve yinelenen `.rdata` string kümelerinin bir karışımıdır). Bu dosya, aşağıda analiz edilen PapelShip koruma katmanıyla sarılmış asıl uygulamadır (konsol arayüzü, `imgui.ini`, `imgui_impl_win32`, `imgui_impl_dx11` gibi ImGui overlay string’leri, işlem enjeksiyonu ve çekirdek sürücü yükleyici string’leri).

#### İç Statik İçe Aktarımlar (Özet Sayılar; Temel Adlar Gösterilmiştir)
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

Toplam statik içe aktarım: **199**

İlgili içe aktarım grupları (statik): `KERNEL32` işlem/iş parçacığı/bellek API’leri (`OpenProcess`, `ReadProcessMemory`, `WriteProcessMemory`, `VirtualAllocEx`, `CreateToolhelp32Snapshot`, `Process32FirstW/NextW`, `GetThreadContext/SetThreadContext`, `SuspendThread/ResumeThread`, `CreateProcessW`, `IsDebuggerPresent`, `GetTickCount64`, `QueryPerformanceCounter`), `USER32` pencere numaralandırma (`FindWindow` sınıfı: `GetWindowTextA`, `GetTopWindow`, `IsWindowVisible`, `GetWindowThreadProcessId`), `ADVAPI32` kayıt defteri + belirteç ayrıcalıkları (`RegOpenKeyExA`, `RegQueryValueExA`, `AdjustTokenPrivileges`, `LookupPrivilegeValueA/W`, CryptoAPI özeti), `IPHLPAPI` (MAC adresleri için `GetAdaptersInfo`, `GetTcpTable2`), `WINHTTP` (yalnızca `WinHttpGetIEProxyConfigForCurrentUser` — ağ işlemlerinin geri kalanı `GetProcAddress` ile dinamik olarak çözülür, bu yüzden çok sayıda çıplak API adı string’i vardır), `GDI32`/`gdiplus` (ekran görüntüleri: `BitBlt`, `GdipSaveImageToStream`), `WS2_32` (statik olarak `WSAStartup`, `closesocket`, `setsockopt`, `ntohs`; `connect/send/recv` vb. dinamik olarak). Çok daha fazla API adı çalışma zamanında çözüldüğü için çıplak string olarak görünür (bkz. §4.1).

### 1.4 String Dökümü İstatistikleri
- ASCII string sayısı: **291.854** (başlık), UTF-16LE string sayısı: **1.527**.
- Sağlanan `.strings.txt` içindeki satır sayısı: **293.384**; benzersiz kırpılmış string sayısı: **236.562**.
- ~12853–13133 satırlarındaki koruma kümesi ~37379–37717 satırlarında yeniden görünür (yalnızca ikinci kopyada bulunan birkaç ek string ile: CPU üreticileri `GenuineIntel`/`AuthenticAMD`, `SECURITY_BREACH_`, güvenlik duvarı/`PapelShip_Block_` parçaları, birleştirilmiş işlem adı beyaz liste parçaları, `delay_fail`, `return_empty_ok`, `risk_restrict_mode_get_server_string`). Bu nedenle tekilleştirme, aşağıdaki çoğu anahtarın ham eşleşme sayısını yarıya indirir.
- UTF-16 string’leri neredeyse tamamen CRT yerel ayar tablolarından (`LC_COLLATE`, gün/ay adları, `en-US`, `zh-CN`, …) ve içe aktarım adı parçalarından oluşur. Koruma açısından ilgili UTF-16 bulguları: `kernel32.dll, ntdll.dll, kernel32, kernelbase, ntdll, ROOT\CIMV2, DeviceID, dDiscord.exe, C:\Windows\System32\drivers\nvvad86v.sys, C:\Windows\System32\drivers\drx3.bak, 3ntdll.dll, minkernel\crts\ucrt\inc\corecrt_internal_strtox.h` (bkz. §2.10/§4.1).

## 2. Kategorize Edilmiş Anlamlı String’ler
Sayılar kategori başına benzersiz string adedidir (kategoriler örtüşür: örn. `risk_points_debugger` hem Risk, hem Hata Ayıklama Önleme hem de Yapılandırma altında yer alır). Sıralama string dosyasındaki ilk görünüm sırasına göredir. Ters tırnak (`...`) içindekiler birebir alıntıdır; `[fragment]`/`[concatenated]` ifadeleri analist notlarıdır.

### 2.1 Kimlik Doğrulama / Anahtar Değişimi (57 benzersiz)
Sabit kodlanmış sunucu açık anahtarı (base64 SPKI, 32 bayt): `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=`. Alan ayrımı önekleri `PAPEL_AUTH_V2|` / `PAPEL_PROD_V2|` ve `ROLL_NEXT_KEY` anahtar döndürmeye (key rolling) işaret eder. `K7mP9nQ2vR8xW4yB6tC5zA3sD1fG0hJ7` (32 karakter) kümede `API Hook Detected:` / `q_debug.dat` yanında yer alır — rolü yalnızca string’lerden **belirlenemez** (anahtar olduğu varsayılmamalıdır).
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

### 2.2 NetGuard / Ağ (27 benzersiz)
WinHTTP AutoDetect açıkça proxy olarak **yoksayılır** (`[NETDBG] WinHTTP AutoDetect enabled (ignored as proxy)`); yalnızca açık (explicit) proxy modları sayılır. `netguard_action` muhtemelen bir NetGuard kontrolü başarısız olduğunda verilecek yanıtı seçer.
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

### 2.3 Risk Motoru (67 benzersiz)
Puan yaşam döngüsü string’leri: `risk_score_cap` (üst sınır), `risk_decay_per_minute`/`decay_per_min=` (azalma), `risk_cooldown_seconds`/`cooldown=`/`cooldown_skip` (aşama başına bekleme süresi), `risk_action_*` üzerinden eşlenen `warn < restrict < close < ban` eşikleri. String’lerde bulunan eylem sözcükleri: `log_only`, `silent_flag`, `close_app`, `bsod` ve yapılandırma parçaları `ban_on_d…` `[fragment]`. `bsod`, `[NET]`/`[RISK]` yanındaki eylem adları arasında yer alır ve kümede ayrıca `RtlAdjustPrivilege` + `NtRaiseHardError` (kritik hata/BSOD ilkelleri) bulunur — bu nedenle `bsod` risk eylemi **çıkarımsaldır** (yalnızca string düzeyinde kanıt).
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

### 2.4 Sanal Makine (VM) Tespiti (35 benzersiz)
Üretici/kayıt defteri/dosya/MAC/CPUID sinyallerinin her birinin bir `vm_points_*` ağırlığı vardır; toplam (`score=`), `vmachine_threshold` ile karşılaştırılır ve `vmachine_allow_hyperv` bir muafiyet anahtarı görevi görür. Belirli MAC OUI önekleri string olarak **bulunmaz** (muhtemelen kodda sayısal sabitlerdir).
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

### 2.5 Bütünlük Kontrolü (13 benzersiz)
String’lere göre bütünlük kontrolü özet (hash) yetkilendirmesine dayanır: istemci kendi SHA-256 özetini hesaplar ve operatörün PapelShip Dashboard’da kaydetmesi için yazdırır. `integrity_check:true` bir JSON parçası olarak görünür (`"integrity_check":true`, bir kez `rity_check":true"integrity_check#` `[fragment]` şeklinde bozulmuştur).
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

### 2.6 Hata Ayıklama / Kurcalama Önleme (17 benzersiz)
Adı geçen üç kontrol açık string’lerdir: `Hardware Breakpoint`, `PEB Debug Flag`, `DebugPort Found`, ayrıca `IsDebuggerPresent` (içe aktarım) ve `API Hook Detected:`. `NtRaiseHardError`/`RtlAdjustPrivilege` (`ntdll`) aynı kümedeki ayrıcalık/kritik hata ilkelleridir. `PAPEL_DEBUG_RISK`/`DEBUG_RISK` hata ayıklayıcı kategorisi için risk olayı adları gibi görünmektedir.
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

### 2.7 Lisans / Oturum (19 benzersiz)
`session_token` + `session_ttl_seconds` + `request_nonce` + heartbeat oturum döngüsünü oluşturur. `info_text`, `get_key_info` yüküdür (sunucu tarafından sağlanan ve kullanıcıya gösterilen metin).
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

### 2.8 Kara Liste (13 benzersiz)
Sabit kodlanmış kara liste pencere başlıkları/adları bulunmamıştır — kara listenin kendisi neredeyse kesinlikle sunucu tarafından sağlanmaktadır (`get_server_string`). Sabit kodlanmış olanlar yanıt string’leri/yapılandırma anahtarları ve dökümde birleşik olarak görünen işlem adlarından oluşan bir **beyaz liste parçasıdır**: `system idle procfontdrvhost.exe…` `[concatenated]`, `startmenuexperietextinputhost.exruntimebroker.exsearchindexer.ex…` `[concatenated]`, `securityhealthsednscrypt-proxy.eActive Debugger …` `[concatenated]` — bunlar `System Idle Process`, `fontdrvhost.exe`, `StartMenuExperienceHost.exe`, `TextInputHost.exe`, `RuntimeBroker.exe`, `SearchIndexer.exe`, `SecurityHealth…`, `crypt-proxy…`(?) parçaları olarak okunabilir. Kesin beyaz liste üyeliği kanıtlanmamış kabul edilmelidir.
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

### 2.9 Bakım Modu (6 benzersiz)
Sunucu kontrollü tekil durum: `maintenance` + `message` alanları `[MAINTENANCE] System is under maintenance.` çıktısını üretir. `mask_maintenance=` maskeleme şablonu varyantıdır (bkz. Risk).
- `mask_maintenance=`
- `maintenance`
- `message`
- `System is under maintenance.`
- `[MAINTENANCE]`
- `[MAINTENANCE] System is under maintenance.`

### 2.10 Yollar / Dosyalar (17 benzersiz)
Ayrıca §3.3’teki tam `C:\` listesine bakınız. `ws2_32.dll`, `WINHTTP.dll`, `IPHLPAPI.DLL`, `gdiplus.dll` gibi `.dll` adları koruma katmanının dinamik olarak yüklediği kütüphanelerdir; `nvvad86v.sys`/`drx3.bak` ise iç yükün sürücü bileşenine aittir (bkz. §4.1).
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

### 2.11 Hata Mesajları — Korumaya Özgü (61 benzersiz)
Genel CRT/STL hataları (`bad allocation`, `vector too long`, yerel ayar hataları, soket errno metinleri, …) burada hariç tutulmuştur; bunlar ham dökümde yüzlerce kez geçen kütüphane kalıplarıdır. İç yük/enjektör hataları bu listenin sonunda tutulmuş ve §4.1’de özetlenmiştir.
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

### 2.12 Arayüz / Konsol Mesajları (30 benzersiz)
ANSI renk parçaları (`[31m`, `[33m`, `[36m`, `[41;97m`) birebir korunmuştur — konsol başlıklarını biçimlendirirler. Uzun `Enter your key: …` satırı, çıkarma sırasında yan yana birleşmiş birkaç konsol değişmezidir; bileşen parçaları şunlardır: `Enter your key: `, `[+] Found PID: %o`, `auth server...`, `[-] AUTH_DENIED:`, `[-] Login Failed`, `Press ENTER to …`, `[+] Secure conne…`, `[+] Key validate…`, `[+] Cache data found. Auto-synci…`, `[*] Preparing fi…`, `This application must be run fro…`, `Please unplug yo…` — aşağıda bütün olarak alıntılanmıştır.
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

## 3. Tam ve Kesin Listeler

### 3.1 Tüm Benzersiz `PAPEL-0X-XX` Kodları (15)
Sıralıdır. String’lerde bulunması her kodun erişilebilir olduğunu **kanıtlamaz**; kodlar string değişmezi olarak alıntılanmıştır. Gözlemlenen kümede eksik olanlar: `00, 0A, 0B, 0D, 0E, 0F, 15+` (bulunamadı — kodda karşılaştırma sabiti veya sunucu yapılandırmasında mevcut olabilir).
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

Tüm `PAPEL*`/`Papel*` string’leri (artıklar dahil 27 benzersiz):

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

`PAPEL_TIH`, `PAPEL_PRH`, `PAPEL_TII`, `PAPEL-0XH` `[fragment]` artıkları ek kodlar değil, aynı değişmezlerin örtüşen bayt artıklarıdır (sonuna anlık bayt yapışmıştır).

### 3.2 Tüm Yapılandırma Anahtarları (67 Alt Çizgili Anahtar + Gömülü JSON Alanları)
Filtre: sunucu yapılandırma sözlüğüne uyan makul tanımlayıcılar (`^[a-z][a-z0-9_]{4,55}$`, sesli harf içeren) — bilinen bir yapılandırma sözcüğü köküyle en az 2 kez geçenler, bilinen `risk_/netguard_/net_points_/vm_/vmachine_/mask_/session_/prod_` önekine sahip olanlar veya koruma kümesinde manuel doğrulananlar. Paketlenmiş veriden gelen rastgele alt çizgili belirteçler (örn. `oa_esolc1`, `close_app`/`log_only`/`delay_fail`/`mask_…` ters parçaları) ve işlenen yapışması artıkları (`log_onlyH9`, `risk_enaH`) hariç tutulmuştur — bunlar ayrı anahtarlar değil, örtüşen baytlar üzerinden görülen aynı anahtarlardır. `detection_responkiller_whitelist` `[concatenated]`, `detection_response` + `killer_whitelist` birleşimi gibi görünmektedir; bağımsız olarak doğrulanan her iki yarı aşağıda listelenmiştir (`detection_response` temiz; `killer_whitelist` yalnızca birleşim içinde — işaretli).

#### Alt Çizgili Yapılandırma Anahtarları (67)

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

#### `_` İçeren Gömülü JSON Alan Adları (`"field":` parçalarından, toplam 19; 18’i yukarıda listelenmemiştir)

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

#### Koruma Kümesinde Doğrulanan Bilinen Alt Çizgisiz Yapılandırma/JSON Adları (9)

- `config`
- `settings`
- `status`
- `timestamp`
- `message`
- `value`
- `allow`
- `explicit`
- `bsod`

Ayrıca birleşik parça `killer_whitelist` (yalnızca `detection_responkiller_whitelist` içinde) ve yapılandırma parçaları `ban_on_d…` `[fragment]` (muhtemelen `ban_on_<bir_şey>`).

### 3.3 Tüm `C:\` Yolları (11)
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

`C:\` içeren üç ham eşleşme daha paketlenmiş verideki rastlantısal parçalar olduğu için reddedilmiştir (`p=.c:\`, `C:\"`, `` bH9`=C:\n ``) — bunlar geçerli dosya yolları değildir.

### 3.4 Tüm IP Adresleri ve Ana Bilgisayar Adları (Hostnames)

#### IP Adresleri (1)

- `88.223.95.202`
- Tüm dökümdeki tek tam IPv4 değişmezi kimlik doğrulama uç noktasıdır. `88.223.9H` ikinci bir sunucu değil, aynı değişmezin kesilmiş bir artığıdır. **String olarak hiçbir port yoktur** (`88.223.95.202:<port>` geçmez); `ws://`/`wss://` uç noktası veya `.onion` adresi bulunmamaktadır.

#### Ana Bilgisayar Adları / Hostnames (22)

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

Yukarıdaki ana bilgisayar adları sertifika yığınlarında sonuna yapışan ASN.1 artıkları temizlenerek verilmiştir (örn. `ocsp.digicert.com0A` → `ocsp.digicert.com`); aşağıdaki URL listesi ise bu artıkları içerecek şekilde birebir alıntılanmıştır.

Tüm `http(s)://` URL’leri (58 benzersiz) PapelShip uç noktaları **değil**, iç yükün imza/yazı tipi verilerinden gelen Authenticode/sertifika altyapısı URL’leridir:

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

### 3.5 Tüm Dosya Adları (`.exe/.dll/.sys/.dat/.bak/.ini/.txt` uzantıları, 45 benzersiz)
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

## 4. Koruma Mantığı Akışı (String’ler + PE Yapısından Çıkarılan)
PapelShip, bir konsol oyun hilesi/enjektör yükünün (Dear ImGui overlay, Valorant shock-dart lineup verileri, çekirdek sürücü yükleyici ve iş parçacığı kaçırma enjektörü — iç yük bağlamı §4.1’de) etrafına sarılmış ticari bir lisanslama/kurcalama önleme SDK’sıdır (“PapelShip Dashboard” ikili dosyaları yetkilendirir). Aşağıdaki akış **yalnızca string’lerden** yeniden oluşturulmuştur; adım sırası bir disassembly izi değil, `.rdata` içindeki küme yerleşiminin doğal okunuşudur.
- **1. Stub bırakma ve başlatma.** 24 KB’lık dış stub (içe aktarımlar: `GetTempPathW`, `CreateFileW`/`WriteFile`, `SetFileInformationByHandle`, `CreateProcessW`, `LoadLibraryA`/`GetProcAddress`, `VirtualProtect`), 31 MB’lık overlay PE dosyasını geçici bir dosyaya çıkarır ve başlatır. Yük paketlenmiş/sanallaştırılmıştır (`.vlizer` RWX bölümü, her iki PE’de de giriş noktasından önce çalışan TLS geri çağrıları).
- **2. Yetki yükseltme ve erken hata ayıklama önleme (anti-debug).** Her iki manifest dosyası `asInvoker` dese de yük Yönetici yetkisi talep eder (`Please run as Administrator.`, `Unable to acquire necessary privilege.`, `SeDebugPrivilege`, `RtlAdjustPrivilege`). String’lerde adı geçen erken kontroller: `IsDebuggerPresent`, `PEB Debug Flag`, `DebugPort Found`, `Hardware Breakpoint`, `API Hook Detected:`. Bir tespit, risk motoruna `risk_points_debugger` / `Debugger/Tamper Flagged` / `SECURITY_BREACH_` olarak aktarılır; isteğe bağlı olarak sessizce (`silent_flag`, `log_only`) çalışır, böylece sunucu bilgilendirilirken (`report_detection`) kullanıcı hiçbir şey görmez.
- **3. İkili dosya bütünlük yetkilendirmesi.** İstemci kendi SHA-256 özetini hesaplar. Uyuşmazlık durumunda `[31m[!] INTEGRITY MISMATCH DETECTED`, `[33m[Current SHA256]: …`, `[36mUpdate this in your PapelShip Dashboard to authorize this binary.` (`PAPEL-0X-0C (VERSION_MISMATCH)`) yazdırır. Bu kontrol `"integrity_check":true` yapılandırma bayrağıyla yönetilir; başarısızlıklar `risk_points_integrity_fail` / `Integrity Violation` puanı ekler. Ürün bağlama `prod_enc`/`prod_mac` ve `ROLL_NEXT_KEY` ile `PAPEL_PROD_V2|` kullanır.
- **4. Parmak izi / HWID toplama.** Kimlik doğrulama öncesinde/sırasında istemci `hwid_info`/`computer_info` bilgilerini toplar: `cpu_id` (CPUID üreticisi `GenuineIntel`/`AuthenticAMD`, `ProcessorNameString`, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`), `MachineGuid` (`SOFTWARE\Microsoft\Cryptography`), `computer_name`, `username`, `windows_version`/`windows_build` (`RtlGetVersion`, `DisplayVersion`), `pc_specs` (`cpu`/`ram`/`gpu`/`disk`), `country:"UNKNOWN"` (yer tutucu — coğrafi konum muhtemelen sunucu tarafındadır), `GetAdaptersInfo` ile MAC adresleri ve — iç yükte — bir WMI USB disk kontrolü (`SELECT * FROM Win32_DiskDrive WHERE InterfaceType='USB'`, `ROOT\CIMV2`).
- **5. Sanal makine (VM) puanlaması (`vmachine`).** `vmachine_enabled` etkinse, sinyaller `vm_points_*` puanları ekler: CPUID hypervisor biti, CPU üretici string’leri (`vmware`/`vbox`/`qemu`/`bochs`/`microsoft`), kayıt defteri anahtarları (`SOFTWARE\VMware, Inc.\VMware Tools` ve `SOFTWARE\Oracle\VirtualBox Guest Additions`), sürücü dosyaları (`vmmouse.sys`, `vmhgfs.sys`, `vm3dgl.dll`, `VBoxMouse.sys`, `VBoxGuest.sys`, `VBoxSF.sys`, `VBoxVideo.sys` — tamamı `C:\Windows\System32\drivers\` altında) ve MAC OUI sınıfları (`vm_points_mac_vmware/vbox/hyperv`, önekler string’lerde yok). `score ≥ vmachine_threshold` olduğunda (`vmachine_allow_hyperv` muafiyetiyle), doğrudan çıkış yapmak yerine risk motoruna `[RISKDBG] vm_trigger score=… risk_enabled=… vm_action=…` / `Virtual Machine Detected` olayı gönderilir.
- **6. Kara liste taraması (başlangıç + periyodik).** Pencere başlıkları (`GetWindowTextA`/`FindWindowA` sınıfı içe aktarımlar) ve işlemler (`CreateToolhelp32Snapshot`, `Process32FirstW/NextW`), **sunucu tarafından sağlanan** bir kara listeyle karşılaştırılır (hiçbir başlık sabit kodlanmamıştır; `get_server_string` ile çekilir). Eşleşmeler `risk_points_blacklist_window` / `risk_points_blacklist_process` / `risk_points_blacklist_hit` puanı ekler, `detection_response` tetikleyebilir ve başlangıçta/ilk açılışta tespit raporuna eklenen bir ekran görüntüsü (`startup_screenshot`, `take_first_open_screenshot`, `First Open Screenshot`; GDI+/GDI yakalama içe aktarımları) alabilir. Birleşik işlem adı parçaları, Windows sistem işlemlerinden oluşan küçük bir sabit kodlu izin listesine işaret eder (§2.8).
- **7. NetGuard ön kontrolü (ağ hijyeni).** `netguard_enabled` ile yönetilen üç kontrol oturumdan önce/oturumla birlikte çalışır; her birinin bir `netguard_action` yanıtı ve `net_points_*` puan katkısı vardır: (a) **saat kayması (clock skew)** — istemci saati ile sunucu `timestamp` karşılaştırması, tolerans `netguard_clock_skew_threshold_sec` (`net_points_clock_skew`, `Clock Skew Detected skew=…`; aynı kümede `SOFTWARE\Microsoft\IdentityCRL\ClockData` okunur); (b) **proxy** — kayıt defteri `Software\Microsoft\Windows\CurrentVersion\Internet Settings` `ProxyEnable` (`net_points_proxy_reg`, `Proxy Enabled (Registry)`) ve `WinHttpGetIEProxyConfigForCurrentUser` açık modu (`net_points_proxy_winhttp`, `Proxy Detected (WinHTTP/IE)`; AutoDetect açıkça yoksayılır), `netguard_allow_proxy` ile bastırılabilir, `risk_points_proxy_detected` olarak puanlanır; (c) **hosts dosyası** — `C:\Windows\System32\drivers\etc\hosts` girdi sayısı ile `netguard_hosts_max_entries` karşılaştırması (`net_points_hosts_modified`, `Hosts Modified entries=… max=`). Ayrı `ANTI ROUTE DETECTION SYSTEM` başlığı (`Proxy/Routing attempt detected … Security violation reported to PapelShip Dash…` `[fragment]`) ve `netsh advfirewall firewall add r…` / `PapelShip_Block_… dir=out action=block protocol=…` `[fragments]` giden bir Windows Güvenlik Duvarı engelleme kuralı ekleyen ek bir yanıt yoluna işaret eder.
- **8. Kimlik doğrulama el sıkışması v2 (`key_exchange`).** Sabit kodlanmış `88.223.95.202` uç noktasına TCP bağlantısı kurulur (string’lerde ana bilgisayar adı/port yoktur). İstemci `{"action":"key_exchange","apiKey":"…","client_public":"…","client_nonce_prefix":"…","v":"…"}` (`1.0.0`) gönderir. Sunucu anahtarı sabitlenmiştir (pinned): base64 SPKI `MCowBQYDK2VwAyEAZBF/04Bt27ILDkLWyD9YRmrsGDoLZmiTPZt/s7u0NUE=`. `libsodium` X25519 paylaşılan sırrını hesaplar (hata durumunda `X25519 shared secret computation failed`); `PAPEL_AUTH_V2|` protokol alan string’idir. Yanıtlar `encryptedPayload{iv,content,signature}` AEAD zarflarıdır (`Session AEAD decrypt failed`, `Outer Decrypt Failed`, `Time Decrypt Failed`, `Encryption Failed`, `Invalid Response Structure`, `Invalid Key Exchange Response`, `Protocol v2 required`, `Invalid server nonce prefix`, `Invalid Server Public Key Size`, `server_nonce_prefix` doğrulaması, `Replay/Out-of-order counter` + `Counter jump too large` yeniden oynatma önleme). Hatalar `Key Exchange Send/Recv/Time Decrypt/Decrypt Failed`, `Handshake Error: …`, `Unknown Exception in Handshake` olarak yansır. Konsol parçaları: `[+] Secure conne…`, `auth server...`, `[*] Connecting t…`.
- **9. Sunucu yapılandırması ve oturum kurulumu.** Yetkilendirilmiş oturum şifreli `config`/`settings` döndürür (`status`, `message`, `value`, `timestamp`, `info_text` alanları): her gidiş-dönüş için taze bir `request_nonce` ve `session_ttl_seconds` ile `session_token`. Tüm risk/netguard/vm ağırlıkları, eşikleri, eylemleri, `silent_flag`, `log_only`, `close_app`, `bsod`, ekran görüntüsü anahtarları ve maske şablonları (§2.3) sunucu güdümlüdür — ikili dosya `threshold`/`score`/`pts` günlük biçimleri dışında string olarak sayısal varsayılanlar taşımaz. `get_key_info` görüntüleme metnini (`info_text`) çeker; `get_server_string` ise kara liste girdileri ve maske metinleri gibi keyfi string’leri çeker, böylece bunlar ikili dosyada asla görünmez. `C:\ProgramData\q_debug.dat` aynı kümedeki yerel bir dosyadır (hata ayıklama/risk önbelleği — kesin rolü kanıtlanmamıştır).
- **10. Lisans doğrulama ve heartbeat döngüsü.** Etkileşimli yol: `Enter your key:` → `validate_license` (`"type":"validate_license",` + `timestamp` + nonce + HWID) → `[SUCCESS] License Validated!` / `License Error:`. Çalışma sırasında periyodik olarak `{"type":"heartbeat","timestamp":…,"nonce":"…","client_version":"…","hwid_info":{…}}` gönderilir; bunun atlanması tek başına bir ihlaldir (`Security Violation: Heartbeat Skipped`). Oturum sonlanması (`Session Expired`, `The session has ended. Please log in again.`) veya başarısız giriş patlamaları risk motorunu besler; `restrict` aşamasında istemci `risk_restrict_mode_validate_license` (önbellekteki belirtece güvenmek yerine yeniden doğrulama) veya `risk_restrict_mode_get_server_string` moduna geçebilir. Tekrarlanan başarısızlıklar `risk_points_multi_login` / `risk_points_failed_login_burst` (`failed_login_burst`) puanı ekler.
- **11. Risk motoru yaptırımı.** Yukarıdaki her algılayıcı ağırlıklı olaylar üretir (`risk_points_*`: proxy, integrity_fail, blacklist_window/hit/process, debugger, multi_login, failed_login_burst; `net_points_*`; `vm_points_*`). Motor (hata ayıklama string’leri: `[RISKDBG] config risk_enabled=… th_warn=… th_restrict=… th_close=… th_ban=… cooldown=… decay_per_min=… cap=…`, `[RISKDBG] event pts=… last_stage=… can_enforce=… reason=…`, `[RISKDBG] cooldown_skip stage=…`) üst sınırlı bir puan biriktirir (`risk_score_cap`), zamanla azaltır (`risk_decay_per_minute`), aşama değişiklikleri arasında bekleme süresi uygular (`risk_cooldown_seconds`) ve warn → restrict → close → ban (`risk_threshold_*` → `log_only`, `close_app`, `bsod`, `silent_flag` gibi değerlerle `risk_action_warn/restrict/close/ban`) aşamalı yanıtlarını eşler. `risk_mask_template` + `mask_network_error` / `mask_maintenance=` / `mask_update_required` sunucunun yaptırımı bir ağ hatası, bakım penceresi veya zorunlu güncelleme gibi **gizlemesine** olanak tanır ve kullanıcıya eyleme geçirilebilir geri bildirim vermez. `allow` / `delay_fail` / `return_empty_ok` `[fragments; role inferred]` kısıtlama modu geri dönüşleri gibi görünmektedir (izin ver / hatayı geciktir / boş başarı döndür).
- **12. Tespit raporlama.** Yaptırım uygulanan (ve sessiz) tespitler `"type":"report_detection",` ile `"computer_info":{…}`, `"action_taken":"…"`, `"screenshot":null` (veya `GdipSaveImageToStream` ile yakalanan bir PNG), `[SECURITY] PAPEL"process_name":"…` ve `[SECURITY] Violation Detected: …` günlük satırları ve `detection_response` işleyicisi üzerinden raporlanır.
- **13. Bakım modu ve sürüm denetimi.** Sunucu alanları `maintenance`/`message` doğrudan `[MAINTENANCE] System is under maintenance.` mesajına kısa devre yapar. Sürüm uyuşmazlığı (`PAPEL-0X-0C (VERSION_MISMATCH)`, `VERSION MISMATCH`, `killer_extensionVERSION MISMATCHYour client version is outdated!Please download the latest version from our webs…` `[concatenated]`, `mask_update_required`) bir güncelleme akışını zorlar. `Unexpected Error` kullanıcıya gösterilen genel yakalama mesajıdır.

### 4.1 İç Yük (PapelShip Dışı) Bağlamı — Bütünlük İçin
Aşağıdaki string’ler PapelShip katmanına **değil**, korunan uygulamanın kendisine aittir ve §2’de neden yer almadıklarını açıklamak için listelenmiştir: çekirdek sürücü yükleyici (`Failed to get ntoskrnl.exe base address!`, `[+] ntoskrnl.exe base: 0x%llX`, `PsInitialSystemProcess`, `Driver %s failed (err %lu)`, `SCM open`, `service create/start`, `\SystemRoot\System32\drivers\nvvad86v.sys`, `nvvad_Wave`, `C:\Windows\System32\drivers\drx3.bak`); manuel eşleme / iş parçacığı kaçırma enjektörü (`Memory shellcode allocation failed…`, `Hijack stub … failed`, `Hijack delivered, waiting for ThreadDllMain...`, `Shellcode CreateThread returned NULL`, `Timeout waiting for ThreadDllMain`, `Target process mapping allocation failed…`, bölüm temizleme uyarıları); ImGui overlay (`imgui.ini`, `imgui_log.txt`, `imgui_impl_win32`, `imgui_impl_dx11`, yüzlerce `VK_*`/gezinme hata ayıklama değişmezi) ve gömülü Valorant shock-dart lineup veritabanı (Sova lineup’ları, ajanlar `Viper`/`Yoru`/`Fade`/`Gekko`/`Harbor`/`Clove`/`Vyse`/`Tejo`, harita çağrıları). Birkaç konsol parçası (`[+] Found PID: %o`, `Please unplug yo…`) birleşik istem string’inde (§2.12) yükleyici/kimlik doğrulama sınırında yer alır ve yalnızca string’lerden kesin olarak ilişkilendirilemez.

## 5. Özet Sayımlar
| Öğe | Sayı |
|---|---:|
| Dış PE statik içe aktarımlar | 62 |
| İç PE statik içe aktarımlar | 199 |
| Benzersiz string’ler (döküm) | 236,562 |
| Çekirdek koruma kümesi (tekilleştirilmiş) | 366 |
| Kategorize edilmiş anlamlı (birleşim) | 256 |
| §2 Kimlik doğrulama / anahtar değişimi | 57 |
| §2 NetGuard / ağ | 27 |
| §2 Risk motoru | 67 |
| §2 Sanal makine (VM) tespiti | 35 |
| §2 Bütünlük kontrolü | 13 |
| §2 Hata ayıklama / kurcalama önleme | 17 |
| §2 Lisans / oturum | 19 |
| §2 Kara liste | 13 |
| §2 Bakım modu | 6 |
| §2 Yollar / dosyalar | 17 |
| Hata mesajları (koruma) | 61 |
| Arayüz / konsol mesajları | 30 |
| `PAPEL-0X-XX` kodları | 15 |
| Yapılandırma anahtarları (alt çizgili) | 67 |
| `C:\` yolları | 11 |
| IP adresleri | 1 |
| Ana bilgisayar adları (Hostnames) | 22 |

---
*Rapor sonu. `[fragment]`/`[concatenated]`/`[inferred]` olarak işaretlenenler dışında alıntılanan tüm string’ler `IDC_protected.exe.strings.txt` dosyasından birebir alınmıştır.*
