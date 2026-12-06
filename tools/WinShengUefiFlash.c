/*
 * WinShengUefiFlash.c - Native ARM64 PE tool for WinPE on Xiaomi Pad 6S Pro (sheng).
 *
 * Safely updates the existing Sharky/WinSheng UEFI boot slot (boot_a or boot_b)
 * in-place on UFS LUN 4 without EVER overwriting stock HyperOS.
 *
 * Usage:
 *   WinShengUefiFlash.exe <path\to\UEFI-sheng.img> [--single] [--dry-run]
 *
 * Exit codes:
 *   0 = UEFI slot updated and 100% readback-verified (or dry-run matched)
 *   2 = Neither boot_a nor boot_b currently contains UEFI in dual-boot mode (safely skipped)
 *   1 = Error (bad args, corrupt UEFI image, UFS I/O or readback mismatch)
 */
#include <stdint.h>
#include "WinShengUefiCore.h"

typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;
typedef uint16_t WCHAR;
typedef int64_t LARGE_INTEGER;
typedef uintptr_t SIZE_T;

#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define GENERIC_READ  0x80000000U
#define GENERIC_WRITE 0x40000000U
#define FILE_SHARE_READ  0x00000001U
#define FILE_SHARE_WRITE 0x00000002U
#define OPEN_EXISTING 3U
#define FILE_ATTRIBUTE_NORMAL   0x00000080U
#define FILE_FLAG_WRITE_THROUGH 0x80000000U
#define FILE_FLAG_NO_BUFFERING  0x20000000U
#define FILE_BEGIN 0U
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define MEM_COMMIT  0x00001000U
#define MEM_RESERVE 0x00002000U
#define MEM_RELEASE 0x00008000U
#define PAGE_READWRITE 0x04U

__declspec(dllimport) HANDLE __stdcall CreateFileW(
    const WCHAR *lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    void *lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
__declspec(dllimport) BOOL __stdcall ReadFile(
    HANDLE hFile, void *lpBuffer, DWORD nNumberOfBytesToRead,
    DWORD *lpNumberOfBytesRead, void *lpOverlapped);
__declspec(dllimport) BOOL __stdcall WriteFile(
    HANDLE hFile, const void *lpBuffer, DWORD nNumberOfBytesToWrite,
    DWORD *lpNumberOfBytesWritten, void *lpOverlapped);
__declspec(dllimport) BOOL __stdcall SetFilePointerEx(
    HANDLE hFile, LARGE_INTEGER liDistanceToMove,
    LARGE_INTEGER *lpNewFilePointer, DWORD dwMoveMethod);
__declspec(dllimport) BOOL __stdcall GetFileSizeEx(
    HANDLE hFile, LARGE_INTEGER *lpFileSize);
__declspec(dllimport) BOOL __stdcall FlushFileBuffers(HANDLE hFile);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE hObject);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) const WCHAR * __stdcall GetCommandLineW(void);
__declspec(dllimport) void * __stdcall VirtualAlloc(
    void *lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
__declspec(dllimport) BOOL __stdcall VirtualFree(
    void *lpAddress, SIZE_T dwSize, DWORD dwFreeType);
__declspec(dllimport) void __stdcall ExitProcess(DWORD uExitCode);

static HANDLE g_stdout = INVALID_HANDLE_VALUE;

static void print_str(const char *s) {
    DWORD len = 0;
    while (s[len]) len++;
    if (g_stdout != INVALID_HANDLE_VALUE && len) {
        DWORD w = 0;
        WriteFile(g_stdout, s, len, &w, (void *)0);
    }
}

static void print_u64(uint64_t v) {
    char tmp[32];
    int n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    } else {
        while (v > 0) {
            tmp[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    char out[32];
    for (int i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = 0;
    print_str(out);
}

static void print_hex64(uint64_t v) {
    static const char hx[] = "0123456789abcdef";
    char out[19];
    out[0] = '0'; out[1] = 'x';
    for (int i = 0; i < 16; i++) out[2 + i] = hx[(v >> (60 - i * 4)) & 0xF];
    out[18] = 0;
    print_str(out);
}

/* Simple wide command-line tokenizer (supports quoted paths, no shell32 dep). */
static int next_arg(const WCHAR **p, WCHAR *out, int cap) {
    const WCHAR *s = *p;
    while (*s == L' ' || *s == L'\t') s++;
    if (*s == 0) {
        *p = s;
        return 0;
    }
    int n = 0;
    int in_quote = 0;
    while (*s != 0) {
        if (*s == L'"') {
            in_quote = !in_quote;
            s++;
            continue;
        }
        if (!in_quote && (*s == L' ' || *s == L'\t')) break;
        if (n + 1 < cap) out[n++] = *s;
        s++;
    }
    out[n] = 0;
    *p = s;
    return 1;
}

static int w_eq_ascii(const WCHAR *w, const char *a) {
    int i = 0;
    while (a[i] != 0) {
        if (w[i] != (WCHAR)(uint8_t)a[i]) return 0;
        i++;
    }
    return (w[i] == 0) ? 1 : 0;
}

__declspec(align(4096)) static uint8_t g_gpt_buf[6 * WINSHENG_SECTOR_SIZE];
__declspec(align(4096)) static uint8_t g_sec_a[WINSHENG_SECTOR_SIZE];
__declspec(align(4096)) static uint8_t g_sec_b[WINSHENG_SECTOR_SIZE];

static int read_sector_4k(HANDLE h, uint64_t lba, uint8_t *sec4k) {
    LARGE_INTEGER off = (LARGE_INTEGER)(lba * (uint64_t)WINSHENG_SECTOR_SIZE);
    DWORD got = 0;
    if (!SetFilePointerEx(h, off, (void *)0, FILE_BEGIN)) return 0;
    if (!ReadFile(h, sec4k, WINSHENG_SECTOR_SIZE, &got, (void *)0) || got != WINSHENG_SECTOR_SIZE) {
        return 0;
    }
    return 1;
}

static int read_all_bytes(HANDLE h, uint64_t byte_offset, uint8_t *buf, uint32_t len) {
    LARGE_INTEGER off = (LARGE_INTEGER)byte_offset;
    if (!SetFilePointerEx(h, off, (void *)0, FILE_BEGIN)) return 0;
    uint32_t done = 0;
    while (done < len) {
        uint32_t chunk = len - done;
        if (chunk > 65536U) chunk = 65536U;
        DWORD got = 0;
        if (!ReadFile(h, buf + done, chunk, &got, (void *)0) || got != chunk) return 0;
        done += got;
    }
    return 1;
}

static int write_all_bytes(HANDLE h, uint64_t byte_offset, const uint8_t *buf, uint32_t len) {
    LARGE_INTEGER off = (LARGE_INTEGER)byte_offset;
    if (!SetFilePointerEx(h, off, (void *)0, FILE_BEGIN)) return 0;
    uint32_t done = 0;
    while (done < len) {
        uint32_t chunk = len - done;
        if (chunk > 65536U) chunk = 65536U;
        DWORD put = 0;
        if (!WriteFile(h, buf + done, chunk, &put, (void *)0) || put != chunk) return 0;
        done += put;
    }
    FlushFileBuffers(h);
    return 1;
}

static void log_slot_info(const char *name, const WinShengBootSlotEntry *e, const uint8_t *sec, int is_uefi, int is_android) {
    uint32_t ksz = ws_rd32(sec + 8);
    uint32_t ver = ws_rd32(sec + 40);
    print_str("[UEFI]   ");
    print_str(name);
    print_str(": lba=");
    print_u64(e->first_lba);
    print_str("..");
    print_u64(e->last_lba);
    print_str(" attrs=");
    print_hex64(e->attrs);
    print_str(" ksz=");
    print_u64(ksz);
    print_str(" ver=");
    print_u64(ver);
    if (is_uefi) print_str(" -> [UEFI]\r\n");
    else if (is_android) print_str(" -> [HyperOS/Android]\r\n");
    else print_str(" -> [OTHER]\r\n");
}

void mainCRTStartup(void) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    print_str("=== WinShengUefiFlash: Safe In-Place UEFI Boot Slot Updater ===\r\n");

    const WCHAR *cmd = GetCommandLineW();
    WCHAR tok[512];
    WCHAR img_path[512];
    img_path[0] = 0;
    int single_boot = 0;
    int dry_run = 0;

    /* Skip argv[0] */
    next_arg(&cmd, tok, 512);
    while (next_arg(&cmd, tok, 512)) {
        if (w_eq_ascii(tok, "--single")) {
            single_boot = 1;
        } else if (w_eq_ascii(tok, "--dry-run")) {
            dry_run = 1;
        } else if (img_path[0] == 0) {
            int i = 0;
            while (tok[i] && i < 511) { img_path[i] = tok[i]; i++; }
            img_path[i] = 0;
        }
    }

    if (img_path[0] == 0) {
        print_str("[ERROR] Usage: WinShengUefiFlash.exe <UEFI-sheng.img> [--single] [--dry-run]\r\n");
        ExitProcess(1U);
    }

    /* 1. Read & validate new UEFI image */
    HANDLE hf = CreateFileW(
        img_path, GENERIC_READ, FILE_SHARE_READ,
        (void *)0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, (void *)0);
    if (hf == INVALID_HANDLE_VALUE) {
        print_str("[ERROR] Cannot open UEFI image file, err=");
        print_u64(GetLastError());
        print_str("\r\n");
        ExitProcess(1U);
    }

    LARGE_INTEGER fsz = 0;
    if (!GetFileSizeEx(hf, &fsz) || fsz < WINSHENG_SECTOR_SIZE || (uint64_t)fsz > WINSHENG_UEFI_MAX_IMAGE_SIZE) {
        print_str("[ERROR] Invalid UEFI image file size: ");
        print_u64((uint64_t)fsz);
        print_str("\r\n");
        CloseHandle(hf);
        ExitProcess(1U);
    }

    uint32_t img_size = (uint32_t)fsz;
    uint32_t aligned_size = (img_size + (WINSHENG_SECTOR_SIZE - 1U)) & ~(WINSHENG_SECTOR_SIZE - 1U);
    uint8_t *img_buf = (uint8_t *)VirtualAlloc((void *)0, aligned_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *verify_buf = (uint8_t *)VirtualAlloc((void *)0, aligned_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!img_buf || !verify_buf) {
        print_str("[ERROR] VirtualAlloc failed\r\n");
        CloseHandle(hf);
        ExitProcess(1U);
    }

    DWORD fgot = 0;
    if (!ReadFile(hf, img_buf, img_size, &fgot, (void *)0) || fgot != img_size) {
        print_str("[ERROR] Failed reading UEFI image file, err=");
        print_u64(GetLastError());
        print_str("\r\n");
        CloseHandle(hf);
        ExitProcess(1U);
    }
    CloseHandle(hf);

    uint32_t new_ksz = 0;
    if (!winsheng_validate_uefi_image(img_buf, img_size, 0, &new_ksz)) {
        print_str("[ERROR] Candidate file is NOT a valid Sharky/WinSheng UEFI boot v4 image! Refusing to flash.\r\n");
        ExitProcess(1U);
    }
    print_str("[OK] Validated new UEFI image: size=");
    print_u64(img_size);
    print_str(" aligned=");
    print_u64(aligned_size);
    print_str(" ksz=");
    print_u64(new_ksz);
    print_str("\r\n");

    /* 2. Locate UFS LUN containing boot_a & boot_b (LUN 4 on SM8550) */
    HANDLE hd = INVALID_HANDLE_VALUE;
    WinShengGptBootSlots slots;
    uint32_t found_disk = 99U;
    DWORD access = dry_run ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE);

    for (uint32_t idx = 0; idx < 8U; idx++) {
        WCHAR dpath[32];
        const char *pfx = "\\\\.\\PhysicalDrive";
        int pos = 0;
        while (pfx[pos]) { dpath[pos] = (WCHAR)pfx[pos]; pos++; }
        dpath[pos++] = (WCHAR)('0' + idx);
        dpath[pos] = 0;

        HANDLE h = CreateFileW(
            dpath, access, FILE_SHARE_READ | FILE_SHARE_WRITE,
            (void *)0, OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
            (void *)0);
        if (h == INVALID_HANDLE_VALUE) continue;

        DWORD got = 0;
        if (ReadFile(h, g_gpt_buf, sizeof(g_gpt_buf), &got, (void *)0) && got == sizeof(g_gpt_buf)) {
            if (winsheng_find_boot_slots_in_gpt(g_gpt_buf, sizeof(g_gpt_buf), &slots)) {
                hd = h;
                found_disk = idx;
                break;
            }
        }
        CloseHandle(h);
    }

    if (hd == INVALID_HANDLE_VALUE) {
        print_str("[ERROR] Could not locate UFS LUN containing boot_a & boot_b!\r\n");
        ExitProcess(1U);
    }
    print_str("[UEFI] Found boot_a & boot_b on PhysicalDrive");
    print_u64(found_disk);
    print_str(" (gpt_pelba_used=");
    print_u64(slots.gpt_pelba_used);
    print_str(")\r\n");

    /* 3. Inspect boot_a and boot_b sector 0 headers */
    if (!read_sector_4k(hd, slots.slot_a.first_lba, g_sec_a) ||
        !read_sector_4k(hd, slots.slot_b.first_lba, g_sec_b)) {
        print_str("[ERROR] Failed reading boot_a/boot_b headers, err=");
        print_u64(GetLastError());
        print_str("\r\n");
        CloseHandle(hd);
        ExitProcess(1U);
    }

    int a_uefi = winsheng_is_uefi_boot_hdr(g_sec_a, (void *)0, (void *)0);
    int b_uefi = winsheng_is_uefi_boot_hdr(g_sec_b, (void *)0, (void *)0);
    int a_and  = winsheng_is_android_boot_hdr(g_sec_a, (void *)0);
    int b_and  = winsheng_is_android_boot_hdr(g_sec_b, (void *)0);
    log_slot_info("boot_a", &slots.slot_a, g_sec_a, a_uefi, a_and);
    log_slot_info("boot_b", &slots.slot_b, g_sec_b, b_uefi, b_and);

    int target = winsheng_choose_uefi_target_slot(
        a_uefi, b_uefi, slots.slot_a.attrs, slots.slot_b.attrs, single_boot);
    if (target == WINSHENG_SLOT_NONE) {
        print_str("[INFO] Neither boot_a nor boot_b currently contains UEFI (HyperOS preserved on both slots). Skipping in-place UEFI flash.\r\n");
        CloseHandle(hd);
        ExitProcess(2U);
    }

    const WinShengBootSlotEntry *te = (target == WINSHENG_SLOT_A) ? &slots.slot_a : &slots.slot_b;
    const char *tname = (target == WINSHENG_SLOT_A) ? "boot_a" : "boot_b";
    uint64_t part_bytes = (te->last_lba - te->first_lba + 1ULL) * (uint64_t)WINSHENG_SECTOR_SIZE;
    if (!winsheng_validate_uefi_image(img_buf, aligned_size, part_bytes, (void *)0)) {
        print_str("[ERROR] UEFI image exceeds target partition size!\r\n");
        CloseHandle(hd);
        ExitProcess(1U);
    }

    if (dry_run) {
        print_str("[DRY-RUN] Would update ");
        print_str(tname);
        print_str(" in-place (");
        print_u64(aligned_size);
        print_str(" bytes, HyperOS slot untouched).\r\n");
        CloseHandle(hd);
        ExitProcess(0U);
    }

    /* 4. Flash target UEFI slot in-place & readback verify 100% byte-for-byte */
    uint64_t byte_off = te->first_lba * (uint64_t)WINSHENG_SECTOR_SIZE;
    print_str("[UEFI] Flashing new UEFI to ");
    print_str(tname);
    print_str(" in-place (");
    print_u64(aligned_size);
    print_str(" bytes)...\r\n");

    if (!write_all_bytes(hd, byte_off, img_buf, aligned_size)) {
        print_str("[ERROR] Raw UFS write to ");
        print_str(tname);
        print_str(" failed, err=");
        print_u64(GetLastError());
        print_str("\r\n");
        CloseHandle(hd);
        ExitProcess(1U);
    }

    if (!read_all_bytes(hd, byte_off, verify_buf, aligned_size)) {
        print_str("[ERROR] Readback of ");
        print_str(tname);
        print_str(" failed, err=");
        print_u64(GetLastError());
        print_str("\r\n");
        CloseHandle(hd);
        ExitProcess(1U);
    }

    for (uint32_t i = 0; i < aligned_size; i++) {
        if (verify_buf[i] != img_buf[i]) {
            print_str("[ERROR] Readback mismatch at byte offset ");
            print_u64(i);
            print_str("!\r\n");
            CloseHandle(hd);
            ExitProcess(1U);
        }
    }

    print_str("[OK] Updated ");
    print_str(tname);
    print_str(" in-place (");
    print_u64(aligned_size);
    print_str(" bytes, ksz=");
    print_u64(new_ksz);
    print_str(", readback VERIFIED 100%)!\r\n");

    CloseHandle(hd);
    VirtualFree(img_buf, 0, MEM_RELEASE);
    VirtualFree(verify_buf, 0, MEM_RELEASE);
    ExitProcess(0U);
}
