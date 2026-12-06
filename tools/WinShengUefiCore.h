/*
 * WinShengUefiCore.h - Pure portable C logic for safe in-place UEFI boot-slot
 * detection and validation on Xiaomi Pad 6S Pro 12.4 (sheng, SM8550).
 *
 * Shared between WinShengUefiFlash.c (ARM64 WinPE PE executable) and
 * tests/test_uefi_flash_host.c (macOS/Linux ASan+UBSan host unit tests).
 */
#ifndef WINSHENG_UEFI_CORE_H
#define WINSHENG_UEFI_CORE_H

#include <stdint.h>

#define WINSHENG_SECTOR_SIZE            4096U
#define WINSHENG_UEFI_MIN_KERNEL_SIZE   (64U * 1024U)
#define WINSHENG_UEFI_MAX_KERNEL_SIZE   (4U * 1024U * 1024U)
#define WINSHENG_UEFI_MAX_IMAGE_SIZE    (8U * 1024U * 1024U)

#define WINSHENG_SLOT_NONE (-1)
#define WINSHENG_SLOT_A    0
#define WINSHENG_SLOT_B    1

typedef struct {
    int      found;
    uint64_t first_lba;
    uint64_t last_lba;
    uint64_t attrs;
} WinShengBootSlotEntry;

typedef struct {
    WinShengBootSlotEntry slot_a;
    WinShengBootSlotEntry slot_b;
    uint64_t              gpt_pelba_used;
} WinShengGptBootSlots;

static inline uint32_t ws_rd32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t ws_rd64(const uint8_t *p) {
    return (uint64_t)ws_rd32(p) | ((uint64_t)ws_rd32(p + 4) << 32);
}

static inline uint32_t ws_crc32_ieee(const uint8_t *data, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static inline int ws_memeq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static inline int ws_utf16_eq_ascii(const uint8_t *utf16_72, const char *ascii) {
    uint32_t i = 0;
    while (ascii[i] != '\0') {
        if (i >= 36U) return 0;
        uint16_t ch = (uint16_t)utf16_72[i * 2U] | ((uint16_t)utf16_72[i * 2U + 1U] << 8);
        if (ch != (uint16_t)(uint8_t)ascii[i]) return 0;
        i++;
    }
    if (i < 36U) {
        uint16_t term = (uint16_t)utf16_72[i * 2U] | ((uint16_t)utf16_72[i * 2U + 1U] << 8);
        if (term != 0U) return 0;
    }
    return 1;
}

/*
 * Check whether a 4096-byte boot partition sector 0 contains a Sharky/WinSheng
 * UEFI Android boot v4 image (kernel_size ~770 KiB, ramdisk_size == 0) vs a
 * stock HyperOS Linux kernel boot image (kernel_size ~15-50 MiB).
 */
static inline int winsheng_is_uefi_boot_hdr(
    const uint8_t *sec4k,
    uint32_t *out_ksz,
    uint32_t *out_ver
) {
    static const uint8_t kMagic[8] = {'A', 'N', 'D', 'R', 'O', 'I', 'D', '!'};
    uint32_t ksz = ws_rd32(sec4k + 8);
    uint32_t rsz = ws_rd32(sec4k + 12);
    uint32_t hdr_sz = ws_rd32(sec4k + 20);
    uint32_t hdr_ver = ws_rd32(sec4k + 40);
    if (out_ksz) *out_ksz = ksz;
    if (out_ver) *out_ver = hdr_ver;
    if (!ws_memeq(sec4k, kMagic, 8)) return 0;
    if (hdr_ver != 4U) return 0;
    if (rsz != 0U) return 0;
    if (hdr_sz < 1580U || hdr_sz > WINSHENG_SECTOR_SIZE) return 0;
    if (ksz < WINSHENG_UEFI_MIN_KERNEL_SIZE || ksz >= WINSHENG_UEFI_MAX_KERNEL_SIZE) return 0;
    return 1;
}

static inline int winsheng_is_android_boot_hdr(const uint8_t *sec4k, uint32_t *out_ksz) {
    static const uint8_t kMagic[8] = {'A', 'N', 'D', 'R', 'O', 'I', 'D', '!'};
    uint32_t ksz = ws_rd32(sec4k + 8);
    if (out_ksz) *out_ksz = ksz;
    if (!ws_memeq(sec4k, kMagic, 8)) return 0;
    return (ksz >= WINSHENG_UEFI_MAX_KERNEL_SIZE) ? 1 : 0;
}

/*
 * Validate candidate UEFI image buffer before writing to UFS boot_a/boot_b.
 */
static inline int winsheng_validate_uefi_image(
    const uint8_t *img,
    uint64_t img_size,
    uint64_t part_bytes,
    uint32_t *out_ksz
) {
    if (!img) return 0;
    if (img_size < WINSHENG_SECTOR_SIZE || img_size > WINSHENG_UEFI_MAX_IMAGE_SIZE) return 0;
    if (part_bytes > 0 && img_size > part_bytes) return 0;
    uint32_t ksz = 0, ver = 0;
    if (!winsheng_is_uefi_boot_hdr(img, &ksz, &ver)) return 0;
    uint64_t aligned_k = ((uint64_t)ksz + (WINSHENG_SECTOR_SIZE - 1U)) & ~((uint64_t)WINSHENG_SECTOR_SIZE - 1U);
    if (WINSHENG_SECTOR_SIZE + aligned_k > img_size) return 0;
    if (out_ksz) *out_ksz = ksz;
    return 1;
}

/*
 * Parse a 4K-sector GPT buffer (6 sectors = 24 KiB: LBA 0..5) for boot_a and boot_b.
 * Resilient against Win11 26H2 partmgr pelba!=2 drift by verifying CRC at LBA 2.
 */
static inline int winsheng_find_boot_slots_in_gpt(
    const uint8_t *gpt_buf,
    uint32_t gpt_buf_len,
    WinShengGptBootSlots *out
) {
    static const uint8_t kEfiPart[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};
    if (!gpt_buf || !out || gpt_buf_len < 6U * WINSHENG_SECTOR_SIZE) return 0;
    out->slot_a.found = 0;
    out->slot_a.first_lba = 0;
    out->slot_a.last_lba = 0;
    out->slot_a.attrs = 0;
    out->slot_b.found = 0;
    out->slot_b.first_lba = 0;
    out->slot_b.last_lba = 0;
    out->slot_b.attrs = 0;
    out->gpt_pelba_used = 0;

    const uint8_t *hdr = gpt_buf + WINSHENG_SECTOR_SIZE;
    if (!ws_memeq(hdr, kEfiPart, 8)) return 0;

    uint32_t hsz   = ws_rd32(hdr + 12);
    uint64_t pelba = ws_rd64(hdr + 72);
    uint32_t npe   = ws_rd32(hdr + 80);
    uint32_t pesz  = ws_rd32(hdr + 84);
    uint32_t pecrc = ws_rd32(hdr + 88);
    if (hsz != 92U || pesz != 128U || npe == 0U || npe > 128U) return 0;

    uint32_t arr_bytes = npe * pesz;
    if (arr_bytes > 4U * WINSHENG_SECTOR_SIZE) return 0;

    uint64_t use_lba = pelba;
    if (use_lba < 2U || (use_lba * WINSHENG_SECTOR_SIZE + arr_bytes) > gpt_buf_len ||
        ws_crc32_ieee(gpt_buf + use_lba * WINSHENG_SECTOR_SIZE, arr_bytes) != pecrc) {
        /* Fallback to LBA 2 if partmgr.sys mutated pelba without moving entries */
        if (ws_crc32_ieee(gpt_buf + 2U * WINSHENG_SECTOR_SIZE, arr_bytes) != pecrc) {
            return 0;
        }
        use_lba = 2U;
    }

    out->gpt_pelba_used = use_lba;
    const uint8_t *entries = gpt_buf + use_lba * WINSHENG_SECTOR_SIZE;
    for (uint32_t i = 0; i < npe; i++) {
        const uint8_t *e = entries + i * pesz;
        uint64_t flba = ws_rd64(e + 32);
        uint64_t llba = ws_rd64(e + 40);
        uint64_t attrs = ws_rd64(e + 48);
        if (flba == 0U || llba < flba) continue;
        if (ws_utf16_eq_ascii(e + 56, "boot_a")) {
            out->slot_a.found = 1;
            out->slot_a.first_lba = flba;
            out->slot_a.last_lba = llba;
            out->slot_a.attrs = attrs;
        } else if (ws_utf16_eq_ascii(e + 56, "boot_b")) {
            out->slot_b.found = 1;
            out->slot_b.first_lba = flba;
            out->slot_b.last_lba = llba;
            out->slot_b.attrs = attrs;
        }
    }
    return (out->slot_a.found && out->slot_b.found) ? 1 : 0;
}

static inline int ws_pick_active_slot(uint64_t a_attrs, uint64_t b_attrs) {
    int a_act = ((a_attrs >> 50) & 1ULL) ? 1 : 0;
    int b_act = ((b_attrs >> 50) & 1ULL) ? 1 : 0;
    if (a_act && !b_act) return WINSHENG_SLOT_A;
    if (b_act && !a_act) return WINSHENG_SLOT_B;
    uint64_t a_pri = (a_attrs >> 48) & 3ULL;
    uint64_t b_pri = (b_attrs >> 48) & 3ULL;
    if (b_pri > a_pri) return WINSHENG_SLOT_B;
    return WINSHENG_SLOT_A;
}

/*
 * Decide which boot slot to update in-place:
 *  - Exactly one slot holds UEFI -> update THAT slot in-place (HyperOS untouched!).
 *  - Both slots hold UEFI        -> update the active slot.
 *  - Neither slot holds UEFI:
 *      - single_boot == 1        -> update the active slot (no Android to preserve).
 *      - single_boot == 0        -> WINSHENG_SLOT_NONE (NEVER clobber HyperOS!).
 */
static inline int winsheng_choose_uefi_target_slot(
    int a_is_uefi,
    int b_is_uefi,
    uint64_t a_attrs,
    uint64_t b_attrs,
    int single_boot
) {
    if (a_is_uefi && !b_is_uefi) return WINSHENG_SLOT_A;
    if (!a_is_uefi && b_is_uefi) return WINSHENG_SLOT_B;
    if (a_is_uefi && b_is_uefi)  return ws_pick_active_slot(a_attrs, b_attrs);
    if (single_boot)             return ws_pick_active_slot(a_attrs, b_attrs);
    return WINSHENG_SLOT_NONE;
}

#endif /* WINSHENG_UEFI_CORE_H */
