#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../tools/WinShengUefiCore.h"

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void wr64_le(uint8_t *p, uint64_t v) {
    wr32_le(p, (uint32_t)(v & 0xFFFFFFFFU));
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

static void make_boot_hdr(uint8_t *sec4k, uint32_t ksz, uint32_t rsz, uint32_t hdr_sz, uint32_t ver) {
    memset(sec4k, 0, WINSHENG_SECTOR_SIZE);
    memcpy(sec4k, "ANDROID!", 8);
    wr32_le(sec4k + 8, ksz);
    wr32_le(sec4k + 12, rsz);
    wr32_le(sec4k + 20, hdr_sz);
    wr32_le(sec4k + 40, ver);
}

static void write_utf16(uint8_t *dst, const char *s) {
    memset(dst, 0, 72);
    for (size_t i = 0; s[i] && i < 36; i++) {
        dst[i * 2] = (uint8_t)s[i];
        dst[i * 2 + 1] = 0;
    }
}

static void make_synthetic_lun4_gpt(uint8_t *buf6, uint64_t hdr_pelba) {
    memset(buf6, 0, 6 * WINSHENG_SECTOR_SIZE);
    uint8_t *entries = buf6 + 2 * WINSHENG_SECTOR_SIZE;

    /* Entry 0: boot_a */
    wr64_le(entries + 0 * 128 + 32, 81542ULL);
    wr64_le(entries + 0 * 128 + 40, 130693ULL);
    wr64_le(entries + 0 * 128 + 48, 0x007F000000000000ULL);
    write_utf16(entries + 0 * 128 + 56, "boot_a");

    /* Entry 1: boot_b */
    wr64_le(entries + 1 * 128 + 32, 292115ULL);
    wr64_le(entries + 1 * 128 + 40, 341266ULL);
    wr64_le(entries + 1 * 128 + 48, 0x003A000000000000ULL);
    write_utf16(entries + 1 * 128 + 56, "boot_b");

    uint32_t npe = 96;
    uint32_t pecrc = ws_crc32_ieee(entries, npe * 128);
    uint8_t *hdr = buf6 + WINSHENG_SECTOR_SIZE;
    memcpy(hdr, "EFI PART", 8);
    wr32_le(hdr + 12, 92);
    wr64_le(hdr + 72, hdr_pelba);
    wr32_le(hdr + 80, npe);
    wr32_le(hdr + 84, 128);
    wr32_le(hdr + 88, pecrc);
}

static void test_header_classification(void) {
    uint8_t sec[WINSHENG_SECTOR_SIZE];
    uint32_t ksz = 0, ver = 0;

    /* Real UEFI-sheng.img parameters */
    make_boot_hdr(sec, 785062, 0, 1584, 4);
    assert(winsheng_is_uefi_boot_hdr(sec, &ksz, &ver) == 1);
    assert(ksz == 785062 && ver == 4);
    assert(winsheng_is_android_boot_hdr(sec, NULL) == 0);

    /* Real HyperOS boot_b parameters (47.5 MiB kernel) */
    make_boot_hdr(sec, 47577600, 0, 1584, 4);
    assert(winsheng_is_uefi_boot_hdr(sec, NULL, NULL) == 0);
    assert(winsheng_is_android_boot_hdr(sec, &ksz) == 1);
    assert(ksz == 47577600);

    /* Ramdisk non-zero -> NOT UEFI */
    make_boot_hdr(sec, 785062, 4096, 1584, 4);
    assert(winsheng_is_uefi_boot_hdr(sec, NULL, NULL) == 0);

    /* Corrupt magic -> neither */
    memset(sec, 0xFF, sizeof(sec));
    assert(winsheng_is_uefi_boot_hdr(sec, NULL, NULL) == 0);
    assert(winsheng_is_android_boot_hdr(sec, NULL) == 0);
    printf("[PASS] test_header_classification\n");
}

static void test_slot_selection_matrix(void) {
    uint64_t a_act = 0x007F000000000000ULL;
    uint64_t b_inact = 0x003A000000000000ULL;
    uint64_t a_inact = 0x003A000000000000ULL;
    uint64_t b_act = 0x007F000000000000ULL;

    /* Case 1: boot_a=UEFI, boot_b=HyperOS (even if HyperOS is currently active!) -> MUST pick boot_a */
    assert(winsheng_choose_uefi_target_slot(1, 0, a_act, b_inact, 0) == WINSHENG_SLOT_A);
    assert(winsheng_choose_uefi_target_slot(1, 0, a_inact, b_act, 0) == WINSHENG_SLOT_A);

    /* Case 2: boot_a=HyperOS, boot_b=UEFI (even if HyperOS is active!) -> MUST pick boot_b */
    assert(winsheng_choose_uefi_target_slot(0, 1, a_act, b_inact, 0) == WINSHENG_SLOT_B);
    assert(winsheng_choose_uefi_target_slot(0, 1, a_inact, b_act, 0) == WINSHENG_SLOT_B);

    /* Case 3: Both slots UEFI -> pick active slot */
    assert(winsheng_choose_uefi_target_slot(1, 1, a_act, b_inact, 0) == WINSHENG_SLOT_A);
    assert(winsheng_choose_uefi_target_slot(1, 1, a_inact, b_act, 0) == WINSHENG_SLOT_B);

    /* Case 4: Neither slot UEFI in dual-boot -> MUST return NONE (never clobber HyperOS!) */
    assert(winsheng_choose_uefi_target_slot(0, 0, a_act, b_inact, 0) == WINSHENG_SLOT_NONE);
    assert(winsheng_choose_uefi_target_slot(0, 0, a_inact, b_act, 0) == WINSHENG_SLOT_NONE);

    /* Case 5: Neither slot UEFI in single-boot -> pick active slot */
    assert(winsheng_choose_uefi_target_slot(0, 0, a_act, b_inact, 1) == WINSHENG_SLOT_A);
    assert(winsheng_choose_uefi_target_slot(0, 0, a_inact, b_act, 1) == WINSHENG_SLOT_B);
    printf("[PASS] test_slot_selection_matrix\n");
}

static void test_gpt_parsing_and_pelba_drift(void) {
    uint8_t gpt[6 * WINSHENG_SECTOR_SIZE];
    WinShengGptBootSlots slots;

    /* Normal pelba=2 */
    make_synthetic_lun4_gpt(gpt, 2);
    assert(winsheng_find_boot_slots_in_gpt(gpt, sizeof(gpt), &slots) == 1);
    assert(slots.gpt_pelba_used == 2);
    assert(slots.slot_a.first_lba == 81542ULL && slots.slot_a.last_lba == 130693ULL);
    assert(slots.slot_b.first_lba == 292115ULL && slots.slot_b.last_lba == 341266ULL);

    /* partmgr.sys mutated pelba=3 without moving entries out of LBA 2 */
    make_synthetic_lun4_gpt(gpt, 3);
    assert(winsheng_find_boot_slots_in_gpt(gpt, sizeof(gpt), &slots) == 1);
    assert(slots.gpt_pelba_used == 2);
    assert(slots.slot_a.first_lba == 81542ULL && slots.slot_b.first_lba == 292115ULL);
    printf("[PASS] test_gpt_parsing_and_pelba_drift\n");
}

static void test_real_uefi_images(void) {
    const char *paths[2] = {
        "dist/UEFI-sheng.img",
        "dist/UEFI-sheng-12gb.img"
    };
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(paths[i], "rb");
        assert(f != NULL);
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        assert(buf != NULL);
        assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
        fclose(f);

        uint32_t ksz = 0;
        assert(winsheng_validate_uefi_image(buf, (uint64_t)sz, 192ULL * 1024 * 1024, &ksz) == 1);
        /* Truncated image must fail */
        assert(winsheng_validate_uefi_image(buf, (uint64_t)sz - 4096, 192ULL * 1024 * 1024, NULL) == 0);
        /* Partition too small must fail */
        assert(winsheng_validate_uefi_image(buf, (uint64_t)sz, 65536, NULL) == 0);
        printf("[PASS] real image %s validated (size=%ld, ksz=%u)\n", paths[i], sz, ksz);
        free(buf);
    }
}

int main(void) {
    test_header_classification();
    test_slot_selection_matrix();
    test_gpt_parsing_and_pelba_drift();
    test_real_uefi_images();
    printf("ALL 4 WinShengUefiFlash HOST SUITES PASSED!\n");
    return 0;
}
