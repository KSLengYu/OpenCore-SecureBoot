/* Copyright (c) 2026 KSLengYu
 * SPDX-License-Identifier: BSD-2-Clause */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "uefi.h"
#include "console.h"

extern void *memset(void *dst, int c, size_t n);

static EFI_GUID g_global_guid = EFI_GLOBAL_VARIABLE_GUID;

static bool char16_icontains(const CHAR16 *hay, UINTN hay_chars, const char *needle) {
    UINTN nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || hay_chars < nlen) return false;
    for (UINTN i = 0; i + nlen <= hay_chars; i++) {
        bool ok = true;
        for (UINTN j = 0; j < nlen; j++) {
            CHAR16 ch = hay[i + j];
            if (ch >= 'A' && ch <= 'Z') ch = (CHAR16)(ch + ('a' - 'A'));
            char nc = needle[j];
            if (nc >= 'A' && nc <= 'Z') nc = (char)(nc + ('a' - 'A'));
            if (ch != (CHAR16)(uint8_t)nc) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

static int hex_val(CHAR16 ch) {
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A' + 10);
    return -1;
}

static bool parse_boot_var_id(const CHAR16 *name, UINT16 *id_out) {
    if (name[0] != 'B' || name[1] != 'o' || name[2] != 'o' || name[3] != 't') return false;
    if (name[8] != 0) return false;
    UINT16 id = 0;
    for (int i = 4; i < 8; i++) {
        int d = hex_val(name[i]);
        if (d < 0) return false;
        id = (UINT16)((id << 4) | (UINT16)d);
    }
    *id_out = id;
    return true;
}

static void print_char16_ascii(const CHAR16 *s, UINTN max_chars) {
    for (UINTN i = 0; i < max_chars && s[i] != 0; i++) {
        CHAR16 c = s[i];
        con_putc((c >= 0x20U && c <= 0x7EU) ? (char)c : '?');
    }
}

static int score_boot_option(const uint8_t *buf, UINTN sz, UINTN *desc_chars_out) {
    *desc_chars_out = 0;
    if (sz < 8U) return 0;
    UINT16 fp_len = (UINT16)((UINT16)buf[4] | ((UINT16)buf[5] << 8));
    const CHAR16 *desc = (const CHAR16 *)(buf + 6);
    UINTN max_desc = (sz - 6U) / 2U;
    UINTN desc_len = 0;
    while (desc_len < max_desc && desc[desc_len] != 0) {
        desc_len++;
    }
    *desc_chars_out = desc_len;
    if (desc_len == max_desc) return 0;

    int score = 0;
    if (char16_icontains(desc, desc_len, "Windows Boot Manager")) {
        score += 1;
    }

    UINTN fp_off = 6U + (desc_len + 1U) * 2U;
    if (fp_off < sz && fp_off + fp_len <= sz) {
        UINTN cur = fp_off;
        UINTN end = fp_off + fp_len;
        for (int guard = 0; guard < 64 && cur + 4U <= end; guard++) {
            const EFI_DEVICE_PATH_PROTOCOL *dp = (const EFI_DEVICE_PATH_PROTOCOL *)(buf + cur);
            if (dp->Type == 0x7FU) break;
            UINTN len = (UINTN)dp->Length[0] | ((UINTN)dp->Length[1] << 8);
            if (len < 4U || cur + len > end) break;
            if (dp->Type == 0x04U && dp->SubType == 0x04U && len > 4U) {
                const CHAR16 *path_str = (const CHAR16 *)(buf + cur + 4U);
                UINTN chars = (len - 4U) / 2U;
                if (char16_icontains(path_str, chars, "bootmgfw.efi")) {
                    score += 2;
                    break;
                }
            }
            cur += len;
        }
    }
    return score;
}

static void print_status_hex(const char *label, EFI_STATUS st) {
    con_puts(label);
    con_puts("0x");
    con_put_hex((uint64_t)st, 16, false);
    con_puts("\n");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    EFI_RUNTIME_SERVICES *rt = SystemTable->RuntimeServices;
    con_init(SystemTable);

    con_puts("WinNative (One-Shot UEFI BootNext -> Windows Boot Manager)\n");
    con_puts("-----------------------------------------------------------------\n");

    if (!rt || !rt->GetNextVariableName || !rt->GetVariable || !rt->SetVariable || !rt->ResetSystem) {
        con_puts("ERR: Required EFI Runtime Services missing.\n");
        con_puts("Press any key to return to OpenCore...\n");
        EFI_INPUT_KEY k;
        con_wait_key(&k);
        return EFI_SUCCESS;
    }

    CHAR16 name[256];
    memset(name, 0, sizeof(name));
    EFI_GUID guid;
    memset(&guid, 0, sizeof(guid));

    bool found = false;
    UINT16 best_id = 0;
    int best_score = 0;

    for (UINTN iter = 0; iter < 4096U; iter++) {
        UINTN name_sz = sizeof(name);
        EFI_STATUS st = rt->GetNextVariableName(&name_sz, name, &guid);
        if (st == EFI_NOT_FOUND || EFI_ERROR(st)) {
            if (st != EFI_BUFFER_TOO_SMALL) {
                break;
            }
            continue;
        }
        if (!efi_guid_eq(&guid, &g_global_guid)) {
            continue;
        }
        UINT16 id = 0;
        if (!parse_boot_var_id(name, &id)) {
            continue;
        }
        uint8_t buf[1024];
        memset(buf, 0, sizeof(buf));
        UINTN dsz = sizeof(buf);
        if (EFI_ERROR(rt->GetVariable(name, &g_global_guid, NULL, &dsz, buf))) {
            continue;
        }
        UINTN desc_chars = 0;
        int score = score_boot_option(buf, dsz, &desc_chars);
        con_puts("  Boot");
        con_put_hex(id, 4, true);
        con_puts(": ");
        print_char16_ascii((const CHAR16 *)(buf + 6), desc_chars);
        if (score > 0) {
            con_puts("  [MATCH score=");
            con_put_dec(score, false);
            con_puts("]");
        }
        con_puts("\n");

        if (score > best_score) {
            best_score = score;
            best_id = id;
            found = true;
        }
    }

    if (!found) {
        con_puts("\nNo native Windows Boot Manager entry found in BootXXXX.\n");
        con_puts("Press any key to return to OpenCore...\n");
        EFI_INPUT_KEY k;
        con_wait_key(&k);
        return EFI_SUCCESS;
    }

    con_puts("\nSetting one-shot BootNext=0x");
    con_put_hex(best_id, 4, true);
    con_puts(" (BootOrder untouched)...\n");

    UINT32 attrs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
    EFI_STATUS sst = rt->SetVariable(L"BootNext", &g_global_guid, attrs, sizeof(UINT16), &best_id);
    if (EFI_ERROR(sst)) {
        print_status_hex("ERR: SetVariable(BootNext) failed: ", sst);
        con_puts("Press any key to return to OpenCore...\n");
        EFI_INPUT_KEY k;
        con_wait_key(&k);
        return EFI_SUCCESS;
    }

    con_puts("Warm rebooting directly into native Windows Boot Manager...\n");
    if (bs && bs->Stall) {
        bs->Stall(300000);
    }
    rt->ResetSystem(EfiResetWarm, EFI_SUCCESS, 0, NULL);
    return EFI_SUCCESS;
}
