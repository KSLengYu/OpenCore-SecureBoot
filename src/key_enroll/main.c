/* Copyright (c) 2026 KSLengYu
 * SPDX-License-Identifier: BSD-2-Clause */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "uefi.h"
#include "console.h"

extern void *memset(void *dst, int c, size_t n);

static EFI_GUID g_global_guid = EFI_GLOBAL_VARIABLE_GUID;
static EFI_GUID g_sec_db_guid = EFI_IMAGE_SECURITY_DATABASE_GUID;
static EFI_GUID g_sfs_guid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_loaded_img_guid = EFI_LOADED_IMAGE_PROTOCOL_GUID;

static void print_status_hex(const char *label, EFI_STATUS st) {
    con_puts(label);
    con_puts("0x");
    con_put_hex((uint64_t)st, 16, false);
    con_puts("\n");
}

static UINT8 read_u8_var(EFI_RUNTIME_SERVICES *rt, CHAR16 *name, EFI_GUID *guid, bool *ok_out) {
    UINT8 val = 0;
    UINTN sz = 1;
    EFI_STATUS st = rt->GetVariable(name, guid, NULL, &sz, &val);
    if (ok_out) *ok_out = (!EFI_ERROR(st) && sz == 1);
    return val;
}

static UINTN query_var_size(EFI_RUNTIME_SERVICES *rt, CHAR16 *name, EFI_GUID *guid) {
    UINTN sz = 0;
    EFI_STATUS st = rt->GetVariable(name, guid, NULL, &sz, NULL);
    if (st == EFI_BUFFER_TOO_SMALL) return sz;
    return 0;
}

static EFI_FILE_PROTOCOL *try_open_sb_root(EFI_BOOT_SERVICES *bs, EFI_HANDLE dev_handle, CHAR16 *marker_path) {
    if (!dev_handle || !marker_path) return NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs = NULL;
    if (bs->HandleProtocol(dev_handle, &g_sfs_guid, (VOID **)&sfs) != EFI_SUCCESS ||
        !sfs || !sfs->OpenVolume) {
        return NULL;
    }
    EFI_FILE_PROTOCOL *root = NULL;
    if (sfs->OpenVolume(sfs, &root) != EFI_SUCCESS || !root || !root->Open) {
        return NULL;
    }
    EFI_FILE_PROTOCOL *probe = NULL;
    if (root->Open(root, &probe, marker_path, EFI_FILE_MODE_READ, 0) == EFI_SUCCESS && probe) {
        probe->Close(probe);
        return root;
    }
    root->Close(root);
    return NULL;
}

static EFI_FILE_PROTOCOL *find_sb_root_for_marker(EFI_HANDLE ImageHandle, EFI_BOOT_SERVICES *bs, CHAR16 *marker_path) {
    EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
    if (ImageHandle && bs->HandleProtocol(ImageHandle, &g_loaded_img_guid, (VOID **)&li) == EFI_SUCCESS &&
        li && li->DeviceHandle) {
        EFI_FILE_PROTOCOL *r = try_open_sb_root(bs, li->DeviceHandle, marker_path);
        if (r) return r;
    }
    UINTN count = 0;
    EFI_HANDLE *handles = NULL;
    if (bs->LocateHandleBuffer(ByProtocol, &g_sfs_guid, NULL, &count, &handles) == EFI_SUCCESS && handles) {
        EFI_FILE_PROTOCOL *found = NULL;
        for (UINTN i = 0; i < count; i++) {
            found = try_open_sb_root(bs, handles[i], marker_path);
            if (found) break;
        }
        bs->FreePool(handles);
        return found;
    }
    return NULL;
}

static EFI_FILE_PROTOCOL *find_sb_root(EFI_HANDLE ImageHandle, EFI_BOOT_SERVICES *bs) {
    CHAR16 m_db[] = L"EFI\\OC\\sb_keys\\db.auth";
    EFI_FILE_PROTOCOL *r = find_sb_root_for_marker(ImageHandle, bs, m_db);
    if (r) return r;
    CHAR16 m_app[] = L"EFI\\OC\\sb_keys\\db_boot_append.auth";
    return find_sb_root_for_marker(ImageHandle, bs, m_app);
}

static EFI_STATUS read_file_alloc(EFI_BOOT_SERVICES *bs, EFI_FILE_PROTOCOL *root,
                                  CHAR16 *path, VOID **buf_out, UINTN *size_out) {
    *buf_out = NULL;
    *size_out = 0;
    EFI_FILE_PROTOCOL *f = NULL;
    EFI_STATUS st = root->Open(root, &f, path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st) || !f) return st ? st : EFI_NOT_FOUND;

    UINTN cap = 65536U;
    UINTN total = 0;
    VOID *buf = NULL;
    st = bs->AllocatePool(EfiBootServicesData, cap, &buf);
    if (EFI_ERROR(st) || !buf) {
        f->Close(f);
        return st ? st : EFI_OUT_OF_RESOURCES;
    }
    for (;;) {
        if (total + 8192U > cap) {
            UINTN new_cap = cap * 2U;
            if (new_cap > 2U * 1024U * 1024U) {
                bs->FreePool(buf);
                f->Close(f);
                return EFI_BUFFER_TOO_SMALL;
            }
            VOID *nb = NULL;
            st = bs->AllocatePool(EfiBootServicesData, new_cap, &nb);
            if (EFI_ERROR(st) || !nb) {
                bs->FreePool(buf);
                f->Close(f);
                return st ? st : EFI_OUT_OF_RESOURCES;
            }
            for (UINTN i = 0; i < total; i++) {
                ((uint8_t *)nb)[i] = ((uint8_t *)buf)[i];
            }
            bs->FreePool(buf);
            buf = nb;
            cap = new_cap;
        }
        UINTN chunk = cap - total;
        st = f->Read(f, &chunk, (uint8_t *)buf + total);
        if (EFI_ERROR(st)) {
            bs->FreePool(buf);
            f->Close(f);
            return st;
        }
        if (chunk == 0) break;
        total += chunk;
    }
    f->Close(f);
    *buf_out = buf;
    *size_out = total;
    return EFI_SUCCESS;
}

static EFI_STATUS apply_auth_var(EFI_BOOT_SERVICES *bs, EFI_RUNTIME_SERVICES *rt,
                                 EFI_FILE_PROTOCOL *root, CHAR16 *rel_path,
                                 CHAR16 *var_name, EFI_GUID *guid, UINT32 attrs,
                                 const char *label) {
    VOID *buf = NULL;
    UINTN sz = 0;
    EFI_STATUS st = read_file_alloc(bs, root, rel_path, &buf, &sz);
    if (EFI_ERROR(st) || !buf || sz == 0) {
        con_puts("  [ERR] Missing/unreadable ");
        con_puts(label);
        print_status_hex(": ", st);
        return st ? st : EFI_NOT_FOUND;
    }
    con_puts("  Writing ");
    con_puts(label);
    con_puts(" (");
    con_put_dec((int64_t)sz, false);
    con_puts(" bytes)... ");
    st = rt->SetVariable(var_name, guid, attrs, sz, buf);
    bs->FreePool(buf);
    if (EFI_ERROR(st)) {
        print_status_hex("FAILED ", st);
    } else {
        con_puts("OK\n");
    }
    return st;
}

static void show_status(EFI_RUNTIME_SERVICES *rt) {
    bool sb_ok = false, sm_ok = false, vk_ok = false;
    UINT8 sb = read_u8_var(rt, L"SecureBoot", &g_global_guid, &sb_ok);
    UINT8 sm = read_u8_var(rt, L"SetupMode", &g_global_guid, &sm_ok);
    UINT8 vk = read_u8_var(rt, L"VendorKeys", &g_global_guid, &vk_ok);

    con_puts("SecureBoot=");
    if (sb_ok) con_put_dec(sb, false); else con_puts("?");
    con_puts("  SetupMode=");
    if (sm_ok) con_put_dec(sm, false); else con_puts("?");
    con_puts("  VendorKeys=");
    if (vk_ok) con_put_dec(vk, false); else con_puts("?");
    con_puts("\n");

    con_puts("Current sizes: PK=");
    con_put_dec((int64_t)query_var_size(rt, L"PK", &g_global_guid), false);
    con_puts("B  KEK=");
    con_put_dec((int64_t)query_var_size(rt, L"KEK", &g_global_guid), false);
    con_puts("B  db=");
    con_put_dec((int64_t)query_var_size(rt, L"db", &g_sec_db_guid), false);
    con_puts("B\n");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    EFI_RUNTIME_SERVICES *rt = SystemTable->RuntimeServices;
    con_init(SystemTable);

    con_puts("UEFI Secure Boot Key Enroll (Factory db/KEK + Custom PK/KEK/db)\n");
    con_puts("------------------------------------------------------------\n");
    show_status(rt);

    EFI_FILE_PROTOCOL *root = find_sb_root(ImageHandle, bs);
    if (!root) {
        con_puts("\nERR: Could not locate EFI\\OC\\sb_keys\\ volume.\n");
        con_puts("Press any key to return to OpenCore...\n");
        EFI_INPUT_KEY k;
        con_wait_key(&k);
        return EFI_SUCCESS;
    }
    {
        VOID *tb = NULL; UINTN s_db = 0, s_kek = 0, s_pk = 0, s_app = 0;
        CHAR16 p_db[] = L"EFI\\OC\\sb_keys\\db.auth";
        CHAR16 p_kek[] = L"EFI\\OC\\sb_keys\\KEK.auth";
        CHAR16 p_pk[] = L"EFI\\OC\\sb_keys\\PK.auth";
        CHAR16 p_app[] = L"EFI\\OC\\sb_keys\\db_boot_append.auth";
        if (!EFI_ERROR(read_file_alloc(bs, root, p_db, &tb, &s_db)) && tb) { bs->FreePool(tb); tb = NULL; }
        if (!EFI_ERROR(read_file_alloc(bs, root, p_kek, &tb, &s_kek)) && tb) { bs->FreePool(tb); tb = NULL; }
        if (!EFI_ERROR(read_file_alloc(bs, root, p_pk, &tb, &s_pk)) && tb) { bs->FreePool(tb); tb = NULL; }
        if (!EFI_ERROR(read_file_alloc(bs, root, p_app, &tb, &s_app)) && tb) { bs->FreePool(tb); tb = NULL; }
        con_puts("Found sb_keys: db.auth="); con_put_dec((int64_t)s_db, false);
        con_puts("B  KEK.auth="); con_put_dec((int64_t)s_kek, false);
        con_puts("B  PK.auth="); con_put_dec((int64_t)s_pk, false);
        con_puts("B  append="); con_put_dec((int64_t)s_app, false);
        con_puts("B\n");
    }

    for (;;) {
        con_puts("\nActions:\n");
        con_puts("  [E] Enroll db -> KEK -> PK (requires SetupMode=1)\n");
        con_puts("  [A] Append db_boot_append.auth to db (macOS boot.efi update)\n");
        con_puts("  [R] Warm reboot\n");
        con_puts("  [Q]/[ESC] Return to OpenCore\n> ");

        EFI_INPUT_KEY k;
        con_wait_key(&k);
        con_putc((k.UnicodeChar >= 0x20 && k.UnicodeChar <= 0x7E) ? (char)k.UnicodeChar : ' ');
        con_puts("\n");

        if (k.ScanCode == SCAN_ESC || k.UnicodeChar == 'q' || k.UnicodeChar == 'Q') {
            break;
        }
        if (k.UnicodeChar == 'r' || k.UnicodeChar == 'R') {
            rt->ResetSystem(EfiResetWarm, EFI_SUCCESS, 0, NULL);
            continue;
        }
        if (k.UnicodeChar == 'e' || k.UnicodeChar == 'E') {
            bool sm_ok = false;
            UINT8 sm = read_u8_var(rt, L"SetupMode", &g_global_guid, &sm_ok);
            if (!sm_ok || sm != 1U) {
                con_puts("REFUSED: SetupMode is not 1!\n");
                con_puts("Enter BIOS -> Security -> Secure Boot -> Reset to Setup Mode / Clear Keys first.\n");
                continue;
            }
            UINT32 attrs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                           EFI_VARIABLE_RUNTIME_ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
            CHAR16 p_db[] = L"EFI\\OC\\sb_keys\\db.auth";
            CHAR16 p_kek[] = L"EFI\\OC\\sb_keys\\KEK.auth";
            CHAR16 p_pk[] = L"EFI\\OC\\sb_keys\\PK.auth";
            EFI_STATUS st = apply_auth_var(bs, rt, root, p_db, L"db", &g_sec_db_guid, attrs, "db.auth");
            if (EFI_ERROR(st)) {
                con_puts("ABORTED before KEK/PK so factory/setup state stays safe.\n");
                continue;
            }
            st = apply_auth_var(bs, rt, root, p_kek, L"KEK", &g_global_guid, attrs, "KEK.auth");
            if (EFI_ERROR(st)) {
                con_puts("ABORTED before PK.\n");
                continue;
            }
            st = apply_auth_var(bs, rt, root, p_pk, L"PK", &g_global_guid, attrs, "PK.auth");
            if (!EFI_ERROR(st)) {
                con_puts("DONE! All keys enrolled (db -> KEK -> PK). Reboot to BIOS and enable Secure Boot.\n");
            }
            show_status(rt);
            continue;
        }
        if (k.UnicodeChar == 'a' || k.UnicodeChar == 'A') {
            UINT32 attrs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                           EFI_VARIABLE_RUNTIME_ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS |
                           EFI_VARIABLE_APPEND_WRITE;
            CHAR16 p_app[] = L"EFI\\OC\\sb_keys\\db_boot_append.auth";
            (void)apply_auth_var(bs, rt, root, p_app, L"db", &g_sec_db_guid, attrs, "db_boot_append.auth");
            show_status(rt);
            continue;
        }
    }

    root->Close(root);
    return EFI_SUCCESS;
}
