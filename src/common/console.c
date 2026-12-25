/* Copyright (c) 2026 KSLengYu
 * SPDX-License-Identifier: BSD-2-Clause */

#include <stdarg.h>
#include "console.h"

static EFI_SYSTEM_TABLE *g_st = NULL;
static CHAR16 g_buf[128];
static int g_pos = 0;

static void con_flush(void) {
    if (!g_st || !g_st->ConOut || g_pos == 0) {
        g_pos = 0;
        return;
    }
    g_buf[g_pos] = 0;
    g_st->ConOut->OutputString(g_st->ConOut, g_buf);
    g_pos = 0;
}

void con_init(EFI_SYSTEM_TABLE *st) {
    g_st = st;
    g_pos = 0;
}

void con_clear(void) {
    con_flush();
    if (g_st && g_st->ConOut && g_st->ConOut->ClearScreen) {
        g_st->ConOut->ClearScreen(g_st->ConOut);
    }
}

void con_putc(char c) {
    if (c == '\n') {
        con_putc('\r');
    }
    g_buf[g_pos++] = (CHAR16)(uint8_t)c;
    if (g_pos >= (int)(sizeof(g_buf) / sizeof(g_buf[0])) - 2) {
        con_flush();
    }
}

void con_puts(const char *s) {
    if (!s) {
        con_puts("(null)");
        return;
    }
    while (*s) {
        con_putc(*s++);
    }
    con_flush();
}

void con_put_hex(uint64_t val, int width, bool upper) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[16];
    int len = 0;
    if (val == 0) {
        tmp[len++] = '0';
    } else {
        while (val != 0 && len < 16) {
            tmp[len++] = digits[val & 0xFU];
            val >>= 4;
        }
    }
    while (len < width && len < 16) {
        tmp[len++] = '0';
    }
    for (int i = len - 1; i >= 0; i--) {
        con_putc(tmp[i]);
    }
    con_flush();
}

void con_put_dec(int64_t val, bool is_signed) {
    char tmp[24];
    int len = 0;
    uint64_t uval;
    if (is_signed && val < 0) {
        con_putc('-');
        uval = (uint64_t)(-(val + 1)) + 1ULL;
    } else {
        uval = (uint64_t)val;
    }
    if (uval == 0) {
        tmp[len++] = '0';
    } else {
        while (uval != 0 && len < 24) {
            tmp[len++] = (char)('0' + (uval % 10ULL));
            uval /= 10ULL;
        }
    }
    for (int i = len - 1; i >= 0; i--) {
        con_putc(tmp[i]);
    }
    con_flush();
}

void con_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);

    while (*fmt) {
        if (*fmt != '%') {
            con_putc(*fmt++);
            continue;
        }
        fmt++;
        if (*fmt == '%') {
            con_putc('%');
            fmt++;
            continue;
        }
        int width = 0;
        if (*fmt == '0') {
            fmt++;
        }
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt - '0');
            fmt++;
        }
        bool is_long = false;
        while (*fmt == 'l') {
            is_long = true;
            fmt++;
        }
        switch (*fmt) {
            case 's': {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                while (*s) con_putc(*s++);
                break;
            }
            case 'c': {
                char c = (char)va_arg(ap, int);
                con_putc(c);
                break;
            }
            case 'd': {
                int64_t v = is_long ? va_arg(ap, int64_t) : (int64_t)va_arg(ap, int);
                con_put_dec(v, true);
                break;
            }
            case 'u': {
                uint64_t v = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
                con_put_dec((int64_t)v, false);
                break;
            }
            case 'x': {
                uint64_t v = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
                con_put_hex(v, width, false);
                break;
            }
            case 'X': {
                uint64_t v = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
                con_put_hex(v, width, true);
                break;
            }
            case 'p': {
                uint64_t v = (uint64_t)va_arg(ap, void *);
                con_putc('0');
                con_putc('x');
                con_put_hex(v, 16, false);
                break;
            }
            default:
                con_putc('%');
                if (*fmt) con_putc(*fmt);
                break;
        }
        if (*fmt) fmt++;
    }

    va_end(ap);
    con_flush();
}

bool con_try_read_key(EFI_INPUT_KEY *key_out) {
    if (!g_st || !g_st->ConIn || !key_out) {
        return false;
    }
    EFI_STATUS st = g_st->ConIn->ReadKeyStroke(g_st->ConIn, key_out);
    return (st == EFI_SUCCESS);
}

void con_wait_key(EFI_INPUT_KEY *key_out) {
    if (!g_st || !g_st->ConIn || !key_out) {
        return;
    }
    while (!con_try_read_key(key_out)) {
        if (g_st->BootServices && g_st->BootServices->Stall) {
            g_st->BootServices->Stall(10000);
        }
    }
}
