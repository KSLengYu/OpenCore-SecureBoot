/* Copyright (c) 2026 KSLengYu
 * SPDX-License-Identifier: BSD-2-Clause */

#ifndef OCSEC_CONSOLE_H
#define OCSEC_CONSOLE_H

#include <stdint.h>
#include <stdbool.h>
#include "uefi.h"

void con_init(EFI_SYSTEM_TABLE *st);
void con_clear(void);
void con_putc(char c);
void con_puts(const char *s);
void con_put_hex(uint64_t val, int width, bool upper);
void con_put_dec(int64_t val, bool is_signed);
void con_printf(const char *fmt, ...);
bool con_try_read_key(EFI_INPUT_KEY *key_out);
void con_wait_key(EFI_INPUT_KEY *key_out);

#endif /* OCSEC_CONSOLE_H */
