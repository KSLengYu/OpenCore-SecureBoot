CC     := clang
PYTHON := python3
BUILD  := build

CFLAGS := -target x86_64-unknown-windows \
          -ffreestanding \
          -fno-stack-protector \
          -mno-red-zone \
          -mno-stack-arg-probe \
          -mno-mmx -mno-sse -mno-sse2 -mno-avx -msoft-float \
          -fno-asynchronous-unwind-tables \
          -fshort-wchar \
          -O2 \
          -Wall -Wextra -Werror \
          -Iinclude

MEM_CFLAGS := $(CFLAGS) -fno-builtin
LLD_LINK   := $(shell command -v lld-link 2>/dev/null)

COMMON_OBJS := \
	$(BUILD)/mem.obj \
	$(BUILD)/console.obj

WIN_NATIVE_EFI := $(BUILD)/WinNative.efi
KEY_ENROLL_EFI := $(BUILD)/KeyEnroll.efi

.PHONY: all test clean

all: $(WIN_NATIVE_EFI) $(KEY_ENROLL_EFI)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/mem.obj: src/common/mem.c | $(BUILD)
	$(CC) $(MEM_CFLAGS) -c $< -o $@

$(BUILD)/console.obj: src/common/console.c include/console.h include/uefi.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/win_native_main.obj: src/win_native/main.c include/uefi.h include/console.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/key_enroll_main.obj: src/key_enroll/main.c include/uefi.h include/console.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(WIN_NATIVE_EFI): $(COMMON_OBJS) $(BUILD)/win_native_main.obj tools/coff2efi.py
ifdef LLD_LINK
	$(LLD_LINK) /subsystem:efi_application /entry:efi_main /out:$@ $(COMMON_OBJS) $(BUILD)/win_native_main.obj
else
	$(PYTHON) tools/coff2efi.py --entry efi_main --subsystem app -o $@ $(COMMON_OBJS) $(BUILD)/win_native_main.obj
endif
	$(PYTHON) tools/coff2efi.py --verify $@

$(KEY_ENROLL_EFI): $(COMMON_OBJS) $(BUILD)/key_enroll_main.obj tools/coff2efi.py
ifdef LLD_LINK
	$(LLD_LINK) /subsystem:efi_application /entry:efi_main /out:$@ $(COMMON_OBJS) $(BUILD)/key_enroll_main.obj
else
	$(PYTHON) tools/coff2efi.py --entry efi_main --subsystem app -o $@ $(COMMON_OBJS) $(BUILD)/key_enroll_main.obj
endif
	$(PYTHON) tools/coff2efi.py --verify $@

test:
	$(PYTHON) tests/test_coff2efi.py
	$(PYTHON) tests/test_secboot.py

clean:
	rm -rf $(BUILD)
