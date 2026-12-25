[中文](README.zh-CN.md)

# OpenCore-SecureBoot

UEFI Secure Boot signing tools and a one-shot native Windows bootloader for OpenCore dual-boot users, built with system Python 3, `/usr/bin/openssl`, and Xcode Command Line Tools (`clang`). No Linux VM, `sbsigntool`, or `efitools` required.

## Included tools

- **WinNative.efi**: scans `BootXXXX`, matches `Windows Boot Manager` / `bootmgfw.efi`, writes one-shot `BootNext` without touching `BootOrder`, and warm-reboots straight into native Windows.
- **KeyEnroll.efi**: inspects `SecureBoot`/`SetupMode`/`VendorKeys` and writes `db.auth -> KEK.auth -> PK.auth` only when `SetupMode=1`. Stops before `PK` if `db` or `KEK` fails. Also supports `[A]` for appending `db_boot_append.auth`.
- **tools/secboot.py**: generates local RSA-2048 keys, backs up factory `PK`/`KEK`/`db`/`dbx` from macOS NVRAM, signs PE32+ `.efi` binaries (RFC 2315 Authenticode), verifies signatures using LibreSSL 3.3.6 or OpenSSL 3.x, and builds UEFI 2.10 `.auth` bundles merged with your existing factory `KEK`/`db`.
- **tools/coff2efi.py**: links freestanding COFF objects into PE32+ EFI executables when `lld-link` is absent.

## Requirements

- BIOS Secure Boot menu must offer `Reset to Setup Mode` (or clear keys) and `Restore Factory Keys`.
- Test on a USB EFI first before touching any internal disk.
- Keep your BitLocker recovery key handy if BitLocker is enabled on Windows.

## Build and test

```sh
make && make test
```

## Generate keys and `.auth` bundles

Run these commands on the target machine under macOS with Secure Boot disabled so `backup-factory` captures that motherboard's OEM/Microsoft `KEK` and `db`:

```sh
python3 tools/secboot.py init-keys --out .secboot_local/keys
python3 tools/secboot.py backup-factory --out .secboot_local/factory
python3 tools/secboot.py build-auth \
  --keys .secboot_local/keys \
  --factory .secboot_local/factory \
  --boot-efi /System/Library/CoreServices/boot.efi \
  --out .secboot_local/auth
```

`.secboot_local/` and `*.key` are ignored in `.gitignore`. Keep private keys off the USB stick and out of git.

## Deploy to USB EFI

Assuming the USB EFI is mounted at `/Volumes/EFI`:

1. Copy both tools and only the public key files:

```sh
cp build/WinNative.efi build/KeyEnroll.efi /Volumes/EFI/EFI/OC/Tools/
mkdir -p /Volumes/EFI/EFI/OC/sb_keys
cp .secboot_local/auth/*.auth .secboot_local/keys/db.crt .secboot_local/keys/db.der /Volumes/EFI/EFI/OC/sb_keys/
```

2. Edit `/Volumes/EFI/EFI/OC/config.plist`:
   - Under `Misc -> Tools`, add `WinNative.efi` (`Enabled=True`, `Auxiliary=False`, `FullNvramAccess=True`) and `KeyEnroll.efi` (`Enabled=True`, `Auxiliary=True`, `FullNvramAccess=True`).
   - Set `UEFI -> Quirks -> DisableSecurityPolicy` to `True`. See Limitations for why.

3. Sign every `.efi` under `/Volumes/EFI/EFI`:

```sh
python3 tools/secboot.py sign-efi-tree \
  --key .secboot_local/keys/db.key \
  --cert .secboot_local/keys/db.crt \
  --efi-root /Volumes/EFI/EFI
```

## Enroll keys in BIOS

1. Reboot into BIOS -> Security -> Secure Boot, run `Reset to Setup Mode` (keep Secure Boot disabled), save and exit.
2. Boot OpenCore from USB, press `Space`, and launch **KeyEnroll.efi**.
3. Verify `SetupMode=1` and `Found sb_keys: db.auth=...`, then press `E`. Wait until `PK`, `KEK`, and `db` report OK and `SetupMode=0`.
4. Press `R` to reboot into BIOS, enable Secure Boot, save and exit.

## Verified hardware

- Lenovo Legion (Core Ultra 7 255HX, Insyde BIOS `rev=0x73315079`): `db.auth` (9952B), `KEK.auth` (5039B), and `PK.auth` (1965B) enrolled with `SetupMode=0`, `SecureBoot=1`, `PK=784B`, `KEK=3858B`, `db=8723B`. **WinNative.efi** warm-reboots into native Windows Boot Manager under active Secure Boot; OpenCore boots macOS 26.7.3.

## Rollback and maintenance

- After adding or updating OpenCore `.efi` files, re-run `sign-efi-tree` with `.secboot_local/keys/db.key`; BIOS keys do not need to change.
- With `DisableSecurityPolicy=True`, macOS updates do not require re-enrolling `boot.efi` hashes.
- To roll back immediately, disable Secure Boot in BIOS. To restore vendor defaults, run `Restore Factory Keys`.

## Limitations

- Apple's `boot.efi` ships a non-standard 8-byte `DataDirectory[4]` pointing to a trailing signature and RWX `.data` section, and OpenCore's `FixupAppleEfiImages=True` patches its section flags in memory before `LoadImage()`. Newer Insyde firmware rejects it before checking `db` hashes, so `DisableSecurityPolicy=True` is used inside OpenCore. Firmware still enforces Secure Boot on `BOOTx64.efi`, `OpenCore.efi`, and native Windows after `WinNative.efi` warm-reboots. Pair with OpenCore `Vault` if you need tamper checks on `config.plist` and drivers.
- OEM firmware that locks out `Setup Mode` cannot enroll custom PK/KEK/db keys and requires a Linux `shimx64.efi` + MOK setup instead.

## Related project

- [KSLengYu/oc-hv](https://github.com/KSLengYu/oc-hv): Intel VT-x Ring -1 thin hypervisor and watchdog for OpenCore laptops. Sign `OcHv.efi` with `tools/secboot.py sign-pe` if you load it under Secure Boot.
