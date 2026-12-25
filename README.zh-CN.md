[English](README.md)

# OpenCore-SecureBoot

给 OpenCore + Windows 双系统用户用的零外部依赖 UEFI 安全启动签名工具和一次性原生 Windows 引导入口。只依赖 macOS 自带 Python 3、`/usr/bin/openssl`（兼容 LibreSSL 3.3.6 与 OpenSSL 3.x）和 `clang`，不需要 Linux、`sbsigntool` 或 `efitools`。

## 包含工具

- **WinNative.efi**：扫描 `BootXXXX` 找到 `Windows Boot Manager` / `bootmgfw.efi`，写入一次性 `BootNext`（不改 `BootOrder`），热重启直进纯原生 Windows。
- **KeyEnroll.efi**：显示当前 `SecureBoot`/`SetupMode`/`VendorKeys` 状态，仅在 `SetupMode=1` 时允许按 `[E]` 顺序写入 `db.auth -> KEK.auth -> PK.auth`（`db` 或 `KEK` 失败立即中止，不写 `PK`）；另提供 `[A]` 追加 `db_boot_append.auth`。
- **tools/secboot.py**：生成本机独立 RSA-2048 密钥、从 NVRAM 备份原厂 `PK`/`KEK`/`db`/`dbx`、按 RFC 2315 Authenticode 给 PE32+ `.efi` 签名并验签、生成合并了原厂 `KEK`/`db` 的 UEFI 2.10 `.auth` 导入包。
- **tools/coff2efi.py**：在没有 `lld-link` 时将 COFF 目标文件打包为 PE32+ EFI 可执行文件。

## 前置条件

- BIOS 安全启动页面提供 `重置为设定模式`（Reset to Setup Mode / 清空密钥）和 `恢复出厂密钥`（Restore Factory Keys）。
- 先在 U 盘 EFI 上测试，不要直接改内置硬盘 EFI。
- Windows 若开了 BitLocker，先备好恢复密钥。

## 编译与测试

```sh
make && make test
```

## 生成本机密钥与 `.auth` 包

在目标电脑的 macOS 下（先关闭安全启动进系统）执行，`backup-factory` 会读出当前主板原厂微软/OEM 证书并自动合并进去：

```sh
python3 tools/secboot.py init-keys --out .secboot_local/keys
python3 tools/secboot.py backup-factory --out .secboot_local/factory
python3 tools/secboot.py build-auth \
  --keys .secboot_local/keys \
  --factory .secboot_local/factory \
  --boot-efi /System/Library/CoreServices/boot.efi \
  --out .secboot_local/auth
```

`.gitignore` 已忽略 `.secboot_local/`、`*.key`、`*.priv`、`*.pem`、`*.auth`、`*.esl`。不要把私钥拷进 U 盘或上传到 GitHub。

## 部署到 U 盘 EFI

假设 U 盘 EFI 挂载在 `/Volumes/EFI`：

1. 复制工具和公开文件（不含私钥）：

```sh
cp build/WinNative.efi build/KeyEnroll.efi /Volumes/EFI/EFI/OC/Tools/
mkdir -p /Volumes/EFI/EFI/OC/sb_keys
cp .secboot_local/auth/*.auth .secboot_local/keys/db.crt .secboot_local/keys/db.der /Volumes/EFI/EFI/OC/sb_keys/
```

2. 修改 `/Volumes/EFI/EFI/OC/config.plist`：
   - 在 `Misc -> Tools` 添加 `WinNative.efi`（`Enabled=True`、`Auxiliary=False`、`FullNvramAccess=True`）和 `KeyEnroll.efi`（`Enabled=True`、`Auxiliary=True`、`FullNvramAccess=True`）。
   - 把 `UEFI -> Quirks -> DisableSecurityPolicy` 设为 `True`（原因见文末局限）。

3. 给整棵 EFI 目录下的 `.efi` 统一签名并验签：

```sh
python3 tools/secboot.py sign-efi-tree \
  --key .secboot_local/keys/db.key \
  --cert .secboot_local/keys/db.crt \
  --efi-root /Volumes/EFI/EFI
```

## BIOS 导入与开启

1. 进 BIOS 安全启动页面执行 `重置为设定模式`（保持安全启动关闭），按 `F10` 保存退出。
2. 从 U 盘进 OpenCore 选单，按 `Space` 显示辅助工具，运行 **KeyEnroll.efi**。
3. 确认屏幕显示 `SetupMode=1` 且顶部列出 `Found sb_keys: db.auth=...`，按 `E` 写入；完成后 `SetupMode` 会自动变为 `0`（用户模式）。
4. 按 `R` 重启进 BIOS，把安全启动设为打开，`F10` 保存退出。

## 实测结果

- 联想拯救者（Core Ultra 7 255HX，Insyde BIOS `rev=0x73315079`）：`db.auth`（9952B）、`KEK.auth`（5039B）、`PK.auth`（1965B）一次导入成功，`SecureBoot=1`、`SetupMode=0`、`PK=784B`、`KEK=3858B`、`db=8723B`；**WinNative.efi** 在开启安全启动下直进原生 Windows Boot Manager，OpenCore 正常进 macOS 26.7.3。

## 维护与回滚

- 增删或更新 OpenCore `.efi` 后，用原 `.secboot_local/keys/db.key` 重跑一次 `sign-efi-tree`，不用动 BIOS 密钥。
- 开启 `DisableSecurityPolicy=True` 后，升级 macOS 不用重新追加 `boot.efi` 哈希。
- 异常时进 BIOS 关闭安全启动即可恢复；点 `恢复出厂密钥` 可彻底还原。

## 局限

- Apple 的 `boot.efi` 带非标准 8 字节 `DataDirectory[4]` 且 `.data` 段是 `RWX`，OpenCore 的 `FixupAppleEfiImages=True` 会在 `LoadImage()` 前改写其段属性，新版 Insyde 固件在查 `db` 哈希前就会拒绝加载。当前方案只在 OpenCore 内部设 `DisableSecurityPolicy=True`；主板硬件仍严格校验 `BOOTx64.efi`、`OpenCore.efi` 以及热重启脱离 OC 后的原生 Windows。如需防篡改 `config.plist` 和驱动，请配合 OpenCore `Vault` 使用。
- 锁死 `Setup Mode` 的 OEM 固件无法导入自定义 PK/KEK/db，需改用 Linux `shimx64.efi` + MOK 方案。

## 相关项目

- [KSLengYu/oc-hv](https://github.com/KSLengYu/oc-hv)：面向 Intel VT-x 黑苹果的 Ring -1 Hypervisor 与看门狗。要在安全启动下加载 `OcHv.efi`，用本仓库 `tools/secboot.py sign-pe` 签名即可。
