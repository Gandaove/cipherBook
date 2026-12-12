# Cipher Book

[English](README.md) | 简体中文

> 一款基于 **Python 3.13 + PySide6 (Fluent Design)** 的离线递归密码本与加密文件保险库，支持多级树形结构存储、文件与文件夹压缩加密，以及基于信封加密的应急恢复机制。

---

## 核心功能

### 1. 树形层级存储与文件压缩
- **多级树形结构**：每个分组下均可自由嵌套子分组、结构化字段与加密文件，支持通过拖拽调整节点层级。
- **丰富的字段形态**：支持普通文本、机密密码（默认掩码、一键显示/复制、密码强度评估）、网址链接（一键打开）、多行笔记与 SSH 私钥。
- **快捷模板**：内置网站账号、服务器凭证、银行卡、安全笔记等预设模板，创建后可继续自由扩展子节点。
- **文件夹递归导入与还原导出**：支持直接将本地文件或整个多级文件夹拖入目录树压缩加密；导出时完整还原原始层级，避免不同层级同名文件互相覆盖。
- **安全内存预览**：加密存储的图片和 UTF-8 文本/代码文件直接在内存中解码预览，不在硬盘产生明文临时文件。

### 2. 加密架构与应急恢复
- **AEAD 认证加密**：采用 **AES-256-GCM** 加密数据正文与密钥槽位，并对文件头计算 **HMAC-SHA256** 校验码，任何篡改都会被立即识别。
- **Argon2id 密钥派生**：每个密钥槽使用独立随机 256-bit Salt 与 Argon2id 慢哈希派生封装密钥。
- **MessagePack + Zstandard 压缩**：先序列化树结构与附件内容，再经 Zstd 高压缩比压缩后加密落盘。
- **三种主解锁方式**：支持 **仅主密码**、**仅密钥文件**（可用任意文件或一键生成 `.cbkey`）、**主密码 + 密钥文件双因子**。
- **信封加密与应急恢复码**：数据密钥 `DEK` 与解锁凭据解耦，支持启用 160-bit Base32 **应急恢复码**并导出可打印 HTML/TXT **应急恢复卡**；遗忘主密码或丢失密钥文件时可无损恢复并重设主凭据，修改主凭据也无需重加密全部数据正文。
- **原子安全保存**：临时文件落盘 `fsync` 后原子替换原文件，并支持自动维护 `.bak` 备份。

### 3. 桌面客户端体验
- 现代 Fluent Design 桌面界面，支持浅色 / 深色 / 跟随系统主题切换。
- `Ctrl+F` / `Ctrl+K` 全树模糊检索，支持直接定位到任意深度的节点并展示面包屑路径。
- 内置强密码生成器、复制机密内容后剪贴板定时自动清空、无操作空闲自动锁定与内存密钥擦除。

---

## 环境安装（Conda + Python 3.13）

### 方式一：通过 `environment.yml` 一键创建（推荐）
```powershell
conda env create -f environment.yml
conda activate cipherbook
```

### 方式二：手动创建 Conda 环境
```powershell
conda create -n cipherbook python=3.13 -y
conda activate cipherbook
pip install -e ".[dev]"
```

---

## 运行与测试

```powershell
# 运行单元测试
pytest

# 启动桌面客户端
python -m cipherbook.main
# 或直接运行已安装的入口命令
cipherbook
```

---

## 一键打包（Windows 免环境运行）

打包脚本位于 [scripts/build.ps1](scripts/build.ps1)，会自动检查 Conda 环境、运行 `pytest` 单元测试、生成多分辨率应用图标并调用 PyInstaller 裁剪打包：

```powershell
# 默认：打包为单个独立可执行文件 dist\CipherBook.exe
.\scripts\build.ps1

# 打包为免安装便携压缩包 dist\CipherBook-win64.zip（启动更快、更少误报）
.\scripts\build.ps1 -Mode zip

# 同时生成 EXE 与便携 ZIP
.\scripts\build.ps1 -Mode both

# 若未提前激活环境，也可直接指定 Conda 环境名
.\scripts\build.ps1 -CondaEnv cipherbook
```

生成的 `CipherBook.exe` 或 `CipherBook-win64.zip` 可直接复制到其他无 Python 环境的 Windows 电脑上运行。
