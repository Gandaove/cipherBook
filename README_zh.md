# Cipher Book

[English](README.md) | 简体中文

> **已全面迁移至纯 Rust 架构**（`src/cipherbook/`）：原生桌面客户端（WebView2 + Fluent 矢量 SVG 界面），单文件体积约 **2.5 MB**，无需安装 Python 环境，具备全生命周期内存/进程安全防护，并保留原 Python/Qt 6 参考实现于 `src/cipherbook_py/`。

---

## 核心特性与架构

- **纯 Rust 跨平台内核**：业务引擎已彻底解耦至 `cipherbook-core-api`，为后续迁移 Android / iOS 预留统一接口。
- **高强度离线加密**：`Argon2id`（默认 128 MiB）+ `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512` + **`AES-256-GCM` & `XChaCha20-Poly1305` 双算法级联加密** + 256-bit 应急恢复码；保险库名称与时间戳全部加密隐藏在容器内，仅保留可选明文提示语。
- **全生命周期主动防护**：
  - 运行态内存二次加密（未展示的机密字段与附件保持密文）、`VirtualLock` / `CryptProtectMemory` 防换出、关闭崩溃转储与远程 DLL 加载、异常退出自动擦除密钥；
  - 默认开启防截屏/防录屏保护、系统锁屏 (`Win+L`) / 休眠自动保存并锁定；
  - 原生 Win32 延迟渲染安全剪贴板：屏蔽系统剪贴板历史与云同步，粘贴一次后立即清除，未粘贴 5 分钟兜底清除。
- **无痛兼容迁移**：Rust 客户端可直接只读打开旧格式 `.cbk` 文件并在保存时自动升级；也可用 `scripts/migrate_security_upgrade.py` 一键批量迁移。

---

## 项目目录结构

```text
AES_cipherBook/
├── src/
│   ├── cipherbook/        # 主力纯 Rust 工作区 + 原生 WebView2 Fluent 前端
│   │   ├── crates/
│   │   │   ├── cipherbook-crypto/    # 加密算法原语与双算法级联
│   │   │   ├── cipherbook-vault/     # 递归模型、隐藏元数据容器、历史栈与多语言
│   │   │   ├── cipherbook-platform/  # Windows 防护、一次性剪贴板与拖出目标判定
│   │   │   ├── cipherbook-core-api/  # 跨平台解耦 RPC 业务引擎（预留移动端接入）
│   │   │   └── cipherbook-app/       # tao + wry 原生桌面外壳与 UI 实测套件
│   │   └── frontend/                 # 零依赖 Fluent 矢量 SVG 前端
│   └── cipherbook_py/     # 原 Python 3.13 + PySide6/Qt 6 参考实现
├── scripts/
│   ├── build-rust.ps1     # Rust 一键打包脚本（默认产出 dist\CipherBook.exe）
│   ├── build-py.ps1       # Python 轨打包脚本
│   ├── generate_icon.py   # 多尺寸 app_icon.ico 生成脚本
│   └── migrate_security_upgrade.py  # 旧格式保险库迁移升级脚本
└── dist/
    └── CipherBook.exe     # 独立免环境可执行文件
```

---

## 使用说明（进入前：解锁与新建）

### 1. 三种解锁方式怎么选
- **仅主密码**：只输入一个密码就能打开，日常使用最简单。
- **仅密钥文件**：选一个本地文件当「实体钥匙」，选中就能打开，不用背密码。
- **如何得到密钥文件**：新建时可选已有文件，或点「生成」创建专属 `.cbkey` 文件（请务必另存备份）。
- **主密码 + 密钥文件**：每次打开必须同时输密码并选对密钥文件，双保险最安全。

### 2. 打开、新建与找回
- **打开已有保险库**：点「浏览...」或在「最近打开」下拉选择 `.cbk` 文件，按提示解锁。
- **新建保险库**：切到「新建保险库」，填写名称、保存路径与解锁方式即可。
- **开启应急恢复码**：建议勾选 256-bit 应急恢复码，导出的 HTML 恢复卡支持单行打印离线保存。
- **忘记密码怎么办**：点底部「忘记密码或密钥文件」，输入备份恢复码即可无损重设凭据。
- **右上角按钮**：一键切换 **中 / EN** 语言、查看说明（**?**）、切换浅色/深色主题。

---

## 使用说明（进入后：增删改查指南）

### 1. 新增内容
- **新建字段**：点「+ 新建字段」添加用户名、网址或笔记等普通内容。
- **新建密码**：点「新建密码」添加隐藏密码，弹窗内可一键生成强密码。
- **新建分组（文件夹）**：点「新建分组」或左侧目录右上角「+」，可选空白文件夹或常用模板。
- **导入文件 / 文件夹**：点导入按钮，或直接把电脑里的文件/文件夹拖到**右侧主区域**（左侧目录禁止外部拖入）。

### 2. 查看、修改与删除
- **进入与返回**：点左侧目录项查看内容；点右侧图标/标题进入下级；点「←」、`Alt+←` 或**鼠标侧键**返回上一级。
- **显示与复制密码**：点「眼睛」切换常显/隐藏；点「复制」或右键选「复制」，粘贴一次后立即清空（未粘贴 5 分钟清除）。
- **打开网址**：网址行点「地球」图标直接用默认浏览器打开。
- **修改与改名**：字段点「铅笔」修改内容/标签/备注；文件夹标题旁点「铅笔」改名。
- **删除与撤销**：每行点红色「垃圾桶」删除；误删或误改点顶部撤销/重做（`Ctrl+Z` / `Ctrl+Y`，最多 50 步）。

### 3. 拖动整理与导出
- **右侧上下排序**：按住卡片空白处上下拖动即可实时平滑让位（按钮区与可划选文字区禁拖）。
- **左侧拖动放进文件夹**：按住左侧子文件夹（光标变手掌），拖到目标文件夹中间松手即可移入。
- **把子文件夹移回上一级**：往左拖到上一级位置，看到蓝色提示框后松手即可。
- **导出与替换**：右键点字段/文件夹选「导出」，或直接将文件/文件夹卡片拖到桌面/资源管理器（文件夹自动合并，重名可选「全部覆盖」）；点文件「替换」同步更新标题。
- **字段导出命名**：单个字段及分组汇总统一导出为 `cipherBook_field_out.txt`。

### 4. 搜索、保存与安全设置
- **全局搜索**：顶部搜索框搜全树名称、标签、网址与文件名；勾选「搜密码值」可匹配隐藏密码。
- **保存与锁定**：点「保存」（`Ctrl+S`）写入磁盘；点「锁定」（`Ctrl+L`）或闲置超时自动保存并清空内存。
- **调节侧栏**：拖动中间宽分隔条调整宽度，或点正中间小箭头按钮一键收起/展开目录。
- **安全与设置**：增删主凭据、轮换秘密因子与恢复码、设置自动锁定时间、开关防截屏保护及销毁旧 `.bak` 备份。

---

## 开发、测试与一键打包

### Rust 主力轨（推荐）
依赖：Rust（MSVC 工具链）与 Windows 10/11 自带 WebView2 运行时。

```powershell
# 运行全部 Rust 单元测试 + 真实可见窗口 UI/截图/拖拽实测 + 跨语言互操作测试
cargo test --manifest-path src\cipherbook\Cargo.toml --workspace -- --test-threads=1

# 一键打包独立 EXE -> dist\CipherBook.exe
.\scripts\build-rust.ps1

# 生成便携 ZIP -> dist\CipherBook-win64.zip
.\scripts\build-rust.ps1 -Mode zip

# 同时生成 EXE 与 ZIP
.\scripts\build-rust.ps1 -Mode both
```

### 旧格式保险库迁移脚本
```powershell
python scripts\migrate_security_upgrade.py --vault path\to\vault.cbk [--keyfile path\to\master.cbkey] [--enable-recovery]
```

### Python / Qt 6 参考轨（`src/cipherbook_py/`）
```powershell
conda env create -f src\cipherbook_py\environment.yml
conda activate cipherbook
pytest src\cipherbook_py
.\scripts\build-py.ps1
```
