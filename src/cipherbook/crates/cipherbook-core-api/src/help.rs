//! 入口页与工作台双版本使用说明数据（面向零基础用户，重点讲清增、删、改、查与常用操作）。

use cipherbook_vault::i18n::{get_language, Language};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct HelpBullet {
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelpSection {
    pub heading: String,
    pub desc: String,
    pub items: Vec<HelpBullet>,
}

fn sec(heading: &str, desc: &str, raw_items: Vec<(&str, &str)>) -> HelpSection {
    HelpSection {
        heading: heading.into(),
        desc: desc.into(),
        items: raw_items
            .into_iter()
            .map(|(t, b)| HelpBullet {
                title: t.into(),
                body: b.into(),
            })
            .collect(),
    }
}

pub fn build_help_sections(is_unlock: bool) -> Vec<HelpSection> {
    match (is_unlock, get_language()) {
        (true, Language::Zh) => vec![
            sec(
                "这个软件能做什么",
                "像私人保险箱一样，离线保存账号密码、笔记和电脑文件。",
                vec![
                    ("保存账号与密码", "把网站账号、密码、网址和备忘录集中存放在一起。"),
                    ("保存文件与文件夹", "可以把图片、文档、压缩包甚至整个文件夹放进来。"),
                    ("自由分类整理", "像电脑文件夹一样可以建很多层，找东西一目了然。"),
                    ("全部收进一个文件", "所有内容都加密存在单个 .cbk 文件里，方便拷贝备份。"),
                    ("完全离线更安心", "不联网、不上传云端，没有你的解锁方式谁都打不开。"),
                ],
            ),
            sec(
                "三种解锁方式怎么选",
                "新建保险库时，按你的习惯选一种即可。",
                vec![
                    ("仅主密码", "只输入一个密码就能打开，日常用最简单。"),
                    ("仅密钥文件", "选一个本地文件当「实体钥匙」，选中就能打开，不用背密码。"),
                    ("如何得到密钥文件", "新建时可以直接选电脑里已有的文件，或点「生成」做一把专属 .cbkey 钥匙。"),
                    ("请备份密钥文件", "记得把密钥文件另外拷一份（比如存 U 盘），弄丢了就打不开。"),
                    ("主密码 + 密钥文件", "每次打开都要同时输密码并选对密钥文件，双保险最安全。"),
                ],
            ),
            sec(
                "打开、新建与找回",
                "三步就能开始使用。",
                vec![
                    ("打开已有保险库", "点「浏览...」或在「最近打开」里选中 .cbk 文件，按提示解锁。"),
                    ("新建保险库", "点上方「新建保险库」，填名字、选保存位置、选解锁方式即可。"),
                    ("建议开启应急恢复码", "新建时勾选「启用应急恢复码」，把导出的恢复卡离线保存好。"),
                    ("忘记密码怎么办", "点底部「忘记密码或密钥文件」，输入恢复码就能重新设置密码或密钥。"),
                ],
            ),
            sec(
                "右上角快捷按钮",
                "随时调整语言、查看说明或换皮肤。",
                vec![
                    ("EN / 中文", "一键切换界面语言。"),
                    ("问号（?）", "随时打开这份使用说明。"),
                    ("月亮 / 太阳", "一键切换浅色或深色界面。"),
                ],
            ),
        ],
        (false, Language::Zh) => vec![
            sec(
                "一、新增内容（怎么往里加东西）",
                "进入任意文件夹后，点顶部蓝色按钮区就能添加。",
                vec![
                    ("新建字段", "点「+ 新建字段」可添加用户名、网址或备忘笔记等普通内容。"),
                    ("新建密码", "点「新建密码」添加会隐藏显示的密码，弹窗里还能一键生成强密码。"),
                    ("新建分组（文件夹）", "点「新建分组」或左侧目录右上角「+」，可用空白文件夹或账号/银行卡模板。"),
                    ("导入文件 / 文件夹", "点「导入文件」「导入文件夹」，或者直接把电脑里的文件/文件夹拖到右侧空白处。"),
                ],
            ),
            sec(
                "二、查看、修改与删除",
                "日常最常用的增删改操作都在每一行卡片上。",
                vec![
                    ("进入与返回", "点左侧文件夹查看里面内容；点右侧文件夹/文件图标或标题进入；点「←」、Alt+← 或鼠标侧键返回上一级。"),
                    ("显示与复制密码", "密码行点「眼睛」切换显示/隐藏；点「复制」或右键点「复制」，粘贴一次后剪贴板自动清空（未粘贴 5 分钟也会清空）。"),
                    ("打开网址", "网址行点「地球」图标，直接用电脑浏览器打开。"),
                    ("修改内容", "字段行点「铅笔」图标改名称、类型、内容、标签或备注；文件夹顶部点「铅笔」改名。"),
                    ("删除与撤销", "每行最右侧点红色「垃圾桶」删除；改错了或删错了，点顶部撤销按钮（Ctrl+Z）或重做（Ctrl+Y），最多支持 50 步。"),
                ],
            ),
            sec(
                "三、拖动整理与导出文件",
                "不用反复点按钮，直接用鼠标拖动更顺手。",
                vec![
                    ("右侧上下调顺序", "按住卡片空白处上下拖动，其他卡片会自动让位（右侧按钮区和文字区不会误触拖动，方便划选复制）。"),
                    ("左侧拖动放进文件夹", "按住左侧子文件夹（光标会变成手掌），拖到另一个文件夹中间松手即可放进去。"),
                    ("把子文件夹移回上一级", "在左侧按住子文件夹，往左拖到上一级的位置，看到蓝色提示框后松手即可。"),
                    ("导出与替换文件", "右键点字段/文件夹选「导出」，或直接把文件/文件夹卡片拖到桌面或文件夹窗口里保存（同名会询问是否覆盖）；点文件「替换」会换内容并同步改标题。"),
                    ("字段导出文件名", "导出单个字段或分组里的字段时，会统一保存为 cipherBook_field_out.txt。"),
                ],
            ),
            sec(
                "四、搜索、保存与安全设置",
                "找东西快、改完别忘了保存。",
                vec![
                    ("查找内容", "在顶部搜索框输入关键词就能搜全部文件夹里的名称、标签、网址和文件名；勾选「搜密码值」还能搜隐藏密码。"),
                    ("保存与锁定", "所有修改都先留在内存里，点右上角「保存」（Ctrl+S）才会真正存进文件；点「锁定」（Ctrl+L）立即关锁并清空内存。"),
                    ("左侧栏调宽与收起", "拖动左右中间的竖条可调整宽度；点正中间的小箭头按钮可一键收起或展开目录。"),
                    ("安全与设置", "点顶部「安全与设置」可改主密码、增删密钥文件、换新恢复码、设置自动锁定时间及开关防截屏保护。"),
                ],
            ),
        ],
        (true, Language::En) => vec![
            sec(
                "What Cipher Book Does",
                "An offline vault to keep passwords, notes, and files safe in one place.",
                vec![
                    ("Save Accounts & Passwords", "Keep logins, masked passwords, URLs, and notes together."),
                    ("Save Files & Folders", "Store images, documents, archives, or entire folders."),
                    ("Organize in Folders", "Create nested folders freely so everything stays easy to find."),
                    ("One Portable File", "Everything is encrypted inside a single .cbk file for easy backup."),
                    ("100% Offline", "No cloud or internet—nobody can open your vault without your credentials."),
                ],
            ),
            sec(
                "Three Unlock Modes",
                "Choose how you want to unlock when creating a vault.",
                vec![
                    ("Password Only", "Enter one master password—simplest for everyday use."),
                    ("Keyfile Only", "Use a local file as a physical key—no password to memorize."),
                    ("Get a Keyfile", "Pick any existing file, or click Generate to create a dedicated .cbkey file."),
                    ("Back Up Your Keyfile", "Save an extra copy (e.g., USB drive). Losing it locks you out."),
                    ("Password + Keyfile", "Requires both factors every time for maximum security."),
                ],
            ),
            sec(
                "Open, Create & Recover",
                "Start using Cipher Book in three quick steps.",
                vec![
                    ("Open Existing Vault", "Click Browse or pick a recent .cbk file from the dropdown."),
                    ("Create a Vault", "Switch to Create Vault, choose a name, path, and unlock mode."),
                    ("Enable Recovery Key", "Keep Recovery Key checked and store the exported card offline."),
                    ("Forgot Credentials", "Click the recovery link at the bottom and enter your recovery key to reset."),
                ],
            ),
            sec(
                "Top-Right Controls",
                "Switch language, view this guide, or change theme anytime.",
                vec![
                    ("EN / 中文", "Switch between English and Chinese instantly."),
                    ("Help (?)", "Open this Getting Started guide anytime."),
                    ("Moon / Sun", "Toggle between Light and Dark themes."),
                ],
            ),
        ],
        (false, Language::En) => vec![
            sec(
                "1. Adding Items",
                "Open any folder and use the top action buttons to add data.",
                vec![
                    ("New Field", "Click + New Field for usernames, URLs, plain text, or notes."),
                    ("New Secret", "Click New Secret for masked passwords (includes a strong password generator)."),
                    ("New Group (Folder)", "Click New Group or + in the sidebar; pick empty folder or a template."),
                    ("Import Files / Folders", "Use Import buttons, or drag files/folders straight onto the right panel."),
                ],
            ),
            sec(
                "2. View, Edit & Delete",
                "Every row has simple buttons for everyday actions.",
                vec![
                    ("Open & Go Back", "Click icons or titles to open; click Back, Alt+Left, or mouse side button to return."),
                    ("Show & Copy Passwords", "Click the eye icon to show/hide. Copy (button or right-click) clears after 1 paste or 5 minutes."),
                    ("Open Links", "Click the globe icon on URL fields to open them in your browser."),
                    ("Edit & Rename", "Click the pencil icon on fields to edit values, tags, or notes; click pencil in folder header to rename."),
                    ("Delete & Undo", "Click the red trash icon to delete. Made a mistake? Use Undo (Ctrl+Z) or Redo (Ctrl+Y), up to 50 steps."),
                ],
            ),
            sec(
                "3. Drag, Organize & Export",
                "Reorganize with your mouse or export back to your computer.",
                vec![
                    ("Reorder on the Right", "Drag any card's empty area up or down to reorder smoothly (buttons and text stay drag-free)."),
                    ("Move into a Folder", "Drag a subfolder in the left tree onto another folder and drop it inside."),
                    ("Move Up a Level", "Drag a subfolder left in the tree until the blue guide box points to the parent, then drop."),
                    ("Export & Replace", "Right-click to Export, or drag file/folder cards to your Desktop or Explorer window. Replace File swaps content and syncs the title."),
                    ("Field Export Name", "Single fields and group field summaries always export as cipherBook_field_out.txt."),
                ],
            ),
            sec(
                "4. Search, Save & Security",
                "Find items quickly and keep your vault locked when done.",
                vec![
                    ("Search Everything", "Type in the top search bar to search names, tags, URLs, and filenames; check Search Secrets for passwords."),
                    ("Save & Lock", "Changes stay in memory until you click Save (Ctrl+S). Lock (Ctrl+L) closes and clears memory immediately."),
                    ("Sidebar Controls", "Drag the divider bar to resize, or click the small arrow pill to hide/show the sidebar."),
                    ("Security Settings", "Open Security to change passwords, add/remove keyfiles, rotate recovery keys, or toggle screenshot protection."),
                ],
            ),
        ],
    }
}
