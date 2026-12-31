//! 将 `frontend/` 目录内全部静态资源编译进可执行文件，运行时零散落文件、零本地端口。

pub fn get_asset(req_path: &str) -> Option<(&'static [u8], &'static str)> {
    let clean = req_path.trim_start_matches('/').split('?').next().unwrap_or("");
    let key = if clean.is_empty() { "index.html" } else { clean };
    match key {
        "index.html" => Some((
            include_bytes!("../../../frontend/index.html"),
            "text/html; charset=utf-8",
        )),
        "styles/tokens.css" => Some((
            include_bytes!("../../../frontend/styles/tokens.css"),
            "text/css; charset=utf-8",
        )),
        "styles/layout.css" => Some((
            include_bytes!("../../../frontend/styles/layout.css"),
            "text/css; charset=utf-8",
        )),
        "styles/components.css" => Some((
            include_bytes!("../../../frontend/styles/components.css"),
            "text/css; charset=utf-8",
        )),
        "js/bridge.js" => Some((
            include_bytes!("../../../frontend/js/bridge.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/icons.js" => Some((
            include_bytes!("../../../frontend/js/icons.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/state.js" => Some((
            include_bytes!("../../../frontend/js/state.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/unlock.js" => Some((
            include_bytes!("../../../frontend/js/unlock.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/tree.js" => Some((
            include_bytes!("../../../frontend/js/tree.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/detail.js" => Some((
            include_bytes!("../../../frontend/js/detail.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/modals.js" => Some((
            include_bytes!("../../../frontend/js/modals.js"),
            "application/javascript; charset=utf-8",
        )),
        "js/app.js" => Some((
            include_bytes!("../../../frontend/js/app.js"),
            "application/javascript; charset=utf-8",
        )),
        "assets/app_icon.svg" => Some((
            include_bytes!("../assets/app_icon.svg"),
            "image/svg+xml",
        )),
        _ => None,
    }
}
