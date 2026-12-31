#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use cipherbook_app::{run_app, AppLaunchOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    run_app(AppLaunchOptions::default())
}
