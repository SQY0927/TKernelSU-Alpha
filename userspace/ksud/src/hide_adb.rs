use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::{defs, ksucalls};

fn list_path() -> PathBuf {
    Path::new(defs::WORKING_DIR).join("hide_adb.list")
}

pub fn set(uids: &[u32]) -> Result<()> {
    let path = list_path();

    if uids.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("remove hide_adb.list"),
        }
    } else {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).context("create hide_adb list dir")?;
        }
        let mut text = String::with_capacity(uids.len() * 7);
        for uid in uids {
            text.push_str(&format!("{uid}\n"));
        }
        std::fs::write(&path, text).context("write hide_adb.list")?;
    }

    ksucalls::set_hide_adb_uids(uids)
}

pub fn clear() -> Result<()> {
    set(&[])
}

pub fn list() -> Result<()> {
    let path = list_path();
    if !path.exists() {
        println!("(empty)");
        return Ok(());
    }

    let text = std::fs::read_to_string(&path).context("read hide_adb.list")?;
    for line in text.lines() {
        let line = line.trim();
        if !line.is_empty() {
            println!("{line}");
        }
    }

    Ok(())
}

pub fn load() -> Result<()> {
    let path = list_path();
    let mut uids = Vec::new();

    if let Ok(text) = std::fs::read_to_string(&path) {
        for line in text.lines() {
            if let Ok(uid) = line.trim().parse::<u32>() {
                uids.push(uid);
            }
        }
    }

    ksucalls::set_hide_adb_uids(&uids)
}
