use anyhow::{Context, Result};
use log::{info, warn};
use prop_rs_android::resetprop::ResetProp;
use prop_rs_android::sys_prop;
use std::fs;
use std::path::{Path, PathBuf};

use crate::defs;

const FLAG_FILE: &str = "hide_bl.enabled";
const DEBUGGABLE_FLAG_FILE: &str = "hide_bl.debuggable";
const BACKUP_FILE: &str = "hide_bl.orig";

const TARGETS: &[&str] = &[
    "ro.boot.verifiedbootstate",
    "vendor.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
    "ro.bootmode",
    "ro.boot.bootmode",
    "vendor.boot.bootmode",
    "ro.kernel.qemu",
    "ro.debuggable",
    "ro.force.debuggable",
];

fn work_path(name: &str) -> PathBuf {
    Path::new(defs::WORKING_DIR).join(name)
}

fn flag_enabled() -> bool {
    work_path(FLAG_FILE).exists()
}

fn debuggable_enabled() -> bool {
    work_path(DEBUGGABLE_FLAG_FILE).exists()
}

fn resetprop() -> Result<ResetProp> {
    sys_prop::init().context("Failed to initialize system property API")?;
    // ro.* properties are write-once: property_service rejects any later
    // update, so every write here must go straight to the property area.
    // Going direct also avoids the init-side denial logs that a rejected
    // property_service round trip would leave behind.
    Ok(ResetProp {
        skip_svc: true,
        persistent: false,
        persist_only: false,
        verbose: false,
        show_context: false,
        rebuild: false,
    })
}

fn read_backup() -> Result<Vec<(String, Option<String>)>> {
    let path = work_path(BACKUP_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }

    let text = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let mut entries = Vec::new();

    for line in text.lines() {
        let (name, value) = match line.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (line, None),
        };

        if !name.is_empty() {
            entries.push((name.to_owned(), value));
        }
    }

    Ok(entries)
}

fn write_backup(entries: &[(String, Option<String>)]) -> Result<()> {
    let path = work_path(BACKUP_FILE);
    let mut text = String::new();

    for (name, value) in entries {
        text.push_str(name);
        if let Some(value) = value {
            text.push('=');
            text.push_str(value);
        }
        text.push('\n');
    }

    fs::write(&path, text).with_context(|| format!("Failed to write {}", path.display()))
}

fn ensure_backup(rp: &ResetProp) -> Result<()> {
    if work_path(BACKUP_FILE).exists() {
        return Ok(());
    }

    let entries: Vec<(String, Option<String>)> = TARGETS
        .iter()
        .map(|name| ((*name).to_owned(), rp.get(*name)))
        .collect();

    write_backup(&entries)
}

fn set_if_present(rp: &ResetProp, name: &str, value: &str) -> Result<()> {
    let Some(current) = rp.get(name) else {
        return Ok(());
    };

    if current == value {
        return Ok(());
    }

    rp.set(name, value)
        .with_context(|| format!("Failed to set {name}"))?;
    info!("hide_bl: {name}: {current} -> {value}");
    Ok(())
}

fn rewrite_recovery_mode(rp: &ResetProp, name: &str) -> Result<()> {
    let Some(current) = rp.get(name) else {
        return Ok(());
    };

    if !current.to_ascii_lowercase().contains("recovery") {
        return Ok(());
    }

    rp.set(name, "unknown")
        .with_context(|| format!("Failed to set {name}"))?;
    info!("hide_bl: {name}: {current} -> unknown");
    Ok(())
}

fn apply_inner(rp: &ResetProp) -> Result<()> {
    ensure_backup(rp)?;

    set_if_present(rp, "ro.boot.verifiedbootstate", "green")?;
    set_if_present(rp, "vendor.boot.verifiedbootstate", "green")?;
    set_if_present(rp, "ro.boot.flash.locked", "1")?;
    set_if_present(rp, "ro.boot.vbmeta.device_state", "locked")?;

    rewrite_recovery_mode(rp, "ro.bootmode")?;
    rewrite_recovery_mode(rp, "ro.boot.bootmode")?;
    rewrite_recovery_mode(rp, "vendor.boot.bootmode")?;

    if let Some(current) = rp.get("ro.kernel.qemu") {
        if !current.is_empty() {
            rp.delete("ro.kernel.qemu")
                .context("Failed to delete ro.kernel.qemu")?;
            info!("hide_bl: deleted ro.kernel.qemu");
        }
    }

    // Opt-in only: changing ro.debuggable can affect adbd on a later restart.
    if debuggable_enabled() {
        set_if_present(rp, "ro.debuggable", "0")?;
        set_if_present(rp, "ro.force.debuggable", "0")?;
    }

    Ok(())
}

pub fn apply() -> Result<()> {
    let rp = resetprop()?;
    apply_inner(&rp)
}

pub fn enable(debuggable: bool) -> Result<()> {
    let dir = Path::new(defs::WORKING_DIR);
    fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;

    fs::write(work_path(FLAG_FILE), b"1\n")
        .with_context(|| "Failed to enable hide_bl")?;

    let debug_path = work_path(DEBUGGABLE_FLAG_FILE);
    if debuggable {
        fs::write(&debug_path, b"1\n")
            .with_context(|| "Failed to enable hide_bl debuggable mode")?;
    } else if debug_path.exists() {
        fs::remove_file(&debug_path).context("Failed to disable hide_bl debuggable mode")?;
    }

    apply()?;
    info!("hide_bl: enabled (debuggable hiding: {debuggable})");
    Ok(())
}

pub fn disable() -> Result<()> {
    let rp = resetprop()?;
    let entries = read_backup()?;

    for (name, value) in entries {
        match value {
            Some(value) => {
                rp.set(&name, &value)
                    .with_context(|| format!("Failed to restore {name}"))?;
            }
            None => {
                if rp.get(&name).is_some() {
                    rp.delete(&name)
                        .with_context(|| format!("Failed to delete {name}"))?;
                }
            }
        }
    }

    for path in [
        work_path(FLAG_FILE),
        work_path(DEBUGGABLE_FLAG_FILE),
        work_path(BACKUP_FILE),
    ] {
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("Failed to remove {}", path.display()))?;
        }
    }

    info!("hide_bl: disabled and original values restored");
    Ok(())
}

pub fn status() {
    println!("hide_bl: {}", if flag_enabled() { "enabled" } else { "disabled" });
    println!(
        "debuggable hiding: {}",
        if debuggable_enabled() { "on" } else { "off" }
    );

    match resetprop() {
        Ok(rp) => {
            for name in TARGETS {
                match rp.get(*name) {
                    Some(value) => println!("{name}={value}"),
                    None => println!("{name}=<absent>"),
                }
            }
        }
        Err(err) => warn!("hide_bl: failed to read properties: {err:#}"),
    }
}

pub fn apply_if_enabled() {
    if !flag_enabled() {
        return;
    }

    if let Err(err) = apply() {
        warn!("hide_bl: apply failed: {err:#}");
    }
}
