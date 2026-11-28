#![allow(clippy::ref_option, clippy::needless_pass_by_value)]

use anyhow::Result;

#[cfg(target_os = "android")]
mod android {
    use super::Result;
    use anyhow::{anyhow, bail};
    use regex_lite::Regex;
    use std::path::Path;
    use std::process::Command;

    use crate::utils;

    fn parse_kmi(version: &str) -> Result<String> {
        let re = Regex::new(r"(.* )?(\d+\.\d+)(\S+)?(android\d+)(.*)")?;
        let cap = re
            .captures(version)
            .ok_or_else(|| anyhow::anyhow!("Failed to get KMI from boot/modules"))?;
        let android_version = cap.get(4).map_or("", |m| m.as_str());
        let kernel_version = cap.get(2).map_or("", |m| m.as_str());
        Ok(format!("{android_version}-{kernel_version}"))
    }

    fn parse_kmi_from_uname() -> Result<String> {
        let uname = rustix::system::uname();
        let version = uname.release().to_string_lossy();
        parse_kmi(&version)
    }

    fn parse_kmi_from_modules() -> Result<String> {
        use std::io::BufRead;
        // find a *.ko in /vendor/lib/modules
        let modfile = std::fs::read_dir("/vendor/lib/modules")?
            .filter_map(Result::ok)
            .find(|entry| entry.path().extension().is_some_and(|ext| ext == "ko"))
            .map(|entry| entry.path())
            .ok_or_else(|| anyhow!("No kernel module found"))?;
        let output = Command::new("modinfo").arg(modfile).output()?;
        for line in output.stdout.lines().map_while(Result::ok) {
            if line.starts_with("vermagic") {
                return parse_kmi(&line);
            }
        }
        bail!("Parse KMI from modules failed")
    }

    pub fn get_current_kmi() -> Result<String> {
        parse_kmi_from_uname().or_else(|_| parse_kmi_from_modules())
    }

    pub fn choose_boot_partition(is_replace_kernel: bool, partition: &Option<String>) -> String {
        // Explicit choice wins.
        if let Some(part) = partition {
            let base = part
                .strip_suffix("_a")
                .or_else(|| part.strip_suffix("_b"))
                .unwrap_or(part);
            return match base {
                "boot" | "init_boot" | "vendor_boot" => part.clone(),
                _ => "boot".to_string(),
            };
        }

        // Kernel always lives in boot; init_boot only carries the ramdisk on
        // devices where it exists.
        if is_replace_kernel {
            return "boot".to_string();
        }

        let slot_suffix = get_slot_suffix(false);
        if Path::new(&format!("/dev/block/by-name/init_boot{slot_suffix}")).exists() {
            "init_boot".to_string()
        } else {
            "boot".to_string()
        }
    }

    pub fn get_slot_suffix(ota: bool) -> String {
        let mut slot_suffix = detect_slot_suffix();
        if !slot_suffix.is_empty() && ota {
            slot_suffix = if slot_suffix == "_a" {
                "_b".to_string()
            } else {
                "_a".to_string()
            };
        }
        slot_suffix
    }

    fn detect_slot_suffix() -> String {
        if let Some(value) = utils::getprop("ro.boot.slot_suffix") {
            if value == "_a" || value == "_b" {
                return value;
            }
        }

        if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") {
            for token in cmdline.split_whitespace() {
                if let Some(value) = token.strip_prefix("androidboot.slot_suffix=") {
                    if value == "_a" || value == "_b" {
                        return value.to_string();
                    }
                }
            }
        }

        if let Some(slot) = utils::getprop("ro.boot.slot") {
            match slot.as_str() {
                "a" => return "_a".to_string(),
                "b" => return "_b".to_string(),
                _ => {}
            }
        }

        let boot_a = Path::new("/dev/block/by-name/boot_a").exists();
        let boot_b = Path::new("/dev/block/by-name/boot_b").exists();
        if boot_a && boot_b {
            if let Ok(output) = Command::new(crate::assets::BOOTCTL_PATH)
                .arg("get-current-slot")
                .output()
            {
                match String::from_utf8_lossy(&output.stdout).trim() {
                    "0" => return "_a".to_string(),
                    "1" => return "_b".to_string(),
                    _ => {}
                }
            }
            return "_a".to_string();
        }
        if Path::new("/dev/block/by-name/boot").exists() {
            return String::new();
        }
        if boot_a {
            return "_a".to_string();
        }
        if boot_b {
            return "_b".to_string();
        }
        String::new()
    }

    pub fn list_available_partitions() -> Vec<String> {
        let slot_suffix = get_slot_suffix(false);
        let candidates = vec!["boot", "init_boot", "vendor_boot"];
        candidates
            .into_iter()
            .filter(|name| Path::new(&format!("/dev/block/by-name/{name}{slot_suffix}")).exists())
            .map(ToString::to_string)
            .collect()
    }
}

#[cfg(target_os = "android")]
pub use android::*;
