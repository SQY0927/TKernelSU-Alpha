use anyhow::{Context, Result, bail};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown};
use std::path::Path;

use crate::defs;
use crate::feature_id::FeatureId;
use crate::sepolicy::{NormalPerm, parse_normal_perm};

const DOMAIN_HIDE_RULES_TEMPLATE: &str = "\
# TKernelSU 域隐藏审计规则
#
# 这些 dontaudit 规则只补充隐藏内核 hook 未覆盖到的 AVC，不授予任何权限。
# 一行一条，语法：dontaudit <普通应用域> ksu <类> <权限>;
# 源只接受 untrusted_app / isolated_app 及其数字后缀域；目标只接受 ksu。
# 修改后执行 `ksud domain-hide apply-rules`，或下次开机自动加载。
#
# dontaudit untrusted_app ksu process getattr;
# dontaudit isolated_app ksu file read;
";

fn is_app_domain(domain: &str) -> bool {
    ["untrusted_app", "isolated_app"]
        .iter()
        .any(|base| {
            domain == *base
                || domain.strip_prefix(base).is_some_and(|suffix| {
                    suffix.strip_prefix('_').is_some_and(|digits| {
                        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                    })
                })
        })
}

fn parse_rules(input: &str) -> Result<Vec<NormalPerm<'_>>> {
    let mut statements = Vec::new();

    for (index, raw_line) in input.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let line = line.strip_suffix(';').map(str::trim).unwrap_or(line);
        if line.is_empty() {
            continue;
        }

        let perm = match parse_normal_perm(line) {
            Ok(perm) => perm,
            Err(err) => bail!("line {}: {err:#}", index + 1),
        };
        if perm.op != "dontaudit" {
            bail!("line {}: only 'dontaudit' is permitted, got '{}'", index + 1, perm.op);
        }
        if perm.source.iter().any(|source| !is_app_domain(source)) {
            bail!("line {}: source must be an ordinary app domain", index + 1);
        }
        if perm.target.as_slice() != ["ksu"] {
            bail!("line {}: target must be exactly ksu", index + 1);
        }
        statements.push(perm);
    }

    Ok(statements)
}

fn ensure_template(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }

    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
        Ok(mut file) => {
            file.write_all(DOMAIN_HIDE_RULES_TEMPLATE.as_bytes())
                .with_context(|| format!("Failed to write {}", path.display()))?;
            file.sync_all().ok();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("Failed to chmod {}", path.display()))?;
            if let Err(err) = chown(path, Some(0), Some(0)) {
                log::warn!("domain hide rules chown {} failed: {err}", path.display());
            }
            log::info!("created domain hide rules template {}", path.display());
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err).with_context(|| format!("Failed to create {}", path.display())),
    }

    Ok(())
}

const MAX_RULES_FILE_SIZE: u64 = 1024 * 1024;

fn read_rules_file(path: &Path) -> Result<String> {
    // Check without following the final symlink, then use O_NOFOLLOW as well
    // so a path replacement between the check and open cannot bypass it.
    let link_metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("Failed to stat {}", path.display()))?;
    if link_metadata.file_type().is_symlink() {
        bail!("Rules file {} must not be a symlink", path.display());
    }

    // O_NONBLOCK prevents a FIFO swapped in before open from blocking us; the
    // descriptor metadata check below rejects it before any data is read.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to stat opened rules file {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("Rules file {} must be a regular file", path.display());
    }
    if metadata.uid() != 0 {
        bail!("Rules file {} must be owned by root", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        bail!(
            "Rules file {} must not be writable by group or other",
            path.display()
        );
    }
    if metadata.len() > MAX_RULES_FILE_SIZE {
        bail!(
            "Rules file {} exceeds the {MAX_RULES_FILE_SIZE} byte limit",
            path.display()
        );
    }

    // Bound the actual read too, in case the file grew after metadata().
    let mut bytes = Vec::new();
    file.take(MAX_RULES_FILE_SIZE + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    if bytes.len() as u64 > MAX_RULES_FILE_SIZE {
        bail!(
            "Rules file {} exceeds the {MAX_RULES_FILE_SIZE} byte limit",
            path.display()
        );
    }
    String::from_utf8(bytes).with_context(|| format!("Rules file {} is not UTF-8", path.display()))
}

pub fn apply_file<P: AsRef<Path>>(path: P) -> Result<usize> {
    let path = path.as_ref();
    let input = read_rules_file(path)?;
    let statements = parse_rules(&input)?;
    let count = statements.len();
    crate::sepolicy::apply_normal_perms(statements, true)?;
    Ok(count)
}

pub fn bootstrap_default() -> Result<usize> {
    ensure_template(Path::new(defs::DOMAIN_HIDE_RULES_PATH))?;
    apply_default()
}

pub fn apply_default() -> Result<usize> {
    let path = Path::new(defs::DOMAIN_HIDE_RULES_PATH);
    if !path.exists() {
        log::info!("domain hide rules {} not found, skip", path.display());
        return Ok(0);
    }
    let count = apply_file(path)?;
    log::info!("applied {count} domain hide dontaudit rule(s)");
    Ok(count)
}

pub fn print_default() -> Result<()> {
    let path = Path::new(defs::DOMAIN_HIDE_RULES_PATH);
    if !path.exists() {
        println!("Domain hide rules not found: {}", path.display());
        return Ok(());
    }
    println!("{}", read_rules_file(path)?);
    Ok(())
}

pub fn check_rule(rule: &str) -> Result<()> {
    let statements = parse_rules(rule)?;
    if statements.len() != 1 {
        bail!("exactly one dontaudit rule is required");
    }
    println!("valid");
    Ok(())
}

pub fn disable() -> Result<()> {
    crate::ksucalls::set_feature(FeatureId::DomainHide as u32, 0)?;
    println!("domain_hide disabled; 已应用的规则将在重启后撤销");
    log::info!(
        "domain_hide disabled; applied dontaudit rules will only be removed after reboot"
    );
    Ok(())
}
