use crate::sulog;
use anyhow::{Context, Result, bail};
use const_format::concatcp;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::defs;
use crate::feature_id::{FeatureId, parse_feature_id};

const FEATURE_CONFIG_PATH: &str = concatcp!(defs::WORKING_DIR, ".feature_config");
#[allow(clippy::unreadable_literal)]
const FEATURE_MAGIC: u32 = 0x7f4b5355;
const FEATURE_VERSION: u32 = 1;

// 本次开机是否已经应用过固定路径允许清单，避免开机阶段重复换策略。
static SEPOLICY_RULES_APPLIED: AtomicBool = AtomicBool::new(false);
static DOMAIN_HIDE_RULES_APPLIED: AtomicBool = AtomicBool::new(false);

fn on_feature_applied(feature_id: FeatureId, value: u64) -> Result<()> {
    if feature_id == FeatureId::Sulog
        && value != 0
        && let Err(err) = sulog::ensure_sulogd_running()
    {
        log::warn!("failed to ensure sulogd is running after feature init: {err:#}");
    }

    if feature_id == FeatureId::SepolicyRules && value != 0 {
        let count = crate::sepolicy::bootstrap_allowlist_default()
            .context("sepolicy_rules: apply allow list failed")?;
        SEPOLICY_RULES_APPLIED.store(true, Ordering::Relaxed);
        log::info!("sepolicy_rules: applied {count} allow rule(s)");
    }

    if feature_id == FeatureId::DomainHide && value != 0 {
        let count = crate::domain_hide::bootstrap_default()
            .context("domain_hide: apply rules failed")?;
        DOMAIN_HIDE_RULES_APPLIED.store(true, Ordering::Relaxed);
        log::info!("domain_hide: applied {count} dontaudit rule(s)");
    }

    // 运行期开启窄路隐藏时也要拉起 AVC 日志抓取，不必等到下次开机
    if feature_id == FeatureId::TaskSchedHide && value != 0 {
        crate::avclog::ensure_avclogd_running();
    }

    Ok(())
}

fn set_kernel_feature(feature_id: FeatureId, value: u64) -> Result<()> {
    let previous = crate::ksucalls::get_feature(feature_id as u32)
        .with_context(|| format!("Failed to get feature {} before update", feature_id.name()))?
        .value;
    crate::ksucalls::set_feature(feature_id as u32, value)
        .with_context(|| format!("Failed to set feature {} to {value}", feature_id.name()))?;

    if let Err(err) = on_feature_applied(feature_id, value) {
        if let Err(rollback_err) = crate::ksucalls::set_feature(feature_id as u32, previous) {
            log::error!(
                "Failed to roll back feature {} after userspace setup failed: {rollback_err:#}",
                feature_id.name()
            );
        }
        return Err(err);
    }

    Ok(())
}

fn is_forced(id: u32) -> bool {
    crate::ksucalls::get_feature(id).is_ok_and(|state| state.forced)
}

pub fn load_binary_config() -> Result<HashMap<u32, u64>> {
    let path = Path::new(FEATURE_CONFIG_PATH);
    if !path.exists() {
        log::info!("Feature config not found, using defaults");
        return Ok(HashMap::new());
    }

    let mut file = File::open(path).with_context(|| "Failed to open feature config")?;

    let mut magic_buf = [0u8; 4];
    file.read_exact(&mut magic_buf)
        .with_context(|| "Failed to read magic")?;
    let magic = u32::from_le_bytes(magic_buf);

    if magic != FEATURE_MAGIC {
        bail!("Invalid feature config magic: expected 0x{FEATURE_MAGIC:08x}, got 0x{magic:08x}");
    }

    let mut version_buf = [0u8; 4];
    file.read_exact(&mut version_buf)
        .with_context(|| "Failed to read version")?;
    let version = u32::from_le_bytes(version_buf);

    if version != FEATURE_VERSION {
        bail!(
            "Feature config version mismatch: expected {FEATURE_VERSION}, got {version}"
        );
    }

    let mut count_buf = [0u8; 4];
    file.read_exact(&mut count_buf)
        .with_context(|| "Failed to read count")?;
    let count = u32::from_le_bytes(count_buf);

    let mut features = HashMap::new();
    for _ in 0..count {
        let mut id_buf = [0u8; 4];
        let mut value_buf = [0u8; 8];

        file.read_exact(&mut id_buf)
            .with_context(|| "Failed to read feature id")?;
        file.read_exact(&mut value_buf)
            .with_context(|| "Failed to read feature value")?;

        let id = u32::from_le_bytes(id_buf);
        let value = u64::from_le_bytes(value_buf);

        // 旧版 HAL AVC 档位开关已移除：忽略历史持久档位，回落到内核默认
        if id == FeatureId::AvcSilent as u32 {
            log::info!("Ignore retired feature id {id} from config");
            continue;
        }

        features.insert(id, value);
    }

    log::info!("Loaded {} features from config", features.len());
    Ok(features)
}

static FEATURE_CONFIG_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn save_binary_config(features: &HashMap<u32, u64>) -> Result<()> {
    crate::utils::ensure_dir_exists(Path::new(defs::WORKING_DIR))?;

    let path = Path::new(FEATURE_CONFIG_PATH);
    // Write and sync a separate file before replacing the old config. The temp
    // name is unique to this process and attempt; create_new rejects collisions.
    let (temp_path, mut file) = (0..100)
        .find_map(|_| {
            let seq = FEATURE_CONFIG_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_path = Path::new(defs::WORKING_DIR)
                .join(format!(".feature_config.{}.{seq}.tmp", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path)
            {
                Ok(file) => Some(Ok((temp_path, file))),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(err) => Some(Err(err).with_context(|| {
                    format!("Failed to create temporary feature config {}", temp_path.display())
                })),
            }
        })
        .ok_or_else(|| anyhow::anyhow!("Failed to allocate temporary feature config"))??;

    let write_result = (|| -> Result<()> {
        file.write_all(&FEATURE_MAGIC.to_le_bytes())
            .with_context(|| "Failed to write magic")?;

        file.write_all(&FEATURE_VERSION.to_le_bytes())
            .with_context(|| "Failed to write version")?;

        let count = features.len() as u32;
        file.write_all(&count.to_le_bytes())
            .with_context(|| "Failed to write count")?;

        for (&id, &value) in features {
            file.write_all(&id.to_le_bytes())
                .with_context(|| format!("Failed to write feature id {id}"))?;
            file.write_all(&value.to_le_bytes())
                .with_context(|| format!("Failed to write feature value for id {id}"))?;
        }

        file.sync_all()
            .with_context(|| "Failed to sync feature config")?;
        Ok(())
    })();

    // Explicitly close before rename: required on Windows and harmless on Android.
    drop(file);
    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }

    // Android/POSIX rename atomically replaces an existing destination.
    if let Err(err) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err).with_context(|| "Failed to replace feature config");
    }

    log::info!("Saved {} features to config", features.len());
    Ok(())
}

pub fn apply_config(features: &HashMap<u32, u64>) {
    log::info!("Applying feature configuration to kernel...");

    let mut applied = 0;
    for (&id, &value) in features {
        if is_forced(id) {
            log::info!("Skip feature {id}: forced by boot config");
            continue;
        }
        match FeatureId::from_u32(id) {
            Some(feature_id) => match set_kernel_feature(feature_id, value) {
                Ok(()) => {
                    log::info!("Set feature {} to {value}", feature_id.name());
                    applied += 1;
                }
                Err(e) => {
                    log::warn!("Failed to set feature {}: {e}", feature_id.name());
                }
            },
            None => match crate::ksucalls::set_feature(id, value) {
                Ok(()) => {
                    log::info!("Set feature {id} to {value}");
                    applied += 1;
                }
                Err(e) => {
                    log::warn!("Failed to set feature {id}: {e}");
                }
            },
        }
    }

    log::info!("Applied {applied} features successfully");
}

/// 默认开启或配置里已开启时，在开机阶段应用一次固定路径允许清单。
///
/// 解析和校验都在用户态完成；这里只在 feature 处于开启状态时读文件并应用。
pub fn apply_sepolicy_rules_default_if_enabled() {
    if SEPOLICY_RULES_APPLIED.swap(true, Ordering::Relaxed) {
        return;
    }

    let enabled = crate::ksucalls::get_feature(FeatureId::SepolicyRules as u32)
        .is_ok_and(|state| state.supported && state.value != 0);
    if !enabled {
        log::info!("sepolicy_rules: disabled, skip allow list");
        return;
    }

    match crate::sepolicy::bootstrap_allowlist_default() {
        Ok(count) => log::info!("sepolicy_rules: applied {count} allow rule(s) at boot"),
        Err(err) => {
            SEPOLICY_RULES_APPLIED.store(false, Ordering::Relaxed);
            log::warn!("sepolicy_rules: apply allow list failed: {err:#}");
        }
    }
}

pub fn apply_domain_hide_rules_default_if_enabled() {
    if DOMAIN_HIDE_RULES_APPLIED.swap(true, Ordering::Relaxed) {
        return;
    }

    let enabled = crate::ksucalls::get_feature(FeatureId::DomainHide as u32)
        .is_ok_and(|state| state.supported && state.value != 0);
    if !enabled {
        log::info!("domain_hide: disabled, skip dontaudit rules");
        return;
    }

    match crate::domain_hide::bootstrap_default() {
        Ok(count) => log::info!("domain_hide: applied {count} dontaudit rule(s) at boot"),
        Err(err) => {
            DOMAIN_HIDE_RULES_APPLIED.store(false, Ordering::Relaxed);
            log::warn!("domain_hide: apply dontaudit rules failed: {err:#}");
        }
    }
}

pub fn get_feature(id: &str) -> Result<()> {
    let feature_id = parse_feature_id(id)?;
    let state = crate::ksucalls::get_feature(feature_id as u32)
        .with_context(|| format!("Failed to get feature {id}"))?;

    if !state.supported {
        println!("Feature '{id}' is not supported by kernel");
        return Ok(());
    }

    println!("Feature: {} ({})", feature_id.name(), feature_id as u32);
    println!("Description: {}", feature_id.description());
    println!("Value: {}", state.value);
    println!(
        "Status: {}",
        if state.value != 0 {
            "enabled"
        } else {
            "disabled"
        }
    );
    if state.forced {
        println!("Forced: by boot config");
    }

    Ok(())
}

pub fn get_feature_config(id: &str) -> Result<()> {
    let feature_id = parse_feature_id(id)?;

    let features = load_binary_config()?;
    let id_u32 = feature_id as u32;

    println!("Feature: {} ({})", feature_id.name(), id_u32);
    println!("Description: {}", feature_id.description());

    if let Some(value) = features.get(&id_u32) {
        println!("Value: {value}");
        println!(
            "Status: {}",
            if *value != 0 { "enabled" } else { "disabled" }
        );
    } else {
        println!("Not set in config");
    }

    Ok(())
}

pub fn set_feature(id: &str, value: u64) -> Result<()> {
    let feature_id = parse_feature_id(id)?;

    if let Ok(state) = crate::ksucalls::get_feature(feature_id as u32)
        && state.forced
    {
        bail!(
            "Feature '{}' is forced to {} by boot config. Direct modification is not allowed.",
            feature_id.name(),
            state.value
        );
    }

    // Check if this feature is managed by any module
    if let Ok(managed_features_map) = crate::module::get_managed_features() {
        // Find which modules manage this feature
        let managing_modules: Vec<&String> = managed_features_map
            .iter()
            .filter(|(_, features)| features.iter().any(|f| f == feature_id.name()))
            .map(|(module_id, _)| module_id)
            .collect();

        if !managing_modules.is_empty() {
            // Feature is managed, check if caller is an authorized module
            let caller_module = std::env::var("KSU_MODULE").unwrap_or_default();

            if caller_module.is_empty() || !managing_modules.contains(&&caller_module) {
                bail!(
                    "Feature '{}' is managed by module(s): {}. Direct modification is not allowed.",
                    feature_id.name(),
                    managing_modules
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }

            log::info!(
                "Module '{caller_module}' is setting managed feature '{}'",
                feature_id.name()
            );
        }
    }

    set_kernel_feature(feature_id, value)?;

    println!(
        "Feature '{}' set to {value} ({})",
        feature_id.name(),
        if value != 0 { "enabled" } else { "disabled" }
    );

    Ok(())
}

pub fn list_features() {
    println!("Available Features:");
    println!("{}", "=".repeat(80));

    // Get managed features from modules
    let managed_features_map = crate::module::get_managed_features().unwrap_or_default();

    // Build a reverse map: feature_name -> Vec<module_id>
    let mut feature_to_modules: HashMap<String, Vec<String>> = HashMap::new();
    for (module_id, feature_list) in &managed_features_map {
        for feature_name in feature_list {
            feature_to_modules
                .entry(feature_name.clone())
                .or_default()
                .push(module_id.clone());
        }
    }

    for feature_id in &FeatureId::ALL {
        let id = *feature_id as u32;
        let state = crate::ksucalls::get_feature(id).unwrap_or_default();

        let status = if !state.supported {
            "NOT_SUPPORTED".to_string()
        } else if state.value != 0 {
            format!("ENABLED ({})", state.value)
        } else {
            "DISABLED".to_string()
        };

        let managed_by = feature_to_modules.get(feature_id.name());
        let managed_mark = if state.forced {
            " [FORCED]"
        } else if managed_by.is_some() {
            " [MODULE_MANAGED]"
        } else {
            ""
        };

        println!(
            "[{}] {} (ID={}){}",
            status,
            feature_id.name(),
            id,
            managed_mark
        );
        println!("    {}", feature_id.description());

        if let Some(modules) = managed_by {
            println!(
                "    ⚠️  Managed by module(s): {} (forced to 0 on initialization)",
                modules.join(", ")
            );
        }

        println!();
    }
}

pub fn load_config_and_apply() -> Result<()> {
    let features = load_binary_config()?;

    if features.is_empty() {
        println!("No features found in config file");
        return Ok(());
    }

    apply_config(&features);
    println!("Feature configuration loaded and applied");
    Ok(())
}

pub fn save_config() -> Result<()> {
    // Keep persisted values of forced features, they are in effect again once
    // the boot config no longer forces them.
    let mut features = load_binary_config().unwrap_or_default();

    for feature_id in &FeatureId::ALL {
        let id = *feature_id as u32;
        if let Ok(state) = crate::ksucalls::get_feature(id)
            && state.supported
            && !state.forced
        {
            features.insert(id, state.value);
            log::info!("Saved feature {} = {}", feature_id.name(), state.value);
        }
    }

    save_binary_config(&features)?;
    println!(
        "Current feature states saved to config file ({} features)",
        features.len()
    );
    Ok(())
}

pub fn check_feature(id: &str) -> Result<()> {
    let feature_id = parse_feature_id(id)?;

    // Forced by boot config takes precedence over module management
    if crate::ksucalls::get_feature(feature_id as u32).is_ok_and(|state| state.forced) {
        println!("forced");
        return Ok(());
    }

    // Check if this feature is managed by any module
    let managed_features_map = crate::module::get_managed_features().unwrap_or_default();
    let is_managed = managed_features_map
        .values()
        .any(|features| features.iter().any(|f| f == feature_id.name()));

    if is_managed {
        println!("managed");
        return Ok(());
    }

    // Check if the feature is supported by kernel
    let state = crate::ksucalls::get_feature(feature_id as u32)
        .with_context(|| format!("Failed to get feature {id}"))?;

    if state.supported {
        println!("supported");
    } else {
        println!("unsupported");
    }

    Ok(())
}

/// Forced features are applied by the kernel itself, only do the userspace part.
/// Normal boot and late-load call this regardless of the persisted config.
/// Safe mode returns before this call: forced features' userspace rules are not
/// loaded in safe mode (even though the kernel still forces the features).
pub fn init_forced_features() {
    for feature_id in FeatureId::ALL {
        if let Ok(state) = crate::ksucalls::get_feature(feature_id as u32)
            && state.forced
        {
            log::info!(
                "Feature '{}' is forced to {} by boot config, skip loading",
                feature_id.name(),
                state.value
            );
            if let Err(err) = on_feature_applied(feature_id, state.value) {
                log::warn!(
                    "Feature '{}' forced userspace rules failed: {err:#}",
                    feature_id.name()
                );
            }
        }
    }
}

pub fn init_features() -> Result<()> {
    log::info!("Initializing features from config...");

    let features = load_binary_config()?;

    // Get managed features from active modules and skip them during init
    let mut managed_feature_ids = HashSet::new();
    if let Ok(managed_features_map) = crate::module::get_managed_features() {
        if !managed_features_map.is_empty() {
            log::info!(
                "Found {} modules managing features",
                managed_features_map.len()
            );

            // Skip applying managed features, but keep their persisted values
            // so removing the module later restores the user's preference.
            for (module_id, feature_list) in &managed_features_map {
                log::info!(
                    "Module '{module_id}' manages {} feature(s)",
                    feature_list.len()
                );

                for feature_name in feature_list {
                    if let Ok(feature_id) = parse_feature_id(feature_name) {
                        let feature_id_u32 = feature_id as u32;
                        managed_feature_ids.insert(feature_id_u32);
                        if features.contains_key(&feature_id_u32) {
                            log::info!(
                                "  - Skipping managed feature '{feature_name}' (controlled by module: {module_id})",
                            );
                        } else {
                            log::info!(
                                "  - Feature '{feature_name}' is managed by module '{module_id}', skipping",
                            );
                        }
                    } else {
                        log::warn!(
                            "  - Unknown managed feature '{feature_name}' from module '{module_id}', ignoring",
                        );
                    }
                }
            }
        }
    } else {
        log::warn!(
            "Failed to get managed features from modules, continuing with normal initialization"
        );
    }

    let features_to_apply: HashMap<u32, u64> = features
        .iter()
        .filter(|(id, _)| !managed_feature_ids.contains(id))
        .map(|(&id, &value)| (id, value))
        .collect();
    if features_to_apply.is_empty() {
        log::info!("No features to apply, skipping initialization");
        return Ok(());
    }

    apply_config(&features_to_apply);

    // Persist the original map, including module-managed user preferences.
    save_binary_config(&features)?;
    log::info!("Saved feature configuration to file");

    Ok(())
}
