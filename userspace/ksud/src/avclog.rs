use anyhow::{Context, Result};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

use crate::defs::{DAEMON_PATH, WORKING_DIR};
use crate::feature_id::FeatureId;

/// 独立的 AVC 展示日志：每行是内核 AVC 原文（dmesg -w -r 输出，原样照抄）。
const AVCLOG_PATH: &str = const_format::concatcp!(WORKING_DIR, "avc_ksu.log");
const AVCLOG_LOCK_PATH: &str = const_format::concatcp!(WORKING_DIR, "avclogd.lock");
const AVCLOG_MATCH_TARGET: &str = "tcontext=u:r:ksu:s0";
const AVCLOG_MAX_SIZE: u64 = 1024 * 1024; // 单文件 1 MiB
const AVCLOG_ROTATIONS: u32 = 2; // 保留 .1 / .2

fn rotate_locked() {
    for index in (1..AVCLOG_ROTATIONS).rev() {
        let from = format!("{AVCLOG_PATH}.{index}");
        let to = format!("{AVCLOG_PATH}.{}", index + 1);
        let _ = std::fs::rename(from, to);
    }
    let _ = std::fs::rename(AVCLOG_PATH, format!("{AVCLOG_PATH}.1"));
}

/// 开机即清空：不跨重启保留。
fn clear_avclog_files() {
    for index in 1..=AVCLOG_ROTATIONS {
        let _ = std::fs::remove_file(format!("{AVCLOG_PATH}.{index}"));
    }
    let _ = std::fs::File::create(AVCLOG_PATH);
}

/// 开机自举：清空上一轮日志并启动一次持续抓取，单次运行内按大小轮转。
pub fn run_avclogd() -> Result<()> {
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(AVCLOG_LOCK_PATH)
        .context("open avclogd lock")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        log::info!("avclogd already running, skip");
        return Ok(());
    }

    // 不跨重启保留：清空主文件与所有轮转文件
    clear_avclog_files();

    let mut child = Command::new("dmesg")
        .args(["-w", "-r"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawn dmesg -w -r")?;

    let stdout = child.stdout.take().context("dmesg stdout unavailable")?;
    let mut file = OpenOptions::new()
        .append(true)
        .open(AVCLOG_PATH)
        .context("open avclog")?;
    let mut size = 0u64;

    for line in BufReader::new(stdout).lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        // 只收 AVC 拒绝且目标是 ksu 域的行；行内容原样写入，不改写
        if !line.contains("avc:") || !line.contains("denied") || !line.contains(AVCLOG_MATCH_TARGET) {
            continue;
        }

        let write_len = line.len() as u64 + 1;
        if size + write_len > AVCLOG_MAX_SIZE {
            rotate_locked();
            file = OpenOptions::new()
                .append(true)
                .open(AVCLOG_PATH)
                .context("reopen avclog")?;
            size = 0;
        }

        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        size += write_len;
    }

    let _ = child.wait();
    Ok(())
}

/// 是否已有 avclogd 实例持有运行锁。
fn daemon_running() -> bool {
    // 锁文件都没生成过，说明本机还没有实例跑过，不必留下新文件
    if !std::path::Path::new(AVCLOG_LOCK_PATH).exists() {
        return false;
    }

    let Ok(lock) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(AVCLOG_LOCK_PATH)
    else {
        return false;
    };

    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return true;
    }
    // 抢到锁说明没有实例在跑，立刻释放，交给真正的守护进程去持有
    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    false
}

/// 开机清空上一轮日志（不跨重启保留）。
///
/// 已有 avclogd 在跑（例如软重启后再次进入开机阶段）时不动文件，
/// 避免截断活动日志后在 append 偏移上留下空洞。
pub fn prepare_boot_log() {
    if daemon_running() {
        return;
    }
    clear_avclog_files();
}

/// feature 开启时，在开机阶段拉起一个独立的 avclogd 进程。
pub fn ensure_avclogd_running() {
    if daemon_running() {
        log::info!("avclogd already running, skip");
        return;
    }

    // 没有实例在跑，本轮开机先清空上一轮日志
    clear_avclog_files();

    let enabled = crate::ksucalls::get_feature(FeatureId::TaskSchedHide as u32)
        .is_ok_and(|state| state.supported && state.value != 0);
    if !enabled {
        log::info!("task_setsched_hide disabled, skip avclogd");
        return;
    }

    use std::os::unix::process::CommandExt;
    match Command::new(DAEMON_PATH)
        .arg("avclogd")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
    {
        Ok(_) => log::info!("avclogd spawned"),
        Err(err) => log::warn!("failed to spawn avclogd: {err}"),
    }
}
