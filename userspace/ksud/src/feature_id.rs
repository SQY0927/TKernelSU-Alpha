//! Feature ids shared by the feature manager and boot-patch (which also runs on the host).

#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use anyhow::{Result, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FeatureId {
    SuCompat = 0,
    KernelUmount = 1,
    Sulog = 2,
    AdbRoot = 3,
    SelinuxHide = 4,
    // 5 was webview_zygote_umount (v3.3.0), keep it unused so stale configs don't apply
    ShellSuAdbOnly = 6,
    HideKallsyms = 7,
    SuCompatPath = 8,
    // 9 was hide_cmdline (this branch), removed in favour of SUSFS. Keep the
    // number unused so it is not recycled.
    HideProcModules = 10,
    AvcSilent = 11,
    SuCompatPathStatx = 12,
    SuCompatPathFaccessat = 13,
    SuCompatPathFaccessat2 = 14,
    SuCompatPathNewfstatat = 15,
    SepolicyRules = 16,
    TaskSchedHide = 17,
    DomainHide = 18,
    HideProc = 19,
    HideFile = 20,
    HideProbe = 21,
    HideDmesg = 22,
    HideAudit = 23,
}

impl FeatureId {
    pub const ALL: [Self; 21] = [
        Self::SuCompat,
        Self::KernelUmount,
        Self::Sulog,
        Self::AdbRoot,
        Self::SelinuxHide,
        Self::ShellSuAdbOnly,
        Self::HideKallsyms,
        Self::SuCompatPath,
        Self::HideProcModules,
        Self::SuCompatPathStatx,
        Self::SuCompatPathFaccessat,
        Self::SuCompatPathFaccessat2,
        Self::SuCompatPathNewfstatat,
        Self::SepolicyRules,
        Self::TaskSchedHide,
        Self::DomainHide,
        Self::HideProc,
        Self::HideFile,
        Self::HideProbe,
        Self::HideDmesg,
        Self::HideAudit,
    ];

    pub const fn from_u32(id: u32) -> Option<Self> {
        match id {
            0 => Some(Self::SuCompat),
            1 => Some(Self::KernelUmount),
            2 => Some(Self::Sulog),
            3 => Some(Self::AdbRoot),
            4 => Some(Self::SelinuxHide),
            6 => Some(Self::ShellSuAdbOnly),
            7 => Some(Self::HideKallsyms),
            8 => Some(Self::SuCompatPath),
            10 => Some(Self::HideProcModules),
            11 => Some(Self::AvcSilent),
            12 => Some(Self::SuCompatPathStatx),
            13 => Some(Self::SuCompatPathFaccessat),
            14 => Some(Self::SuCompatPathFaccessat2),
            15 => Some(Self::SuCompatPathNewfstatat),
            16 => Some(Self::SepolicyRules),
            17 => Some(Self::TaskSchedHide),
            18 => Some(Self::DomainHide),
            19 => Some(Self::HideProc),
            20 => Some(Self::HideFile),
            21 => Some(Self::HideProbe),
            22 => Some(Self::HideDmesg),
            23 => Some(Self::HideAudit),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::SuCompat => "su_compat",
            Self::KernelUmount => "kernel_umount",
            Self::Sulog => "sulog",
            Self::AdbRoot => "adb_root",
            Self::SelinuxHide => "selinux_hide",
            Self::ShellSuAdbOnly => "shell_su_adb_only",
            Self::HideKallsyms => "hide_kallsyms",
            Self::SuCompatPath => "su_compat_path",
            Self::HideProcModules => "hide_proc_modules",
            Self::AvcSilent => "avc_silent",
            Self::SuCompatPathStatx => "su_compat_path_statx",
            Self::SuCompatPathFaccessat => "su_compat_path_faccessat",
            Self::SuCompatPathFaccessat2 => "su_compat_path_faccessat2",
            Self::SuCompatPathNewfstatat => "su_compat_path_newfstatat",
            Self::SepolicyRules => "sepolicy_rules",
            Self::TaskSchedHide => "task_setsched_hide",
            Self::DomainHide => "domain_hide",
            Self::HideProc => "hide_proc",
            Self::HideFile => "hide_file",
            Self::HideProbe => "hide_probe",
            Self::HideDmesg => "hide_dmesg",
            Self::HideAudit => "hide_audit",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::SuCompat => {
                "SU Compatibility Mode - allows authorized apps to gain root via traditional 'su' command"
            }
            Self::KernelUmount => {
                "Kernel Umount - controls whether kernel automatically unmounts modules when not needed"
            }
            Self::Sulog => {
                "SU Log - streams kernel sulog events to userspace and persists them to disk"
            }
            Self::AdbRoot => "ADB Root - Enable adbd root",
            Self::SelinuxHide => {
                "SELinux Hide - sanitize /sys/fs/selinux access results for app UIDs"
            }
            Self::ShellSuAdbOnly => {
                "Shell SU ADB Only - when shell is granted root, additionally require the process to be spawned by adbd or a TKernelSU root process (ksu domain)"
            }
            Self::HideKallsyms => "Hide Kallsyms - sanitize /proc/kallsyms reads for unprivileged UIDs",
            Self::SuCompatPath => {
                "SU Path Masquerade - report /system/bin/su as present for stat/access syscalls so PATH lookups and tests succeed"
            }
            Self::HideProcModules => {
                "Hide Proc Modules - drop the kernelsu module line from /proc/modules, matching /sys/module hiding"
            }
            Self::AvcSilent => {
                "AVC Silent - drop denied audit records for vendor_hal_perf_default -> ksu, and for ksu as source"
            }
            Self::SuCompatPathStatx => {
                "SU Path Masquerade (statx) - report /system/bin/su as present for statx()"
            }
            Self::SuCompatPathFaccessat => {
                "SU Path Masquerade (faccessat) - report /system/bin/su as present for faccessat()"
            }
            Self::SuCompatPathFaccessat2 => {
                "SU Path Masquerade (faccessat2) - report /system/bin/su as present for faccessat2()"
            }
            Self::SuCompatPathNewfstatat => {
                "SU Path Masquerade (newfstatat) - report /system/bin/su as present for newfstatat()"
            }
            Self::SepolicyRules => {
                "SELinux Allow List - apply the fixed-path editable allow list in userspace at boot"
            }
            Self::TaskSchedHide => {
                "task_setscheduler Hide - hide ksu-domain tasks from apps that cannot see other processes (ESRCH/ENOENT, no AVC)"
            }
            Self::DomainHide => {
                "Domain Hide - hide ksu-domain processes and proc entries from ordinary apps (ESRCH/ENOENT, no AVC)"
            }
            Self::HideProc => {
                "Hide Proc (system identity) - also hide ksu-domain /proc entries from uid<10000 system processes"
            }
            Self::HideFile => {
                "Hide Files (system identity) - also hide /data/adb, ksud binaries and /sys/module entries from system processes"
            }
            Self::HideProbe => {
                "Hide Probe Syscalls (system identity) - also return ESRCH for pid-probing syscalls from system processes"
            }
            Self::HideDmesg => {
                "Hide dmesg (system identity) - also block syslog()/dmesg reads for system processes"
            }
            Self::HideAudit => {
                "Hide Audit Log - append hidden-access records to /data/adb/ksu/hide_audit_<cat>.log (reset on boot)"
            }
        }
    }
}

pub fn parse_feature_id(name: &str) -> Result<FeatureId> {
    match name {
        "su_compat" | "0" => Ok(FeatureId::SuCompat),
        "kernel_umount" | "1" => Ok(FeatureId::KernelUmount),
        "sulog" | "2" => Ok(FeatureId::Sulog),
        "adb_root" | "3" => Ok(FeatureId::AdbRoot),
        "selinux_hide" | "4" => Ok(FeatureId::SelinuxHide),
        "shell_su_adb_only" | "6" => Ok(FeatureId::ShellSuAdbOnly),
        "hide_kallsyms" | "7" => Ok(FeatureId::HideKallsyms),
        "su_compat_path" | "8" => Ok(FeatureId::SuCompatPath),
        "hide_proc_modules" | "10" => Ok(FeatureId::HideProcModules),
        "avc_silent" | "11" => Ok(FeatureId::AvcSilent),
        "su_compat_path_statx" | "12" => Ok(FeatureId::SuCompatPathStatx),
        "su_compat_path_faccessat" | "13" => Ok(FeatureId::SuCompatPathFaccessat),
        "su_compat_path_faccessat2" | "14" => Ok(FeatureId::SuCompatPathFaccessat2),
        "su_compat_path_newfstatat" | "15" => Ok(FeatureId::SuCompatPathNewfstatat),
        "sepolicy_rules" | "16" => Ok(FeatureId::SepolicyRules),
        "task_setsched_hide" | "17" => Ok(FeatureId::TaskSchedHide),
        "domain_hide" | "18" => Ok(FeatureId::DomainHide),
        "hide_proc" | "19" => Ok(FeatureId::HideProc),
        "hide_file" | "20" => Ok(FeatureId::HideFile),
        "hide_probe" | "21" => Ok(FeatureId::HideProbe),
        "hide_dmesg" | "22" => Ok(FeatureId::HideDmesg),
        "hide_audit" | "23" => Ok(FeatureId::HideAudit),
        _ => bail!("Unknown feature: {name}"),
    }
}
