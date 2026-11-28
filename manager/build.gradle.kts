plugins {
    alias(libs.plugins.agp.app) apply false
    alias(libs.plugins.kotlin) apply false
    alias(libs.plugins.compose.compiler) apply false
}

// Version: mirror the upstream KernelSU release without depending on git.
// The repository-root Version.txt holds two lines: a positive integer versionCode
// (at most 2100000000) and a non-empty versionName. The Gradle root project is
// manager/, so the file is one level above it. CRs and a leading UTF-8 BOM are
// stripped before validation. If either line is invalid the whole file is
// discarded and the fixed values are used.
val versionFallbackCode = 32680110
val versionFallbackName = "Beta1.1.0"
val versionFile = rootProject.projectDir.parentFile?.resolve("Version.txt")

val (managerVersionCode, managerVersionName) = run {
    if (versionFile == null || !versionFile.isFile) {
        logger.warn("Version.txt not found at ${versionFile ?: "the repository root"}; using fallback $versionFallbackCode / $versionFallbackName")
        return@run versionFallbackCode to versionFallbackName
    }
    val text = runCatching { versionFile.readText(Charsets.UTF_8) }.getOrElse { error ->
        logger.warn("Cannot read Version.txt (${error.message}); using fallback $versionFallbackCode / $versionFallbackName")
        return@run versionFallbackCode to versionFallbackName
    }
    val lines = text.replace("\r", "").removePrefix("\uFEFF").split("\n")
    val code = lines.getOrNull(0)?.trim()?.toIntOrNull()
    val name = lines.getOrNull(1)?.trim()
    if (code == null || code < 1 || code > 2_100_000_000) {
        logger.warn("Version.txt is invalid (versionCode must be an integer in 1..2100000000); using fallback $versionFallbackCode / $versionFallbackName")
        versionFallbackCode to versionFallbackName
    } else if (name.isNullOrEmpty()) {
        logger.warn("Version.txt is invalid (versionName is missing or empty); using fallback $versionFallbackCode / $versionFallbackName")
        versionFallbackCode to versionFallbackName
    } else {
        code to name
    }
}

extra["androidMinSdkVersion"] = 31
extra["androidTargetSdkVersion"] = 37
extra["androidCompileSdkVersion"] = 37
extra["androidCompileSdkVersionMinor"] = 0
extra["androidBuildToolsVersion"] = "37.0.0"
extra["androidCompileNdkVersion"] = libs.versions.ndk.get()
extra["androidSourceCompatibility"] = JavaVersion.VERSION_21
extra["androidTargetCompatibility"] = JavaVersion.VERSION_21
extra["managerVersionCode"] = managerVersionCode
extra["managerVersionName"] = managerVersionName
