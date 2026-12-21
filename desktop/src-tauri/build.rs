use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn git_head(repo: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .map_err(|e| format!("无法执行 git rev-parse HEAD：{e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse HEAD 失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn read_engine_version(repo: &Path) -> Result<String, String> {
    let path = repo.join("config").join("settings.py");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("无法读取 {}：{e}", path.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("VERSION") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let value = rest.trim().trim_matches('"');
                if !value.is_empty() {
                    return Ok(value.to_string());
                }
            }
        }
    }
    Err(format!("无法从 {} 解析 VERSION", path.display()))
}

fn read_build_info(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "[build-gate] 缺少引擎构建信息 {}（{e}）。请通过 npm run tauri build（会自动执行 engine:build）或先运行 scripts/build_desktop_engine.py",
            path.display()
        )
    });
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("[build-gate] build_info.json 解析失败（{}）：{e}", path.display()))
}

fn main() {
    // 单 exe 发布：把 PyInstaller 引擎（ruoyi-scan-engine.exe）与 build_info.json 在编译期嵌入壳二进制。
    //
    // 发布门禁（build-gate）：
    //   - 引擎 exe 的 SHA256 / 大小必须与 build_info.json 一致；
    //   - build_info.git_head 必须等于当前 git HEAD（防止旧产物/跨提交产物被打包）；
    //   - 资源副本 desktop/src-tauri/resources/build_info.json 必须与引擎构建信息一致；
    //   - 校验通过后把同一份 build_info.json 写入 OUT_DIR，lib.rs include_str! 嵌入二进制，
    //     scripts/verify_desktop_build_info.py 可在发布前校验壳/引擎来自同一次构建。
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let out_path = std::path::PathBuf::from(&out_dir);
    let embedded = out_path.join("embedded_engine.bin");
    let embedded_info = out_path.join("embedded_build_info.json");

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.join("../..");
    let engine = manifest_dir.join("../engine/dist/ruoyi-scan-engine.exe");
    let build_info = manifest_dir.join("../engine/dist/build_info.json");
    let resource_info = manifest_dir.join("resources/build_info.json");

    if engine.is_file() {
        let info = read_build_info(&build_info);
        let required = [
            "git_head",
            "engine_build_time",
            "engine_sha256",
            "engine_size",
            "engine_version",
        ];
        for key in required {
            if info.get(key).is_none() {
                panic!("[build-gate] build_info.json 缺少字段 {key}");
            }
        }
        let expected_sha = info["engine_sha256"].as_str().unwrap_or("");
        let expected_size = info["engine_size"].as_u64().unwrap_or(0);
        let expected_head = info["git_head"].as_str().unwrap_or("");
        // 版本门禁：旧版本 build_info（如 2.5.0）在 2.6.0 源码下即使 SHA/git 巧合一致也必须拦截
        let expected_engine_version = read_engine_version(&repo_root)
            .unwrap_or_else(|e| panic!("[build-gate] {e}"));
        let info_engine_version = info["engine_version"].as_str().unwrap_or("");
        if info_engine_version != expected_engine_version {
            panic!(
                "[build-gate] engine_version 与当前源码不一致：build_info={} 期望={}（旧引擎，请重新运行 scripts/build_desktop_engine.py）",
                info_engine_version, expected_engine_version
            );
        }
        let info_shell_version = info["shell_version"].as_str().unwrap_or("");
        if info_shell_version != env!("CARGO_PKG_VERSION") {
            panic!(
                "[build-gate] shell_version 与当前壳版本不一致：build_info={} 期望={}（请重新构建引擎/安装包）",
                info_shell_version,
                env!("CARGO_PKG_VERSION")
            );
        }

        let src_len = std::fs::metadata(&engine)
            .unwrap_or_else(|e| panic!("[build-gate] 无法读取引擎产物元数据 {}：{e}", engine.display()))
            .len();
        const MIN_ENGINE_BYTES: u64 = 1_000_000;
        if src_len < MIN_ENGINE_BYTES {
            panic!(
                "[build-gate] 引擎产物疑似不完整（{} 字节 < {} 字节），请重新构建 {}",
                src_len,
                MIN_ENGINE_BYTES,
                engine.display()
            );
        }
        if expected_size != src_len {
            panic!(
                "[build-gate] 引擎大小与 build_info 不一致：build_info={} 实际={}（旧产物？请重新运行 npm run engine:build）",
                expected_size, src_len
            );
        }
        let bytes = std::fs::read(&engine)
            .unwrap_or_else(|e| panic!("[build-gate] 读取引擎产物失败 {}：{e}", engine.display()));
        let actual_sha = sha256_hex(&bytes);
        if expected_sha.is_empty() || actual_sha != expected_sha {
            panic!(
                "[build-gate] 引擎 SHA256 与 build_info 不一致：build_info={} 实际={}（请重新构建引擎）",
                expected_sha, actual_sha
            );
        }
        let actual_head = git_head(&repo_root).unwrap_or_else(|e| panic!("[build-gate] {e}"));
        if expected_head.is_empty() || actual_head != expected_head {
            panic!(
                "[build-gate] 引擎构建提交与当前 git HEAD 不一致：build_info={} 当前={}（旧引擎，禁止打包）",
                expected_head, actual_head
            );
        }

        // 资源副本必须同步；否则安装包内 build_info.json 会与壳内嵌信息不一致
        let res_text = std::fs::read_to_string(&resource_info).unwrap_or_else(|e| {
            panic!(
                "[build-gate] 缺少资源副本 {}（{e}）；请重新运行 scripts/build_desktop_engine.py",
                resource_info.display()
            )
        });
        let res_json: serde_json::Value = serde_json::from_str(&res_text)
            .unwrap_or_else(|e| panic!("[build-gate] 资源 build_info.json 解析失败：{e}"));
        if res_json != info {
            panic!(
                "[build-gate] 资源 build_info 与引擎 build_info 不一致：{}",
                resource_info.display()
            );
        }

        let copied = std::fs::copy(&engine, &embedded).expect("failed to copy engine into OUT_DIR");
        if copied != src_len {
            panic!("[build-gate] 引擎复制不完整：{} / {} 字节", copied, src_len);
        }
        std::fs::write(&embedded_info, std::fs::read_to_string(&build_info).unwrap())
            .expect("failed to write embedded build info");
        println!(
            "cargo:warning=嵌入引擎 {} ({} MB, sha256={}, git={})",
            engine.display(),
            src_len / 1024 / 1024,
            actual_sha,
            &actual_head[..actual_head.len().min(12)]
        );
    } else {
        if std::env::var("PROFILE").unwrap_or_default() == "release" {
            panic!(
                "[build-gate] release 构建缺少引擎产物 {}；请运行 npm run tauri build（会先执行 engine:build）",
                engine.display()
            );
        }
        // 仅 debug 开发模式允许占位（回退 python sidecar）；release 必须通过上面的 build-gate
        std::fs::write(&embedded, b"").expect("failed to write placeholder");
        std::fs::write(&embedded_info, br#"{"dev_mode": true}"#)
            .expect("failed to write placeholder build info");
        println!(
            "cargo:warning=未找到引擎产物（desktop/engine/dist/ruoyi-scan-engine.exe），debug 开发模式构建（不嵌入引擎）"
        );
    }
    // 跟踪引擎与构建信息：任一变化都让 build.rs 重新执行
    for path in [&engine, &build_info, &resource_info] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    tauri_build::build()
}
