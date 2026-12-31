// Ruoyi-Scan 桌面端 —— Rust 宿主（单 exe 架构）
//
// 发布形态：一个 Ruoyi-Scan.exe 双击即用，无需安装器、无需 Python。
//   - PyInstaller 冻结的 FastAPI 引擎在编译期嵌入壳二进制（build.rs → OUT_DIR/embedded_engine.bin）
//   - 首次运行自解压到 %LOCALAPPDATA%\Ruoyi-Scan\engine\（版本戳不匹配时覆盖更新）
//   - 拉起引擎（127.0.0.1:8123）→ 退出时回收（正常退出走 Exit 事件；被强杀走 JobObject）
//
// 开发回退：引擎未嵌入（0 字节）时回退 python main.py --serve（仓库根，M1 开发体验）。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::Duration;

#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject,
    JobObjectExtendedLimitInformation, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
// JOBOBJECT_EXTENDED_LIMIT_INFORMATION 与信息类常量同名，别名引入
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION as JOB_EXT_LIMIT_INFO;

use tauri::Manager;
use tauri::RunEvent;

const API_PORT: u16 = 8123;
// desktop/src-tauri 的上级上级 = 仓库根（开发模式定位 main.py）
const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

// 编译期嵌入的引擎字节流（build.rs 复制 engine/dist/ruoyi-scan-engine.exe 到 OUT_DIR）
static EMBEDDED_ENGINE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded_engine.bin"));
// 与引擎同一次构建生成的 build_info.json（build.rs 门禁校验后写入 OUT_DIR）
static EMBEDDED_BUILD_INFO: &str = include_str!(concat!(env!("OUT_DIR"), "/embedded_build_info.json"));

struct BackendChild(Mutex<Option<Child>>);

fn port_open(port: u16) -> bool {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw.trim().trim_start_matches('v').split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    let patch = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    Some((major, minor, patch))
}

fn engine_version_warning(engine_version: &str, shell_version: &str) -> Option<String> {
    match (parse_version(engine_version), parse_version(shell_version)) {
        (Some(engine), Some(shell)) if engine < shell => Some(format!(
            "嵌入引擎版本 {} 低于桌面壳版本 {}，请重新构建引擎/安装包以避免功能缺失",
            engine_version, shell_version
        )),
        _ => None,
    }
}

/// 追加写入启动诊断日志（release GUI 壳 stderr 不可见，落盘便于发布验证/现场排障）
fn append_startup_log(line: &str) {
    use std::io::Write;
    let dir = engine_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("startup.log"))
    {
        let _ = writeln!(file, "{}", line);
    }
}

fn report_embedded_build_info() {
    let Ok(info) = serde_json::from_str::<serde_json::Value>(EMBEDDED_BUILD_INFO) else {
        return;
    };
    if info.get("dev_mode").and_then(|v| v.as_bool()).unwrap_or(false) {
        return;
    }
    let engine_version = info.get("engine_version").and_then(|v| v.as_str()).unwrap_or("");
    let shell_version = env!("CARGO_PKG_VERSION");
    let git_head = info.get("git_head").and_then(|v| v.as_str()).unwrap_or("");
    let build_time = info.get("engine_build_time").and_then(|v| v.as_str()).unwrap_or("");
    let sha256 = info.get("engine_sha256").and_then(|v| v.as_str()).unwrap_or("");
    let line = format!(
        "[ruoyi-scan-desktop] 嵌入引擎构建信息：engine_version={} shell_version={} git={} build_time={} sha256={}",
        engine_version,
        shell_version,
        &git_head[..git_head.len().min(12)],
        build_time,
        sha256
    );
    eprintln!("{}", line);
    append_startup_log(&line);
    if let Some(warning) = engine_version_warning(engine_version, shell_version) {
        let warn_line = format!("[ruoyi-scan-desktop] 警告：{}", warning);
        eprintln!("{}", warn_line);
        append_startup_log(&warn_line);
    }
}

/// 廉价采样校验和（FNV-1a，约每 4KB 取 1 字节）：
/// 版本戳只需识别“壳升级换引擎”，无需每次启动遍历整个引擎（几十~几百 MB）。
fn sample_checksum(data: &[u8]) -> u64 {
    const STRIDE: usize = 4096;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < data.len() {
        h ^= data[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += STRIDE;
    }
    h ^ (data.len() as u64)
}

/// 端口被占用时进一步确认对方是不是本项目的引擎（GET /api/system/health），
/// 避免把外来进程 / 未被 JobObject 回收的残留服务误当自己的后端。
fn engine_healthy(port: u16) -> bool {
    use std::io::{Read, Write};
    let addr: SocketAddr = match format!("127.0.0.1:{}", port).parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET /api/system/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
        }
        _ => false,
    }
}

/// 引擎自解压目录：%LOCALAPPDATA%\Ruoyi-Scan\engine\
#[cfg(windows)]
fn engine_dir() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("Ruoyi-Scan").join("engine"))
        .unwrap_or_else(|_| PathBuf::from("engine"))
}

#[cfg(not(windows))]
fn engine_dir() -> PathBuf {
    std::env::var("HOME")
        .map(|d| PathBuf::from(d).join(".ruoyi-scan").join("engine"))
        .unwrap_or_else(|_| PathBuf::from("engine"))
}

/// 引擎就位：嵌入字节流非空时，解压到用户目录（内容变化时覆盖）。
/// 返回 Some(exe) 表示发布模式引擎可用；None 表示开发模式（未嵌入引擎）。
fn materialize_engine() -> Option<PathBuf> {
    if EMBEDDED_ENGINE.is_empty() {
        eprintln!("[ruoyi-scan-desktop] 未嵌入引擎（开发模式构建），回退 python sidecar");
        return None;
    }
    let dir = engine_dir();
    // 平台区分：Windows 产物带 .exe；非 Windows 下 tie_to_job 为空实现，名字也不再误导
    let exe = dir.join(if cfg!(windows) {
        "ruoyi-scan-engine.exe"
    } else {
        "ruoyi-scan-engine"
    });
    let stamp = dir.join(".engine-stamp");

    // 以「字节数 + 采样校验和」作版本戳：壳升级换引擎时自动覆盖旧解压产物
    let checksum = sample_checksum(EMBEDDED_ENGINE);
    let expected = format!("{}\n{}\n", EMBEDDED_ENGINE.len(), checksum);
    let need_extract = match std::fs::read_to_string(&stamp) {
        Ok(prev) => prev != expected,
        Err(_) => true,
    };
    if need_extract {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            eprintln!("[ruoyi-scan-desktop] 引擎目录创建失败：{:?}（{}）", dir, e);
            return None;
        }
        // 先写临时文件再改名，避免写入中断留下残缺引擎；
        // 临时名带 PID，防止多个壳实例并发解压时互相写坏同一路径
        let tmp = dir.join(format!(".engine.{}.tmp", std::process::id()));
        if std::fs::write(&tmp, EMBEDDED_ENGINE).is_err() {
            eprintln!("[ruoyi-scan-desktop] 引擎自解压失败（目录不可写？）：{:?}", dir);
            return None;
        }
        // std::fs::rename 在 Windows 上等价 MOVEFILE_REPLACE_EXISTING，直接覆盖旧引擎即可；
        // 若旧引擎正被运行中的进程锁定，rename 会失败 → 此时若端口已开则复用现有引擎
        if std::fs::rename(&tmp, &exe).is_err() {
            let _ = std::fs::remove_file(&tmp);
            if exe.exists() && port_open(API_PORT) {
                eprintln!("[ruoyi-scan-desktop] 引擎文件被占用但服务已在线，复用现有引擎");
                return Some(exe);
            }
            eprintln!("[ruoyi-scan-desktop] 引擎更新失败且服务离线");
            return None;
        }
        // 版本戳只是缓存提示：写失败仅告警，不影响已就位引擎的可用性
        if let Err(e) = std::fs::write(&stamp, expected) {
            eprintln!("[ruoyi-scan-desktop] 引擎版本戳写入失败（忽略）：{}", e);
        }
        eprintln!("[ruoyi-scan-desktop] 引擎已释放：{:?}", exe);
    }
    Some(exe)
}

/// Windows：把子进程挂进 KILL_ON_JOB_CLOSE 的 Job Object。
/// 壳进程无论正常退出、崩溃还是被任务管理器强杀，Job 句柄关闭时引擎整树自动回收，
/// 避免 8123 端口被孤儿引擎长期占用。
///
/// 重要：Job 句柄**刻意不 CloseHandle** —— 它必须随壳进程存活，壳退出时由内核关闭
/// 句柄并触发 KILL_ON_JOB_CLOSE。句柄泄漏在此处是设计意图，不是缺陷。
///
/// 返回是否挂接成功；诊断信息同时落盘（release 版壳是 GUI 子系统，stderr 不可见）。
#[cfg(windows)]
fn tie_to_job(child: &Child) -> bool {
    use std::os::windows::io::AsRawHandle;

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            write_job_diag("create_job_failed");
            eprintln!("[ruoyi-scan-desktop] JobObject 创建失败，回退为普通子进程");
            return false;
        }
        let mut info: JOB_EXT_LIMIT_INFO = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ret = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOB_EXT_LIMIT_INFO>() as u32,
        );
        if ret == 0 {
            write_job_diag("set_info_failed");
            eprintln!("[ruoyi-scan-desktop] JobObject 配置失败");
            return false;
        }
        // 挂接可能因子进程已先挂进别的 Job（嵌套限制）而失败 —— 重试几次吸收瞬时失败
        let mut ok = false;
        for attempt in 0..3 {
            if AssignProcessToJobObject(job, child.as_raw_handle()) != 0 {
                ok = true;
                break;
            }
            eprintln!("[ruoyi-scan-desktop] 引擎挂接 JobObject 第 {} 次失败，重试", attempt + 1);
            std::thread::sleep(Duration::from_millis(50));
        }
        if ok {
            write_job_diag(&format!("attached pid={}", child.id()));
            eprintln!("[ruoyi-scan-desktop] 引擎已挂接 JobObject（KILL_ON_JOB_CLOSE）pid={}", child.id());
            // 不调用 CloseHandle：Job 句柄随壳进程存活，壳退出（含被杀）时句柄关闭 → 引擎树终止
            let _ = job;
        } else {
            write_job_diag(&format!("assign_failed pid={}", child.id()));
            eprintln!("[ruoyi-scan-desktop] 引擎挂接 JobObject 失败（回收仍由 Exit 事件兜底）");
        }
        ok
    }
}

/// 把 JobObject 挂接诊断写入引擎目录（release 版壳 stderr 不可达，供 CI 断言读取）
#[cfg(windows)]
fn write_job_diag(msg: &str) {
    let path = engine_dir().join("job-diag.txt");
    let _ = std::fs::write(path, format!("{}\n", msg));
}

#[cfg(not(windows))]
fn tie_to_job(_child: &Child) -> bool {
    false
}

fn spawn_backend() -> Option<Child> {
    if port_open(API_PORT) {
        if engine_healthy(API_PORT) {
            eprintln!("[ruoyi-scan-desktop] 后端已在 {} 端口运行，跳过拉起", API_PORT);
            return None;
        }
        // 端口被占但健康检查不像本项目的引擎：不静默跳过，至少留下诊断并尝试拉起
        eprintln!(
            "[ruoyi-scan-desktop] {} 端口被非本项目服务占用（/api/system/health 未通过），仍尝试拉起引擎",
            API_PORT
        );
    }
    let cors = [
        "http://tauri.localhost",
        "https://tauri.localhost",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    .join(",");

    // 发布模式：自解压出的引擎（单 exe 双击即用的核心路径）
    if let Some(engine) = materialize_engine() {
        match Command::new(&engine)
            .args([
                "--serve",
                "--host",
                "127.0.0.1",
                "--port",
                &API_PORT.to_string(),
                "--cors-origins",
                &cors,
                "--no-cta",
            ])
            .current_dir(engine.parent().map(|p| p.to_path_buf()).unwrap_or_default())
            .spawn()
        {
            Ok(child) => {
                tie_to_job(&child);
                eprintln!("[ruoyi-scan-desktop] 捆绑引擎已拉起 pid={}", child.id());
                return Some(child);
            }
            Err(e) => {
                eprintln!("[ruoyi-scan-desktop] 捆绑引擎拉起失败（{}），回退 python", e);
            }
        }
    }

    // 开发回退：python main.py --serve
    let python = std::env::var("RUOYI_SCAN_PYTHON").unwrap_or_else(|_| "python".to_string());
    let main_py = format!("{}/main.py", REPO_ROOT);
    match Command::new(&python)
        .args([
            &main_py,
            "--serve",
            "--host",
            "127.0.0.1",
            "--port",
            &API_PORT.to_string(),
            "--cors-origins",
            &cors,
            "--no-cta",
        ])
        .current_dir(REPO_ROOT)
        .spawn()
    {
        Ok(child) => {
            tie_to_job(&child);
            eprintln!("[ruoyi-scan-desktop] 后端已拉起 pid={}（python 开发模式）", child.id());
            Some(child)
        }
        Err(e) => {
            eprintln!("[ruoyi-scan-desktop] 拉起后端失败（{}）：请在设置页手动连接已启动的服务", e);
            None
        }
    }
}

/// 保存报告到用户选择的路径（原生保存对话框 + 写盘）
///
/// 路径只来自原生对话框，前端无法指定任意路径；内容上限 50MB，
/// 避免误传大文件把 WebView2 内存占满。
#[tauri::command]
async fn save_report(
    app: tauri::AppHandle,
    default_name: String,
    data_b64: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;

        let bytes = B64.decode(data_b64.as_bytes()).map_err(|e| format!("报告解码失败: {e}"))?;
        if bytes.len() > 50 * 1024 * 1024 {
            return Err("报告超过 50MB，已拒绝写入".to_string());
        }
        let picked = app
            .dialog()
            .file()
            .set_file_name(&default_name)
            .blocking_save_file();
        let Some(file_path) = picked else {
            return Ok(String::new()); // 用户取消
        };
        let path = file_path.into_path().map_err(|e| format!("无法解析保存路径: {e}"))?;
        std::fs::write(&path, &bytes).map_err(|e| format!("写入失败: {e}"))?;
        Ok(path.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("保存任务异常: {e}"))?
}

/// 用系统默认浏览器打开外部链接。
///
/// 为什么需要单独命令：Tauri 2 的 WebView 没有默认 on_new_window 处理，
/// Settings 里的 `window.open(engine.github, "_blank")` 在桌面端点击无任何反应
/// （2026-12-16 桌面手测发现）。这里只允许 http/https，直接交给系统默认浏览器，
/// 不走 cmd/sh（避免 URL 里的 `&` 等字符被 shell 解释）。
#[tauri::command]
fn open_external(url: String) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("仅允许打开 http/https 链接".to_string());
    }
    #[cfg(windows)]
    {
        Command::new("explorer")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
    }
    Ok(())
}

/// 在资源管理器中定位已保存的文件
#[tauri::command]
fn reveal_path(path: String) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        Command::new("explorer")
            .arg(format!("/select,\"{}\"", path))
            .spawn()
            .map_err(|e| format!("无法打开资源管理器: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .args(["-R", &path])
            .spawn()
            .map_err(|e| format!("无法打开 Finder: {e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = std::path::Path::new(&path)
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("无法打开文件管理器: {e}"))?;
    }
    Ok(())
}

// ── AI 密钥文件（~/.ruoyi-scan/ai.key）────────────────────────────
//
// 为什么在 Rust 侧直接写文件，而不是让引擎的 HTTP 接口收 Key：
//   - Key 不经过任何 HTTP 请求体：引擎的 /api/ai/config 只登记**文件引用**；
//   - Key 不写 localStorage、不进日志、不进报告、不进提交；
//   - 权限与引擎侧 lib/ai_config.py 同一口径（POSIX 0600 / 目录 0700；
//     Windows 用 icacls 收紧为当前用户完全控制）。
//   - Key 的落点只有两处：前端内存（用完即弃）与本机密钥文件。

#[derive(serde::Serialize)]
struct AiKeyState {
    path: String,
    exists: bool,
}

fn ai_home_dir() -> PathBuf {
    let home = std::env::var("USERPROFILE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok())
        .unwrap_or_else(|| ".".to_string());
    PathBuf::from(home).join(".ruoyi-scan")
}

fn ai_key_path() -> PathBuf {
    ai_home_dir().join("ai.key")
}

#[cfg(unix)]
fn restrict_secret_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(windows)]
fn restrict_secret_permissions(path: &Path) {
    use std::os::windows::process::CommandExt;
    let user = std::env::var("USERNAME").unwrap_or_default();
    if user.trim().is_empty() {
        return;
    }
    let mut cmd = Command::new("icacls");
    cmd.arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("{user}:F"))
        .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let _ = cmd.output();
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) {}

/// 查询本机密钥文件状态（只返回路径与是否存在，绝不返回 Key 内容）
#[tauri::command]
fn ai_key_info() -> Result<AiKeyState, String> {
    let path = ai_key_path();
    Ok(AiKeyState {
        path: path.to_string_lossy().to_string(),
        exists: path.is_file(),
    })
}

/// 把密钥写入指定目录下的 ai.key（先写临时文件再改名，避免引擎读到半截文件）。
///
/// 返回落盘路径；权限口径与引擎侧 lib/ai_config.py 一致（POSIX 0600 / 目录 0700，
/// Windows 用 icacls 收紧为当前用户完全控制）。
fn write_secret_file_at(dir: &Path, secret: &str) -> Result<PathBuf, String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err("API Key 不能为空".to_string());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("创建密钥目录失败: {e}"))?;
    restrict_dir_permissions(dir);
    let path = dir.join("ai.key");
    let tmp = dir.join("ai.key.tmp");
    std::fs::write(&tmp, format!("{trimmed}\n")).map_err(|e| format!("写入密钥文件失败: {e}"))?;
    restrict_secret_permissions(&tmp);
    std::fs::rename(&tmp, &path).map_err(|e| format!("保存密钥文件失败: {e}"))?;
    restrict_secret_permissions(&path);
    Ok(path)
}

/// 写入本机密钥文件（0600 / 目录 0700；Windows 收紧 ACL）
#[tauri::command]
fn write_ai_key(key: String) -> Result<AiKeyState, String> {
    let dir = ai_home_dir();
    let path = write_secret_file_at(&dir, &key)?;
    Ok(AiKeyState {
        path: path.to_string_lossy().to_string(),
        exists: true,
    })
}

/// 删除本机已保存的密钥文件
#[tauri::command]
fn clear_ai_key() -> Result<AiKeyState, String> {
    let path = ai_key_path();
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("删除密钥文件失败: {e}"))?;
    }
    Ok(AiKeyState {
        path: path.to_string_lossy().to_string(),
        exists: false,
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    report_embedded_build_info();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .invoke_handler(tauri::generate_handler![
            save_report,
            reveal_path,
            open_external,
            ai_key_info,
            write_ai_key,
            clear_ai_key
        ])
        .setup(|app| {
            let child = spawn_backend();
            app.manage(BackendChild(Mutex::new(child)));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building ruoyi-scan desktop");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let taken: Option<Child>;
            {
                let state = app_handle.state::<BackendChild>();
                let mut guard = match state.0.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                taken = guard.take();
            } // state 与 guard 在此释放，taken 为独立所有权
            if let Some(mut child) = taken {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("[ruoyi-scan-desktop] 后端子进程已回收");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{engine_version_warning, write_secret_file_at};
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ruoyi-key-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn writes_key_file_with_trailing_newline() {
        let dir = temp_dir("write");
        let path = write_secret_file_at(&dir, "sk-test-secret").expect("应写入密钥文件");
        assert_eq!(path, dir.join("ai.key"));
        let text = fs::read_to_string(&path).expect("应能读回密钥文件");
        assert_eq!(text, "sk-test-secret\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrites_existing_key_file() {
        let dir = temp_dir("overwrite");
        write_secret_file_at(&dir, "old-secret").expect("首次写入");
        let path = write_secret_file_at(&dir, "new-secret").expect("覆盖写入");
        assert_eq!(fs::read_to_string(&path).expect("读回"), "new-secret\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_empty_key() {
        let dir = temp_dir("empty");
        assert!(write_secret_file_at(&dir, "   ").is_err());
        assert!(!dir.join("ai.key").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perm");
        let path = write_secret_file_at(&dir, "sk-perm").expect("写入");
        let mode = fs::metadata(&path).expect("元数据").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "密钥文件权限应为 0600，实际 {mode:o}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn warns_when_embedded_engine_is_older_than_shell() {
        let warning = engine_version_warning("2.4.0", "2.5.0").expect("应产生版本过低警告");
        assert!(warning.contains("嵌入引擎版本 2.4.0 低于桌面壳版本 2.5.0"), "{warning}");
    }

    #[test]
    fn no_warning_when_versions_match_or_engine_is_newer() {
        assert!(engine_version_warning("2.5.0", "2.5.0").is_none());
        assert!(engine_version_warning("2.6.0", "2.5.0").is_none());
        assert!(engine_version_warning("2.5.1", "2.5.0").is_none());
        assert!(engine_version_warning("2.5.0-rc1", "2.5.0").is_none());
    }
}
