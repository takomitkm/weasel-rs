use std::path::PathBuf;

fn main() {
    build_identity();
    build_rpc_idl();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    windows_bindgen::builder()
        .output(out.join("bindings.rs"))
        .input_default()
        .filters([
            "Windows.Win32.GetKeyState",
            "Windows.Win32.GetTickCount64",
            "Windows.Win32.GetNamedPipeClientProcessId",
            "Windows.Win32.GetNamedPipeServerProcessId",
            "Windows.Win32.CoCreateGuid",
            "Windows.Win32.CoInitializeEx",
            "Windows.Win32.CoUninitialize",
            "Windows.Win32.COINIT_APARTMENTTHREADED",
            "Windows.Win32.RoInitialize",
            "Windows.Win32.RoUninitialize",
            "Windows.Win32.RO_INIT_SINGLETHREADED",
            "Windows.Win32.GetProcessTimes",
            "Windows.Win32.CreateEventW",
            "Windows.Win32.OpenEventW",
            "Windows.Win32.SetEvent",
            "Windows.Win32.WaitForMultipleObjects",
            "Windows.Win32.WaitForSingleObject",
            "Windows.Win32.SYNCHRONIZE",
            "Windows.Win32.OpenProcess",
            "Windows.Win32.PROCESS_QUERY_LIMITED_INFORMATION",
            "Windows.Win32.QueryFullProcessImageNameW",
            "Windows.Win32.VK_SHIFT",
            "Windows.Win32.MessageBoxW",
            "Windows.Win32.MB_OK",
            "Windows.Win32.MB_SETFOREGROUND",
            "Windows.Win32.TaskDialogIndirect",
            "Windows.Win32.TASKDIALOGCONFIG",
            "Windows.Win32.TDF_EXPANDED_BY_DEFAULT",
            "Windows.Win32.TDF_ENABLE_HYPERLINKS",
            "Windows.Win32.TDF_POSITION_RELATIVE_TO_WINDOW",
            "Windows.Win32.TDF_SHOW_MARQUEE_PROGRESS_BAR",
            "Windows.Win32.TDF_SIZE_TO_CONTENT",
            "Windows.Win32.TDCBF_CANCEL_BUTTON",
            "Windows.Win32.TDCBF_OK_BUTTON",
            "Windows.Win32.TDM_ENABLE_BUTTON",
            "Windows.Win32.TDM_SET_ELEMENT_TEXT",
            "Windows.Win32.TDM_SET_MARQUEE_PROGRESS_BAR",
            "Windows.Win32.TDM_SET_PROGRESS_BAR_POS",
            "Windows.Win32.TDM_SET_PROGRESS_BAR_MARQUEE",
            "Windows.Win32.TDN_CREATED",
            "Windows.Win32.TDN_DESTROYED",
            "Windows.Win32.TDN_HYPERLINK_CLICKED",
            "Windows.Win32.TDE_MAIN_INSTRUCTION",
            "Windows.Win32.TDE_CONTENT",
            "Windows.Win32.TDE_EXPANDED_INFORMATION",
            "Windows.Win32.TDE_FOOTER",
            "Windows.Win32.TD_ERROR_ICON",
            "Windows.Win32.TD_INFORMATION_ICON",
            "Windows.Win32.TD_WARNING_ICON",
            "Windows.Win32.SendMessageW",
            "Windows.Win32.ShellExecuteW",
            "Windows.Win32.SW_SHOWNORMAL",
            "Windows.Win32.IDOK",
            "Windows.Win32.IDCANCEL",
            "Windows.Win32.GetCurrentProcess",
            "Windows.Win32.OpenProcessToken",
            "Windows.Win32.GetTokenInformation",
            "Windows.Win32.ConvertSidToStringSidW",
            "Windows.Win32.ConvertStringSecurityDescriptorToSecurityDescriptorW",
            "Windows.Win32.ConvertSecurityDescriptorToStringSecurityDescriptorW",
            "Windows.Win32.GetSecurityInfo",
            "Windows.Win32.CloseHandle",
            "Windows.Win32.LocalFree",
            "Windows.Win32.CreateMutexW",
            "Windows.Win32.GetLastError",
            "Windows.Win32.ERROR_PIPE_BUSY",
            "Windows.Win32.TOKEN_USER",
            "Windows.Win32.TOKEN_GROUPS",
            "Windows.Win32.TOKEN_QUERY",
            "Windows.Win32.TokenUser",
            "Windows.Win32.TokenLogonSid",
            "Windows.Win32.SE_GROUP_LOGON_ID",
            "Windows.Win32.SDDL_REVISION_1",
            "Windows.Win32.SECURITY_ATTRIBUTES",
            "Windows.Win32.ERROR_ALREADY_EXISTS",
            "Windows.Win32.ERROR_INVALID_PARAMETER",
            "Windows.Win32.DACL_SECURITY_INFORMATION",
            "Windows.Win32.SACL_SECURITY_INFORMATION",
            "Windows.Win32.LABEL_SECURITY_INFORMATION",
            "Windows.Win32.SE_KERNEL_OBJECT",
        ])
        .flat()
        .write();
    println!("cargo:rerun-if-changed=build.rs");
    let protoc = protoc_bin_vendored::protoc_bin_path().expect("protoc is available");
    unsafe { std::env::set_var("PROTOC", protoc) };

    println!("cargo:rerun-if-changed=proto/broker.proto");
    println!("cargo:rerun-if-changed=proto/common.proto");
    println!("cargo:rerun-if-changed=proto/deploy.proto");
    println!("cargo:rerun-if-changed=proto/input.proto");
    println!("cargo:rerun-if-changed=proto/renderer.proto");
    println!("cargo:rerun-if-changed=proto/rpc.proto");
    println!("cargo:rerun-if-changed=proto/tip.proto");
    prost_build::compile_protos(
        &[
            "proto/broker.proto",
            "proto/common.proto",
            "proto/deploy.proto",
            "proto/renderer.proto",
            "proto/rpc.proto",
            "proto/tip.proto",
        ],
        &["proto"],
    )
    .expect("protobuf definitions compile");
    prost_build::Config::new()
        .skip_debug([
            ".weasel.input.v2.Key",
            ".weasel.input.v2.Update",
            ".weasel.input.v2.Composition",
            ".weasel.input.v2.CandidatePage",
            ".weasel.input.v2.RendererPreedit",
        ])
        .compile_protos(&["proto/input.proto"], &["proto"])
        .expect("input protocol compiles");
}

fn build_rpc_idl() {
    // 仅 Windows MSVC 目标有 midl.exe / SEH；非 Windows 宿主交叉检查时跳过。
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    use std::process::Command;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let idl_dir = root.join("rpcidl");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    for changed in [
        "weasel_rpc.idl",
        "weasel_rpc_srv.idl",
        "weasel_rpc_client.c",
        "weasel_rpc_server.c",
        "weasel_rpc_conn.h",
    ] {
        println!("cargo:rerun-if-changed={}", idl_dir.join(changed).display());
    }

    // MIDL 编译器随 Windows SDK 提供；/target NT62 等效 /Oicf /error all /robust /protocol all。
    // 文档：https://learn.microsoft.com/en-us/windows/win32/rpc/generating-the-stub-files
    //
    // 找不到 midl.exe 时跳过存根生成与 C 编译（仅本地跨目标 cargo check 会走到这里，
    // 用于类型检查 Rust 侧 FFI 与逻辑）。CI 的 windows-2022 runner 必带 SDK：若届时
    // 探测失败，缺少的 weasel_rpc_* 符号会在最终链接期报错（响亮的失败），不会假绿。
    let Some(midl) = find_midl() else {
        println!("cargo:warning=midl.exe (Windows SDK) not found; skipping ncalrpc stub codegen");
        return;
    };
    // MIDL 默认在 PATH 上找 cl.exe 作预处理器；CI 未进入 VS Developer Shell 时报
    // MIDL1005。这里把 x64 主机工具目录拼进 PATH，让 midl 的默认查找（以及 cc::Build）
    // 都能找到 cl.exe。不传 /cpp_cmd：它不接受含空格的路径（会被按空格拆开，
    // 报 C1083 "Cannot open source file: 'Files\Microsoft'"）。
    // 文档：https://learn.microsoft.com/en-us/windows/win32/midl/-cpp-cmd
    let cl = msvc_host_bin().expect("cl.exe (MSVC host toolchain) is required for midl");
    if let Some(bin) = cl.parent() {
        let paths = std::env::join_paths(std::iter::once(bin.to_path_buf()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .expect("valid PATH");
        unsafe { std::env::set_var("PATH", paths) };
    }

    // 每个目标架构需要自己的存根宽度：MIDL /env 默认跟随 midl.exe 的宿主（x64），
    // 生成的 win64 存根在 i686 目标上链接缺符号。按目标 env 分目录生成 win64 / win32
    // 两套存根，cc 只编译与 CARGO_CFG_TARGET_ARCH 匹配的一套。
    // 文档：https://learn.microsoft.com/en-us/windows/win32/midl/-env
    // MIDL 只认 win32|ia64|amd64|win64（/env 文档）；aarch64 属 64 位指针宽度，
    // 与 amd64 布局一致，用 win64 存根（MIDL 无 arm64 专用 env）。
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let stub_env = match target_arch.as_str() {
        "x86" => "win32",
        _ => "win64",
    };
    let stub_dir = out.join(stub_env);
    let _ = std::fs::create_dir_all(&stub_dir);
    for idl in ["weasel_rpc.idl", "weasel_rpc_srv.idl"] {
        let status = Command::new(&midl)
            .args([
                "/nologo", "/target", "NT62", "/notlb", "/env", stub_env, "/out",
            ])
            .arg(&stub_dir)
            .arg(idl_dir.join(idl))
            .status()
            .expect("failed to launch midl.exe");
        assert!(status.success(), "midl.exe failed for {idl}: {status}");
    }
    // 客户端存根来自 weasel_rpc.idl；服务端存根来自 weasel_rpc_srv.idl（同 uuid/version，
    // 不同 interface 名以避免 client stub 与 server manager 符号冲突）。
    for generated in [
        "weasel_rpc.h",
        "weasel_rpc_c.c",
        "weasel_rpc_srv.h",
        "weasel_rpc_srv_s.c",
    ] {
        let path = stub_dir.join(generated);
        let meta = std::fs::metadata(&path).ok();
        // 转储存根中 RPC 平台宏与过程定义附近的行，CI 日志可直接核对预处理条件。
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = content.lines().collect();
        let hits: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                l.contains("__RPC_WIN") || l.contains("WclOpen") || l.contains("WsrOpen")
            })
            .map(|(i, _)| i)
            .take(10)
            .collect();
        for i in &hits {
            let lo = i.saturating_sub(2);
            let hi = (i + 3).min(lines.len());
            for (n, l) in lines[lo..hi].iter().enumerate() {
                println!("cargo:warning=stub {generated}:{}: {}", lo + n + 1, l);
            }
            println!("cargo:warning=stub {generated}: ----");
        }
        assert!(
            meta.map(|m| m.len() > 0).unwrap_or(false),
            "MIDL did not emit {generated}"
        );
    }

    // MIDL 生成的 C 存根与 SEH 适配层由 cc 编译；rpcrt4 由系统提供。
    let mut build = cc::Build::new();
    build
        .file(stub_dir.join("weasel_rpc_c.c"))
        .file(stub_dir.join("weasel_rpc_srv_s.c"))
        .file(idl_dir.join("weasel_rpc_client.c"))
        .file(idl_dir.join("weasel_rpc_server.c"))
        .include(&idl_dir)
        .include(&stub_dir)
        // MIDL 生成的 _c.c/_s.c 把过程体包在 #if !defined(__RPC_WIN64__/__RPC_WIN32__)
        // 里；这两个宏不由 stub 自身定义，必须由编译方显式传入，否则过程被预处理器
        // 剔除，链接报 7 个 unresolved（Wcl* / WeaselRpcSrv_v1_0_s_ifspec）。
        .define(&format!("__RPC_{}__", stub_env.to_uppercase()), None)
        .flag_if_supported("/W1")
        .flag_if_supported("/wd4100")
        .flag_if_supported("/wd4189")
        .flag_if_supported("/wd4267")
        .flag_if_supported("/wd4244")
        .flag_if_supported("/utf-8");
    println!(
        "cargo:warning=ncalrpc cc target={}",
        build.get_compiler().path().display()
    );
    // SAFETY: build.rs 早期运行期，单线程，无并发读取。
    unsafe { std::env::set_var("CC_ENABLE_DEBUG_OUTPUT", "1") };
    build.compile("weasel_rpc");
    // rpcrt4：RPC 运行时；advapi32：ConvertSidToStringSidW / 令牌查询。
    println!("cargo:rustc-link-lib=rpcrt4");
    println!("cargo:rustc-link-lib=advapi32");
}

fn find_midl() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("MIDL") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    // 选择版本号最高的含 x64\midl.exe 的 SDK 版本。
    let mut found: Vec<PathBuf> = std::fs::read_dir(&kits)
        .ok()?
        .flatten()
        .map(|entry| entry.path().join("x64").join("midl.exe"))
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found.pop()
}

/// 查找最新 VS 安装目录（vswhere，CI 的 windows-2022 / vs2026-arm 均自带）。
fn vs_installation() -> Option<PathBuf> {
    let vswhere =
        PathBuf::from(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    let output = std::process::Command::new(vswhere)
        .args(["-latest", "-products", "*", "-property", "installationPath"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()))
}

/// 返回当前宿主/目标组合的 MSVC bin 目录（cl.exe 所在）。
/// x64/arm64 宿主分别用 Hostx64 与 HostARM64；交叉到 i686 仍由宿主位宽编译。
fn msvc_host_bin() -> Option<PathBuf> {
    let (host_dir, target_dir) = match (
        std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
        std::env::consts::ARCH,
    ) {
        (Ok("x86"), "x86_64") => ("Hostx64", "x64"),
        (Ok("x86"), "aarch64") => ("HostARM64", "ARM64"),
        (_, "x86_64") => ("Hostx64", "x64"),
        (_, "aarch64") => ("HostARM64", "ARM64"),
        _ => return None,
    };
    let tools = vs_installation()?.join("VC").join("Tools").join("MSVC");
    let mut found: Vec<PathBuf> = std::fs::read_dir(&tools)
        .ok()?
        .flatten()
        .map(|entry| {
            entry
                .path()
                .join("bin")
                .join(host_dir)
                .join(target_dir)
                .join("cl.exe")
        })
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found.pop()
}

/// 构造 MIDL /cpp_opt 参数：/E 预处理器模式 + MSVC 与 Windows SDK 的 include 目录。
/// 路径含空格时按 cl.exe 参数加引号；MIDL 会将其原样拼到 /cpp_cmd 之后。
fn msvc_preprocessor_options() -> String {
    let mut opts = String::from("/E /nologo");
    if let Some(vs) = vs_installation() {
        let tools = vs.join("VC").join("Tools").join("MSVC");
        if let Ok(entries) = std::fs::read_dir(&tools) {
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("include"))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            if let Some(inc) = dirs.pop() {
                opts.push_str(&format!(" /I\"{}\"", inc.display()));
            }
        }
    }
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Include");
    if let Ok(entries) = std::fs::read_dir(&kits) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("um"))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        if let Some(inc) = dirs.pop() {
            opts.push_str(&format!(" /I\"{}\"", inc.display()));
        }
    }
    opts
}

fn build_identity() {
    use std::{
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };
    let revision = git(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let dirty = git(&["status", "--porcelain", "--untracked-files=normal"])
        .map(|status| if status.is_empty() { "clean" } else { "dirty" })
        .unwrap_or("unknown");
    let epoch = std::env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string()
    });
    println!("cargo:rustc-env=WEASEL_BUILD_REVISION={revision}");
    println!("cargo:rustc-env=WEASEL_BUILD_STATE={dirty}");
    println!("cargo:rustc-env=WEASEL_BUILD_EPOCH={epoch}");
    let date = epoch.parse::<i64>().ok().and_then(|seconds| {
        Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command",
            &format!("[DateTimeOffset]::FromUnixTimeSeconds({seconds}).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')")])
            .output().ok().filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }).unwrap_or_else(|| format!("Unix seconds {epoch}"));
    println!("cargo:rustc-env=WEASEL_BUILD_DATE={date}");
    println!(
        "cargo:rustc-env=WEASEL_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    for path in [
        ".git/HEAD",
        ".git/index",
        ".git/refs",
        ".git/packed-refs",
        "tip",
        "broker",
        "common",
        "renderer",
        "server",
        "build_support",
        "Cargo.lock",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
}
