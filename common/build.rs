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
    // MIDL 默认调用 cl.exe 作预处理器并需要 VS 的 INCLUDE/LIB 环境；CI 未进入
    // VS Developer Shell 时会报 MIDL1005 (cannot find C preprocessor cl.exe)。
    // 因此通过 VsDevCmd.bat 建立 x64 主机环境再运行 midl（与本地 PoC CI 配方一致）。
    // MIDL 默认调用 cl.exe 作预处理器并需要 VS 的 INCLUDE/LIB 环境；CI 未进入
    // VS Developer Shell 时会报 MIDL1005 (cannot find C preprocessor cl.exe)。
    // pwsh 传递含空格带引号的参数不会像 Rust->cmd 那样把 " 转义成 \"；
    // 用 pwsh 在同一进程内先调用 VsDevCmd.bat，再运行 midl.exe。
    let devcmd = find_vsdevcmd();
    for idl in ["weasel_rpc.idl", "weasel_rpc_srv.idl"] {
        let mut script = String::new();
        if let Some(cmd_path) = &devcmd {
            script.push_str(&format!(
                "& \"{}\" -arch=x64 -host_arch=x64 -no_logo; if ($LASTEXITCODE -ne 0) {{ throw 'VsDevCmd failed' }}; ",
                cmd_path.display()
            ));
        }
        script.push_str(&format!(
            "& \"{}\" /nologo /target NT62 /notlb /out \"{}\" \"{}\"",
            midl.display(),
            out.display(),
            idl_dir.join(idl).display()
        ));
        let status = Command::new("pwsh")
            .args(["-NoProfile", "-Command"])
            .arg(script)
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
        assert!(
            out.join(generated).exists(),
            "MIDL did not emit {generated}"
        );
    }

    // MIDL 生成的 C 存根与 SEH 适配层由 cc 编译；rpcrt4 由系统提供。
    cc::Build::new()
        .file(out.join("weasel_rpc_c.c"))
        .file(out.join("weasel_rpc_srv_s.c"))
        .file(idl_dir.join("weasel_rpc_client.c"))
        .file(idl_dir.join("weasel_rpc_server.c"))
        .include(&idl_dir)
        .include(&out)
        .flag_if_supported("/W1")
        .flag_if_supported("/wd4100")
        .flag_if_supported("/wd4189")
        .flag_if_supported("/wd4267")
        .flag_if_supported("/wd4244")
        .flag_if_supported("/utf-8")
        .compile("weasel_rpc");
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

/// 查找 VS 的 VsDevCmd.bat（为 MIDL 的 cl.exe 预处理器建立 INCLUDE/LIB/PATH）。
fn find_vsdevcmd() -> Option<PathBuf> {
    let vswhere =
        PathBuf::from(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    let installation = std::process::Command::new(vswhere)
        .args(["-latest", "-products", "*", "-property", "installationPath"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))?;
    let path = installation
        .join("Common7")
        .join("Tools")
        .join("VsDevCmd.bat");
    path.is_file().then_some(path)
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
