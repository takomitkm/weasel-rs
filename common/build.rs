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
        "weasel_rpc_trace.h",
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

    // 每个目标架构需要自己的存根宽度。MIDL 帮助文本（`midl /?` 的 /env 段，比
    // MS Learn 老页完整、后者停留在 win32|ia64|amd64|win64）实际支持：
    //   win32 | ia64 | x64 | arm32 | arm64
    // 映射：x86→win32、x86_64→amd64、aarch64→arm64（SDK 8.01 起真生成
    // target_arch=ARM64 存根，外层守卫 _M_ARM64、自检宏 __RPC_ARM64__；
    // Chromium/corehost 已量产，见 search target_arch=ARM64）。
    // 2027-01-02 CI 实证：/env win64 == ia64（文档原话），x64/cl 下整文件被
    // `#if defined(_M_IA64)` 挖空成 C4206 空 TU、0 符号且不报错——正是 7 个 unresolved 根因。
    // 文档：https://learn.microsoft.com/en-us/windows/win32/midl/-env
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    // 选 env 用 TARGET 三元组：arm64ec-pc-windows-msvc 的 CARGO_CFG_TARGET_ARCH 报 x86_64
    // （x64 ABI），应选 amd64 env。MSVC 预定义宏文档（predefined-macros）：
    //   _M_AMD64 = 100 for targets x64 **or ARM64EC**；_M_ARM64 = 1 only for ARM64
    //   （ARM64EC 不定义 _M_ARM64）。
    // 存根外层守卫正是 `#if defined(_M_AMD64)` / `#if defined(_M_ARM64)`；给 arm64ec 选
    // arm64 env 会让整文件被剔除（C4206 空 TU、0 符号，CI 53262602199 实证）。
    // 文档：https://learn.microsoft.com/en-us/cpp/preprocessor/predefined-macros
    let target_triple = std::env::var("TARGET").unwrap_or_default();
    let stub_env = if target_triple.starts_with("i686") || target_arch == "x86" {
        "win32"
    } else if target_triple.starts_with("aarch64") {
        "arm64"
    } else {
        "amd64"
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
        let meta = std::fs::metadata(stub_dir.join(generated)).ok();
        assert!(
            meta.map(|m| m.len() > 0).unwrap_or(false),
            "MIDL did not emit {generated}"
        );
    }
    // 架构硬自检：MIDL 曾静默生成错架构存根（/env win64 == ia64，整文件被
    // `#if defined(_M_IA64)` 覆盖，目标 cl 下编译成空 TU、0 符号且无错误）。
    // banner 的 target_arch 实测映射（SDK 10.0.26100 / MIDL 8.01.0628，
    // 见 .github/workflows/midl-env-probe.yml 的探针）：
    //   win32→X86、amd64→AMD64、arm64→ARM64、ia64|win64→IA64、arm32→ARM。
    let want_arch = match stub_env {
        "win32" => Some("X86"),
        "arm64" => Some("ARM64"),
        _ => Some("AMD64"),
    };
    for generated in ["weasel_rpc_c.c", "weasel_rpc_srv_s.c"] {
        let text =
            String::from_utf8_lossy(&std::fs::read(stub_dir.join(generated)).unwrap_or_default())
                .into_owned();
        let banner = text
            .lines()
            .find(|line| line.contains("env="))
            .unwrap_or("<no banner>")
            .trim()
            .to_owned();
        let ok = match want_arch {
            Some(arch) => banner.contains(&format!("target_arch={arch}")),
            None => !banner.contains("target_arch=IA64"),
        };
        assert!(
            ok,
            "MIDL stub {generated} wrong target_arch for {target_arch} \
             (want {:?}; silent empty translation unit risk); MIDL banner: {banner}",
            want_arch
        );
    }

    // 诊断（2027-01-02 CI 实证）：x64 构建里 cl 对 out/win64/weasel_rpc_c.c 报
    // C4206「translation unit is empty」——文件存在且非空，但全部代码被某个
    // 预处理器条件剔除。这里把生成文件的 MIDL banner（env= 行）、完整
    // #if/#elif/#else/#endif/#error 结构图与过程定义行号打出来，定位那个条件。
    dump_generated_shape(&stub_dir);
    for var in ["CC", "CXX", "CFLAGS", "AR"] {
        if let Some(value) = std::env::var_os(var) {
            println!("cargo:warning=env {var}={}", value.to_string_lossy());
        }
    }

    // 公共编译开关：/W1 + 抑制 MIDL 存根里的良性警告 + UTF-8 源码。
    let common_flags = ["/W1", "/wd4100", "/wd4189", "/wd4267", "/wd4244", "/utf-8"];
    // 存根的平台自检宏随 target_arch 变（不由 /env 字面值决定）：
    // AMD64→__RPC_WIN64__（外层守卫 _M_AMD64）、ARM64→__RPC_ARM64__（守卫 _M_ARM64）、
    // IX86→__RPC_WIN32__。实测参照 corehost proxy/arm64 存根的 `#if !defined(__RPC_ARM64__)`。
    let rpc_macro = match stub_env {
        "win32" => "__RPC_WIN32__",
        "arm64" => "__RPC_ARM64__",
        _ => "__RPC_WIN64__",
    };

    // 拆成两个静态库：MIDL 存根（weasel_rpc_stubs）与手写 SEH 适配层（weasel_rpc_shim）。
    // 单库时链接期只见适配层 TU 的符号，存根成员全部 unresolved（Wcl* / *_s_ifspec）；
    // 分库后可对每个 .lib 单独用 dumpbin 核对导出（见 audit_archives）。
    // MIDL 生成的 _c.c/_s.c 含 `#if !defined(__RPC_WIN64__) #error ...` 平台自检，
    // 显式传入与 /env 一致的宏，杜绝"过程体被剔除 → 链接缺符号"。
    let mut stubs = cc::Build::new();
    stubs
        .file(stub_dir.join("weasel_rpc_c.c"))
        .file(stub_dir.join("weasel_rpc_srv_s.c"))
        .include(&idl_dir)
        .include(&stub_dir)
        .define(rpc_macro, None);
    for flag in common_flags {
        stubs.flag_if_supported(flag);
    }
    let tool = stubs.get_compiler();
    println!(
        "cargo:warning=stub compiler: {} {:?}",
        tool.path().display(),
        tool.args()
    );
    stubs.compile("weasel_rpc_stubs");

    let mut shim = cc::Build::new();
    shim.file(idl_dir.join("weasel_rpc_client.c"))
        .file(idl_dir.join("weasel_rpc_server.c"))
        .include(&idl_dir)
        .include(&stub_dir)
        .define(rpc_macro, None);
    for flag in common_flags {
        shim.flag_if_supported(flag);
    }
    shim.compile("weasel_rpc_shim");

    // 用同目录 dumpbin.exe 审计两个 .lib 的公共符号：存根库必须含 Wcl*/ifspec。
    // 缺失时在此处响亮失败（先打印命中清单），而不是把问题留给最终链接。
    audit_archives(cl.parent(), &out);

    // rpcrt4：RPC 运行时；advapi32：ConvertSidToStringSidW / 令牌查询。
    println!("cargo:rustc-link-lib=rpcrt4");
    println!("cargo:rustc-link-lib=advapi32");
}

/// 用 MSVC dumpbin 审计 OUT_DIR 里的 weasel_rpc*.lib：把命中 Wcl / Wsr / ifspec 的
/// 链接器符号行原样打印成 cargo:warning；存根库一个 Wcl* 都没有时 panic——说明存根
/// TU 没编进库或导出缺失，链接必挂，在此定位比链接期 7 个 unresolved 更好排查。
fn audit_archives(bin: Option<&std::path::Path>, out: &std::path::Path) {
    use std::process::Command;
    let dumpbin = match bin
        .map(|dir| dir.join("dumpbin.exe"))
        .filter(|path| path.is_file())
    {
        Some(path) => path,
        None => {
            println!("cargo:warning=dumpbin.exe not found; skipping ncalrpc archive audit");
            return;
        }
    };
    let mut stub_hits = 0usize;
    let mut archives = 0usize;
    let mut dump_ok = 0usize;
    for entry in std::fs::read_dir(out).into_iter().flatten().flatten() {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let is_archive = (name.starts_with("weasel_rpc") || name.starts_with("libweasel_rpc"))
            && (name.ends_with(".lib") || name.ends_with(".a"));
        if !is_archive {
            continue;
        }
        archives += 1;
        let output = match Command::new(&dumpbin)
            .args(["/nologo", "/linkermember:1"])
            .arg(&path)
            .output()
        {
            Ok(output) => output,
            Err(error) => {
                println!("cargo:warning=dumpbin spawn failed for {name}: {error}");
                continue;
            }
        };
        if !output.status.success() {
            // arm64ec 目标上 dumpbin 可能读不了 ARM64EC 归档（旧版读数器）——把状态和
            // 首行打出来便于定位；此时不把空结果当成"缺符号"。
            println!(
                "cargo:warning=dumpbin failed for {name}: status={} stderr={} stdout_head={}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim(),
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .next()
                    .unwrap_or_default()
            );
            continue;
        }
        dump_ok += 1;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let hits: Vec<String> = text
            .lines()
            .filter(|line| line.contains("Wcl") || line.contains("Wsr") || line.contains("ifspec"))
            .map(|line| line.trim().to_owned())
            .take(24)
            .collect();
        stub_hits += hits.iter().filter(|line| line.contains("Wcl")).count();
        println!(
            "cargo:warning=ncalrpc archive {name}: {} symbol line(s) hit",
            hits.len()
        );
        for line in hits {
            println!("cargo:warning=ncalrpc sym {name}: {line}");
        }
        if text.lines().all(|line| !line.contains("Wcl")) && !text.is_empty() {
            let preview: Vec<String> = text
                .lines()
                .filter(|line| !line.trim().is_empty())
                .take(8)
                .map(|line| line.trim().chars().take(120).collect())
                .collect();
            println!(
                "cargo:warning=dumpbin {name}: no Wcl-like line; {} line(s); head: {}",
                text.lines().count(),
                preview.join(" || ")
            );
        }
    }
    println!(
        "cargo:warning=ncalrpc archives audited: {archives} (dumpbin ok: {dump_ok}), Wcl hits: {stub_hits}"
    );
    if dump_ok == 0 {
        println!(
            "cargo:warning=dumpbin could not read any weasel_rpc archive; skipping symbol assert \
             (a missing Wcl* symbol would still fail the final link)"
        );
        return;
    }
    if stub_hits == 0 {
        let target = std::env::var("TARGET").unwrap_or_default();
        if target.starts_with("arm64ec") {
            // arm64ec 目标下 dumpbin 的 /linkermember 输出未见 Wcl 字样（结果与是否真缺符号
            // 尚待确认）；不在此 panic，交给最终链接判定（缺符号会以 unresolved 显式失败）。
            println!(
                "cargo:warning=dumpbin saw no Wcl* lines for arm64ec archives; \
                 deferring to final link to catch missing symbols"
            );
            return;
        }
    }
    assert!(
        stub_hits > 0,
        "weasel_rpc stub library lacks Wcl* exports: MIDL stub TUs did not contribute symbols"
    );
}

/// 诊断用：打印 MIDL 生成文件的行数、banner 中 env= 行、完整预处理器条件结构
/// （#if/#ifdef/#ifndef/#elif/#else/#endif/#error 逐行），以及 Wcl*/Wsr* 过程
/// 出现位置的行号与上下文。C4206「translation unit is empty」的根因就是这份
/// 结构里某个条件在目标 cl 下为假，日志直接给出答案。
fn dump_generated_shape(dir: &std::path::Path) {
    for name in ["weasel_rpc_c.c", "weasel_rpc_srv_s.c"] {
        let Ok(bytes) = std::fs::read(dir.join(name)) else {
            println!("cargo:warning=shape {name}: unreadable");
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let mut printed = 0usize;
        let mut procs = 0usize;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            let directive = trimmed.starts_with("#if")
                || trimmed.starts_with("#elif")
                || trimmed.starts_with("#else")
                || trimmed.starts_with("#endif")
                || trimmed.starts_with("#error");
            if directive && printed < 200 {
                printed += 1;
                println!("cargo:warning=guard {name}:{}: {}", index + 1, trimmed);
            }
            if (trimmed.starts_with("void Wcl") || trimmed.starts_with("void Wsr")) && procs < 16 {
                procs += 1;
                println!("cargo:warning=proc {name}:{}: {}", index + 1, trimmed);
            }
            if trimmed.contains("env=") {
                println!("cargo:warning=banner {name}:{}: {}", index + 1, trimmed);
            }
        }
        println!(
            "cargo:warning=shape {name}: {} bytes, {} line(s), {} directive(s) printed, {} proc line(s)",
            bytes.len(),
            text.lines().count(),
            printed,
            procs
        );
    }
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
