use crate::constants::{TUNNEL_NAME, WIREGUARD_SERVICE_NAME};
use crate::error::{ProtonCliError, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[cfg(windows)]
fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Finds `wireguard.exe` if WireGuard for Windows is installed.
pub fn find_wireguard_exe() -> Option<PathBuf> {
    let default = PathBuf::from(r"C:\Program Files\WireGuard\wireguard.exe");
    if default.is_file() {
        return Some(default);
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("wireguard.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Finds `tunnel.dll` (WireGuard's embeddable DLL service):
/// 1. Next to `protoncli.exe`
/// 2. Inside `%ProgramFiles%\WireGuard\tunnel.dll`
/// 3. Inside `%ProgramFiles%\Proton\VPN\v*\tunnel.dll` (newest version first)
pub fn find_tunnel_dll() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local = dir.join("tunnel.dll");
            if local.is_file() {
                return Some(local);
            }
        }
    }

    let wg_dll = PathBuf::from(r"C:\Program Files\WireGuard\tunnel.dll");
    if wg_dll.is_file() {
        return Some(wg_dll);
    }

    let proton_vpn_dir = PathBuf::from(r"C:\Program Files\Proton\VPN");
    if let Ok(entries) = std::fs::read_dir(&proton_vpn_dir) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("tunnel.dll"))
            .filter(|p| p.is_file())
            .collect();
        // Sort reverse lexicographically so newest v5.x.y comes first
        candidates.sort();
        candidates.reverse();
        if let Some(newest) = candidates.into_iter().next() {
            return Some(newest);
        }
    }

    None
}

/// Checks if the current process has Administrator privileges on Windows.
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Checks whether the Windows WireGuard service `WireGuardTunnel$ProtonCLI` is currently RUNNING.
#[cfg(windows)]
pub fn is_tunnel_service_running() -> bool {
    query_tunnel_service_state() == Some(windows_sys::Win32::System::Services::SERVICE_RUNNING)
}

#[cfg(windows)]
fn query_tunnel_service_state() -> Option<u32> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_STATUS,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc_name = to_wide_null(OsStr::new(WIREGUARD_SERVICE_NAME));
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return None;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok != 0 {
            Some(status.dwCurrentState)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn is_tunnel_service_running() -> bool {
    false
}

/// Secures the WireGuard `.conf` file so only SYSTEM and Administrators can read it
/// (required by WireGuard for Windows / tunnel.dll security checks).
pub fn secure_config_file(conf_path: &Path) {
    let path_str = conf_path.to_string_lossy();
    let _ = Command::new("icacls")
        .args([
            path_str.as_ref(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(F)",      // NT AUTHORITY\SYSTEM
            "*S-1-5-32-544:(F)",  // BUILTIN\Administrators
        ])
        .output();
}

/// Starts the WireGuard tunnel service on Windows using either:
/// 1. `wireguard.exe /installtunnelservice <conf>` (if installed)
/// 2. Native Windows SCM service backed by `protoncli.exe _tunnel-service <conf>` + `tunnel.dll`
pub fn start_tunnel_service(conf_path: &Path) -> Result<()> {
    if !is_elevated() {
        return Err(ProtonCliError::Tunnel(
            "Administrator privileges are required to start the WireGuard VPN tunnel on Windows. \
             Please run your terminal as Administrator."
                .into(),
        ));
    }

    // Stop any previous instance cleanly first
    let _ = stop_tunnel_service();
    secure_config_file(conf_path);

    if let Some(wg_exe) = find_wireguard_exe() {
        log::info!("Starting WireGuard tunnel via {}", wg_exe.display());
        let output = Command::new(&wg_exe)
            .arg("/installtunnelservice")
            .arg(conf_path)
            .output()
            .map_err(|e| ProtonCliError::Tunnel(format!("Failed running wireguard.exe: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ProtonCliError::Tunnel(format!(
                "wireguard.exe failed to install tunnel service: {}",
                stderr.trim()
            )));
        }
        wait_until_service_running(Duration::from_secs(10))?;
        return Ok(());
    }

    // Fallback: native Windows SCM service invoking `protoncli.exe _tunnel-service <conf>` with `tunnel.dll`
    if let Some(dll_path) = find_tunnel_dll() {
        log::info!(
            "Starting WireGuard tunnel via embedded Windows service using {}",
            dll_path.display()
        );
        install_and_start_embedded_service(conf_path)?;
        wait_until_service_running(Duration::from_secs(10))?;
        return Ok(());
    }

    Err(ProtonCliError::Tunnel(
        "WireGuard runtime not found. Install WireGuard for Windows \
         (`winget install WireGuard.WireGuard`) or place `tunnel.dll` + `wireguard.dll` \
         next to `protoncli.exe`."
            .into(),
    ))
}

/// Stops and removes `WireGuardTunnel$ProtonCLI`.
pub fn stop_tunnel_service() -> Result<()> {
    if let Some(wg_exe) = find_wireguard_exe() {
        if is_tunnel_service_running() {
            let _ = Command::new(&wg_exe)
                .args(["/uninstalltunnelservice", TUNNEL_NAME])
                .output();
        }
    }

    #[cfg(windows)]
    stop_and_delete_scm_service();

    // Give Windows a brief moment to tear down the adapter
    let start = std::time::Instant::now();
    while is_tunnel_service_running() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(150));
    }

    Ok(())
}

fn wait_until_service_running(timeout: Duration) -> Result<()> {
    let start = std::time::Instant::now();
    let mut saw_pending = false;
    while start.elapsed() < timeout {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Services::{
                SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED,
            };
            match query_tunnel_service_state() {
                Some(SERVICE_RUNNING) => {
                    // Brief settle check so an immediate post-start crash is caught
                    std::thread::sleep(Duration::from_millis(400));
                    if query_tunnel_service_state() == Some(SERVICE_RUNNING) {
                        return Ok(());
                    }
                    return Err(ProtonCliError::Tunnel(
                        "WireGuard tunnel service exited unexpectedly after starting.".into(),
                    ));
                }
                Some(SERVICE_START_PENDING) => {
                    saw_pending = true;
                }
                Some(SERVICE_STOPPED) if saw_pending => {
                    return Err(ProtonCliError::Tunnel(
                        "WireGuard tunnel service stopped unexpectedly during startup.".into(),
                    ));
                }
                _ => {}
            }
        }
        #[cfg(not(windows))]
        {
            if is_tunnel_service_running() {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err(ProtonCliError::Tunnel(
        "Timed out waiting for WireGuard tunnel service to enter RUNNING state.".into(),
    ))
}

#[cfg(windows)]
fn install_and_start_embedded_service(conf_path: &Path) -> Result<()> {
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, CreateServiceW, OpenSCManagerW, StartServiceW,
        SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_CONFIG_SERVICE_SID_INFO,
        SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_SID_INFO,
        SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_WIN32_OWN_PROCESS,
    };

    let exe_path = std::env::current_exe()
        .map_err(|e| ProtonCliError::Tunnel(format!("Cannot resolve current exe path: {e}")))?;

    let bin_cmd = format!(
        "\"{}\" _tunnel-service \"{}\"",
        exe_path.display(),
        conf_path.display()
    );
    let svc_name = to_wide_null(OsStr::new(WIREGUARD_SERVICE_NAME));
    let display_name = to_wide_null(OsStr::new("Proton CLI WireGuard Tunnel"));
    let bin_wide = to_wide_null(OsStr::new(&bin_cmd));
    let deps_wide: Vec<u16> = OsStr::new("Nsi\0TcpIp\0")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(ProtonCliError::Tunnel(format!(
                "OpenSCManagerW failed (error {})",
                std::io::Error::last_os_error()
            )));
        }

        let svc = CreateServiceW(
            scm,
            svc_name.as_ptr(),
            display_name.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            bin_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            deps_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        );

        if svc.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(ProtonCliError::Tunnel(format!(
                "CreateServiceW failed: {err}"
            )));
        }

        // WireGuard tunnel.dll requires SERVICE_SID_TYPE_UNRESTRICTED
        let mut sid_info = SERVICE_SID_INFO {
            dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
        };
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            &mut sid_info as *mut _ as *mut _,
        );

        let started = StartServiceW(svc, 0, std::ptr::null());
        if started == 0 {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Err(ProtonCliError::Tunnel(format!("StartServiceW failed: {err}")));
        }

        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }

    Ok(())
}

#[cfg(windows)]
fn stop_and_delete_scm_service() {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
        SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_STATUS,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return;
        }
        let svc_name = to_wide_null(OsStr::new(WIREGUARD_SERVICE_NAME));
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS);
        if !svc.is_null() {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            let _ = DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
}

/// Entry point invoked by Windows Service Control Manager (`protoncli _tunnel-service <conf>`).
/// Dynamically loads `tunnel.dll` and delegates to `WireGuardTunnelService(LPCWSTR)`.
#[cfg(windows)]
pub fn run_embedded_tunnel_service(conf_path: &Path) -> Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryW, SetDllDirectoryW,
    };

    let dll_path = find_tunnel_dll().ok_or_else(|| {
        ProtonCliError::Tunnel("tunnel.dll not found when starting tunnel service".into())
    })?;

    if let Some(dll_dir) = dll_path.parent() {
        let dir_wide = to_wide_null(dll_dir.as_os_str());
        unsafe {
            SetDllDirectoryW(dir_wide.as_ptr());
        }
        // Pre-load wireguard.dll (and wintun.dll if present) from the same directory as tunnel.dll
        // BEFORE calling WireGuardTunnelService. WireGuard's Go driver uses
        // LOAD_LIBRARY_SEARCH_APPLICATION_DIR, which ignores SetDllDirectoryW unless the DLL
        // is already loaded in the process's module list.
        for dep in ["wireguard.dll", "wintun.dll"] {
            let dep_path = dll_dir.join(dep);
            if dep_path.is_file() {
                let dep_wide = to_wide_null(dep_path.as_os_str());
                unsafe {
                    let _ = LoadLibraryW(dep_wide.as_ptr());
                }
            }
        }
    }

    let dll_wide = to_wide_null(dll_path.as_os_str());
    let conf_wide = to_wide_null(conf_path.as_os_str());

    unsafe {
        let module = LoadLibraryW(dll_wide.as_ptr());
        if module.is_null() {
            return Err(ProtonCliError::Tunnel(format!(
                "LoadLibraryW({}) failed: {}",
                dll_path.display(),
                std::io::Error::last_os_error()
            )));
        }

        let proc = GetProcAddress(module, b"WireGuardTunnelService\0".as_ptr());
        let Some(func) = proc else {
            return Err(ProtonCliError::Tunnel(
                "WireGuardTunnelService symbol missing in tunnel.dll".into(),
            ));
        };

        type TunnelServiceFn = unsafe extern "system" fn(*const u16) -> u8;
        let tunnel_fn: TunnelServiceFn = std::mem::transmute(func);
        let ok = tunnel_fn(conf_wide.as_ptr());
        if ok == 0 {
            return Err(ProtonCliError::Tunnel(
                "WireGuardTunnelService returned failure".into(),
            ));
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn run_embedded_tunnel_service(_conf_path: &Path) -> Result<()> {
    Err(ProtonCliError::Tunnel(
        "_tunnel-service is only supported on Windows".into(),
    ))
}
