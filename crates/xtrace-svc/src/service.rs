//! Windows サービス XTraceSvc の実行と install / uninstall。
//! 自動開始 (遅延なし) でドライバ XTrace に依存させる。ドライバはシステム開始 (INF)。

use std::{
    ffi::OsString,
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::{log, recorder};

pub const SERVICE_NAME: &str = "XTraceSvc";
const DISPLAY_NAME: &str = "XTrace process event recorder";
const DESCRIPTION: &str =
    "Records process creation/exit events from the XTrace driver into SQLite.";
const DRIVER_SERVICE_NAME: &str = "XTrace";

/// main で解析した引数をサービスのメイン関数に渡すため
static OPTIONS: OnceLock<recorder::RunOptions> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// SCM から `--service` 付きで起動されたときに呼ぶ。サービスが止まるまで戻らない。
pub fn run_dispatcher(opts: recorder::RunOptions) -> windows_service::Result<()> {
    let _ = OPTIONS.set(opts);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        log!("service error: {e}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_handler = stop.clone();
    // 状態の報告をまとめる (中身は「停止中にした」か)。守りの見張りが停止中を Running で上書きしないため
    let reporting = Arc::new(Mutex::new(false));
    let reporting_for_handler = reporting.clone();
    // 停止の要求を受けたらすぐ「停止中」を返す (DB の書き終わりまで数秒かかる。
    // Running のままだと Stop-Service が「停止できない」として失敗する)
    let handle: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let handle_for_handler = handle.clone();
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        // ドライバが守っている間は STOP を受け付けると報告しない (下の見張り) ので、SCM が断る。
        // 守りが戻った直後の 1 秒ほどの間に届いた停止はここで断る (止まるとプロセスの保護も外れるため)。
        // ここで断ると SCM は以後の停止を 1061 で断り続けるので、こちらは最後の砦。OS のシャットダウンは止めない
        ServiceControl::Stop if crate::unlock::driver_enforcing() => {
            log!("warning: refused a stop request (the driver is protecting the service)");
            ServiceControlHandlerResult::Other(5) // ERROR_ACCESS_DENIED
        }
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            stop_for_handler.store(true, Ordering::Relaxed);
            let mut stopping = reporting_for_handler
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *stopping = true;
            if let Some(h) = handle_for_handler.get() {
                let _ = h.set_service_status(stop_pending());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let _ = handle.set(status);

    let mut accept_stop = !crate::unlock::driver_enforcing();
    status.set_service_status(running(accept_stop))?;
    log!("service started");
    crate::unlock::warn_if_lsa_unprotected();

    // 守りの見張り: ドライバの守りが変わったら、STOP を受け付けるかを報告し直す
    let watcher = {
        let stop = stop.clone();
        let reporting = reporting.clone();
        std::thread::Builder::new()
            .name("stop-guard".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(1));
                    let accept = !crate::unlock::driver_enforcing();
                    if accept == accept_stop {
                        continue;
                    }
                    let stopping = reporting.lock().unwrap_or_else(|e| e.into_inner());
                    if *stopping {
                        break;
                    }
                    if status.set_service_status(running(accept)).is_ok() {
                        accept_stop = accept;
                    }
                }
            })
    };

    let opts = OPTIONS.get().expect("options set in run_dispatcher");
    let result = recorder::run(opts, &stop);
    stop.store(true, Ordering::Relaxed);
    if let Ok(w) = watcher {
        let _ = w.join();
    }

    let exit_code = match &result {
        Ok(()) => ServiceExitCode::Win32(0),
        // 0 以外の終了コードで止まると SCM の回復動作 (再起動) が働く
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };
    log!(
        "service stopping ({})",
        if result.is_ok() { "ok" } else { "error" }
    );
    status.set_service_status(ServiceStatus {
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        ..running(false)
    })?;
    Ok(())
}

/// 動作中。STOP はドライバが守っていない時だけ受け付ける (シャットダウンはいつも)
fn running(accept_stop: bool) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: if accept_stop {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::SHUTDOWN
        },
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    }
}

/// 停止中 (書き終わるまでの目安を 30 秒とする)
fn stop_pending() -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    }
}

/// データフォルダを SYSTEM と Administrators だけがアクセスできるようにする。
/// 全ユーザーのコマンドラインが入るため、一般ユーザーには読ませない。
pub fn secure_data_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    // フォルダは継承を外し SYSTEM (S-1-5-18) と Administrators (S-1-5-32-544) だけにする
    icacls(
        dir.as_os_str(),
        &[
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "/C",
            "/Q",
        ],
    )?;
    // 既存のファイルはフォルダの ACL を継承し直す (/T で直接付与すると DACL が空になる)
    if std::fs::read_dir(dir)?.next().is_some() {
        icacls(dir.join("*").as_os_str(), &["/reset", "/T", "/C", "/Q"])?;
    }
    log!(
        "restricted ACL of {} to SYSTEM and Administrators",
        dir.display()
    );
    Ok(())
}

fn icacls(target: &std::ffi::OsStr, args: &[&str]) -> std::io::Result<()> {
    let out = Command::new("icacls").arg(target).args(args).output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!(
            "icacls failed: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        )));
    }
    Ok(())
}

/// サービスを登録する。`launch_args` は SCM が exe に渡す追加引数 (`--db` など)。
pub fn install(launch_args: Vec<OsString>) -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    if manager
        .open_service(DRIVER_SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .is_err()
    {
        log!(
            "warning: driver service '{DRIVER_SERVICE_NAME}' not found. \
             Create it first (scripts\\vm-load.ps1) or the service will fail to start."
        );
    }

    let mut arguments = vec![OsString::from("--service")];
    arguments.extend(launch_args);
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe().map_err(windows_service::Error::Winapi)?,
        launch_arguments: arguments,
        dependencies: vec![ServiceDependency::Service(DRIVER_SERVICE_NAME.into())],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager.create_service(
        &info,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::START,
    )?;
    service.set_description(DESCRIPTION)?;
    // OS 起動直後から記録するため遅延させない (ドライバも依存関係で同時にロードされる)
    service.set_delayed_auto_start(false)?;
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(
            [5, 10, 30]
                .into_iter()
                .map(|s| ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(s),
                })
                .collect(),
        ),
    })?;
    // クラッシュだけでなく、0 以外の終了コードで止まった場合も再起動する
    service.set_failure_actions_on_non_crash_failures(true)?;
    log!(
        "installed service '{SERVICE_NAME}' ({})",
        info.executable_path.display()
    );
    Ok(())
}

/// サービスを停止して削除する
pub fn uninstall() -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(500));
            if service.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
        }
    }
    service.delete()?;
    log!("uninstalled service '{SERVICE_NAME}'");
    Ok(())
}

/// 動いているサービスが STOP を受け付けるようになるまで待つ (守りを外した後。サービスは 1 秒ごとに見直す)。
/// 止まっている・見つからない時はすぐ戻る
pub fn wait_until_stoppable(timeout: Duration) -> windows_service::Result<bool> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        Err(_) => return Ok(true),
    };
    let start = std::time::Instant::now();
    loop {
        let st = service.query_status()?;
        if st.current_state != ServiceState::Running
            || st.controls_accepted.contains(ServiceControlAccept::STOP)
        {
            return Ok(true);
        }
        if start.elapsed() >= timeout {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
