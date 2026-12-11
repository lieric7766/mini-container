mod capability;
mod cgroup;
mod network;

use crate::cgroup::CgroupManager;
use crate::network::{
    FirewallRules, VethGuard, add_default_route, add_ipv4_address, default_uplink_interface,
    move_veth_to_netns, set_interface_mac, set_interface_up, setup_loopback, setup_veth_pair,
};
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::fcntl::open;
use nix::sys::stat::Mode;
use nix::{
    mount::{MntFlags, MsFlags, mount, umount2},
    sched::{CloneFlags, unshare},
    sys::wait::{WaitStatus, waitpid},
    unistd::{
        ForkResult, Pid, chdir, chroot, dup2_stdin, dup2_stdout, execvp, fork, pipe, pivot_root,
        read, sethostname, write,
    },
};
use std::env;
use std::error::Error;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::ExitCode;

struct RunConfig<'a> {
    envs: Vec<(&'a str, &'a str)>,
    command: &'a str,
    cwd: Option<&'a str>,
    args: Vec<&'a str>,
    stdout_redirect_path: Option<&'a str>,
}

#[derive(Debug)]
struct ConfigError;

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unable to read configuration")
    }
}
impl Error for ConfigError {}

fn parse_run_args<'a>(args: &[&'a str]) -> Result<RunConfig<'a>, ConfigError> {
    let mut arg_iter = args.iter();
    let mut envs: Vec<(&'a str, &'a str)> = vec![];
    let mut command: &'a str = "";
    let mut command_args: Vec<&'a str> = vec![];
    let mut cwd: Option<&'a str> = None;
    let mut stdout_redirect_path: Option<&'a str> = None;
    loop {
        match arg_iter.next() {
            Some(x) => {
                if command.is_empty() && *x == "--env" {
                    let Some(env) = arg_iter.next() else {
                        return Err(ConfigError {});
                    };

                    let Some((k, v)) = (*env).split_once("=") else {
                        return Err(ConfigError {});
                    };
                    envs.push((k, v));
                } else if command.is_empty() && cwd.is_none() && *x == "--cwd" {
                    let Some(cwd_arg) = arg_iter.next() else {
                        return Err(ConfigError {});
                    };
                    cwd = Some(*cwd_arg);
                } else if command.is_empty() && stdout_redirect_path.is_none() && *x == "--stdout" {
                    let Some(stdout_redirect_path_arg) = arg_iter.next() else {
                        return Err(ConfigError {});
                    };
                    stdout_redirect_path = Some(*stdout_redirect_path_arg);
                } else if command.is_empty() {
                    command = *x;
                } else {
                    command_args.push(*x);
                }
            }
            None => break,
        }
    }

    if command.is_empty() {
        return Err(ConfigError {});
    }

    Ok(RunConfig {
        envs,
        cwd,
        stdout_redirect_path,
        command,
        args: command_args,
    })
}

fn to_exit_code(code: i32) -> u8 {
    u8::try_from(code).unwrap_or(1)
}

fn run_command_with_pipe(configs: Vec<RunConfig>) -> Result<ExitCode, std::io::Error> {
    let mut pipes: Vec<(OwnedFd, OwnedFd)> = Vec::new();
    let mut children: Vec<Pid> = Vec::new();
    let mut status_codes: Vec<ExitCode> = Vec::new();

    for _ in 0..configs.len() - 1 {
        pipes.push(pipe().unwrap());
    }

    for (i, config) in configs.iter().enumerate() {
        match unsafe { fork() } {
            Ok(ForkResult::Parent { child, .. }) => {
                children.push(child);
            }
            Ok(ForkResult::Child) => {
                if let Err(_) = unshare(
                    CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID,
                ) {
                    write(std::io::stdout(), "unshare error\n".as_bytes()).ok();
                    unsafe { libc::_exit(1) };
                }

                if let Err(_) = sethostname("mini-container") {
                    write(std::io::stdout(), "sethostname error\n".as_bytes()).ok();
                    unsafe { libc::_exit(1) };
                }

                if let Err(_) = mount(
                    Some("proc"),
                    "/tmp/myroot/proc",
                    Some("proc"),
                    MsFlags::empty(),
                    None::<&str>,
                ) {
                    write(std::io::stdout(), "mount error\n".as_bytes()).ok();
                    unsafe { libc::_exit(1) };
                }

                if let Err(_) = chroot("/tmp/myroot") {
                    write(std::io::stdout(), "chroot error\n".as_bytes()).ok();
                    unsafe { libc::_exit(1) };
                }

                if let Err(_) = chdir("/") {
                    write(std::io::stdout(), "chdir error\n".as_bytes()).ok();
                    unsafe { libc::_exit(1) };
                }

                let c_string = CString::new(config.command).unwrap();
                let command_c_str = c_string.as_c_str();

                let c_strings: Vec<CString> = config
                    .args
                    .iter()
                    .map(|s| CString::new(*s).unwrap())
                    .collect();

                let mut args_c_strs: Vec<&CStr> = c_strings.iter().map(|s| s.as_c_str()).collect();

                args_c_strs.insert(0, command_c_str);

                for (k, v) in &config.envs {
                    unsafe {
                        env::set_var(*k, *v);
                    }
                }

                if let Some(cwd) = config.cwd {
                    if let Err(e) = chdir(cwd) {
                        eprintln!(" chdir error occured: {}", e);
                        unsafe {
                            libc::_exit(1);
                        }
                    }
                }

                if let Some(path) = config.stdout_redirect_path {
                    let foo = open(
                        path,
                        OFlag::O_WRONLY | OFlag::O_TRUNC | OFlag::O_CREAT,
                        Mode::S_IRWXU,
                    )
                    .unwrap();
                    // Now our Stdout has been redirected to file foo
                    dup2_stdout(foo).unwrap();
                }

                if i == 0 {
                    let (_, wfd) = &pipes[i];
                    dup2_stdout(wfd).unwrap();
                } else if i == configs.len() - 1 {
                    let (rfd, _) = &pipes[i - 1];
                    dup2_stdin(rfd).unwrap();
                } else {
                    //
                    let (rfd, _) = &pipes[i - 1];
                    let (_, wfd) = &pipes[i];
                    dup2_stdin(rfd).unwrap();
                    dup2_stdout(wfd).unwrap();
                }
                drop(pipes);

                let Err(e) = execvp(command_c_str, &args_c_strs);

                eprintln!(" execvp error occured: {}", e);

                unsafe {
                    libc::_exit(1);
                }
            }
            Err(_) => return Ok(ExitCode::FAILURE),
        };
    }

    drop(pipes);
    for child in children {
        match waitpid(child, None) {
            Ok(status) => match status {
                WaitStatus::Exited(_, code) => {
                    status_codes.push(ExitCode::from(to_exit_code(code)));
                }
                WaitStatus::Signaled(_, _, _) => {
                    status_codes.push(ExitCode::FAILURE);
                }
                WaitStatus::Stopped(_, _) => {
                    status_codes.push(ExitCode::FAILURE);
                }
                _ => {
                    status_codes.push(ExitCode::FAILURE);
                }
            },
            Err(_) => status_codes.push(ExitCode::FAILURE),
        };
    }
    if let Some(last_status_code) = status_codes.last() {
        return Ok(*last_status_code);
    } else {
        return Ok(ExitCode::FAILURE);
    }
}

fn run_command(config: &RunConfig) -> Result<i32, std::io::Error> {
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child, .. }) => {
            loop {
                match waitpid(None, None) {
                    Ok(WaitStatus::Exited(pid, code)) => {
                        if pid == child {
                            return Ok(code);
                        }
                    }
                    Ok(WaitStatus::Signaled(pid, signal, _)) => {
                        if pid == child {
                            return Ok(128 + signal as i32);
                        }
                    }
                    Err(Errno::EINTR) => {
                        continue;
                    }
                    Err(e) => {
                        return Err(std::io::Error::from_raw_os_error(e as i32));
                    }
                    _ => {
                        // 其他 process status 不代表
                        // 所有 child 都已經結束
                        continue;
                    }
                };
            }
        }
        Ok(ForkResult::Child) => {
            if let Err(_) = sethostname("mini-container") {
                write(std::io::stdout(), "sethostname error\n".as_bytes()).ok();
                unsafe { libc::_exit(1) };
            }

            if let Err(_) = mount(
                Some("proc"),
                "/proc",
                Some("proc"),
                MsFlags::empty(),
                None::<&str>,
            ) {
                write(std::io::stdout(), "mount error\n".as_bytes()).ok();
                unsafe { libc::_exit(1) };
            }

            //if let Err(_) = chroot("/tmp/myroot") {
            //    write(std::io::stdout(), "chroot error\n".as_bytes()).ok();
            //    unsafe { libc::_exit(1) };
            //}

            if let Err(_) = chdir("/") {
                write(std::io::stdout(), "chdir error\n".as_bytes()).ok();
                unsafe { libc::_exit(1) };
            }

            let c_string = CString::new(config.command).unwrap();
            let command_c_str = c_string.as_c_str();

            let c_strings: Vec<CString> = config
                .args
                .iter()
                .map(|s| CString::new(*s).unwrap())
                .collect();

            let mut args_c_strs: Vec<&CStr> = c_strings.iter().map(|s| s.as_c_str()).collect();

            args_c_strs.insert(0, command_c_str);

            for (k, v) in &config.envs {
                unsafe {
                    env::set_var(*k, *v);
                }
            }

            if let Some(cwd) = config.cwd {
                if let Err(e) = chdir(cwd) {
                    eprintln!(" chdir error occured: {}", e);
                    unsafe {
                        libc::_exit(1);
                    }
                }
            }

            if let Some(path) = config.stdout_redirect_path {
                let foo = open(
                    path,
                    OFlag::O_WRONLY | OFlag::O_TRUNC | OFlag::O_CREAT,
                    Mode::S_IRWXU,
                )
                .unwrap();
                // Now our Stdout has been redirected to file foo
                dup2_stdout(foo).unwrap();
            }

            capability::drop_sys_admin_effective()?;

            let Err(e) = execvp(command_c_str, &args_c_strs);

            eprintln!(" execvp error occured: {}", e);

            unsafe {
                libc::_exit(1);
            }
        }
        Err(_) => unsafe { libc::_exit(0) },
    };
}

fn run_container(config: &RunConfig, manager: &CgroupManager) -> Result<i32, std::io::Error> {
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child, .. }) => {
            match waitpid(child, None) {
                Ok(status) => match status {
                    WaitStatus::Exited(pid, code) => {
                        return Ok(code);
                    }
                    WaitStatus::Signaled(_, _, _) => {
                        return Ok(1);
                    }
                    WaitStatus::Stopped(_, _) => {
                        return Ok(1);
                    }
                    _ => {
                        return Ok(1);
                    }
                },
                Err(_) => {
                    return Ok(1);
                }
            };
        }
        Ok(ForkResult::Child) => {
            manager.add_process(0)?;
            println!(
                "Container PID 1 cgroup: {}",
                std::fs::read_to_string("/proc/self/cgroup")?
            );
            setup_rootfs("/tmp/alpine-rootfs/")?;
            if let Ok(code) = run_command(config) {
                return Ok(code);
            }
            return Ok(1);
        }
        Err(_) => unsafe { libc::_exit(0) },
    };
}

fn setup_rootfs(rootfs: &str) -> std::io::Result<()> {
    let rootfs = Path::new(rootfs);
    let put_old = rootfs.join(".old_root");

    // 1. 避免 Mount Propagation 影響 Host
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )?;

    // 2. 讓 rootfs 成為獨立的 Mount Point
    mount(
        Some(rootfs),
        rootfs,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )?;

    // 3. 建立舊 Root 的暫存掛載點
    fs::create_dir_all(&put_old)?;

    // 4. 切換 Root Mount
    pivot_root(rootfs, &put_old)?;

    // 5. 切換工作目錄到新的 /
    chdir("/")?;

    // 6. 卸載舊 Root
    umount2("/.old_root", MntFlags::MNT_DETACH)?;

    // 7. 刪除空的暫存目錄
    fs::remove_dir("/.old_root")?;

    Ok(())
}

fn setup_child(config: &RunConfig, manager: &CgroupManager) -> Result<ExitCode, std::io::Error> {
    let (ready_read, ready_write): (OwnedFd, OwnedFd) = pipe()?;

    let (done_read, done_write): (OwnedFd, OwnedFd) = pipe()?;

    // Child 完成自己的 IP、介面與路由設定後，通知 parent。
    let (child_network_ready_read, child_network_ready_write): (OwnedFd, OwnedFd) = pipe()?;

    // Parent 驗證收到 child 的通知後，才允許 child 執行 payload。
    let (start_payload_read, start_payload_write): (OwnedFd, OwnedFd) = pipe()?;

    match unsafe { fork() } {
        Ok(ForkResult::Parent { child, .. }) => {
            drop(ready_write);
            drop(done_read);
            drop(child_network_ready_write);
            drop(start_payload_read);

            let _veth_guard = VethGuard::new()?;

            set_interface_mac("veth-host", [0x02, 0x00, 0x00, 0x00, 0x00, 0x01])?;

            let mut buf = [0u8; 1];
            let n = read(&ready_read, &mut buf)?;

            if n != 1 || buf[0] != b'R' {
                return Err(std::io::Error::other("Child did not send READY").into());
            }

            println!("Parent: Received READY");

            move_veth_to_netns("veth-cont", child.as_raw())?;

            add_ipv4_address("veth-host", Ipv4Addr::new(10, 200, 1, 1), 24)?;

            println!("Parent: Host address configured; waiting for child network setup");

            write(&done_write, b"D")?;
            println!("Parent: Sent DONE");

            drop(ready_read);
            drop(done_write);

            let n = read(&child_network_ready_read, &mut buf)?;
            if n != 1 || buf[0] != b'N' {
                return Err(std::io::Error::other("Child did not finish network setup"));
            }
            println!("Parent: Received CHILD_NETWORK_READY");

            // Bring the host peer up only after the child peer, address, and
            // route are ready. This makes the carrier transition the final
            // network setup event before the payload can start.
            set_interface_up("veth-host")?;
            println!("Parent: Network setup complete");

            // child 還在 pipe 等待 START_PAYLOAD；此時安裝防火牆可保證 payload
            // 的第一個封包不會早於 FORWARD / NAT 規則。
            let uplink = default_uplink_interface()?;
            let _firewall_rules = FirewallRules::install(uplink.clone())?;
            println!("Parent: Installed forwarding and NAT rules via {}", uplink);

            write(&start_payload_write, b"S")?;
            println!("Parent: Sent START_PAYLOAD");

            drop(child_network_ready_read);
            drop(start_payload_write);

            match waitpid(child, None) {
                Ok(status) => match status {
                    WaitStatus::Exited(_, code) => {
                        return Ok(ExitCode::from(to_exit_code(code)));
                    }
                    WaitStatus::Signaled(_, _, _) => {
                        return Ok(ExitCode::FAILURE);
                    }
                    WaitStatus::Stopped(_, _) => {
                        return Ok(ExitCode::FAILURE);
                    }
                    _ => {
                        return Ok(ExitCode::FAILURE);
                    }
                },
                Err(_) => return Ok(ExitCode::FAILURE),
            };
        }
        Ok(ForkResult::Child) => {
            let result = (|| -> Result<i32, std::io::Error> {
                drop(ready_read);
                drop(done_write);
                drop(child_network_ready_read);
                drop(start_payload_write);

                if let Err(_) = unshare(
                    CloneFlags::CLONE_NEWUTS
                        | CloneFlags::CLONE_NEWNS
                        | CloneFlags::CLONE_NEWPID
                        | CloneFlags::CLONE_NEWNET,
                ) {
                    write(std::io::stdout(), "unshare error\n".as_bytes()).ok();
                    unsafe { libc::_exit(1) };
                }

                let _ = setup_loopback();
                write(&ready_write, b"R")?;

                let mut buf = [0u8; 1];
                let n = read(&done_read, &mut buf)?;

                if n != 1 || buf[0] != b'D' {
                    return Err(std::io::Error::other("Parent did not send DONE").into());
                }

                // 確認收到 DONE 後
                set_interface_mac("veth-cont", [0x02, 0x00, 0x00, 0x00, 0x00, 0x02])?;
                add_ipv4_address("veth-cont", Ipv4Addr::new(10, 200, 1, 2), 24)?;

                set_interface_up("veth-cont")?;

                // 3. 新增 Default Route
                add_default_route("veth-cont", Ipv4Addr::new(10, 200, 1, 1))?;
                println!("Child: Received DONE");

                write(&child_network_ready_write, b"N")?;
                println!("Child: Sent CHILD_NETWORK_READY");

                let n = read(&start_payload_read, &mut buf)?;
                if n != 1 || buf[0] != b'S' {
                    return Err(std::io::Error::other("Parent did not send START_PAYLOAD").into());
                }
                println!("Child: Received START_PAYLOAD");

                drop(ready_write);
                drop(done_read);
                drop(child_network_ready_write);
                drop(start_payload_read);

                //if let Ok(code) = run_container(config, manager) {
                //    unsafe { libc::_exit(code) };
                //} else {
                //    unsafe { libc::_exit(1) };
                //}

                run_container(config, manager)
            })();

            match result {
                Ok(code) => {
                    println!("run_container return code: {}", code);
                    unsafe { libc::_exit(code) };
                }
                Err(e) => {
                    println!("run_container error: {}", e);
                    unsafe { libc::_exit(1) };
                }
            }
        }
        Err(_) => return Ok(ExitCode::FAILURE),
    };
}

fn main() -> Result<ExitCode, std::io::Error> {
    let args: Vec<String> = env::args().collect();

    let commands: Vec<&[String]> = args.split(|x| *x == "|").collect();

    let mut command_configs: Vec<RunConfig> = Vec::new();

    for c in commands {
        let args_str: Vec<&str> = c.iter().map(|s| s.as_str()).collect();

        let config = match args_str.as_slice() {
            [_, "run", run_args @ ..] => {
                let Ok(config) = parse_run_args(run_args) else {
                    return Ok(ExitCode::FAILURE);
                };

                config
            }
            [run_args @ ..] => {
                let Ok(config) = parse_run_args(run_args) else {
                    return Ok(ExitCode::FAILURE);
                };

                config
            }
        };
        command_configs.push(config);
    }

    if command_configs.len() > 1 {
        return run_command_with_pipe(command_configs);
    } else if command_configs.len() == 1 {
        eprintln!("Host PID: {}", std::process::id());

        let root = std::env::var("CGROUP_ROOT").map_err(std::io::Error::other)?;
        println!("CGROUP_ROOT = {}", root);

        let parent = Path::new(&root);
        let manager = CgroupManager::new(parent, "container-B")?;
        manager.set_memory_limit(104857600)?;
        manager.set_cpu_limit(50000, 100000)?;
        manager.set_pid_limit(5)?;

        println!("Cgroup created successfully!");
        println!("Memory: 100 MiB");
        println!("CPU: 0.5");
        println!("PIDs: 5");
        match setup_child(&command_configs[0], &manager) {
            Ok(code) => {
                return Ok(code);
            }
            Err(_) => {
                return Ok(ExitCode::FAILURE);
            }
        }
    } else {
        return Ok(ExitCode::FAILURE);
    }
}
