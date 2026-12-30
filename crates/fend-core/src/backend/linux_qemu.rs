//! The Linux backend: QEMU with KVM, and a virtiofsd for each shared directory.
//!
//! Only [`NetworkMode::Direct`] gives the guest a network card. In the other
//! modes not even guest root can reach the network, except through the vsock
//! ports that the host listens on.

use std::io;
use std::path::{Path, PathBuf};

use super::supervisor::{ProcessIo, RunningVm, StdChild, Supervisor, SupervisorOptions};
use super::{require_readable_file, LaunchError, LaunchRequest, Share};
use crate::auth;
use crate::policy::NetworkMode;
use crate::tools::{
    qemu_binary_name, resolve_passt, resolve_qemu, resolve_systemd_scope, resolve_virtiofsd,
    ResolvedVirtiofsd,
};

/// Without `init=`: the runtime's initrd mounts the root filesystem, whose disk
/// it finds by its serial, and starts the guest agent that it contains.
const KERNEL_CMDLINE_PREFIX: &str = "console=ttyS0 root=/dev/vda rootwait rw quiet";

/// Host programs that run a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTools {
    pub qemu: PathBuf,
    pub virtiofsd: ResolvedVirtiofsd,
}

impl HostTools {
    /// Find the programs that a VM with this network mode needs.
    pub fn resolve(network: NetworkMode) -> Result<Self, LaunchError> {
        require_passt(network, resolve_passt)?;
        Ok(Self {
            qemu: resolve_qemu()
                .ok_or_else(|| missing(&format!("Install {}", qemu_binary_name())))?,
            virtiofsd: resolve_virtiofsd().ok_or_else(|| {
                missing("Install virtiofsd, or set FEND_VIRTIOFSD to the binary path")
            })?,
        })
    }
}

/// QEMU starts passt by itself. Without it a direct launch has to fail: QEMU's
/// built-in user-mode network is no substitute, as it also exposes services on
/// the host's loopback interface.
fn require_passt(
    network: NetworkMode,
    resolve: impl FnOnce() -> Option<PathBuf>,
) -> Result<(), LaunchError> {
    if network == NetworkMode::Direct && resolve().is_none() {
        return Err(missing(
            "Install passt, or use network \"proxy\" or \"off\"",
        ));
    }
    Ok(())
}

fn missing(advice: &str) -> LaunchError {
    LaunchError::MissingRequirement(format!("{advice}."))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharePlan {
    pub share: Share,
    pub socket: PathBuf,
    pub log: PathBuf,
    pub virtiofsd: ResolvedVirtiofsd,
}

impl SharePlan {
    /// A read-only share is enforced here, outside of the guest's reach.
    pub fn virtiofsd_command(&self) -> io::Result<(String, Vec<String>)> {
        self.virtiofsd
            .command(&self.socket, &self.share.source, self.share.readonly)
    }

    fn qemu_args(&self) -> [String; 4] {
        let name = &self.share.name;
        [
            "-chardev".to_string(),
            format!("socket,id=char-{name},path={}", option_path(&self.socket)),
            "-device".to_string(),
            format!("vhost-user-fs-pci,chardev=char-{name},tag={name}"),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub qemu_program: PathBuf,
    pub qemu_args: Vec<String>,
    pub shares: Vec<SharePlan>,
    pub guest_cid: u32,
    pub run_dir: PathBuf,
    pub log_dir: PathBuf,
    /// Raw disk carrying the per-boot guest auth token.
    pub auth_image: PathBuf,
}

/// Keep QEMU's output, including the guest console, in the VM's log directory.
/// The size of the file is limited, as the guest decides how much it prints.
/// Where systemd can do it, each process gets a scope of its own.
pub fn default_options(request: &LaunchRequest) -> SupervisorOptions {
    SupervisorOptions {
        qemu_io: ProcessIo::Log(request.log_dir().join("qemu.log")),
        systemd_run: resolve_systemd_scope(),
        ..SupervisorOptions::default()
    }
}

pub fn launch(
    request: &LaunchRequest,
    options: SupervisorOptions,
) -> Result<RunningVm<StdChild>, LaunchError> {
    let plan = build_launch_plan(request, HostTools::resolve(request.network)?)?;
    request.require_files()?;
    require_boot_files(request)?;
    Ok(Supervisor::new(options).launch_plan(&plan)?)
}

/// Fail with a clear message where QEMU would exit right after its start. The
/// initrd is not optional, as only it can start the guest agent.
fn require_boot_files(request: &LaunchRequest) -> Result<(), LaunchError> {
    let artifacts = request.artifacts();
    for (name, path) in [("kernel", artifacts.kernel), ("initrd", artifacts.initrd)] {
        require_readable_file(&path).map_err(|problem| {
            LaunchError::MissingRequirement(format!(
                "VM {name} {}: {problem}; run `fend setup`",
                path.display()
            ))
        })?;
    }
    Ok(())
}

/// Decide on everything that is started for `request`, without starting it.
pub fn build_launch_plan(
    request: &LaunchRequest,
    tools: HostTools,
) -> Result<LaunchPlan, LaunchError> {
    request.validate()?;
    let guest_cid = guest_cid(request)?;
    let kernel_cmdline = request.kernel_cmdline(KERNEL_CMDLINE_PREFIX)?;
    let artifacts = request.artifacts();
    let auth_image = auth::image_path(&request.run_dir);
    let log_dir = request.log_dir();

    let shares: Vec<SharePlan> = request
        .shares()
        .into_iter()
        .map(|share| SharePlan {
            socket: request.run_dir.join(socket_name(&share)),
            log: log_dir.join(format!("virtiofsd-{}.log", share.name)),
            virtiofsd: tools.virtiofsd.clone(),
            share,
        })
        .collect();
    // Find out about unusable paths before anything is started.
    for share in &shares {
        share
            .virtiofsd_command()
            .map_err(|error| LaunchError::InvalidRequest(error.to_string()))?;
    }

    let mut args = vec![
        // The VM gets exactly what is listed here, whatever QEMU's defaults and
        // the user's QEMU configuration are.
        "-nodefaults".to_string(),
        "-no-user-config".to_string(),
        "-machine".to_string(),
        "q35,accel=kvm".to_string(),
        "-cpu".to_string(),
        "host".to_string(),
        "-smp".to_string(),
        request.cpus.to_string(),
        "-m".to_string(),
        request.memory_mib.to_string(),
        "-object".to_string(),
        format!(
            "memory-backend-memfd,id=mem,size={}M,share=on",
            request.memory_mib
        ),
        "-numa".to_string(),
        "node,memdev=mem".to_string(),
        "-kernel".to_string(),
        artifacts.kernel.display().to_string(),
        "-initrd".to_string(),
        artifacts.initrd.display().to_string(),
        "-append".to_string(),
        kernel_cmdline,
    ];
    // Has to come first, to be /dev/vda. QEMU keeps the changes to a snapshot in
    // a temporary file, which the supervisor puts in the run directory.
    args.extend(disk_args(
        "fend-root",
        &artifacts.rootfs,
        "cache=writeback,snapshot=on",
    ));
    args.extend(disk_args("fend-auth", &auth_image, "readonly=on"));
    if let Some(data) = &request.data_disk_path {
        args.extend(disk_args("fend-data", data, "cache=writeback"));
    }
    args.extend([
        "-device".to_string(),
        format!("vhost-vsock-pci,id=fend-vsock,guest-cid={guest_cid}"),
    ]);
    args.extend(shares.iter().flat_map(SharePlan::qemu_args));
    args.extend(
        network_args(request.network)
            .iter()
            .map(ToString::to_string),
    );
    args.extend(["-nographic", "-serial", "mon:stdio", "-no-reboot"].map(ToString::to_string));

    Ok(LaunchPlan {
        qemu_program: tools.qemu,
        qemu_args: args,
        shares,
        guest_cid,
        run_dir: request.run_dir.clone(),
        log_dir,
        auth_image,
    })
}

/// The user picks the tags of extra shares, so these must not be mistaken for
/// another socket in the run directory.
fn socket_name(share: &Share) -> String {
    let prefix = if share.is_extra { "share-" } else { "" };
    format!("{prefix}{}.sock", share.name)
}

/// A raw disk that the guest finds by its serial number.
fn disk_args(serial: &str, image: &Path, options: &str) -> [String; 4] {
    [
        "-drive".to_string(),
        format!(
            "file={},if=none,id={serial},format=raw,{options}",
            option_path(image)
        ),
        "-device".to_string(),
        format!("virtio-blk-pci,drive={serial},serial={serial}"),
    ]
}

/// The only place that decides whether the VM gets a network card.
fn network_args(network: NetworkMode) -> &'static [&'static str] {
    match network {
        // Without an explicit "none", QEMU adds a default user-mode NIC.
        NetworkMode::Off | NetworkMode::Proxy => &["-nic", "none"],
        NetworkMode::Direct => &[
            "-netdev",
            "passt,id=net0",
            "-device",
            "virtio-net-pci,netdev=net0",
        ],
    }
}

fn guest_cid(request: &LaunchRequest) -> Result<u32, LaunchError> {
    // 0 to 2 are the hypervisor, the local host and the host; u32::MAX is
    // VMADDR_CID_ANY.
    match request.cid {
        Some(cid) if (3..u32::MAX).contains(&cid) => Ok(cid),
        Some(cid) => Err(LaunchError::InvalidRequest(format!(
            "invalid vsock context ID {cid}"
        ))),
        None => Err(LaunchError::InvalidRequest(
            "a vsock context ID is required".to_string(),
        )),
    }
}

/// `path` as a value in a QEMU option list, where a comma would otherwise
/// start the next option.
fn option_path(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

#[cfg(test)]
mod tests {
    use super::super::tests::{bridge, extra_share, sample_request};
    use super::*;
    use crate::storage::StorageMode;
    use crate::tools::VirtiofsdMode;
    use std::fs;

    fn tools() -> HostTools {
        HostTools {
            qemu: "/usr/bin/qemu-system-x86_64".into(),
            virtiofsd: ResolvedVirtiofsd::direct("virtiofsd"),
        }
    }

    fn plan(change: impl FnOnce(&mut LaunchRequest)) -> Result<LaunchPlan, LaunchError> {
        let mut request = sample_request(Path::new("/fend"));
        change(&mut request);
        build_launch_plan(&request, tools())
    }

    fn has_pair(plan: &LaunchPlan, option: &str, value: &str) -> bool {
        plan.qemu_args
            .windows(2)
            .any(|args| args == [option, value])
    }

    #[test]
    fn launch_plan_has_expected_command_shape() {
        let plan = plan(|r| r.network = NetworkMode::Direct).unwrap();

        assert_eq!(plan.qemu_program, Path::new("/usr/bin/qemu-system-x86_64"));
        assert_eq!(plan.guest_cid, 42);
        assert_eq!(plan.run_dir, Path::new("/fend/run"));
        assert_eq!(plan.log_dir, Path::new("/fend/run/logs"));
        assert_eq!(plan.auth_image, Path::new("/fend/run/auth.img"));
        assert_eq!(
            plan.shares[0].log,
            Path::new("/fend/run/logs/virtiofsd-workspace.log")
        );
        assert_eq!(
            plan.shares[0].virtiofsd_command().unwrap(),
            (
                "virtiofsd".to_string(),
                vec![
                    "--socket-path=/fend/run/workspace.sock".to_string(),
                    "--cache=auto".to_string(),
                    "--shared-dir".to_string(),
                    "/fend/project with spaces".to_string(),
                ]
            )
        );
        assert_eq!(
            plan.qemu_args,
            [
                "-nodefaults",
                "-no-user-config",
                "-machine",
                "q35,accel=kvm",
                "-cpu",
                "host",
                "-smp",
                "4",
                "-m",
                "4096",
                "-object",
                "memory-backend-memfd,id=mem,size=4096M,share=on",
                "-numa",
                "node,memdev=mem",
                "-kernel",
                "/fend/runtime/vmlinuz",
                "-initrd",
                "/fend/runtime/initrd",
                "-append",
                "console=ttyS0 root=/dev/vda rootwait rw quiet \
                 fend.epoch=12345 fend.cwd=L3dvcmtzcGFjZQ== fend.auth=1 fend.storage=direct-rw",
                "-drive",
                "file=/fend/runtime/rootfs.img,if=none,id=fend-root,format=raw,\
                 cache=writeback,snapshot=on",
                "-device",
                "virtio-blk-pci,drive=fend-root,serial=fend-root",
                "-drive",
                "file=/fend/run/auth.img,if=none,id=fend-auth,format=raw,readonly=on",
                "-device",
                "virtio-blk-pci,drive=fend-auth,serial=fend-auth",
                "-device",
                "vhost-vsock-pci,id=fend-vsock,guest-cid=42",
                "-chardev",
                "socket,id=char-workspace,path=/fend/run/workspace.sock",
                "-device",
                "vhost-user-fs-pci,chardev=char-workspace,tag=workspace",
                "-chardev",
                "socket,id=char-cache,path=/fend/run/cache.sock",
                "-device",
                "vhost-user-fs-pci,chardev=char-cache,tag=cache",
                "-chardev",
                "socket,id=char-tools,path=/fend/run/tools.sock",
                "-device",
                "vhost-user-fs-pci,chardev=char-tools,tag=tools",
                "-netdev",
                "passt,id=net0",
                "-device",
                "virtio-net-pci,netdev=net0",
                "-nographic",
                "-serial",
                "mon:stdio",
                "-no-reboot"
            ]
        );
    }

    #[test]
    fn custom_root_filesystems_boot_with_the_initrd_of_the_runtime() {
        let plan = plan(|r| r.rootfs_path = Some("/images/alpine.ext4".into())).unwrap();
        assert!(has_pair(&plan, "-kernel", "/fend/runtime/vmlinuz"));
        assert!(has_pair(&plan, "-initrd", "/fend/runtime/initrd"));
        // Nothing in the image is needed to boot it.
        assert!(!plan.qemu_args.iter().any(|arg| arg.contains("init=")));
    }

    #[test]
    fn kernel_and_initrd_must_be_readable_files() {
        let dir = PathBuf::from(format!("/tmp/fend-qemu-boot-files-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut request = sample_request(&dir);
        request.runtime_dir = dir.clone();
        let error = |expected: &str| {
            let error = require_boot_files(&request).unwrap_err();
            assert!(matches!(error, LaunchError::MissingRequirement(_)));
            assert!(error.to_string().contains(expected), "{error}");
        };

        fs::create_dir_all(&dir).unwrap();
        error("VM kernel");
        fs::write(dir.join("vmlinuz"), "x").unwrap();
        error("VM initrd");
        fs::create_dir(dir.join("initrd")).unwrap();
        error("not a regular file");
        fs::remove_dir(dir.join("initrd")).unwrap();
        fs::write(dir.join("initrd"), "x").unwrap();
        require_boot_files(&request).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_direct_mode_attaches_a_network_card() {
        let off = plan(|_| {}).unwrap();
        let proxy = plan(|r| {
            r.network = NetworkMode::Proxy;
            r.egress_port = Some(1028);
        })
        .unwrap();
        for plan in [off, proxy] {
            assert!(has_pair(&plan, "-nic", "none"));
            assert!(!plan.qemu_args.contains(&"-netdev".to_string()));
            assert!(!plan.qemu_args.iter().any(|arg| arg.contains("virtio-net")));
        }

        let direct = plan(|r| r.network = NetworkMode::Direct).unwrap();
        assert!(has_pair(&direct, "-netdev", "passt,id=net0"));
        assert!(!direct.qemu_args.contains(&"-nic".to_string()));
    }

    #[test]
    fn direct_mode_fails_without_passt() {
        let error = require_passt(NetworkMode::Direct, || None).unwrap_err();
        assert!(matches!(error, LaunchError::MissingRequirement(_)));
        assert!(error.to_string().contains("Install passt"));

        require_passt(NetworkMode::Direct, || Some("/usr/bin/passt".into())).unwrap();
        for network in [NetworkMode::Off, NetworkMode::Proxy] {
            require_passt(network, || None).unwrap();
        }
    }

    #[test]
    fn egress_and_bridges_are_announced_to_the_guest() {
        let plan = plan(|r| {
            r.network = NetworkMode::Proxy;
            r.egress_port = Some(1028);
            r.extra_bridges = vec![bridge(5432, 2000), bridge(6379, 2001)];
        })
        .unwrap();

        let append = plan
            .qemu_args
            .iter()
            .position(|arg| arg == "-append")
            .unwrap();
        assert!(plan.qemu_args[append + 1]
            .ends_with(" fend.egress_port=1028 fend.bridges=5432:2000,6379:2001"));
    }

    #[test]
    fn only_the_root_filesystem_is_a_snapshot() {
        let plan = plan(|r| {
            r.storage_mode = StorageMode::PersistentDisk;
            r.data_disk_path = Some("/fend/run/data.img".into());
            r.rootfs_path = Some("/images/my,root.img".into());
        })
        .unwrap();

        let disks: Vec<_> = plan
            .qemu_args
            .iter()
            .filter(|arg| arg.starts_with("file=") || arg.starts_with("virtio-blk"))
            .collect();
        assert_eq!(
            disks,
            [
                "file=/images/my,,root.img,if=none,id=fend-root,format=raw,\
                 cache=writeback,snapshot=on",
                "virtio-blk-pci,drive=fend-root,serial=fend-root",
                "file=/fend/run/auth.img,if=none,id=fend-auth,format=raw,readonly=on",
                "virtio-blk-pci,drive=fend-auth,serial=fend-auth",
                "file=/fend/run/data.img,if=none,id=fend-data,format=raw,cache=writeback",
                "virtio-blk-pci,drive=fend-data,serial=fend-data",
            ]
        );
        assert!(!plan.qemu_args.contains(&"-snapshot".to_string()));
        assert!(!plan
            .qemu_args
            .iter()
            .any(|arg| arg.contains("workspace") && !arg.contains("fend.cwd")));
    }

    #[test]
    fn extra_shares_are_readonly_and_have_their_own_sockets() {
        // The proxy's socket is named "egress-bridge.sock".
        let plan = plan(|r| r.extra_shares = vec![extra_share("egress-bridge", "/docs")]).unwrap();
        let share = plan.shares.last().unwrap();
        assert_eq!(
            share.socket,
            Path::new("/fend/run/share-egress-bridge.sock")
        );
        let (_, args) = share.virtiofsd_command().unwrap();
        assert!(args.contains(&"--readonly".to_string()));
        assert!(args.contains(&"/docs".to_string()));
        assert!(has_pair(
            &plan,
            "-device",
            "vhost-user-fs-pci,chardev=char-egress-bridge,tag=egress-bridge"
        ));
    }

    #[test]
    fn staged_workspaces_are_readonly() {
        let plan = plan(|r| {
            r.storage_mode = StorageMode::Staged;
            r.data_disk_path = Some("/fend/run/data.img".into());
        })
        .unwrap();
        assert_eq!(plan.shares[0].share.name, "workspace");
        let (_, args) = plan.shares[0].virtiofsd_command().unwrap();
        assert!(args.contains(&"--readonly".to_string()));
    }

    #[test]
    fn only_the_tools_share_is_readonly_by_default() {
        for share in plan(|_| {}).unwrap().shares {
            let (_, args) = share.virtiofsd_command().unwrap();
            assert_eq!(
                args.contains(&"--readonly".to_string()),
                share.share.name == "tools",
                "{}",
                share.share.name
            );
        }
    }

    #[test]
    fn invalid_requests_are_rejected() {
        for cid in [None, Some(2), Some(u32::MAX)] {
            let error = plan(|r| r.cid = cid).unwrap_err();
            assert!(matches!(error, LaunchError::InvalidRequest(_)), "{cid:?}");
        }
        assert!(matches!(
            plan(|r| r.cpus = 0),
            Err(LaunchError::InvalidRequest(_))
        ));
    }

    #[test]
    fn commas_in_paths_cannot_add_qemu_options() {
        let plan = plan(|r| {
            r.runtime_dir = "/a,readonly=on".into();
            r.run_dir = "/b,c".into();
        })
        .unwrap();

        assert!(has_pair(
            &plan,
            "-drive",
            "file=/a,,readonly=on/rootfs.img,if=none,id=fend-root,format=raw,\
             cache=writeback,snapshot=on"
        ));
        assert!(has_pair(
            &plan,
            "-chardev",
            "socket,id=char-tools,path=/b,,c/tools.sock"
        ));
    }

    #[test]
    fn commas_in_shared_paths_are_rejected_for_the_legacy_virtiofsd() {
        let mut request = sample_request(Path::new("/fend"));
        request.project = "/work,sandbox=none".into();
        let mut tools = tools();
        assert!(build_launch_plan(&request, tools.clone()).is_ok());

        tools.virtiofsd.mode = VirtiofsdMode::LegacyC;
        assert!(matches!(
            build_launch_plan(&request, tools),
            Err(LaunchError::InvalidRequest(_))
        ));
    }

    #[test]
    fn qemu_output_goes_to_the_log_directory_by_default() {
        let options = default_options(&sample_request(Path::new("/fend")));
        assert_eq!(
            options.qemu_io,
            ProcessIo::Log("/fend/run/logs/qemu.log".into())
        );
    }
}
