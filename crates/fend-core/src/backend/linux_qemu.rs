//! The Linux backend: QEMU with KVM, and a virtiofsd for each shared directory.
//!
//! Only [`NetworkMode::Direct`] gives the guest a network card. In the other
//! modes not even guest root can reach the network, except through the vsock
//! ports that the host listens on.

use std::io;
use std::path::{Path, PathBuf};

use super::supervisor::{ProcessIo, RunningVm, StdChild, Supervisor, SupervisorOptions};
use super::{LaunchError, LaunchRequest, RuntimeArtifacts, Share};
use crate::auth;
use crate::policy::NetworkMode;
use crate::tools::{
    qemu_binary_name, resolve_passt, resolve_qemu, resolve_virtiofsd, ResolvedVirtiofsd,
};

const KERNEL_CMDLINE_PREFIX: &str =
    "console=ttyS0 root=/dev/vda rootwait rw init=/usr/local/bin/fendd quiet";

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
        let name = self.share.name;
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
pub fn default_options(request: &LaunchRequest) -> SupervisorOptions {
    SupervisorOptions {
        qemu_io: ProcessIo::Log(request.log_dir().join("qemu.log")),
        ..SupervisorOptions::default()
    }
}

pub fn launch(
    request: &LaunchRequest,
    options: SupervisorOptions,
) -> Result<RunningVm<StdChild>, LaunchError> {
    let plan = build_launch_plan(request, HostTools::resolve(request.network)?)?;
    RuntimeArtifacts::from_runtime_dir(&request.runtime_dir).require()?;
    Ok(Supervisor::new(options).launch_plan(&plan)?)
}

/// Decide on everything that is started for `request`, without starting it.
pub fn build_launch_plan(
    request: &LaunchRequest,
    tools: HostTools,
) -> Result<LaunchPlan, LaunchError> {
    request.validate()?;
    let guest_cid = guest_cid(request)?;
    let kernel_cmdline = request.kernel_cmdline(KERNEL_CMDLINE_PREFIX)?;
    let artifacts = RuntimeArtifacts::from_runtime_dir(&request.runtime_dir);
    let auth_image = auth::image_path(&request.run_dir);
    let log_dir = request.log_dir();

    let shares: Vec<SharePlan> = request
        .shares()
        .into_iter()
        .map(|share| SharePlan {
            socket: request.run_dir.join(format!("{}.sock", share.name)),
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
        "-drive".to_string(),
        format!(
            "file={},if=virtio,format=raw,cache=writeback",
            option_path(&artifacts.rootfs)
        ),
        "-snapshot".to_string(),
        // Must follow the root filesystem, which has to stay /dev/vda.
        "-drive".to_string(),
        format!(
            "file={},if=virtio,format=raw,readonly=on",
            option_path(&auth_image)
        ),
        "-device".to_string(),
        format!("vhost-vsock-pci,id=fend-vsock,guest-cid={guest_cid}"),
    ];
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
    use super::super::tests::{bridge, sample_request};
    use super::*;
    use crate::tools::VirtiofsdMode;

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
                "console=ttyS0 root=/dev/vda rootwait rw init=/usr/local/bin/fendd quiet \
                 fend.epoch=12345 fend.cwd=L3dvcmtzcGFjZQ== fend.auth=1",
                "-drive",
                "file=/fend/runtime/rootfs.img,if=virtio,format=raw,cache=writeback",
                "-snapshot",
                "-drive",
                "file=/fend/run/auth.img,if=virtio,format=raw,readonly=on",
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
            .ends_with(" fend.auth=1 fend.egress_port=1028 fend.bridges=5432:2000,6379:2001"));
    }

    #[test]
    fn only_the_tools_share_is_readonly() {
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
            "file=/a,,readonly=on/rootfs.img,if=virtio,format=raw,cache=writeback"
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
