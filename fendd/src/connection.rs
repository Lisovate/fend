use crate::auth;
use crate::ca_cert;
use crate::process::{self, RunningCommand};
use crate::protocol::*;
use crate::staged;
use crate::vsock::VsockStream;
use std::io::{self, BufReader, Write};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

/// What an authenticated host wants from its connection.
enum HostRequest {
    Execute(ExecuteCommand),
    /// Send the changes of a staged workspace.
    ExportStaged,
}

/// Handle a single command connection from the host.
pub fn handle(mut conn: VsockStream) {
    let cmd = match handshake(&mut conn) {
        Ok(Some(HostRequest::Execute(cmd))) => cmd,
        Ok(Some(HostRequest::ExportStaged)) => {
            if let Err(e) = staged::export(&mut conn) {
                eprintln!("fendd: cannot export the staged changes: {}", e);
            }
            return;
        }
        Ok(None) => return,
        Err(e) => {
            eprintln!("fendd: command handshake failed: {}", e);
            return;
        }
    };

    let writer = match conn.try_clone() {
        Ok(writer) => Arc::new(Mutex::new(writer)),
        Err(e) => {
            eprintln!("fendd: clone error: {}", e);
            return;
        }
    };

    eprintln!("fendd: {}", describe_command(&cmd));

    let Some(mut running) = process::spawn(&writer, &cmd) else {
        return;
    };

    relay_host_messages(conn, cmd.id, &mut running);

    // The host is gone. Don't leave an unsupervised command behind.
    running.child.terminate();
    running.finish();
}

/// What the log says about a command. Arguments may contain secrets, so only
/// their number is given.
fn describe_command(cmd: &ExecuteCommand) -> String {
    format!(
        "exec {:?} ({} args, tty={})",
        cmd.cmd,
        cmd.args.len(),
        cmd.tty
    )
}

/// Authenticate the host, announce readiness, and read what it wants. `None`
/// means the host only connected to install a CA certificate.
fn handshake(conn: &mut VsockStream) -> io::Result<Option<HostRequest>> {
    conn.set_read_timeout(Some(auth::HANDSHAKE_TIMEOUT))?;
    auth::verify_framed_auth(conn)?;
    write_frame(conn, MessageType::Ready, b"{}")?;
    let request = read_request(conn, ca_cert::install)?;
    conn.set_read_timeout(None)?;
    Ok(request)
}

/// Read the request of an authenticated host, installing any CA certificates
/// sent ahead of it. A rejected certificate ends the connection.
fn read_request(
    conn: &mut VsockStream,
    install_ca: impl Fn(&str) -> io::Result<()>,
) -> io::Result<Option<HostRequest>> {
    let mut installed = false;
    loop {
        let (msg_type, payload) = match read_frame(conn) {
            Err(e) if installed && e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            result => result?,
        };
        match msg_type {
            MessageType::ExecuteCommand => {
                let command = serde_json::from_slice(&payload)?;
                return Ok(Some(HostRequest::Execute(command)));
            }
            MessageType::StagedExport => return Ok(Some(HostRequest::ExportStaged)),
            MessageType::InstallCaCert => {
                let message: InstallCaCertMsg = serde_json::from_slice(&payload)?;
                install_ca(&message.pem)?;
                installed = true;
                eprintln!("fendd: installed extra CA certificate");
                write_frame(conn, MessageType::Ready, b"{}")?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected a request or InstallCaCert, got {msg_type:?}"),
                ))
            }
        }
    }
}

/// Apply input, signals and window changes until the host disconnects.
fn relay_host_messages(conn: VsockStream, command_id: u64, running: &mut RunningCommand) {
    let mut reader = BufReader::new(conn);

    while let Ok((msg_type, payload)) = read_frame(&mut reader) {
        match msg_type {
            MessageType::InputData => {
                if let Ok(input) = serde_json::from_slice::<InputData>(&payload) {
                    if input.id != command_id {
                        eprintln!("fendd: ignoring input for stale command id {}", input.id);
                        continue;
                    }
                    if input.data.is_empty() {
                        running.stdin.take();
                    } else if let Some(bytes) = base64_decode(&input.data) {
                        if let Some(ref mut terminal) = running.terminal {
                            let _ = terminal.write_all(&bytes);
                        } else if let Some(ref mut stdin) = running.stdin {
                            let _ = stdin.write_all(&bytes);
                        }
                    }
                }
            }
            MessageType::ForwardSignal => {
                if let Ok(sig) = serde_json::from_slice::<ForwardSignal>(&payload) {
                    if sig.id != command_id {
                        eprintln!("fendd: ignoring signal for stale command id {}", sig.id);
                        continue;
                    }
                    eprintln!(
                        "fendd: forwarding signal {} to process group {}",
                        sig.signal,
                        running.child.pid()
                    );
                    running.child.signal_group(sig.signal);
                }
            }
            MessageType::WindowSize => {
                if let Some(ref terminal) = running.terminal {
                    if let Ok(ws) = serde_json::from_slice::<WindowSizeMsg>(&payload) {
                        if ws.id != command_id {
                            eprintln!("fendd: ignoring window size for stale command id {}", ws.id);
                            continue;
                        }
                        let winsize = libc::winsize {
                            ws_row: ws.rows,
                            ws_col: ws.cols,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        };
                        unsafe {
                            libc::ioctl(terminal.as_raw_fd(), libc::TIOCSWINSZ, &winsize);
                        }
                    }
                }
            }
            _ => {
                eprintln!(
                    "fendd: unexpected message type {:?} during execution",
                    msg_type
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const EXECUTE: &[u8] = br#"{"id":7,"cmd":"ls","args":[],"env":{},"cwd":"/"}"#;
    const INSTALL: &[u8] = br#"{"pem":"line1\nline2"}"#;

    /// The ID of the command that was asked for.
    fn command_id(request: io::Result<Option<HostRequest>>) -> u64 {
        match request.unwrap() {
            Some(HostRequest::Execute(command)) => command.id,
            _ => panic!("expected a command"),
        }
    }

    /// Feed frames to `read_request`, then close the host's sending side.
    /// Returns the result, the installed certificates and the replies.
    fn exchange(
        frames: &[(MessageType, &[u8])],
        accept_ca: bool,
    ) -> (
        io::Result<Option<HostRequest>>,
        Vec<String>,
        Vec<MessageType>,
    ) {
        let (mut host, mut guest) = VsockStream::pair();
        for (msg_type, payload) in frames {
            write_frame(&mut host, *msg_type, payload).unwrap();
        }
        host.shutdown_write().unwrap();

        let installed = RefCell::new(Vec::new());
        let result = read_request(&mut guest, |pem| {
            if !accept_ca {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            installed.borrow_mut().push(pem.to_string());
            Ok(())
        });
        drop(guest);

        let mut replies = Vec::new();
        while let Ok((msg_type, payload)) = read_frame(&mut host) {
            assert_eq!(payload, b"{}");
            replies.push(msg_type);
        }
        (result, installed.into_inner(), replies)
    }

    #[test]
    fn command_arguments_are_not_logged() {
        let cmd = serde_json::from_str(
            r#"{"id":1,"cmd":"curl","args":["-H","token hunter2"],"env":{"KEY":"hunter2"},"cwd":"/"}"#,
        )
        .unwrap();
        assert_eq!(describe_command(&cmd), r#"exec "curl" (2 args, tty=false)"#);
    }

    #[test]
    fn reads_command_without_ca_certificate() {
        let (cmd, installed, replies) = exchange(&[(MessageType::ExecuteCommand, EXECUTE)], true);
        assert_eq!(command_id(cmd), 7);
        assert!(installed.is_empty());
        assert!(replies.is_empty());
    }

    #[test]
    fn installs_ca_certificate_before_command() {
        let (cmd, installed, replies) = exchange(
            &[
                (MessageType::InstallCaCert, INSTALL),
                (MessageType::ExecuteCommand, EXECUTE),
            ],
            true,
        );
        assert_eq!(command_id(cmd), 7);
        assert_eq!(installed, ["line1\nline2"]);
        assert_eq!(replies, [MessageType::Ready]);
    }

    #[test]
    fn host_may_disconnect_after_installing_ca_certificate() {
        let (cmd, installed, replies) = exchange(&[(MessageType::InstallCaCert, INSTALL)], true);
        assert!(cmd.unwrap().is_none());
        assert_eq!(installed.len(), 1);
        assert_eq!(replies, [MessageType::Ready]);

        assert!(exchange(&[], true).0.is_err());
    }

    #[test]
    fn rejected_ca_certificate_is_not_acknowledged() {
        for (payload, accept_ca) in [(INSTALL, false), (b"{}", true), (b"junk", true)] {
            let (cmd, _, replies) = exchange(
                &[
                    (MessageType::InstallCaCert, payload),
                    (MessageType::ExecuteCommand, EXECUTE),
                ],
                accept_ca,
            );
            assert!(cmd.is_err());
            assert!(replies.is_empty());
        }
    }

    #[test]
    fn other_messages_are_rejected() {
        let (cmd, _, replies) = exchange(&[(MessageType::InputData, b"{}")], true);
        assert_eq!(cmd.err().unwrap().kind(), io::ErrorKind::InvalidData);
        assert!(replies.is_empty());
    }

    #[test]
    fn unauthenticated_ca_certificate_is_rejected() {
        let (mut host, mut guest) = VsockStream::pair();
        write_frame(&mut host, MessageType::InstallCaCert, INSTALL).unwrap();
        let error = handshake(&mut guest).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn staged_changes_are_only_for_an_authenticated_host() {
        let (request, _, replies) = exchange(&[(MessageType::StagedExport, b"{}")], true);
        assert!(matches!(request, Ok(Some(HostRequest::ExportStaged))));
        assert!(replies.is_empty());

        let (mut host, mut guest) = VsockStream::pair();
        write_frame(&mut host, MessageType::StagedExport, b"{}").unwrap();
        let error = handshake(&mut guest).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
