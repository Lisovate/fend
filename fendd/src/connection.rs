use crate::auth;
use crate::process::{self, RunningCommand};
use crate::protocol::*;
use crate::vsock::VsockStream;
use std::io::{self, BufReader, Write};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

/// Handle a single command connection from the host.
pub fn handle(mut conn: VsockStream) {
    let cmd = match handshake(&mut conn) {
        Ok(cmd) => cmd,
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

    eprintln!("fendd: exec {} {:?} (tty={})", cmd.cmd, cmd.args, cmd.tty);

    let Some(mut running) = process::spawn(&writer, &cmd) else {
        return;
    };

    relay_host_messages(conn, cmd.id, &mut running);

    // The host is gone. Don't leave an unsupervised command behind.
    running.child.terminate();
    running.finish();
}

/// Authenticate the host, announce readiness, and read the command to run.
fn handshake(conn: &mut VsockStream) -> io::Result<ExecuteCommand> {
    conn.set_read_timeout(Some(auth::HANDSHAKE_TIMEOUT))?;
    auth::verify_framed_auth(conn)?;
    write_frame(conn, MessageType::Ready, b"{}")?;

    let (msg_type, payload) = read_frame(conn)?;
    if msg_type != MessageType::ExecuteCommand {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected ExecuteCommand, got {msg_type:?}"),
        ));
    }
    let cmd = serde_json::from_slice(&payload)?;
    conn.set_read_timeout(None)?;
    Ok(cmd)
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
