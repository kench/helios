//! `helios checkin-log serve`: the root helper that writes the check-in's scan log (LLD 14,
//! section 5a).
//!
//! On the scanner only root can write the USB drive, so `autorun.sh` runs this as root. It
//! listens on a Unix socket that only root and the `--socket-gid` group (helios) can use, and
//! for each request (`{"file": ..., "line": ...}`) checks the file name and line, appends the
//! line under `--dir` and syncs it, and answers `ok` or `error <why>`. It can't write anything
//! else: not other folders, not other file names, not lines that aren't six CSV fields.

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use clap::Subcommand;

use super::{Console, Failure};
use crate::modules::checkin::log;

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Run the scan log helper, as root: append the check-in's lines under --dir.
    Serve {
        /// The scan log's folder (the USB drive's checkins/).
        #[arg(long)]
        dir: PathBuf,
        /// The Unix socket to listen on.
        #[arg(long)]
        socket: PathBuf,
        /// The group that may use the socket (helios's GID); without it, only the owner.
        #[arg(long)]
        socket_gid: Option<u32>,
    },
}

pub(super) fn run(command: Command, console: &mut dyn Console) -> Result<(), Failure> {
    match command {
        Command::Serve {
            dir,
            socket,
            socket_gid,
        } => {
            let listener = listen(&socket, socket_gid)?;
            writeln!(
                console.out(),
                "scan log helper: {} on {}",
                dir.display(),
                socket.display()
            )
            .map_err(|e| Failure::error(e.to_string()))?;
            serve(&listener, &dir);
            Ok(())
        }
    }
}

/// Binds `socket` (replacing a stale socket, never another kind of file), mode 0660, group
/// `gid`.
pub(crate) fn listen(socket: &Path, gid: Option<u32>) -> Result<UnixListener, Failure> {
    if let Ok(meta) = std::fs::symlink_metadata(socket) {
        if !meta.file_type().is_socket() {
            return Err(Failure::error(format!(
                "{} exists and isn't a socket",
                socket.display()
            )));
        }
        std::fs::remove_file(socket)
            .map_err(|e| Failure::error(format!("can't remove {}: {e}", socket.display())))?;
    }
    let listener = UnixListener::bind(socket)
        .map_err(|e| Failure::error(format!("can't listen on {}: {e}", socket.display())))?;
    if let Some(gid) = gid {
        rustix::fs::chown(socket, None, Some(rustix::fs::Gid::from_raw(gid))).map_err(|e| {
            Failure::error(format!(
                "can't give {} to group {gid}: {e}",
                socket.display()
            ))
        })?;
    }
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| Failure::error(format!("can't set {}'s mode: {e}", socket.display())))?;
    Ok(listener)
}

/// Serves connections one at a time, for ever. A failed connection is logged and dropped.
pub(crate) fn serve(listener: &UnixListener, dir: &Path) {
    for stream in listener.incoming() {
        let result = stream.and_then(|stream| log::serve_connection(dir, stream));
        if let Err(error) = result {
            tracing::warn!(%error, "scan log helper: a connection failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listens_on_a_group_socket_and_replaces_only_stale_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("helper.sock");
        let gid = rustix::process::getgid().as_raw();
        let first = listen(&socket, Some(gid)).unwrap();
        let meta = std::fs::metadata(&socket).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);
        drop(first);
        // A socket left by a stopped helper is replaced.
        let listener = listen(&socket, None).unwrap();
        let logs = dir.path().join("checkins");
        let served = logs.clone();
        std::thread::spawn(move || serve(&listener, &served));
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        use std::io::{BufRead as _, Write as _};
        writeln!(
            stream,
            "{{\"file\":\"2026-11-29-1.csv\",\"line\":\"a,b,c,d,e,f\"}}"
        )
        .unwrap();
        let mut answer = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut answer)
            .unwrap();
        assert_eq!(answer, "ok\n");
        assert!(logs.join("2026-11-29-1.csv").exists());
        // Anything that isn't a socket is left alone.
        let file = dir.path().join("file");
        std::fs::write(&file, "keep").unwrap();
        assert!(listen(&file, None).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep");
    }

    #[test]
    fn reports_a_socket_it_cannot_make() {
        let dir = tempfile::tempdir().unwrap();
        let missing = listen(&dir.path().join("missing/helper.sock"), None);
        assert!(missing.unwrap_err().message.contains("can't listen"));
        // Giving the socket to a group this user isn't in fails (unless the tests run as root).
        if !rustix::process::geteuid().is_root() {
            let error = listen(&dir.path().join("helper.sock"), Some(0)).unwrap_err();
            assert!(error.message.contains("can't give"), "{}", error.message);
        }
    }

    #[test]
    fn serve_runs_from_the_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cli.sock");
        let logs = dir.path().join("checkins");
        let args = [
            "helios".to_owned(),
            "checkin-log".into(),
            "serve".into(),
            "--dir".into(),
            logs.display().to_string(),
            "--socket".into(),
            socket.display().to_string(),
        ];
        std::thread::spawn(move || {
            let mut console = crate::cli::ScriptedConsole::default();
            crate::cli::run(args.map(std::ffi::OsString::from), &mut console)
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            if let Ok(stream) = std::os::unix::net::UnixStream::connect(&socket) {
                break stream;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the helper didn't start"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        use std::io::{BufRead as _, Write as _};
        writeln!(
            stream,
            "{{\"file\":\"2026-11-29-2.csv\",\"line\":\"a,b,c,d,e,f\"}}"
        )
        .unwrap();
        let mut answer = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut answer)
            .unwrap();
        assert_eq!(answer, "ok\n");
    }
}
