use crate::assessment::{Outcome, RunContext};
use crate::model::Status;

use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

const RETRY_INTERVAL: Duration = Duration::from_millis(5);

pub(super) fn run(
    paths: &[&'static str],
    args: &[&str],
    limit: usize,
    context: &RunContext<'_>,
) -> Result<(&'static str, Vec<u8>), Outcome> {
    let path = protected_program(paths)?;
    if let Some(status) = context.interruption() {
        return Err(Outcome::new(status, "Systemd query interrupted."));
    }
    let mut child = spawn_restricted(
        Command::new(path)
            .args(args)
            .current_dir("/")
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )
    .map_err(super::os_io_outcome)?;
    Ok((path, capture(&mut child, limit, || context.interruption())?))
}

fn spawn_restricted(command: &mut Command) -> std::io::Result<Child> {
    // Keep the irreversible flag off the calling thread.
    thread::scope(|scope| {
        thread::Builder::new()
            .spawn_scoped(scope, || {
                rustix::thread::set_no_new_privs(true)?;
                command.spawn()
            })?
            .join()
            .map_err(|_| std::io::Error::other("Systemd launcher failed."))?
    })
}

fn protected_program(paths: &[&'static str]) -> Result<&'static str, Outcome> {
    'candidates: for &path in paths {
        let program = Path::new(path);
        // Check each parent before looking up the next component.
        let mut entry = PathBuf::new();
        for component in program.components() {
            entry.push(component);
            let metadata = match fs::symlink_metadata(&entry) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == ErrorKind::NotFound => continue 'candidates,
                Err(error) => return Err(super::os_io_outcome(error)),
            };
            if entry == Path::new("/bin") && metadata.is_symlink() {
                let target = fs::read_link(&entry).map_err(super::os_io_outcome)?;
                if target == Path::new("usr/bin") || target == Path::new("/usr/bin") {
                    // The primary path was already checked.
                    continue 'candidates;
                }
            }
            let allowed_type = if entry == program {
                metadata.is_file() && metadata.mode() & 0o6000 == 0
            } else {
                metadata.is_dir()
            };
            if !allowed_type || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(Outcome::new(
                    Status::Inconclusive,
                    "The systemd utility or a parent directory failed the local trust checks.",
                ));
            }
        }
        return Ok(path);
    }
    Err(Outcome::new(
        Status::Unsupported,
        "The systemd utility is unavailable at the system paths.",
    ))
}

fn capture(
    child: &mut Child,
    limit: usize,
    interruption: impl Fn() -> Option<Status>,
) -> Result<Vec<u8>, Outcome> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    let result = (|| {
        let mut stdout = child.stdout.take().ok_or_else(|| {
            Outcome::new(
                Status::Inconclusive,
                "Systemd utility output pipe is unavailable.",
            )
        })?;
        let flags = fcntl_getfl(&stdout).map_err(|error| super::os_io_outcome(error.into()))?;
        fcntl_setfl(&stdout, flags | OFlags::NONBLOCK)
            .map_err(|error| super::os_io_outcome(error.into()))?;
        let bytes = read_output(&mut stdout, limit, &interruption)?;
        loop {
            if let Some(status) = interruption() {
                return Err(Outcome::new(status, "Systemd query interrupted."));
            }
            if let Some(exit) = child.try_wait().map_err(super::os_io_outcome)? {
                if exit.success() {
                    return Ok(bytes);
                }
                return Err(Outcome::new(
                    Status::Inconclusive,
                    "The local systemd query did not succeed.",
                ));
            }
            thread::sleep(RETRY_INTERVAL);
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn read_output(
    stdout: &mut impl Read,
    limit: usize,
    interruption: impl Fn() -> Option<Status>,
) -> Result<Vec<u8>, Outcome> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        if let Some(status) = interruption() {
            return Err(Outcome::new(status, "Systemd query interrupted."));
        }
        let read_limit = buffer.len().min(limit - bytes.len() + 1);
        match stdout.read(&mut buffer[..read_limit]) {
            Ok(0) => return Ok(bytes),
            Ok(count) => {
                if count > limit - bytes.len() {
                    return Err(Outcome::new(
                        Status::Inconclusive,
                        "Systemd query output exceeds the configured byte limit.",
                    ));
                }
                bytes.extend_from_slice(&buffer[..count]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(RETRY_INTERVAL),
            Err(error) => return Err(super::os_io_outcome(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_accepts_exact_bounds_and_rejects_oversized_or_interrupted_reads() {
        assert_eq!(
            read_output(&mut b"abc".as_slice(), 3, || None)
                .ok()
                .unwrap(),
            b"abc"
        );
        assert_eq!(
            read_output(&mut b"abcd".as_slice(), 3, || None)
                .err()
                .unwrap()
                .status,
            Status::Inconclusive
        );
        assert_eq!(
            read_output(&mut b"abc".as_slice(), 3, || Some(Status::Cancelled))
                .err()
                .unwrap()
                .status,
            Status::Cancelled
        );
    }

    #[test]
    fn restricted_launcher_keeps_the_callers_privilege_setting() {
        const CHILD: &str = "HOSTFORGE_TEST_RESTRICTED_CHILD";
        if std::env::var_os(CHILD).is_some() {
            assert!(rustix::thread::no_new_privs().unwrap());
            return;
        }
        let before = rustix::thread::no_new_privs().unwrap();
        let mut child = spawn_restricted(
            Command::new(std::env::current_exe().unwrap())
                .arg("restricted_launcher_keeps_the_callers_privilege_setting")
                .env_clear()
                .env(CHILD, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped()),
        )
        .unwrap();
        let output = capture(&mut child, 4096, || None).ok().unwrap();
        assert!(String::from_utf8(output).unwrap().contains("1 passed"));
        assert_eq!(rustix::thread::no_new_privs().unwrap(), before);
    }

    #[test]
    fn interruption_reaps_the_query_process() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let interrupted = capture(&mut child, 1024, || Some(Status::Cancelled))
            .err()
            .unwrap();
        assert_eq!(interrupted.status, Status::Cancelled);
        assert!(child.try_wait().unwrap().is_some());
    }
}
