use std::env;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

pub fn notify_ready() {
    let Some(socket) = env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(e) = notify(Path::new(&socket)) {
        eprintln!("bunzzle: cannot tell systemd that the start is done: {e}");
    }
}

fn notify(socket: &Path) -> io::Result<()> {
    UnixDatagram::unbound()?
        .send_to(b"READY=1", socket)
        .map(drop)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixDatagram;

    use super::notify;

    #[test]
    fn the_service_manager_receives_one_ready_message() {
        let path = std::env::temp_dir().join(format!("node-ready-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let manager = UnixDatagram::bind(&path).expect("bind");
        notify(&path).expect("notify");
        let mut message = [0; 64];
        let size = manager.recv(&mut message).expect("message");
        assert_eq!(&message[..size], b"READY=1");
        fs::remove_file(&path).expect("clean");
        assert!(notify(&path).is_err());
    }
}
