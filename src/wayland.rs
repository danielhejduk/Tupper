//! A restricted Wayland socket for the app, made with the compositor's
//! `wp_security_context_v1` protocol.
//!
//! Connections to the socket are tagged as sandboxed, and compositors that
//! support the protocol (Sway and other wlroots-based ones, Hyprland, KDE)
//! then withhold privileged protocols from them: screen capture, clipboard
//! managers, virtual keyboards and the like. tupper speaks just enough of
//! the Wayland wire format to set the socket up, so it needs no library.

use std::io::{self, IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use rustix::pipe::{PipeFlags, pipe_with};

const MANAGER: &str = "wp_security_context_manager_v1";

/// A listening socket the compositor serves for as long as this value
/// lives; when it is dropped (or tupper dies) the compositor stops.
pub struct SecurityContext {
    _close: OwnedFd,
}

impl SecurityContext {
    /// Creates the socket at `path`. Returns `Ok(None)` when the
    /// compositor doesn't support the protocol.
    pub fn create(
        compositor: &Path,
        path: &Path,
        app_id: &str,
        instance_id: &str,
    ) -> io::Result<Option<SecurityContext>> {
        let mut conn = Connection::new(UnixStream::connect(compositor)?)?;
        let Some((name, version)) = conn.find_global(MANAGER)? else {
            return Ok(None);
        };

        let manager = conn.new_id();
        let mut args = Args::default();
        args.uint(name)
            .string(MANAGER)
            .uint(version.min(1))
            .uint(manager);
        conn.send(REGISTRY, 0, args, &[])?; // wl_registry.bind

        let listener = UnixListener::bind(path)?;
        let (close_read, close_write) = pipe_with(PipeFlags::CLOEXEC)?;
        let context = conn.new_id();
        let mut args = Args::default();
        args.uint(context);
        // wp_security_context_manager_v1.create_listener
        conn.send(manager, 1, args, &[listener.as_fd(), close_read.as_fd()])?;

        let mut args = Args::default();
        args.string("tupper");
        conn.send(context, 1, args, &[])?; // set_sandbox_engine
        let mut args = Args::default();
        args.string(app_id);
        conn.send(context, 2, args, &[])?; // set_app_id
        let mut args = Args::default();
        args.string(instance_id);
        conn.send(context, 3, args, &[])?; // set_instance_id
        conn.send(context, 4, Args::default(), &[])?; // commit
        conn.roundtrip(|_, _, _| {})?;

        Ok(Some(SecurityContext {
            _close: close_write,
        }))
    }
}

/// Whether the compositor at `compositor` can give sandboxes a
/// restricted socket.
pub fn supports_security_context(compositor: &Path) -> io::Result<bool> {
    let mut conn = Connection::new(UnixStream::connect(compositor)?)?;
    Ok(conn.find_global(MANAGER)?.is_some())
}

const DISPLAY: u32 = 1;
const REGISTRY: u32 = 2;

/// Arguments of a request, encoded as the wire format wants them.
#[derive(Default)]
struct Args(Vec<u8>);

impl Args {
    fn uint(&mut self, value: u32) -> &mut Self {
        self.0.extend(value.to_ne_bytes());
        self
    }
    fn string(&mut self, value: &str) -> &mut Self {
        let len = value.len() + 1; // with the NUL
        self.uint(len as u32);
        self.0.extend(value.as_bytes());
        self.0.resize(self.0.len() + 4 - value.len() % 4, 0);
        self
    }
}

struct Connection {
    stream: UnixStream,
    next_id: u32,
    buf: Vec<u8>,
}

impl Connection {
    fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut conn = Connection {
            stream,
            next_id: REGISTRY + 1,
            buf: Vec::new(),
        };
        let mut args = Args::default();
        args.uint(REGISTRY);
        conn.send(DISPLAY, 1, args, &[])?; // wl_display.get_registry
        Ok(conn)
    }

    fn new_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id - 1
    }

    fn send(
        &mut self,
        object: u32,
        opcode: u16,
        args: Args,
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> io::Result<()> {
        let size = 8 + args.0.len();
        let mut msg = Vec::with_capacity(size);
        msg.extend(object.to_ne_bytes());
        msg.extend(((size as u32) << 16 | opcode as u32).to_ne_bytes());
        msg.extend(args.0);
        if fds.is_empty() {
            return self.stream.write_all(&msg);
        }
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(io::Error::other("too many file descriptors"));
        }
        let sent = sendmsg(
            &self.stream,
            &[IoSlice::new(&msg)],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        if sent != msg.len() {
            return Err(io::Error::other("short write to the Wayland socket"));
        }
        Ok(())
    }

    /// Sends wl_display.sync and handles events until it is done.
    fn roundtrip(&mut self, mut event: impl FnMut(u32, u16, &[u8])) -> io::Result<()> {
        let callback = self.new_id();
        let mut args = Args::default();
        args.uint(callback);
        self.send(DISPLAY, 0, args, &[])?;
        loop {
            let (object, opcode, body) = self.read_event()?;
            match (object, opcode) {
                (DISPLAY, 0) => {
                    let message = read_string(&body, 8).unwrap_or_default();
                    return Err(io::Error::other(format!("Wayland error: {message}")));
                }
                (o, 0) if o == callback => return Ok(()),
                _ => event(object, opcode, &body),
            }
        }
    }

    /// Finds a global by interface name; returns its name and version.
    fn find_global(&mut self, interface: &str) -> io::Result<Option<(u32, u32)>> {
        let mut found = None;
        self.roundtrip(|object, opcode, body| {
            if (object, opcode) != (REGISTRY, 0) || body.len() < 8 {
                return;
            }
            let name = u32::from_ne_bytes(body[0..4].try_into().unwrap());
            if let Some(iface) = read_string(body, 4)
                && iface == interface
            {
                // name, string length, string with NUL padded to 4 bytes
                let at = 8 + (iface.len() + 1).div_ceil(4) * 4;
                if let Some(v) = body.get(at..at + 4) {
                    found = Some((name, u32::from_ne_bytes(v.try_into().unwrap())));
                }
            }
        })?;
        Ok(found)
    }

    fn read_event(&mut self) -> io::Result<(u32, u16, Vec<u8>)> {
        loop {
            if self.buf.len() >= 8 {
                let object = u32::from_ne_bytes(self.buf[0..4].try_into().unwrap());
                let word = u32::from_ne_bytes(self.buf[4..8].try_into().unwrap());
                let size = (word >> 16) as usize;
                if size < 8 {
                    return Err(io::Error::other("bad Wayland message"));
                }
                if self.buf.len() >= size {
                    let body = self.buf[8..size].to_vec();
                    self.buf.drain(..size);
                    return Ok((object, word as u16, body));
                }
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk)?;
            if n == 0 {
                return Err(io::Error::other("the compositor closed the connection"));
            }
            self.buf.extend(&chunk[..n]);
        }
    }
}

/// Reads a wire-format string starting at `offset`.
fn read_string(body: &[u8], offset: usize) -> Option<&str> {
    let len = u32::from_ne_bytes(body.get(offset..offset + 4)?.try_into().ok()?) as usize;
    let bytes = body.get(offset + 4..offset + 4 + len.checked_sub(1)?)?;
    std::str::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_encoding() {
        let mut args = Args::default();
        args.string("abc");
        assert_eq!(args.0, [4, 0, 0, 0, b'a', b'b', b'c', 0]);
        let mut args = Args::default();
        args.string("abcd");
        assert_eq!(args.0, [5, 0, 0, 0, b'a', b'b', b'c', b'd', 0, 0, 0, 0]);
        assert_eq!(read_string(&args.0, 0), Some("abcd"));
    }
}
