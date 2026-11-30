//! `wl-sandbox` — run a program with RESTRICTED access to Wayland.
//!
//! **Why.** The compositor hands any client the protocols it needs to grab the
//! screen (wlr-screencopy), read the clipboard in the background
//! (data-control), type and move the pointer on the user's behalf
//! (virtual-keyboard, virtual-pointer) and see everybody else's windows
//! (foreign-toplevel). None of them asks for permission: the protocol has no
//! notion of a "trusted client", and they exist for perfectly good reasons —
//! screenshot tools, clipboard managers, automation.
//!
//! Telling clients apart is what `wp_security_context_v1` is for. The client
//! creates a SEPARATE unix socket, marks it as a sandbox and hands it to the
//! compositor. Everybody who connects through that socket counts as
//! restricted. niri (see `client_is_unrestricted` in its sources) and KWin do
//! not advertise those protocols to them at all — the program is not "refused",
//! it simply does not see them (measured: 47 protocols against 33).
//!
//! What the program KEEPS: its own windows, input into them, the clipboard
//! while focused (ordinary Ctrl+C/Ctrl+V), the GPU, sound. Only the spying is
//! taken away.
//!
//! **If the protocol is not there** (an older compositor, an X11 session) the
//! program is started as usual. Weakening the protection silently would be
//! wrong, so every such path prints a warning to stderr first — that is what
//! [`run_plain`] is, the shared "it did not work out" exit of this module.
//!
//! Usage: `vpn-zone-core wl-sandbox <app-id> [--zone <zone>] [--no-proxy]
//! [--require-proxy]
//! [--frame <rrggbb>:<width>:<always|hover|off>[:<buttons>:<style>:<radius>]
//! --frame-title <text> --frame-switch <settings dir>]
//! [--focus input|notify|ask|allow] [--automation] -- <command> [args…]`.
//!
//! **Where it runs.** On the host, before the launch enters its zone
//! (`docs/LEAK-MODEL.md` §13): a zone does not have the compositor's own
//! socket at all — that one hands out the screen, the clipboard and a virtual
//! keyboard — so the restricted socket has to be made outside and handed in.
//! It is created in `$XDG_RUNTIME_DIR/vpn-zones/wayland/<zone>/`, the one
//! directory of this kind the zone's holder binds into that zone (and only
//! into that one: a program of another zone cannot replace the socket), and
//! `WAYLAND_DISPLAY` becomes that path relative to the runtime directory.
//!
//! **Who listens there.** A proxy of ours ([`crate::wl_proxy`], a confined
//! process of its own): the compositor listens on a socket in a private
//! directory outside every zone, and the proxy passes each connection of the
//! program on to it — the same globals minus the hidden ones, nothing added.
//! It is the base the window frame is built on (`docs/WINDOW-FRAME.md` §8),
//! and with `--frame` it draws the zone's border around the program's
//! windows (`crate::wl_frame`); `--frame-switch` names the directory whose
//! `frames` setting hides it, read for every connection (`crate::frame`).
//! `--focus` is what becomes of the program's asking for the focus
//! (`crate::wl_focus`; `input` without it).
//! When the proxy cannot start, the compositor listens on the zone's path
//! itself, as it did before there was a proxy (with a warning), and when that
//! cannot be registered either the program is not started at all — never
//! unrestricted once the compositor has shown it speaks the protocol;
//! `--no-proxy` asks for the compositor on the zone's path from the start.
//! The program is never given more than the restricted socket either way: a
//! proxy that dies takes its display along.
//!
//! This was a C program (`module/wl-sandbox.c`) until it moved here; there is
//! no C in this project any more. Two things changed with the move:
//!
//! * the command must now be separated by `--`, the same shape `profile-run`
//!   uses. The C version took `wl-sandbox <app-id> <command…>` with no
//!   separator;
//! * a child killed by a signal is reported as `128 + signal` instead of a flat
//!   `1` — see [`crate::profile::exit_code_of`].
//!
//! No libwayland is linked in: `wayland-client` speaks the wire protocol from
//! Rust unless `wayland-backend/client_system` is enabled, and it is not. The
//! derivation therefore needs no Wayland `buildInputs`.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::wl_registry;
use wayland_client::{delegate_noop, Connection, Dispatch, EventQueue, QueueHandle};
use wayland_protocols::wp::security_context::v1::client::{
    wp_security_context_manager_v1::WpSecurityContextManagerV1,
    wp_security_context_v1::WpSecurityContextV1,
};

use crate::profile::{exec_command, exit_code_of, EXIT_NOT_STARTED};
use crate::sys;
use crate::wl_proxy;

/// Sandbox engine name reported to the compositor. It is what a compositor
/// shows when it names the sandbox a window came from, so it names the project,
/// not the program.
const SANDBOX_ENGINE: &str = "vpn-zone";

/// Below the runtime directory: one directory per zone for the restricted
/// sockets of its launches.
pub const SOCKET_DIR: &str = "vpn-zones/wayland";

/// The session's compositor, as the program of a launch is told it beside
/// its own restricted socket ([`session_compositor`]).
pub const COMPOSITOR_ENV: &str = "VPN_ZONE_COMPOSITOR";

/// Whether a `WAYLAND_DISPLAY` is one of ours: a launch's restricted socket
/// (below [`SOCKET_DIR`]), relative or absolute.
pub fn ours(display: &std::ffi::OsStr) -> bool {
    let text = display.to_string_lossy();
    text.starts_with(SOCKET_DIR) || text.contains(&format!("/{SOCKET_DIR}/"))
}

/// A launch started by the program of another (a file manager opening a
/// file in another program, a messenger opening a folder): its
/// `WAYLAND_DISPLAY` is that launch's restricted socket, whose proxy takes
/// that launch's connections alone — the new launch's window, its question,
/// its own proxy would all be refused there. The session's compositor
/// instead, as that launch was told it ([`COMPOSITOR_ENV`]). Anything else is
/// left as it is.
pub fn session_compositor() {
    let Some(display) = std::env::var_os("WAYLAND_DISPLAY") else {
        return;
    };
    if !ours(&display) {
        return;
    }
    if let Some(session) = std::env::var_os(COMPOSITOR_ENV).filter(|s| !s.is_empty() && !ours(s)) {
        std::env::set_var("WAYLAND_DISPLAY", session);
    }
}
/// The directory for launches that enter no zone.
pub const NO_ZONE: &str = "unconfined";

pub(crate) fn unconfined_clipboard_scope_id(pid: i32) -> String {
    format!("main:u{pid}")
}

/// The descriptor a launch may carry for whoever wants to hear of the
/// program's first window (`crate::picker`'s hand-over): its number, in this
/// variable, and [`OPENED_FD`] is the one the picker uses.
pub const ENV_OPENED_FD: &str = "CELLWARD_WINDOW_FD";
pub const OPENED_FD: RawFd = 9;

/// The words on the picker's pipe: the program opened a window
/// ([`crate::wl_proxy::window_opened`]), or no word will come — nothing on
/// the way to say it. The end of the pipe with neither is the launch's end.
pub const WORD_OPENED: u8 = b'w';
pub const WORD_NONE: u8 = b'n';
/// And the launch ends before its program started ([`not_started_word`]):
/// the word, then why, for a person — UTF-8, at most [`WHY_MAX`] bytes, in
/// the same write (atomic below `PIPE_BUF`).
pub const WORD_NOT_STARTED: u8 = b'x';
pub const WHY_MAX: usize = 1024;

/// The pipe of [`ENV_OPENED_FD`], once taken ([`take_opened`]).
static OPENED: std::sync::Mutex<Option<OwnedFd>> = std::sync::Mutex::new(None);

/// Take the pipe of [`ENV_OPENED_FD`]: the variable gone, the descriptor
/// close-on-exec — the program never inherits it — and kept here, for this
/// process's life: the proxy gets a copy ([`opened_for_proxy`]) and says the
/// word; this one says that none will come ([`no_word`]) — without a proxy
/// that can, or when the proxy dies before it spoke. Only a pipe: a number
/// that names anything else is left alone.
pub fn take_opened() {
    if let Some(fd) = pipe_of_env() {
        *OPENED.lock().unwrap_or_else(|e| e.into_inner()) = Some(fd);
    }
}

/// The pipe put here as [`take_opened`] would (a test's).
#[cfg(test)]
pub(crate) fn put_opened(fd: OwnedFd) {
    *OPENED.lock().unwrap_or_else(|e| e.into_inner()) = Some(fd);
}

/// The pipe gone as with this process, without a word (a test's).
#[cfg(test)]
pub(crate) fn drop_opened() {
    OPENED.lock().unwrap_or_else(|e| e.into_inner()).take();
}

/// A copy of the pipe for the proxy, which says the word itself.
pub(crate) fn opened_for_proxy() -> Option<OwnedFd> {
    OPENED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|fd| fd.try_clone().ok())
}

/// Given on to the next program of the launch — `wl-sandbox`, which takes
/// it again ([`take_opened`]): close-on-exec off, [`ENV_OPENED_FD`] set to
/// its number, and no longer ours to speak on (`crate::launch`).
pub fn pass_opened_on() {
    if let Some(fd) = OPENED.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let fd = std::os::fd::IntoRawFd::into_raw_fd(fd);
        // SAFETY: our own descriptor; FD_CLOEXEC cleared.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == 0 {
            std::env::set_var(ENV_OPENED_FD, fd.to_string());
        }
    }
}

/// Nothing on the way will say the word: said so ([`WORD_NONE`]) — the
/// picker leaves, and learns nothing — and the pipe gone.
pub fn no_word() {
    if let Some(fd) = OPENED.lock().unwrap_or_else(|e| e.into_inner()).take() {
        // SAFETY: our own descriptor, one byte from a constant.
        unsafe {
            libc::write(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                [WORD_NONE].as_ptr().cast(),
                1,
            )
        };
    }
}

/// The launch will not start its program: said on the picker's pipe with
/// why ([`WORD_NOT_STARTED`]), and the pipe gone. `true` when it was heard
/// — the picker then tells the person (2026-09-28: a launch from a menu
/// that did not start showed nothing at all); `false` when nobody listens:
/// no pipe, or its reader gone — after a window, a word said is nobody's
/// (EPIPE; the runtime ignores SIGPIPE).
pub fn not_started_word(why: &str) -> bool {
    let Some(fd) = OPENED.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return false;
    };
    let mut end = why.len().min(WHY_MAX);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    let mut word = Vec::with_capacity(end + 1);
    word.push(WORD_NOT_STARTED);
    word.extend_from_slice(&why.as_bytes()[..end]);
    // SAFETY: our own descriptor and a buffer of ours of this length.
    let n = unsafe {
        libc::write(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            word.as_ptr().cast(),
            word.len(),
        )
    };
    usize::try_from(n).is_ok_and(|n| n == word.len())
}

fn pipe_of_env() -> Option<OwnedFd> {
    let value = std::env::var(ENV_OPENED_FD).ok();
    std::env::remove_var(ENV_OPENED_FD);
    let fd: RawFd = value?.trim().parse().ok().filter(|fd| *fd > 2)?;
    // SAFETY: an all-zero stat is a valid one to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a descriptor number and a stat to fill; failing says it is not ours.
    if unsafe { libc::fstat(fd, &mut st) } != 0 || st.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return None;
    }
    // SAFETY: as above; FD_CLOEXEC on a descriptor of ours.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return None;
    }
    // SAFETY: the pipe the launch was given for this, and nobody else's here.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What `wl-sandbox` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Identifier the compositor gets as the sandboxed application's app-id.
    /// The bash side has already reduced it to one word of
    /// `[A-Za-z0-9_.-]` — a space used to split the argument in two and the
    /// wrong program was started (`docs/GOTCHAS.md` §7).
    pub app_id: String,
    /// The zone the launch goes into, which names the socket's directory.
    pub zone: String,
    /// Put [`crate::wl_proxy`] between the program and the compositor. Off
    /// (`--no-proxy`): the compositor listens on the zone's path itself — for
    /// a program the proxy breaks, and for the test that compares the two.
    pub proxy: bool,
    /// The zone's frame the proxy draws (`--frame <rrggbb>:<width>:<title
    /// mode>[:<buttons>:<style>:<radius>]`, the look after 2026-09-28, said
    /// only when it is not the default), the title strip's text
    /// (`--frame-title`, cleaned again here:
    /// no control or bidi characters, bounded) and the settings directory
    /// with the switch that hides it (`--frame-switch`; without one, nothing
    /// hides it).
    pub frame: Option<crate::frame::Setup>,
    /// What becomes of the program's asking for the focus (`--focus`,
    /// `crate::wl_focus`): its container's policy, `input` when not said.
    /// The proxy's: without one, the compositor's rules alone.
    pub focus: crate::wl_focus::FocusPolicy,
    /// `--camera black|ask`: a black camera for the launch, served from
    /// here ([`start_camera`]); `None` for any other.
    pub camera: Option<crate::camera::Mode>,
    /// `--clip-history <name>`: the clipboard history its copies go to
    /// (`crate::clip::NO_HISTORY` when none; `main` when not said).
    pub clip_history: String,
    /// Host-only binding to a live instance: id, holder pid and start stamp.
    pub clipboard_scope: Option<(String, i32, String)>,
    /// `--automation`: keep this launch's copies out of the global paste candidate.
    pub automation: bool,
    /// Never run the program without a restricted compositor/proxy connection.
    pub require_proxy: bool,
    /// The program and its arguments.
    pub cmd: Vec<OsString>,
}

/// Everything that can be wrong with the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgError {
    /// No `--` separator, so where the command starts is anybody's guess.
    NoSeparator,
    /// No app-id, or an empty one.
    MissingAppId,
    /// `--` was there, but nothing followed it.
    EmptyCommand,
    /// More than one positional argument before `--`. Almost always the old
    /// separator-less call shape, which would otherwise start the wrong
    /// program.
    TooManyArguments,
    /// `--zone` without a name, or with one that is not a single path
    /// component.
    BadZone,
    /// `--frame` without `<rrggbb>:<width>[:<mode>[:<buttons>[:<style>
    /// [:<radius>]]]]`, `--frame-title` without a text, or `--frame-switch`
    /// without a directory.
    BadFrame,
    /// `--focus` without `input`, `notify`, `ask` or `allow`.
    BadFocus,
    /// `--camera` without `black` or `ask`.
    BadCamera,
}

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSeparator => write!(f, "no `--` before the command"),
            Self::MissingAppId => write!(f, "need a non-empty <app-id>"),
            Self::EmptyCommand => write!(f, "nothing to run after `--`"),
            Self::TooManyArguments => write!(f, "only <app-id> may precede `--`"),
            Self::BadZone => write!(f, "--zone needs a zone name"),
            Self::BadFrame => write!(
                f,
                "--frame needs <rrggbb>:<width>[:always|hover|off[:<buttons>[:full|soft|tag\
                 [:<radius 0-16>]]]], --frame-title a text, --frame-switch a directory"
            ),
            Self::BadFocus => write!(f, "--focus needs input, notify, ask or allow"),
            Self::BadCamera => write!(f, "--camera needs black or ask"),
        }
    }
}

impl std::error::Error for ArgError {}

impl Args {
    /// Parse `<app-id> [--zone <zone>] [--no-proxy] [--require-proxy] [--frame
    /// <rrggbb>:<w>[:<mode>]] [--frame-title <text>] [--frame-switch <dir>]
    /// [--focus <policy>] [--automation] -- cmd...`.
    ///
    /// The command keeps its `OsString`s: an argument can be a file name handed
    /// over by the launcher through a `%U` field code, and those are bytes, not
    /// necessarily UTF-8. The app-id, on the other hand, goes into a Wayland
    /// string argument, so it is converted lossily rather than refused — an odd
    /// byte in a program name must not cost the user the sandbox.
    pub fn parse(argv: &[OsString]) -> Result<Self, ArgError> {
        let split = argv
            .iter()
            .position(|a| a == "--")
            .ok_or(ArgError::NoSeparator)?;
        let cmd = argv[split + 1..].to_vec();
        if cmd.is_empty() {
            return Err(ArgError::EmptyCommand);
        }
        let mut positional = Vec::new();
        let mut zone = NO_ZONE.to_owned();
        let mut proxy = true;
        let mut frame = None;
        let mut title = String::new();
        let mut switch = None;
        let (mut state, mut frame_zone, mut container) = (None, None, None);
        let mut focus = crate::wl_focus::FocusPolicy::default();
        let mut always_focused = false;
        let mut camera = None;
        let mut clip_history = crate::container::MAIN_RECORD.to_owned();
        let mut clipboard_scope = None;
        let mut automation = false;
        let mut require_proxy = false;
        let mut words = argv[..split].iter();
        while let Some(word) = words.next() {
            if word == "--no-proxy" {
                proxy = false;
            } else if word == "--require-proxy" {
                require_proxy = true;
            } else if word == "--frame" {
                let value = words.next().ok_or(ArgError::BadFrame)?.to_string_lossy();
                frame = Some(crate::frame::Frame::parse_arg(&value).ok_or(ArgError::BadFrame)?);
            } else if word == "--frame-title" {
                let text = words.next().ok_or(ArgError::BadFrame)?.to_string_lossy();
                title = crate::frame::clean_title(&text);
            } else if word == "--frame-switch" {
                let dir = words
                    .next()
                    .filter(|d| !d.is_empty())
                    .ok_or(ArgError::BadFrame)?;
                switch = Some(PathBuf::from(dir));
            } else if word == "--frame-state" {
                let dir = words
                    .next()
                    .filter(|d| !d.is_empty())
                    .ok_or(ArgError::BadFrame)?;
                state = Some(PathBuf::from(dir));
            } else if word == "--frame-zone" {
                let name = words.next().ok_or(ArgError::BadFrame)?.to_string_lossy();
                if !valid_zone_dir(&name) {
                    return Err(ArgError::BadFrame);
                }
                frame_zone = Some(name.into_owned());
            } else if word == "--frame-container" {
                let name = words.next().ok_or(ArgError::BadFrame)?.to_string_lossy();
                if !valid_zone_dir(&name) {
                    return Err(ArgError::BadFrame);
                }
                container = Some(name.into_owned());
            } else if word == "--clipboard-scope" {
                let id = words
                    .next()
                    .and_then(|s| s.to_str())
                    .ok_or(ArgError::BadFrame)?;
                let owner = words
                    .next()
                    .and_then(|s| s.to_str())
                    .ok_or(ArgError::BadFrame)?;
                let (pid, stamp) = owner.split_once(':').ok_or(ArgError::BadFrame)?;
                let pid: i32 = pid.parse().map_err(|_| ArgError::BadFrame)?;
                if !crate::clipboard_endpoint::valid_label(id)
                    || pid <= 0
                    || stamp.is_empty()
                    || stamp.len() > 128
                    || stamp.chars().any(char::is_control)
                {
                    return Err(ArgError::BadFrame);
                }
                clipboard_scope = Some((id.to_owned(), pid, stamp.to_owned()));
            } else if word == "--clip-history" {
                let name = words.next().ok_or(ArgError::BadFrame)?.to_string_lossy();
                if !crate::clip::valid_history(&name) {
                    return Err(ArgError::BadFrame);
                }
                clip_history = name.into_owned();
            } else if word == "--automation" {
                automation = true;
            } else if word == "--always-focused" {
                always_focused = true;
            } else if word == "--focus" {
                focus = words
                    .next()
                    .and_then(|w| w.to_str())
                    .and_then(crate::wl_focus::FocusPolicy::parse)
                    .ok_or(ArgError::BadFocus)?;
            } else if word == "--camera" {
                camera = Some(
                    words
                        .next()
                        .and_then(|w| w.to_str())
                        .and_then(crate::camera::Mode::parse)
                        .filter(|m| m.black())
                        .ok_or(ArgError::BadCamera)?,
                );
            } else if word == "--zone" {
                let name = words.next().ok_or(ArgError::BadZone)?.to_string_lossy();
                if !valid_zone_dir(&name) {
                    return Err(ArgError::BadZone);
                }
                zone = name.into_owned();
            } else {
                positional.push(word);
            }
        }
        if (clipboard_scope.is_some() || require_proxy) && !proxy {
            return Err(ArgError::BadFrame);
        }
        if positional.len() > 1 {
            return Err(ArgError::TooManyArguments);
        }
        let app_id = positional.first().ok_or(ArgError::MissingAppId)?;
        if app_id.is_empty() {
            return Err(ArgError::MissingAppId);
        }
        // Without a switch nothing can hide the border: an empty path is a
        // directory with no settings in it.
        // `--always-focused` (3d of `docs/PERMISSIONS.md` §11.15) is the
        // frame's: without it nothing of it holds.
        // Where it comes from: both the state and the zone, or nothing (the
        // width alone is read again).
        let origin = state
            .zip(frame_zone)
            .map(|(state, zone)| crate::frame::Origin {
                state,
                zone,
                container,
            });
        let frame = frame.map(|frame| crate::frame::Setup {
            frame,
            title,
            switch: switch.unwrap_or_default(),
            always_focused,
            origin,
        });
        Ok(Self {
            app_id: app_id.to_string_lossy().into_owned(),
            zone,
            proxy,
            frame,
            focus,
            camera,
            clip_history,
            clipboard_scope,
            automation,
            require_proxy,
            cmd,
        })
    }

    pub(crate) fn shares_host_clipboard(&self) -> bool {
        !self.automation
            && crate::clipboard_scope::canonical_history(&self.clip_history)
                == crate::clipboard_scope::HOST
    }

    fn proxy_required(&self) -> bool {
        self.require_proxy || self.clipboard_scope.is_some()
    }
}

/// A zone name that can be a directory: one component, nothing to climb with.
pub fn valid_zone_dir(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// Name of the socket this run registers with the compositor.
///
/// Unique by pid: two runs of the same program must not fight over one path.
pub fn socket_name(pid: u32) -> String {
    format!("wl-sandbox-{pid}")
}

/// The socket's path relative to the runtime directory — what
/// `WAYLAND_DISPLAY` is set to (libwayland joins a relative one onto
/// `XDG_RUNTIME_DIR`, slashes included).
pub fn socket_display(zone: &str, pid: u32) -> String {
    format!("{SOCKET_DIR}/{zone}/{}", socket_name(pid))
}

/// The manager's `nested` error (security-context-v1): this connection has a
/// security context of its own already.
const NESTED: u32 = 2;

/// Why the compositor did not take the security context.
enum Refused {
    /// This connection is confined already.
    Nested,
    Other(String),
}

impl From<Refused> for String {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Nested => "the connection has a security context already".to_owned(),
            Refused::Other(why) => why,
        }
    }
}

/// Not started: the compositor has said it speaks the security context, and
/// the restricted socket could not be made after all — the program never gets
/// more than the restricted socket once there could be one (review
/// 2026-09-27: every such step fell back to the unrestricted socket, and a
/// program of the same user could make a fork fail on purpose).
fn not_started(what: &str) -> u8 {
    not_started_word(&format!(
        "ограниченный доступ к экрану для программы не подготовить ({what}) — без него она не \
         запускается"
    ));
    EXIT_NOT_STARTED
}

/// What [`run_plain`] means for this launch, for the line that says it:
/// unconfined, the compositor's whole socket; in a zone, no Wayland at all —
/// the zone shows its programs the restricted sockets below [`SOCKET_DIR`]
/// and not the compositor's own, so the program's `WAYLAND_DISPLAY` names
/// nothing there (THREAT-MODEL W4, vm49). "Running unrestricted" said of a
/// zone's program was the opposite of what happened (2026-09-27).
fn plain_note(zone: &str, program: &OsStr) -> String {
    let program = program.to_string_lossy();
    if zone == NO_ZONE {
        format!("running {program} unrestricted")
    } else {
        format!(
            "running {program} without Wayland: zone {zone} shows its programs no socket of \
             the compositor's but the restricted one"
        )
    }
}

/// Run without restrictions — before the compositor has said it speaks the
/// security context: there is no restricted socket to be had.
///
/// `execvp`, so the program replaces this process, exactly as the C version
/// did: there is nothing left to supervise or clean up, and the caller gets the
/// program's own exit status without a middleman.
fn run_plain(cmd: &[OsString]) -> u8 {
    no_word();
    let e = exec_command(cmd);
    eprintln!("wl-sandbox: cannot start {}: {e}", cmd[0].to_string_lossy());
    EXIT_NOT_STARTED
}

/// Dispatch state of the Wayland connection.
///
/// Deliberately empty: the two security-context interfaces have no events at
/// all, and the registry is only ever read through [`GlobalListContents`], so
/// there is nothing to accumulate.
struct State;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        // Globals appearing or going away after the initial roundtrip are of no
        // interest: the manager was either there when we asked or it was not.
    }
}

delegate_noop!(State: WpSecurityContextManagerV1);
delegate_noop!(State: WpSecurityContextV1);

/// The compositor, reached through the UNRESTRICTED connection, with the
/// security-context manager bound: everything a registration takes. It lives
/// only until [`Compositor::register`], which closes it.
struct Compositor {
    conn: Connection,
    queue: EventQueue<State>,
    manager: WpSecurityContextManagerV1,
}

impl Compositor {
    /// Connect and find the manager. The error says what went wrong, not what
    /// comes of it: that is the caller's to say.
    fn connect() -> Result<Self, String> {
        // `connect_to_env` follows libwayland: WAYLAND_SOCKET (an inherited
        // descriptor, which it takes over and unsets) first, then
        // WAYLAND_DISPLAY inside XDG_RUNTIME_DIR, absolute paths included. The
        // one difference is that an unset WAYLAND_DISPLAY is "no compositor"
        // here, where libwayland would still try `wayland-0` — a session that
        // leaves the variable unset ends up unrestricted with a warning
        // instead of sandboxed silently.
        let conn = Connection::connect_to_env()
            .map_err(|e| format!("no connection to the compositor ({e})"))?;
        let (globals, queue) = registry_queue_init::<State>(&conn)
            .map_err(|e| format!("cannot read the compositor's globals ({e})"))?;
        let manager = globals
            .bind(&queue.handle(), 1..=1, ())
            .map_err(|e| format!("the compositor does not support security-context ({e})"))?;
        Ok(Self {
            conn,
            queue,
            manager,
        })
    }

    /// Hand `listener` to the compositor as a sandbox socket, switched off by
    /// closing the other end of `close_read`. Consumes the connection.
    fn register(
        mut self,
        listener: BorrowedFd<'_>,
        close_read: BorrowedFd<'_>,
        app_id: &str,
    ) -> Result<(), Refused> {
        let qh = self.queue.handle();
        let ctx: WpSecurityContextV1 = self.manager.create_listener(listener, close_read, &qh, ());
        ctx.set_sandbox_engine(SANDBOX_ENGINE.to_owned());
        ctx.set_app_id(app_id.to_owned());
        ctx.set_instance_id(std::process::id().to_string());
        ctx.commit();
        if let Err(e) = self.queue.roundtrip(&mut State) {
            // Nesting one sandbox inside another is the manager's `nested`
            // protocol error: this connection has a security context already,
            // and the program may start on it as it is — no more than the
            // restricted socket it came through. Any other refusal is one.
            let nested = matches!(
                &e,
                wayland_client::DispatchError::Backend(
                    wayland_client::backend::WaylandError::Protocol(p)
                ) if p.object_interface == "wp_security_context_manager_v1" && p.code == NESTED
            );
            return Err(if nested {
                Refused::Nested
            } else {
                Refused::Other(format!("the compositor refused the security context ({e})"))
            });
        }
        ctx.destroy();
        let _ = self.conn.flush();
        // The connection goes here, before any fork, exactly as
        // `wl_display_disconnect` did: an UNRESTRICTED compositor connection
        // inherited by the sandboxed program (or the proxy) would be an open
        // back door, findable through /proc/self/fd even though WAYLAND_SOCKET
        // no longer names it. Both the queue and the connection hold the
        // backend; `self` is both, and it is dropped on return.
        Ok(())
    }
}

/// Start a launch's black camera's server (`--camera`, `crate::camera`;
/// `vpn-zone-core camera-serve --from`) here, on the host: out of the
/// program's reach, as the proxy is — its pid namespace is the instance's,
/// this one the host's. It waits on one end of a socket pair for the FUSE
/// connection the launch opens and mounts (`profile::give_black_camera`:
/// only there, in the instance's user namespace, can it be), and serves
/// it; with the other end gone and nothing sent, it ends. `ask` (mode
/// `ask`): it asks the person for the real camera (`crate::camask`), on the
/// launch's compositor `display` — the host's, not the zone's socket this
/// process's environment names by now. The other end, for the launch, and
/// the server's pid.
fn start_camera(ask: bool, display: Option<&OsStr>) -> Result<(OwnedFd, u32), String> {
    let (ours, theirs) =
        std::os::unix::net::UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| format!("which program am I: {e}"))?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&ours);
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("camera-serve")
        .arg("--from")
        .arg(fd.to_string())
        .arg("--device")
        .arg("video0")
        .stdin(std::process::Stdio::null());
    if ask {
        cmd.arg("--ask");
    }
    match display {
        Some(display) => cmd.env("WAYLAND_DISPLAY", display),
        None => cmd.env_remove("WAYLAND_DISPLAY"),
    };
    // SAFETY: between fork and exec only fcntl(2), which is
    // async-signal-safe, on a descriptor this process holds.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| format!("camera-serve: {e}"))?;
    drop(ours);
    Ok((OwnedFd::from(theirs), child.id()))
}

/// Register a sandboxed socket with the compositor, then run the program on it.
///
/// Returns the program's exit code. Before the compositor has said it speaks
/// the security context, a step that does not work out falls back to
/// [`run_plain`] (which never returns unless the program itself could not be
/// started); after, the program is not started ([`not_started`]).
pub fn run(args: Args) -> u8 {
    // Started by a program of another launch (a file manager opening a
    // file): the session's compositor, not that launch's restricted socket.
    session_compositor();
    // Taken before anything is started: the program never inherits it. The
    // proxy says the word; every way without a proxy says that none will
    // come (`run_plain`, and below).
    take_opened();
    let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) else {
        eprintln!(
            "wl-sandbox: no XDG_RUNTIME_DIR — {}",
            plain_note(&args.zone, &args.cmd[0])
        );
        return if args.proxy_required() {
            EXIT_NOT_STARTED
        } else {
            run_plain(&args.cmd)
        };
    };
    let runtime_dir = PathBuf::from(runtime_dir);

    let compositor = match Compositor::connect() {
        Ok(compositor) => compositor,
        Err(why) => {
            eprintln!(
                "wl-sandbox: {why} — {}",
                plain_note(&args.zone, &args.cmd[0])
            );
            return if args.require_proxy {
                not_started(&why)
            } else {
                // No compositor also means no clipboard to scope. An ordinary
                // headless program still runs; only a GUI provider requires
                // the restricted display itself.
                run_plain(&args.cmd)
            };
        }
    };

    // A socket of this program's own, named by pid so that two runs of one
    // program do not fight over a single path, in the directory of its zone.
    let sock_name = socket_display(&args.zone, std::process::id());
    let sock_path = runtime_dir.join(&sock_name);
    if let Some(dir) = sock_path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
        {
            eprintln!(
                "wl-sandbox: cannot create {} ({e}) — the program is not started",
                dir.display()
            );
            return not_started(&format!("{}: {e}", dir.display()));
        }
    }
    // A leftover from an earlier run that happened to have this pid would make
    // bind(2) fail with EADDRINUSE.
    let _ = fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(listener) => listener,
        Err(e) => {
            // Includes the case libwayland silently truncated: sun_path is 108
            // bytes, and a longer XDG_RUNTIME_DIR is an error here, not a
            // half-working socket.
            eprintln!(
                "wl-sandbox: cannot create {} ({e}) — the program is not started",
                sock_path.display()
            );
            return not_started(&format!("{}: {e}", sock_path.display()));
        }
    };

    // With the proxy the compositor listens in a private directory instead,
    // and the zone's path is the proxy's. Not there: the first rung of the
    // fallback ladder — the compositor on the zone's path, as before.
    let upstream = if args.proxy {
        match wl_proxy::Upstream::bind(&runtime_dir, std::process::id()) {
            Ok(upstream) => Some(upstream),
            Err(e) => {
                if args.proxy_required() {
                    return not_started(&format!("restricted Wayland socket failed ({e})"));
                }
                eprintln!(
                    "wl-sandbox: cannot create the proxy's socket ({e}) — the compositor listens \
                     for the program itself"
                );
                None
            }
        }
    } else {
        None
    };
    let forget_upstream = |upstream: &Option<wl_proxy::Upstream>| {
        if let Some(up) = upstream {
            let _ = fs::remove_file(&up.path);
        }
    };

    // close_fd is the "switch". The compositor stops accepting connections on
    // the socket once this end of the pipe is closed; we hold it open for as
    // long as the program runs and let go after it exits.
    let (close_read, close_write) = match sys::pipe() {
        Ok(pipe) => pipe,
        Err(e) => {
            eprintln!(
                "wl-sandbox: cannot create the close-fd pipe ({e}) — the program is not started"
            );
            let _ = fs::remove_file(&sock_path);
            forget_upstream(&upstream);
            return not_started(&format!("pipe: {e}"));
        }
    };

    let target = upstream
        .as_ref()
        .map_or(listener.as_fd(), |up| up.listener.as_fd());
    if let Err(refused) = compositor.register(target, close_read.as_fd(), &args.app_id) {
        drop(close_write);
        let _ = fs::remove_file(&sock_path);
        forget_upstream(&upstream);
        return match refused {
            // Already confined: on the socket it came through, as before.
            Refused::Nested if !(args.proxy_required() || (args.zone == NO_ZONE && args.proxy)) => {
                run_plain(&args.cmd)
            }
            Refused::Nested => not_started("a confined Wayland proxy is required"),
            Refused::Other(why) => {
                eprintln!("wl-sandbox: {why} — the program is not started");
                not_started(&why)
            }
        };
    }
    // Our copies of the handed-over descriptors are not needed any more: the
    // compositor has its own. `close_write` is the exception — that is the
    // switch, and it stays.
    drop(close_read);

    let mut close_write = close_write;
    let mut proxy = None;
    // Whether the proxy has a copy of the picker's pipe to say the word on.
    let mut proxy_speaks = false;
    if let Some(up) = upstream {
        drop(up.listener);
        let word = opened_for_proxy();
        proxy_speaks = word.is_some();
        // Its instance's mark, for the clipboard by container (`crate::clip`):
        // the restricted sockets' directory is the instance's.
        let clipboard_scope = match &args.clipboard_scope {
            Some(scope) => Some(scope.clone()),
            None if args.zone == NO_ZONE && args.proxy && !args.shares_host_clipboard() => {
                let pid = std::process::id() as i32;
                sys::process_stamp(pid)
                    .map(|stamp| (unconfined_clipboard_scope_id(pid), pid, stamp))
            }
            None => None,
        };
        let clip = if clipboard_scope.is_some() {
            None
        } else {
            crate::clip::token_for(&runtime_dir, &args.zone, &args.clip_history)
        };
        let private = match clipboard_scope
            .as_ref()
            .map(|(id, pid, stamp)| {
                let owner =
                    sys::pidfd_open(*pid).ok_or_else(|| "clipboard owner has exited".to_owned())?;
                if sys::process_stamp(*pid).as_deref() != Some(stamp.as_str()) {
                    return Err("clipboard owner has changed".to_owned());
                }
                crate::clipboard_endpoint::bind_capture(
                    &runtime_dir,
                    id,
                    &args.clip_history,
                    owner.as_fd(),
                )
                .map(|bound| {
                    (
                        bound,
                        wl_proxy::ClipboardBinding {
                            runtime: runtime_dir.clone(),
                            id: id.clone(),
                            history: args.clip_history.clone(),
                            owner,
                            automation: args.automation,
                        },
                    )
                })
                .map_err(|e| format!("private clipboard unavailable ({e})"))
            })
            .transpose()
        {
            Ok(bound) => bound,
            Err(why) => return not_started(&why),
        };
        match wl_proxy::start_private(
            &listener,
            &up.path,
            args.frame.clone(),
            word,
            args.focus,
            clip,
            private,
        ) {
            Ok(started) => proxy = Some((started, up.path)),
            Err(e) => {
                if args.proxy_required() || clipboard_scope.is_some() {
                    return not_started(&format!("restricted Wayland proxy failed ({e})"));
                }
                // The second rung: the proxy did not start. The context made
                // for it is switched off, and the zone's path is registered
                // itself — exactly what happened before there was a proxy.
                // Should that fail, the program is NOT run unrestricted, as
                // the other fallbacks do: the compositor has just taken a
                // security context, so it speaks the protocol and a failure
                // now is no older compositor — and our first connection has
                // used up a WAYLAND_SOCKET, so without WAYLAND_DISPLAY the
                // program's libwayland would go looking for `wayland-0`
                // (review 2026-09-25).
                eprintln!(
                    "wl-sandbox: the Wayland proxy did not start ({e}) — the compositor listens \
                     for the program itself"
                );
                no_word();
                drop(close_write);
                let _ = fs::remove_file(&up.path);
                let registered = sys::pipe()
                    .map_err(|e| format!("cannot create the close-fd pipe ({e})"))
                    .and_then(|(close_read, switch)| {
                        Compositor::connect()?.register(
                            listener.as_fd(),
                            close_read.as_fd(),
                            &args.app_id,
                        )?;
                        Ok(switch)
                    });
                match registered {
                    Ok(switch) => close_write = switch,
                    Err(why) => {
                        eprintln!(
                            "wl-sandbox: {why} — the Wayland sandbox could not be set up a second \
                             time; {} is not started",
                            args.cmd[0].to_string_lossy()
                        );
                        let _ = fs::remove_file(&sock_path);
                        return EXIT_NOT_STARTED;
                    }
                }
            }
        }
    }
    // The compositor, or the proxy, has its own copy of the zone's socket.
    drop(listener);

    let previous_display = std::env::var_os("WAYLAND_DISPLAY");
    // The session's compositor, said to the program beside its own socket:
    // what a launch it starts in turn — through cellward, with a socket of
    // its own — is to register with ([`session_compositor`]). A name to
    // connect to, which the program could reach anyway: it grants nothing.
    if let Some(display) = previous_display.as_ref().filter(|d| !ours(d)) {
        std::env::set_var(COMPOSITOR_ENV, display);
    }
    std::env::set_var("WAYLAND_DISPLAY", sock_name);
    // WAYLAND_SOCKET (an inherited descriptor) would override WAYLAND_DISPLAY,
    // and the program would go to the ordinary socket past the whole point.
    // This is a security invariant of the project, not a tidiness measure.
    std::env::remove_var("WAYLAND_SOCKET");

    if let Some((proxy, _)) = &mut proxy {
        proxy.take_over();
        proxy.listen_for_questions(&runtime_dir);
    }
    // Nobody on the way to say the program opened a window (no proxy —
    // `--no-proxy`, none started —, or no copy for it): said now. Our copy
    // stays until we go: the end of the pipe is then the launch's end.
    if proxy.is_none() || !proxy_speaks {
        no_word();
    }
    // The black camera: its server started, its socket down the launch —
    // kept across the exec, its number in the environment —, this
    // process's copy gone once the child has it.
    let camera = args.camera.and_then(|mode| {
        let ask = mode == crate::camera::Mode::Ask;
        match start_camera(ask, previous_display.as_deref()) {
            Ok((socket, pid)) => {
                // The one of the launch's own processes that asks.
                if let (true, Some((proxy, _))) = (ask, &mut proxy) {
                    proxy.let_ask(pid as i32);
                }
                Some(socket)
            }
            Err(e) => {
                eprintln!("wl-sandbox: no black camera ({e}) — the program has none");
                None
            }
        }
    });
    if let Some(socket) = &camera {
        let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
        // SAFETY: fcntl on a descriptor we hold.
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
        std::env::set_var(crate::profile::ENV_CAMERA_FD, fd.to_string());
    }
    // NOT exec: after the program exits somebody has to close the switch and
    // unlink the socket, so it is started as a child.
    // SAFETY: single-threaded at this point, so the child may allocate and
    // print before it execs.
    let pid = unsafe { libc::fork() };
    if pid != 0 {
        drop(camera);
        std::env::remove_var(crate::profile::ENV_CAMERA_FD);
    }
    if pid == 0 {
        // The switch belongs to the parent. O_CLOEXEC would close this copy at
        // execve anyway; doing it here covers the case where the exec fails.
        drop(close_write);
        // The signals the supervisor took over are the program's again.
        if let Some((proxy, _)) = &proxy {
            proxy.in_program_child();
        }
        let e = exec_command(&args.cmd);
        eprintln!(
            "wl-sandbox: cannot start {}: {e}",
            args.cmd[0].to_string_lossy()
        );
        // _exit, not exit: the parent's atexit handlers and buffers are not
        // ours to run twice.
        unsafe { libc::_exit(EXIT_NOT_STARTED as libc::c_int) };
    }
    if pid < 0 {
        // Nobody can supervise the socket, and the switch would be closed by
        // the exec below (O_CLOEXEC) leaving the program with a dead
        // WAYLAND_DISPLAY — so put the environment back and run unrestricted.
        // WAYLAND_SOCKET is deliberately not restored: our own connection
        // consumed that descriptor and it is closed by now.
        eprintln!(
            "wl-sandbox: cannot fork ({}) — the program is not started",
            io::Error::last_os_error()
        );
        match previous_display {
            Some(display) => std::env::set_var("WAYLAND_DISPLAY", display),
            None => std::env::remove_var("WAYLAND_DISPLAY"),
        }
        drop(close_write);
        let _ = fs::remove_file(&sock_path);
        if let Some((proxy, path)) = proxy {
            proxy.kill();
            let _ = fs::remove_file(path);
        }
        return not_started("fork");
    }

    let status = match proxy {
        // The proxy outlives the program while a connection is open (a
        // terminal's child keeps its window); the switch and the sockets go
        // when the program does, as without it.
        Some((proxy, upstream_path)) => proxy.supervise(pid, move || {
            drop(close_write);
            let _ = fs::remove_file(&sock_path);
            let _ = fs::remove_file(upstream_path);
        }),
        None => {
            let mut status: libc::c_int = 0;
            loop {
                // SAFETY: `status` is a valid pointer for the duration of the call.
                let r = unsafe { libc::waitpid(pid, &mut status, 0) };
                if r == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            // The socket dies together with the program.
            drop(close_write);
            let _ = fs::remove_file(sock_path);
            status
        }
    };
    let code = exit_code_of(status);
    // The launch's next steps ended before the program started — the
    // container's instance did not take it, `profile-run` found no such
    // program: said where a picker still listens, which it does only while
    // no window has opened.
    if code == EXIT_NOT_STARTED {
        not_started_word(NOT_STARTED_INSIDE);
    }
    code
}

/// Why a launch ended before its program started, when the steps after
/// `wl-sandbox` did not say: they are in the container's instance, and
/// what they printed is in the session's log.
const NOT_STARTED_INSIDE: &str = "запуск закончился, не начав программу: в контейнере её не \
                                  нашлось или контейнер её не пустил (код 127) — причина в \
                                  журнале сеанса (journalctl --user -e)";

#[cfg(test)]
mod tests {

    /// A launch's restricted socket is ours, relative or absolute; the
    /// session's compositor is not.
    #[test]
    fn a_launchs_socket_is_known_for_ours() {
        use std::ffi::OsStr;
        assert!(ours(OsStr::new("vpn-zones/wayland/i-1/wl-sandbox-7")));
        assert!(ours(OsStr::new(
            "/run/user/1000/vpn-zones/wayland/nl/wl-sandbox-7"
        )));
        assert!(!ours(OsStr::new("wayland-1")));
        assert!(!ours(OsStr::new("/run/user/1000/wayland-1")));
    }

    use super::*;

    fn argv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_command_is_taken_from_after_the_separator() {
        let a = Args::parse(&argv(&["firefox", "--", "firefox", "--new-window"])).unwrap();
        assert_eq!(a.app_id, "firefox");
        assert_eq!(a.cmd, argv(&["firefox", "--new-window"]));
    }

    #[test]
    fn private_clipboard_requires_a_proxy_and_a_live_owner_identity() {
        let parsed = Args::parse(&argv(&[
            "--clipboard-scope",
            "app-firefox",
            "123:456 boot-id",
            "firefox",
            "--",
            "firefox",
        ]))
        .unwrap();
        assert_eq!(
            parsed.clipboard_scope,
            Some(("app-firefox".into(), 123, "456 boot-id".into()))
        );
        for owner in ["0:456", "-1:456", "123:", "123", "123:bad\nmark"] {
            assert!(Args::parse(&argv(&[
                "--clipboard-scope",
                "app-firefox",
                owner,
                "firefox",
                "--",
                "firefox",
            ]))
            .is_err());
        }
        assert!(Args::parse(&argv(&[
            "--clipboard-scope",
            "app-firefox",
            "123:456 boot-id",
            "--no-proxy",
            "firefox",
            "--",
            "firefox",
        ]))
        .is_err());
    }

    #[test]
    fn only_isolated_or_automated_launches_keep_a_private_clipboard() {
        for args in [
            vec!["firefox", "--", "firefox"],
            vec!["--clip-history", "host", "firefox", "--", "firefox"],
        ] {
            assert!(Args::parse(&argv(&args)).unwrap().shares_host_clipboard());
        }
        for args in [
            vec!["--automation", "firefox", "--", "firefox"],
            vec!["--clip-history", "work", "firefox", "--", "firefox"],
        ] {
            assert!(!Args::parse(&argv(&args)).unwrap().shares_host_clipboard());
        }
    }

    #[test]
    fn only_the_first_separator_splits() {
        let a = Args::parse(&argv(&["sh", "--", "sh", "-c", "echo -- hi"])).unwrap();
        assert_eq!(a.cmd, argv(&["sh", "-c", "echo -- hi"]));
    }

    #[test]
    fn broken_command_lines_are_rejected() {
        // The old separator-less shape must not start the wrong program.
        assert_eq!(
            Args::parse(&argv(&["firefox", "firefox"])),
            Err(ArgError::NoSeparator)
        );
        assert_eq!(
            Args::parse(&argv(&["firefox", "firefox", "--", "firefox"])),
            Err(ArgError::TooManyArguments)
        );
        assert_eq!(
            Args::parse(&argv(&["firefox", "--"])),
            Err(ArgError::EmptyCommand)
        );
        assert_eq!(
            Args::parse(&argv(&["--", "firefox"])),
            Err(ArgError::MissingAppId)
        );
        assert_eq!(
            Args::parse(&argv(&["", "--", "firefox"])),
            Err(ArgError::MissingAppId)
        );
    }

    /// 2026-09-28: a launch that will not start its program says so on
    /// the picker's pipe, with why — cut on a character's edge at
    /// [`WHY_MAX`] —, and the pipe is gone after it; with nobody to hear
    /// (no pipe, its reader gone) it is not heard.
    #[test]
    fn a_launch_not_started_says_why_once() {
        use std::os::fd::AsRawFd;
        let (heard, told) = crate::sys::pipe().unwrap();
        put_opened(told);
        let long = "я".repeat(WHY_MAX);
        assert!(not_started_word(&long));
        let mut buf = vec![0u8; 4 * WHY_MAX];
        // SAFETY: a valid descriptor and a buffer of ours of this length.
        let n = unsafe { libc::read(heard.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        buf.truncate(usize::try_from(n).unwrap());
        assert_eq!(buf[0], WORD_NOT_STARTED);
        let why = std::str::from_utf8(&buf[1..]).unwrap();
        assert!(
            why.len() <= WHY_MAX && why.len() + 2 > WHY_MAX,
            "{}",
            why.len()
        );
        assert!(why.chars().all(|c| c == 'я'));
        // Said once: the pipe went with it.
        assert!(!not_started_word("again"));
        // Its reader gone: nobody hears it.
        let (heard, told) = crate::sys::pipe().unwrap();
        put_opened(told);
        drop(heard);
        assert!(!not_started_word("nobody"));
    }

    #[test]
    fn socket_names_are_unique_per_pid() {
        assert_eq!(socket_name(1234), "wl-sandbox-1234");
        assert_ne!(socket_name(1234), socket_name(1235));
        assert_eq!(
            socket_display("nl", 1234),
            "vpn-zones/wayland/nl/wl-sandbox-1234"
        );
    }

    #[test]
    fn automation_is_read_as_a_sandbox_flag() {
        let args = Args::parse(&argv(&["foot", "--automation", "--", "x"])).unwrap();
        assert!(args.automation);
        assert_eq!(args.cmd, argv(&["x"]));
    }

    #[test]
    fn the_zone_names_the_directory_and_nothing_else() {
        let a = Args::parse(&argv(&["firefox", "--zone", "nl", "--", "firefox"])).unwrap();
        assert_eq!((a.app_id.as_str(), a.zone.as_str()), ("firefox", "nl"));
        let a = Args::parse(&argv(&["--zone", "nl", "firefox", "--", "firefox"])).unwrap();
        assert_eq!(a.app_id, "firefox");
        let a = Args::parse(&argv(&["firefox", "--", "firefox"])).unwrap();
        assert_eq!(a.zone, NO_ZONE);
        assert!(a.proxy, "the proxy is the default");
        let a = Args::parse(&argv(&["firefox", "--no-proxy", "--zone", "nl", "--", "x"])).unwrap();
        assert_eq!(
            (a.proxy, a.zone.as_str(), a.app_id.as_str()),
            (false, "nl", "firefox")
        );
        // After the separator it is the program's own argument.
        let a = Args::parse(&argv(&["firefox", "--", "x", "--no-proxy"])).unwrap();
        assert!(a.proxy);
        assert_eq!(a.cmd, argv(&["x", "--no-proxy"]));
        for bad in [
            &["firefox", "--zone", "--", "x"][..],
            &["firefox", "--zone", "../x", "--", "x"],
            &["firefox", "--zone", "..", "--", "x"],
            &["firefox", "--zone", "", "--", "x"],
        ] {
            assert_eq!(Args::parse(&argv(bad)), Err(ArgError::BadZone), "{bad:?}");
        }
    }

    #[test]
    fn the_focus_policy_is_a_word_and_input_without_one() {
        use crate::wl_focus::FocusPolicy;
        let a = Args::parse(&argv(&["foot", "--zone", "nl", "--", "foot"])).unwrap();
        assert_eq!(a.focus, FocusPolicy::Input);
        for (word, policy) in [
            ("input", FocusPolicy::Input),
            ("notify", FocusPolicy::Notify),
            ("ask", FocusPolicy::Ask),
            ("allow", FocusPolicy::Allow),
        ] {
            let a = Args::parse(&argv(&["foot", "--focus", word, "--", "foot"])).unwrap();
            assert_eq!(a.focus, policy, "{word}");
        }
        // After the separator it is the program's own argument.
        let a = Args::parse(&argv(&["foot", "--", "foot", "--focus", "allow"])).unwrap();
        assert_eq!(a.focus, FocusPolicy::Input);
        for bad in [
            &["foot", "--focus", "--", "x"][..],
            &["foot", "--focus", "maybe", "--", "x"],
            &["foot", "--focus", "", "--", "x"],
        ] {
            assert_eq!(Args::parse(&argv(bad)), Err(ArgError::BadFocus), "{bad:?}");
        }
    }

    /// `--camera black|ask`: the black camera served from here; no other
    /// word — the real cameras are no supervisor's.
    #[test]
    fn the_black_camera_is_a_word_of_its_own() {
        use crate::camera::Mode;
        let a = Args::parse(&argv(&["foot", "--", "foot"])).unwrap();
        assert_eq!(a.camera, None);
        for (word, mode) in [("black", Mode::Black), ("ask", Mode::Ask)] {
            let a = Args::parse(&argv(&["foot", "--camera", word, "--", "foot"])).unwrap();
            assert_eq!(a.camera, Some(mode), "{word}");
        }
        for bad in [
            &["foot", "--camera", "--", "x"][..],
            &["foot", "--camera", "yes", "--", "x"],
            &["foot", "--camera", "no", "--", "x"],
            &["foot", "--camera", "grey", "--", "x"],
        ] {
            assert_eq!(Args::parse(&argv(bad)), Err(ArgError::BadCamera), "{bad:?}");
        }
    }

    #[test]
    fn unconfined_clipboard_scopes_are_unique_legacy_main_ids() {
        assert_eq!(unconfined_clipboard_scope_id(101), "main:u101");
        assert_eq!(unconfined_clipboard_scope_id(102), "main:u102");
        for pid in [101, 102] {
            assert!(crate::clipboard_endpoint::valid_label(
                &unconfined_clipboard_scope_id(pid)
            ));
        }
    }

    #[test]
    fn running_plain_is_unrestricted_only_outside_a_zone() {
        let note = plain_note(NO_ZONE, OsStr::new("foot"));
        assert_eq!(note, "running foot unrestricted");
        let note = plain_note("work", OsStr::new("foot"));
        assert!(note.contains("without Wayland"), "{note}");
        assert!(note.contains("zone work"), "{note}");
        assert!(!note.contains("unrestricted"), "{note}");
    }

    #[test]
    fn the_frame_is_a_colour_a_width_a_title_and_its_switch_a_directory() {
        use crate::frame::{Frame, Rgb, TitleMode};
        let a = Args::parse(&argv(&["foot", "--zone", "nl", "--", "foot"])).unwrap();
        assert_eq!(a.frame, None, "no border unless asked");
        let a = Args::parse(&argv(&[
            "foot",
            "--frame",
            "ff0080:6:hover",
            "--frame-title",
            "nl\u{202E} · банк\n",
            "--frame-switch",
            "/home/u/.config/vpn-zones",
            "--",
            "foot",
        ]))
        .unwrap();
        let setup = a.frame.unwrap();
        assert_eq!(
            setup.frame,
            Frame {
                color: Rgb(255, 0, 128),
                width: 6,
                title: TitleMode::Hover,
                buttons: crate::frame::DEFAULT_BUTTONS,
                style: crate::frame::DEFAULT_STYLE,
                radius: crate::frame::DEFAULT_RADIUS,
                outer: crate::frame::DEFAULT_OUTER_RADIUS,
                fullscreen: crate::frame::DEFAULT_FULLSCREEN,
                fullscreen_button: crate::frame::DEFAULT_FULLSCREEN_BUTTON,
                double_click: crate::frame::DEFAULT_DOUBLE_CLICK,
                interaction: crate::frame::DEFAULT_INTERACTION,
            }
        );
        assert_eq!(setup.title, "nl · банк", "cleaned again on the way in");
        assert_eq!(setup.switch, PathBuf::from("/home/u/.config/vpn-zones"));
        // Without a title, a strip without text.
        let a = Args::parse(&argv(&["foot", "--frame", "ff0080:6", "--", "x"])).unwrap();
        assert_eq!(a.frame.unwrap().title, "");
        // The look in the same argument (2026-09-28).
        let a = Args::parse(&argv(&[
            "foot",
            "--frame",
            "ff0080:4:always:macos:tag:12",
            "--",
            "x",
        ]))
        .unwrap();
        let frame = a.frame.unwrap().frame;
        assert_eq!(
            (frame.buttons, frame.style, frame.radius),
            (
                crate::frame::ButtonStyle::Macos,
                crate::frame::Style::Tag,
                crate::frame::Radius::Px(12)
            )
        );
        for bad in [
            &["foot", "--frame", "--", "x"][..],
            &["foot", "--frame", "red:4", "--", "x"],
            &["foot", "--frame", "ff0080:33", "--", "x"],
            &["foot", "--frame", "ff0080:4:maybe", "--", "x"],
            &["foot", "--frame", "ff0080:4:always:beos", "--", "x"],
            &["foot", "--frame", "ff0080:4:always:kde:soft:99", "--", "x"],
            &["foot", "--frame", "ff0080:4", "--frame-title", "--", "x"],
            &[
                "foot",
                "--frame",
                "ff0080:4",
                "--frame-switch",
                "",
                "--",
                "x",
            ],
        ] {
            assert_eq!(Args::parse(&argv(bad)), Err(ArgError::BadFrame), "{bad:?}");
        }
    }
}
