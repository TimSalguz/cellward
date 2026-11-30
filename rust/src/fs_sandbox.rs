//! `fs-sandbox` — the FILESYSTEM sandbox: a bwrap box where `$HOME` is gone.
//!
//! The third layer, on top of the network (a zone) and the data (a container).
//! Here the program loses `$HOME` altogether: a tmpfs takes its place and only
//! what the user allowed sticks out. Everything else it has to ask for through
//! the PORTALS — which are already installed and working on the desktop
//! (kde/gnome/gtk plus xdg-document-portal).
//!
//! **The key trick is `/.flatpak-info`.** An application only goes through the
//! portals when it believes itself to be sandboxed, and the way it checks is the
//! presence of that file (GTK, Qt, Chromium and Electron all do this). Put the
//! file there and the file dialog is suddenly drawn by another process, handing
//! the program exactly the one file that was picked (through document-portal),
//! while the camera and screen capture start asking for permission. The
//! "Android-style" prompts come for free; nobody has to write them.
//!
//! **What this is NOT.** It is not a replacement for flatpak: that has a runtime
//! of its own and a rule directory per application. Here the program comes from
//! nixpkgs and sees `/nix/store` (it would not start otherwise), so "swap a
//! library" is not something this sandbox prevents — it prevents reading YOUR
//! files.
//!
//! This was the `vpn-fs-sandbox` shell script of `module/default.nix` until it
//! moved here; the behaviour is the same, including every trap listed below.
//! Three things changed with the move, all of them written down in `CHANGELOG.md`:
//!
//! * the seccomp filter is built IN PROCESS (`crate::seccomp`) and handed to
//!   bwrap on an inherited descriptor, instead of running `vpn-zone-seccomp
//!   export` as a subprocess and redirecting a file into fd 34 from the shell;
//! * a D-Bus proxy that never came up no longer takes the program down with it.
//!   The shell version bound the proxy socket unconditionally, so a missing
//!   socket made bwrap fail with "Can't find source path" and nothing started at
//!   all — the exact opposite of the intended soft degradation;
//! * the proxy is killed even when this process is signalled. In the shell
//!   version the `trap` lived in a subshell that a TERM could take out on its
//!   own, leaving `xdg-dbus-proxy` behind.
//!
//! Traps carried over from the shell version, each of them load-bearing:
//!
//! * **The argument order of bwrap matters.** Operations are applied in the
//!   order they appear, so the tmpfs over `$HOME` has to come before the binds
//!   that poke through it, and the tmpfs over `XDG_RUNTIME_DIR` before the
//!   sockets. [`bwrap_args`] is a pure function precisely so that this order can
//!   be asserted in a test instead of hoped for.
//! * **The host's X socket is never passed in.** In a shared X server every
//!   client sees everybody's windows and input — a hole exactly the size of the
//!   one being closed. flatpak agrees: its `--socket=x11` is documented as
//!   unsafe. With the `x11` permission the sandbox runs an `xwayland-satellite`
//!   OF ITS OWN instead, on the already restricted Wayland socket, so X is no
//!   way around the security context either.
//! * **Without the x11 permission `DISPLAY` is unset**, or toolkits see the
//!   inherited `:0`, go to X and die instead of falling back to Wayland.
//!   Electron does not need X at all — `ELECTRON_OZONE_PLATFORM_HINT=auto` is
//!   enough (measured on Discord, which failed with "Missing X server or
//!   $DISPLAY" without it).
//! * **`/dev/dri` alone is not enough on NVIDIA.** The driver needs the
//!   `/dev/nvidia*` nodes too; without them EGL inside dies ("failed to create
//!   dri2 screen") and Electron hangs on its splash screen forever (measured on
//!   Discord).
//! * **`mimeapps.list` is passed in read-only.** `~/.config` is empty inside, so
//!   `xdg-open` picks a handler by itself: Discord's login link opened in Chrome
//!   although the default browser was zen. The file is tiny and holds no
//!   secrets.
//! * **The resolv.conf goes in as a FILE, never as its directory.**
//!   `/etc/resolv.conf` is a symlink chain ending outside `/etc` — on NixOS in
//!   `/run/systemd/resolve` — and `/run` itself is not passed in, so without
//!   that one file names do not resolve inside at all. The directory it lives
//!   in must stay out: next to the file sits the varlink socket of the host's
//!   systemd-resolved, and nss-resolve would use it to resolve names in the
//!   HOST's network, around the zone's tunnel. That is a measured DNS leak, not
//!   a theoretical one (`docs/GOTCHAS.md` §3).
//! * **The permission dialog is not shown without a graphical session**: there
//!   would be nowhere to show it and nobody to answer, and the program would
//!   simply hang (measured). Then the answer is "nothing is allowed".
//! * **bwrap is NOT exec'd.** Somebody has to kill the bus proxy after the
//!   program exits, and the proxy's output goes to `/dev/null` or it keeps
//!   stdout open and the call looks like it is hanging long after the program
//!   has finished.
//!
//! Usage:
//! `vpn-zone-core fs-sandbox [--bwrap P] [--dbus-proxy P] [--kdialog P]
//! [--xwayland P] <app-id> [--name <sandbox>] [--label <text>] [--zone <zone>]
//! -- <command…>`.
//!
//! The tool paths are flags because Nix substitutes them: part of this runs
//! inside namespaces where `PATH` can be anything, the same reason the zone
//! holder takes `--ip`/`--pasta`.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

use crate::profile::{exit_code_of, home_dir, EXIT_NOT_STARTED};
use crate::seccomp::{Filter, FilterOptions};

/// Where the per-application permissions live, below `$HOME`. `vpn-zone perms`
/// reads the very same files, so this path is a contract.
const PERM_SUBDIR: &str = ".config/vpn-zones/fs-perms";
/// Where a container keeps its data — a home of its own at `<name>/home` —
/// whatever its kind (`container::data_dir`; the name is historical).
const SANDBOX_SUBDIR: &str = ".local/state/vpn-profiles";
/// A container's policy — its permissions among it — below the home
/// (`container::policy_dir`): not next to its data.
const SANDBOX_POLICY_SUBDIR: &str = ".config/vpn-zones/containers";
/// The one file passed in from `~/.config`, read-only.
const MIMEAPPS: &str = ".config/mimeapps.list";

/// The file every program asks for the identity of the machine.
const MACHINE_ID: &str = "/etc/machine-id";

/// A new machine-id: 32 lower-case hex digits from the kernel's random pool,
/// and a newline, the format systemd writes.
pub fn new_machine_id() -> io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    text.push('\n');
    Ok(text)
}

/// The machine-id this sandbox shows: its own, kept in a named sandbox's
/// directory so that a program registered once stays registered, and a fresh
/// one for a throwaway sandbox, whose home is thrown away too. `None` when the
/// host has no plain `/etc/machine-id` to cover (a symlink would lead bwrap
/// outside the sandbox's tree).
fn sandbox_machine_id(sandbox_dir: Option<&Path>, scratch: &Path) -> Option<PathBuf> {
    if !fs::symlink_metadata(MACHINE_ID).is_ok_and(|m| m.file_type().is_file()) {
        return None;
    }
    let path = match sandbox_dir {
        Some(dir) => dir.join("machine-id"),
        None => scratch.join("machine-id"),
    };
    let valid = fs::read_to_string(&path)
        .is_ok_and(|t| t.trim().len() == 32 && t.trim().bytes().all(|b| b.is_ascii_hexdigit()));
    if !valid {
        let written = new_machine_id().and_then(|id| fs::write(&path, id));
        if let Err(e) = written {
            eprintln!("fs-sandbox: no machine-id of its own ({e}) — the host's stays visible");
            return None;
        }
    }
    Some(path)
}

/// The descriptor number bwrap reads the compiled filter from.
///
/// `bwrap --seccomp` takes a NUMBER, never a path, so the program has to be on
/// an inherited descriptor. The shell version opened one with `exec 34< file`
/// because a redirection cannot be put into an argument array; here the same
/// number is produced by a `dup2` in `pre_exec`, which also clears `FD_CLOEXEC`
/// as a side effect of duplicating. Any free number would do — bwrap reads the
/// descriptor and closes it itself.
const SECCOMP_FD: libc::c_int = 34;

/// How long to wait for a TERM'd bus proxy before insisting with a KILL.
const PROXY_GRACE: Duration = Duration::from_millis(500);

/// What the sandboxed program is allowed to reach on the session bus.
///
/// Without a filter it reaches the Secret Service through the bus — that is
/// KWallet with every password in it — plus the window list and every other
/// application. Only the portals and notifications get through.
const BUS_TALK: [&str; 17] = [
    // By name (`zone::PORTALS`): not the Flatpak portal, which starts
    // processes outside the sandbox.
    crate::zone::PORTALS[0],
    crate::zone::PORTALS[1],
    // The notification daemon and the tray's watcher by their own
    // interfaces only (`zone::DESKTOP_SERVICES`).
    crate::zone::DESKTOP_SERVICES[0],
    crate::zone::DESKTOP_SERVICES[1],
    crate::zone::DESKTOP_SERVICES[2],
    crate::zone::DESKTOP_SERVICES[3],
    crate::zone::DESKTOP_SERVICES[4],
    crate::zone::DESKTOP_SERVICES[5],
    crate::zone::DESKTOP_SERVICES[6],
    crate::zone::DESKTOP_SERVICES[7],
    crate::zone::DESKTOP_SERVICES[8],
    // The tray icon's own name (`zone::TRAY_ITEM_NAMES`), both spellings: in a
    // container the program's pid is its namespace's, but the name is still
    // one per icon.
    crate::zone::TRAY_ITEM_NAMES[0],
    crate::zone::TRAY_ITEM_NAMES[1],
    // Typing, through the input methods' portals only (`zone::SESSION_BUS_RULES`).
    "--talk=org.freedesktop.portal.IBus",
    crate::zone::INPUT_METHOD_PORTAL[0],
    crate::zone::INPUT_METHOD_PORTAL[1],
    crate::zone::INPUT_METHOD_PORTAL[2],
];

/// The lowest and the number of X display numbers a satellite may take
/// (`:100`…`:499`, as the shell's `(RANDOM % 400) + 100`).
const DISPLAY_BASE: u64 = 100;
const DISPLAY_SPAN: u64 = 400;

// --- ARGUMENTS ---------------------------------------------------------------

/// Absolute paths of the tools the sandbox drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    pub bwrap: PathBuf,
    pub dbus_proxy: PathBuf,
    pub kdialog: PathBuf,
    pub xwayland: PathBuf,
    /// What opens a link the program hands the portal (`crate::bus_filter`):
    /// `cellward open`, run outside the sandbox when no broker answers.
    pub opener: PathBuf,
}

impl Default for Tools {
    /// Bare names, i.e. "find them on `PATH`". Only used when a flag was left
    /// out — running the sandbox by hand, out of a `nix-shell`.
    fn default() -> Self {
        Self {
            bwrap: PathBuf::from("bwrap"),
            dbus_proxy: PathBuf::from("xdg-dbus-proxy"),
            kdialog: PathBuf::from("kdialog"),
            xwayland: PathBuf::from("xwayland-satellite"),
            opener: PathBuf::from("xdg-open"),
        }
    }
}

/// What `fs-sandbox` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Identifier the permissions are remembered under. `vpn-zone run` passes
    /// the launcher's id (`VPN_ZONE_APPID`) and only falls back to the binary
    /// name, or the permissions would double up: Discord's desktop entry says
    /// "discord" while the binary is called "Discord", which used to produce two
    /// independent permission sets for one program.
    pub app_id: String,
    /// `--name <sandbox>`: a PERSISTENT sandbox with a shared home. Several
    /// programs can be started into it and they see each other's files but not
    /// yours. Without it the home is a tmpfs that dies with the program.
    pub sandbox: Option<String>,
    /// `--label <text>`: the human-readable program name for the dialogs. The
    /// app-id stays the KEY the permissions are remembered under; this is only
    /// what the user reads. Two programs starting at once each ask their
    /// question, and a dialog titled with a raw id is how the answers get
    /// swapped.
    pub label: Option<String>,
    /// `--bind-path P`, repeated: directories of the real home granted to a
    /// named sandbox (`docs/CONTAINERS.md` §3.5) — a Wine prefix, a Steam
    /// library. Checked again here against the state of this project.
    pub bind_paths: Vec<PathBuf>,
    pub folder_rules: Vec<crate::folder_rules::Rule>,
    pub folder_protected: Vec<PathBuf>,
    pub folder_shared: bool,
    /// `--x11 on`: the container's own `x11` permission (`vpn-zone container
    /// set … x11 on`, or Nix), on top of whatever the dialog answered.
    pub x11: bool,
    pub x11_override: Option<bool>,
    /// `--camera on`: the host's cameras let this launch (`container::
    /// camera_for`) — their nodes are bound into the sandbox's own `/dev`,
    /// which has none otherwise.
    pub camera: bool,
    /// `--device PATH`, repeated: a device its container is given
    /// (`crate::devices`), already bound into the launch's namespace by
    /// `profile-run`: bound into the sandbox's own `/dev`.
    pub devices: Vec<PathBuf>,
    /// `--zone <zone>`: the zone the launch runs in, none for an unconfined
    /// one. Its programs are the zone to the portal
    /// (`desktop::zone_app_id`, LEAK-MODEL §23).
    pub zone: Option<String>,
    /// `--timezone <IANA>`: the container's timezone; `system` inherits.
    pub timezone: Option<OsString>,
    pub hostname: Option<OsString>,
    pub mask_host_config: bool,
    pub hide_cellward: bool,
    /// `--share-tmp on`: the launch runs in its container's instance, whose
    /// `/tmp` is the container's own — the sandbox takes it instead of a
    /// tmpfs of its own ([`Layout::share_tmp`]).
    pub share_tmp: bool,
    pub tools: Tools,
    /// The program and its arguments.
    pub cmd: Vec<OsString>,
}

/// Everything that can be wrong with the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgError {
    /// No `--` separator, so where the command starts is anybody's guess.
    NoSeparator,
    /// No app-id, or an empty one.
    MissingAppId,
    /// `fs-sandbox-x11` without the display number to start the server on.
    MissingDisplay,
    /// `--` was there, but nothing followed it.
    EmptyCommand,
    /// A flag without its value.
    MissingValue(String),
    UnknownFlag(String),
    /// More than one positional argument. Almost always a quoting accident.
    ExtraArguments,
}

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSeparator => write!(f, "no `--` before the command"),
            Self::MissingAppId => write!(f, "need a non-empty <app-id>"),
            Self::MissingDisplay => write!(f, "need a display number, e.g. :123"),
            Self::EmptyCommand => write!(f, "nothing to run after `--`"),
            Self::MissingValue(flag) => write!(f, "{flag} needs a value"),
            Self::UnknownFlag(flag) => write!(f, "unknown flag: {flag}"),
            Self::ExtraArguments => write!(f, "only <app-id> may precede `--`"),
        }
    }
}

impl std::error::Error for ArgError {}

impl Args {
    /// Parse `[--tool P…] <app-id> [--name <sandbox>] -- cmd...`.
    ///
    /// Flags may come in any order and on either side of the app-id: Nix puts
    /// the tool paths first and `--name` after it, the way the shell version
    /// took them, but nothing here depends on that.
    ///
    /// The command keeps its `OsString`s — an argument can be a file name handed
    /// over by the launcher through a `%U` field code, and those are bytes, not
    /// necessarily UTF-8.
    pub fn parse(argv: &[OsString]) -> Result<Self, ArgError> {
        let split = argv
            .iter()
            .position(|a| a == "--")
            .ok_or(ArgError::NoSeparator)?;
        let cmd = argv[split + 1..].to_vec();
        if cmd.is_empty() {
            return Err(ArgError::EmptyCommand);
        }

        let mut tools = Tools::default();
        let mut sandbox: Option<String> = None;
        let mut label: Option<String> = None;
        let mut bind_paths: Vec<PathBuf> = Vec::new();
        let mut folder_rules = Vec::new();
        let mut folder_protected = Vec::new();
        let mut folder_shared = false;
        let mut x11 = false;
        let mut x11_override = None;
        let mut camera = false;
        let mut share_tmp = false;
        let mut devices = Vec::new();
        let mut zone: Option<String> = None;
        let mut timezone: Option<OsString> = None;
        let mut hostname: Option<OsString> = None;
        let mut mask_host_config = false;
        let mut hide_cellward = false;
        let mut app_id: Option<OsString> = None;
        let mut rest = argv[..split].iter();
        while let Some(arg) = rest.next() {
            if !arg.as_bytes().starts_with(b"--") {
                if app_id.is_some() {
                    return Err(ArgError::ExtraArguments);
                }
                app_id = Some(arg.clone());
                continue;
            }
            let flag = arg.to_string_lossy().into_owned();
            let value = rest
                .next()
                .ok_or_else(|| ArgError::MissingValue(flag.clone()))?;
            match flag.as_str() {
                "--timezone" => timezone = Some(value.clone()),
                "--hostname" => hostname = Some(value.clone()).filter(|v| !v.is_empty()),
                "--mask-host-config" => mask_host_config = value == "on",
                "--hide-cellward" => hide_cellward = value == "on",
                "--bwrap" => tools.bwrap = PathBuf::from(value),
                "--dbus-proxy" => tools.dbus_proxy = PathBuf::from(value),
                "--kdialog" => tools.kdialog = PathBuf::from(value),
                "--xwayland" => tools.xwayland = PathBuf::from(value),
                "--opener" => tools.opener = PathBuf::from(value),
                // An empty name is "no named sandbox", the way the shell's
                // `sbname=""` was: a launcher that lost the value must not end
                // up creating a sandbox directory called "".
                "--name" => {
                    sandbox = Some(value.to_string_lossy().into_owned()).filter(|n| !n.is_empty())
                }
                // Same shape as `--name`: an empty label is "no label", not a
                // dialog about a program called "".
                "--label" => {
                    label = Some(value.to_string_lossy().into_owned()).filter(|l| !l.is_empty())
                }
                "--folder-shared" => folder_shared = value == "on",
                "--folder-protect" => folder_protected.push(PathBuf::from(value)),
                "--folder-rule" => {
                    folder_rules.extend(
                        crate::folder_rules::parse(&value.to_string_lossy())
                            .map_err(|_| ArgError::MissingValue(flag.clone()))?,
                    );
                }
                "--bind-path" => {
                    if !value.is_empty() {
                        bind_paths.push(PathBuf::from(value));
                    }
                }
                "--x11" => {
                    x11 = value == "on";
                    x11_override = Some(x11);
                }
                "--camera" => camera = value == "on",
                "--share-tmp" => share_tmp = value == "on",
                // Only a node of the kinds a grant gives: nothing else.
                "--device" => {
                    let path = PathBuf::from(value);
                    if crate::devices::grantable_path(&path) {
                        devices.push(path);
                    }
                }
                // Like `--name`: an empty one is none.
                "--zone" => {
                    zone = Some(value.to_string_lossy().into_owned()).filter(|z| !z.is_empty())
                }
                _ => return Err(ArgError::UnknownFlag(flag)),
            }
        }

        let app_id = app_id
            .filter(|a| !a.is_empty())
            .ok_or(ArgError::MissingAppId)?;
        Ok(Self {
            // The id goes into a file name and into FLATPAK_ID, so it is
            // converted lossily rather than refused: an odd byte in a program
            // name must not cost the user the sandbox.
            app_id: app_id.to_string_lossy().into_owned(),
            sandbox,
            label,
            bind_paths,
            folder_rules,
            folder_protected,
            folder_shared,
            x11,
            x11_override,
            camera,
            share_tmp,
            devices,
            zone,
            timezone,
            hostname,
            mask_host_config,
            hide_cellward,
            tools,
            cmd,
        })
    }
}

// --- PERMISSIONS -------------------------------------------------------------

/// The tokens of a permission file, in the order the dialog lists them.
pub const PERM_TOKENS: [&str; 5] = ["downloads", "documents", "pictures", "x11", "home"];

/// What the user allowed this program (or this named sandbox) to see.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Perms {
    pub downloads: bool,
    pub documents: bool,
    pub pictures: bool,
    pub x11: bool,
    /// The whole home directory, i.e. no filesystem isolation at all.
    pub home: bool,
}

impl Perms {
    /// Read a permission file.
    ///
    /// Tokens are matched as SUBSTRINGS of the whole text, which is exactly what
    /// the shell's `case "$perms" in *home*)` did, and the reason old files keep
    /// working: `kdialog --separate-output` writes one token per line, but a
    /// file written before that flag existed holds space-separated, quoted
    /// tokens (`"downloads" "home"`). No token is a substring of another, so
    /// there is nothing to confuse.
    pub fn parse(text: &str) -> Self {
        Self {
            downloads: text.contains("downloads"),
            documents: text.contains("documents"),
            pictures: text.contains("pictures"),
            x11: text.contains("x11"),
            home: text.contains("home"),
        }
    }

    /// The file contents: one token per line, in dialog order.
    ///
    /// An empty set is an EMPTY file. The shell wrote a lone newline here
    /// (`printf '%s\n' "$sel"`) while its own headless branch wrote nothing
    /// (`: > "$permfile"`); both parse to "nothing allowed", and the empty file
    /// is the one `vpn-zone perms list` renders as "ничего" instead of a blank.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (token, set) in PERM_TOKENS.iter().zip([
            self.downloads,
            self.documents,
            self.pictures,
            self.x11,
            self.home,
        ]) {
            if set {
                out.push_str(token);
                out.push('\n');
            }
        }
        out
    }
}

/// The question of [`ask_permissions`] in the cellward window's checklist
/// (`vpn-zone-window checklist`, 2026-09-28: guarded, as the launch
/// window's questions), `None` where it cannot be shown — kdialog asks then.
/// Closed, Esc or «ничего», or the window killed: nothing allowed.
fn ask_in_window(window: &Path, shown: &str, question: &str) -> Option<Perms> {
    use std::io::Write;
    if window.as_os_str().is_empty() {
        return None;
    }
    let clean = crate::window::clean;
    let mut request = format!(
        "title\t{}\nnote\t{}\nguard\t{}\n",
        clean(&format!("Доступ к файлам: {shown}")),
        clean(question),
        crate::dialog::TOO_FAST.as_millis()
    );
    for (tag, label, danger) in PERM_CHOICES {
        request.push_str(&format!(
            "check\t{tag}\t{label}\t{}\n",
            if danger { "danger" } else { "" }
        ));
    }
    let mut child = Command::new(window)
        .arg("checklist")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    crate::window::focus_when_mapped(&child, None);
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(request.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    match out.status.code() {
        Some(0) => Some(Perms::parse(&String::from_utf8_lossy(&out.stdout))),
        Some(3) => None,
        _ => Some(Perms::default()),
    }
}

/// What the question offers, in its order: `(token, label, opens much)`.
const PERM_CHOICES: [(&str, &str, bool); 4] = [
    ("downloads", "Загрузки (~/Downloads)", false),
    ("documents", "Документы (~/Documents)", false),
    ("pictures", "Изображения (~/Pictures)", false),
    (
        "home",
        "ВЕСЬ домашний каталог — файловой изоляции не будет",
        true,
    ),
];

/// Ask the user, once per program (or once per named sandbox), what the sandbox
/// may show.
///
/// The dialog texts stay in Russian on purpose: they are read by the user at his
/// desktop, and this project's i18n (ROADMAP M6) has not happened yet. Cancelling
/// means "nothing allowed" — the safe answer.
fn ask_permissions(window: &Path, kdialog: &Path, shown: &str) -> Perms {
    // The program's name goes into the BODY, not only the title: with two
    // programs starting at once there are two of these dialogs on the screen,
    // and the body is what the user actually reads before answering.
    let question = format!(
        "Что показать программе «{shown}»? Ничего не отмечай — и она не увидит НИЧЕГО из твоих файлов: нужное сможет получить только через диалог выбора файла, по одному."
    );
    if let Some(perms) = ask_in_window(window, shown, &question) {
        return perms;
    }
    let out = Command::new(kdialog)
        .arg("--title")
        .arg(format!("Доступ к файлам: {shown}"))
        .arg("--separate-output")
        .args([
            "--checklist",
            question.as_str(),
            "downloads",
            "Загрузки (~/Downloads)",
            "off",
            "documents",
            "Документы (~/Documents)",
            "off",
            "pictures",
            "Изображения (~/Pictures)",
            "off",
            "x11",
            "Свой X-сервер (нужен Wine и старым программам)",
            "off",
            "home",
            "ВЕСЬ домашний каталог — файловой изоляции не будет",
            "off",
        ])
        .stderr(Stdio::null())
        .output();
    match out {
        Ok(out) if out.status.success() => Perms::parse(&String::from_utf8_lossy(&out.stdout)),
        // Cancelled, or kdialog is not there at all: allow nothing.
        _ => Perms::default(),
    }
}

// --- THE ARGUMENT LIST -------------------------------------------------------

/// Everything the bwrap argument list depends on, gathered from the system by
/// the caller so that building the list itself stays a pure function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub app_id: String,
    pub home: PathBuf,
    pub runtime: PathBuf,
    pub perms: Perms,
    /// The persistent home of a named sandbox, bound over `$HOME`.
    pub sandbox_home: Option<PathBuf>,
    /// Directories granted to this sandbox, bound after the home is replaced:
    /// `(the directory it really is, the path the program asked for)`.
    pub granted: Vec<(PathBuf, PathBuf)>,
    pub folder_mounts: Vec<crate::folder_rules::Mount>,
    /// `~/.config/mimeapps.list`, when it exists.
    pub mimeapps: Option<PathBuf>,
    /// The desktop's look, read-only, for a home of its own ([`appearance`]).
    pub appearance: Vec<PathBuf>,
    /// The sandbox's own `/etc/machine-id`, bound over the host's.
    pub machine_id: Option<PathBuf>,
    /// The file `/etc/resolv.conf` really is, when that is outside `/etc`.
    /// `None` when `/etc` already contains it, or when there is nothing there
    /// to bind — inside a zone whose resolver directory has just been hidden,
    /// for one.
    pub resolv: Option<PathBuf>,
    /// The container's IANA timezone; `None` keeps the host's.
    pub timezone: Option<OsString>,
    /// The selected name rendered for `/etc/timezone`.
    pub timezone_file: Option<PathBuf>,
    /// A hostname of the sandbox's own UTS namespace, if asked for.
    pub hostname: Option<OsString>,
    /// The same name rendered for `/etc/hostname`.
    pub hostname_file: Option<PathBuf>,
    /// Mask the host's private/system configuration instead of exposing it.
    pub mask_host_config: bool,
    /// Remove Cellward's own environment markers and configuration.
    pub hide_cellward: bool,
    /// `/dev/dri` and the `/dev/nvidia*` nodes that exist.
    pub dev_nodes: Vec<PathBuf>,
    /// The compositor's socket — already the restricted one built by
    /// `wl-sandbox`, if there was one.
    pub wayland: Option<PathBuf>,
    pub pipewire: Option<PathBuf>,
    pub pulse: Option<PathBuf>,
    /// The filtered bus, or `None` when the proxy never came up.
    pub bus_proxy: Option<PathBuf>,
    pub flatpak_info: PathBuf,
    /// `:100`…`:499` with the x11 permission, `None` without it.
    pub display: Option<String>,
    /// The descriptor bwrap reads the seccomp filter from. Not optional: a
    /// sandbox without its filter is not started at all (`seccomp_program`),
    /// so there is no list without `--seccomp` to build.
    pub seccomp_fd: libc::c_int,
    /// `/tmp` is the one the sandbox is started in — its container's
    /// instance's, shared by every launch of the container — and not a tmpfs
    /// of its own (owner 2026-09-27: two Claude Desktops in one sandbox).
    /// A single-instance program (Electron, Chromium: a socket in `/tmp`,
    /// linked from the profile) started again finds the first copy there and
    /// hands it the window; with a `/tmp` per launch it found nothing, took
    /// the profile's lock for a stale one and ran a second copy on the same
    /// profile. The X server's sockets stay the launch's own: a tmpfs of its
    /// own on `/tmp/.X11-unix` (THREAT-MODEL W10). Only where the `/tmp` is
    /// the instance's own — a hermetic one's, which its keeper marks
    /// ([`tmp_is_the_instances`]): an ordinary zone's instance, and an
    /// unconfined launch, have the host's, and there a sandbox keeps a tmpfs
    /// of its own as before (found by the VM test of 2026-09-28, which saw a
    /// throwaway sandbox of an ordinary zone read the host's `/tmp`).
    pub share_tmp: bool,
}

/// Whether the `/tmp` a sandbox starts in is its instance's own: the
/// keeper's mark (`zone::PRIVATE_TMP_MARK`) in it, a file that is not ours,
/// in a sticky `/tmp` — a program, which runs as us, can neither make one
/// nor replace one there. Anything else, a mark of ours among it, is the
/// host's `/tmp`.
fn tmp_is_the_instances(mark: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(tmp) = mark.parent() else {
        return false;
    };
    // SAFETY: getuid takes nothing and cannot fail.
    let me = unsafe { libc::getuid() };
    fs::symlink_metadata(tmp).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o1000 != 0)
        && fs::symlink_metadata(mark).is_ok_and(|m| m.is_file() && m.uid() != me)
}

/// A throwaway sandbox's shared home (`zone::throwaway_home`), when it is
/// the keeper's: its directory not ours and written by nobody else, so that
/// no program of the sandbox could have put anything in the home's place,
/// and the home itself a directory of ours. `None`: a home of its own, a
/// tmpfs, as before.
fn throwaway_home(home: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid takes nothing and cannot fail.
    let me = unsafe { libc::getuid() };
    let dir = fs::symlink_metadata(home.parent()?).ok()?;
    let own = fs::symlink_metadata(home).ok()?;
    let keepers = dir.is_dir() && dir.uid() != me && dir.mode() & 0o022 == 0;
    (keepers && own.is_dir() && own.uid() == me).then(|| home.to_path_buf())
}

fn push(v: &mut Vec<OsString>, s: &str) {
    v.push(OsString::from(s));
}

fn bind(v: &mut Vec<OsString>, kind: &str, src: &Path, dst: &Path) {
    push(v, kind);
    v.push(src.as_os_str().to_owned());
    v.push(dst.as_os_str().to_owned());
}

fn bind_same(v: &mut Vec<OsString>, kind: &str, path: &Path) {
    bind(v, kind, path, path);
}

/// What a home of its own gets of the real one to look like the desktop around
/// it: the colours (`kdeglobals`, qt5ct/qt6ct, Kvantum, KDE's defaults), GTK's
/// settings and style sheets, icon and cursor themes, fonts and fontconfig —
/// read-only, the way Flathub's KDE and GTK builds are given
/// `xdg-config/kdeglobals:ro` and `xdg-config/gtk-3.0:ro`. Not dconf, which
/// holds every program's settings; the colour scheme comes over the portal.
const APPEARANCE: [&str; 14] = [
    ".config/kdeglobals",
    ".config/kdedefaults",
    ".config/qt5ct",
    ".config/qt6ct",
    ".config/Kvantum",
    ".config/fontconfig",
    ".gtkrc-2.0",
    ".config/gtkrc-2.0",
    ".icons",
    ".local/share/icons",
    ".themes",
    ".local/share/themes",
    ".fonts",
    ".local/share/fonts",
];

/// GTK's directories give only their settings and style sheets: the file
/// manager's bookmarks live next to them, and they are not a look.
const GTK_DIRS: [&str; 2] = [".config/gtk-3.0", ".config/gtk-4.0"];

/// The appearance files and directories of `home` that exist, as they will be
/// bound. A symlink is followed by bwrap, so the resolved path is checked too:
/// below the home and not into the state of this project (the zone keys), or
/// in the store — home-manager's files are links there.
pub fn appearance(home: &Path, real_home: &Path) -> Vec<PathBuf> {
    let ok = |path: &Path, home: &Path| {
        path.starts_with("/nix/store") || crate::container::forbidden_path(home, path).is_none()
    };
    // Only what exists, so the path resolves whole (`container::resolved` is for
    // grants that may not exist yet, and leaves a trailing `/` on a file).
    let wanted = |path: &Path| {
        fs::canonicalize(path).is_ok_and(|real| ok(path, home) && ok(&real, real_home))
    };
    let mut out: Vec<PathBuf> = APPEARANCE
        .iter()
        .map(|rel| home.join(rel))
        .filter(|p| wanted(p))
        .collect();
    for dir in GTK_DIRS {
        let Ok(entries) = fs::read_dir(home.join(dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if (name == "settings.ini" || name.ends_with(".css")) && wanted(&entry.path()) {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    out
}

/// The whole bwrap command line, in the order bwrap applies it.
///
/// A pure function of [`Layout`] and the command, and that is the point: the
/// ORDER of these operations is the sandbox. A tmpfs listed after the bind it is
/// supposed to hide would silently undo it, and there is no way to notice that
/// by reading a launched program — so the list is asserted in unit tests
/// instead.
pub fn bwrap_args(layout: &Layout, cmd: &[OsString]) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();

    bind_same(&mut a, "--ro-bind", Path::new("/nix/store"));
    // `-try` and not a plain `--ro-bind`: this path is NixOS-only, and a missing
    // source is a hard bwrap failure ("Can't find source path"). The sandbox has
    // to survive on a machine that has a nix store but no NixOS system profile —
    // the CI runner is exactly that, and so is a nix-on-Debian install.
    bind_same(&mut a, "--ro-bind-try", Path::new("/run/current-system"));
    bind_same(&mut a, "--ro-bind-try", Path::new("/run/opengl-driver"));
    bind_same(&mut a, "--ro-bind-try", Path::new("/run/opengl-driver-32"));
    let mask_host = layout.mask_host_config || layout.hide_cellward;
    if layout.timezone.is_some() || layout.hostname_file.is_some() || mask_host {
        push(&mut a, "--tmpfs");
        push(&mut a, "/etc");
        let mut entries: Vec<PathBuf> = fs::read_dir("/etc")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                let name = path.file_name().and_then(|name| name.to_str());
                !matches!(name, Some("localtime" | "timezone"))
                    && !(layout.hostname_file.is_some() && name == Some("hostname"))
                    && !(mask_host
                        && matches!(
                            name,
                            Some("nixos" | "nixos-config" | "sops" | "ipsec.secrets")
                        ))
                    && !(layout.hide_cellward
                        && matches!(name, Some("vpn-zones" | "nix-cm" | "stillconf")))
            })
            .collect();
        entries.sort();
        for path in entries {
            bind_same(&mut a, "--ro-bind-try", &path);
        }
    } else {
        bind_same(&mut a, "--ro-bind", Path::new("/etc"));
    }
    // Right after /etc, which it covers one file of: the host's machine-id is
    // one identifier for every zone and every sandbox of the machine, and two
    // identities that are never supposed to meet share it. (LEAK-MODEL §10)
    if let Some(id) = &layout.machine_id {
        bind(&mut a, "--ro-bind", id, Path::new(MACHINE_ID));
    }
    if let Some(zone) = &layout.timezone {
        bind(
            &mut a,
            "--ro-bind-try",
            &Path::new("/etc/zoneinfo").join(zone),
            Path::new("/etc/localtime"),
        );
        let file = layout
            .timezone_file
            .as_deref()
            .unwrap_or_else(|| Path::new("/dev/null"));
        bind(&mut a, "--ro-bind-try", file, Path::new("/etc/timezone"));
    }
    if let Some(file) = &layout.hostname_file {
        let name = Path::new("/etc/hostname");
        bind(&mut a, "--ro-bind-try", file, name);
        if let Ok(target) = name.canonicalize() {
            if target != name {
                bind(&mut a, "--ro-bind-try", file, &target);
            }
        }
    }

    if layout.mask_host_config || layout.hide_cellward {
        for path in ["/etc/nixos", "/etc/nixos-config", "/etc/sops"] {
            push(&mut a, "--tmpfs");
            push(&mut a, path);
        }
        bind(
            &mut a,
            "--ro-bind-try",
            Path::new("/dev/null"),
            Path::new("/etc/ipsec.secrets"),
        );
    }
    if layout.hide_cellward {
        for path in ["/etc/vpn-zones", "/etc/nix-cm", "/etc/stillconf"] {
            push(&mut a, "--tmpfs");
            push(&mut a, path);
        }
    }
    if mask_host {
        let mut targets = Vec::new();
        for path in [
            "/etc/nixos",
            "/etc/nixos-config",
            "/etc/sops",
            "/etc/ipsec.secrets",
            "/etc/vpn-zones",
            "/etc/nix-cm",
            "/etc/stillconf",
        ] {
            let original = Path::new(path);
            let Ok(target) = original.canonicalize() else {
                continue;
            };
            if target == original || targets.contains(&target) {
                continue;
            }
            targets.push(target.clone());
            if target.is_dir() {
                push(&mut a, "--tmpfs");
                a.push(target.into_os_string());
            } else if target.is_file() {
                bind(&mut a, "--ro-bind-try", Path::new("/dev/null"), &target);
            }
        }
    }
    bind_same(&mut a, "--ro-bind-try", Path::new("/sys"));
    // The FILE behind /etc/resolv.conf, and never the directory it lives in:
    // /run is not passed in, so without this names do not resolve inside — and
    // with the directory instead of the file the sandbox would also get the
    // varlink socket of the host's systemd-resolved, i.e. a resolver in the
    // host's network, around the tunnel. (`docs/GOTCHAS.md` §3)
    if let Some(resolv) = &layout.resolv {
        bind_same(&mut a, "--ro-bind-try", resolv);
    }
    push(&mut a, "--dev");
    push(&mut a, "/dev");
    for node in &layout.dev_nodes {
        bind_same(&mut a, "--dev-bind-try", node);
    }
    push(&mut a, "--proc");
    push(&mut a, "/proc");
    if layout.share_tmp {
        bind_same(&mut a, "--bind", Path::new("/tmp"));
        push(&mut a, "--tmpfs");
        push(&mut a, "/tmp/.X11-unix");
    } else {
        push(&mut a, "--tmpfs");
        push(&mut a, "/tmp");
    }

    // --- HOME ---
    if layout.perms.home {
        bind_same(&mut a, "--bind", &layout.home);
    } else {
        match &layout.sandbox_home {
            // The persistent home of a named sandbox: it outlives the program
            // and is shared by everything started into the same sandbox.
            Some(sb) => bind(&mut a, "--bind", sb, &layout.home),
            // A tmpfs instead of the home: the program gets an empty $HOME and
            // sees no keys, no documents and no other program's settings.
            None => {
                push(&mut a, "--tmpfs");
                a.push(layout.home.as_os_str().to_owned());
            }
        }
        // The desktop's look, read-only: without it a private home falls back
        // to the toolkit's own light defaults (owner, 2026-09-24: KeePassXC
        // started at login and Claude Desktop in its container both white).
        // Before the permissions below, so a grant of the same place still wins.
        for path in &layout.appearance {
            bind_same(&mut a, "--ro-bind", path);
        }
        // `--bind-try`: a permission granted for a directory that does not
        // exist (~/Pictures is not guaranteed to) used to be a bwrap failure,
        // i.e. a program that did not start at all over a tick that grants
        // nothing. `run` says which one is missing; nothing is created in the
        // real home on the program's behalf.
        for (allowed, name) in [
            (layout.perms.downloads, "Downloads"),
            (layout.perms.documents, "Documents"),
            (layout.perms.pictures, "Pictures"),
        ] {
            if allowed {
                bind_same(&mut a, "--bind-try", &layout.home.join(name));
            }
        }
        // Granted directories, after the home is gone and for the same reason
        // as the three above: bound earlier, the tmpfs would cover them.
        for (real, path) in &layout.granted {
            bind(&mut a, "--bind", real, path);
        }
    }
    // Explicit restrictions also apply over a legacy whole-home grant.
    crate::folder_rules::bwrap_args(&mut a, &layout.folder_mounts);

    // --- FILE AND LINK ASSOCIATIONS ---
    if let Some(mime) = &layout.mimeapps {
        bind_same(&mut a, "--ro-bind", mime);
    }

    // --- SOCKETS ---
    // A tmpfs over XDG_RUNTIME_DIR, then the sockets by name. Nothing else from
    // the runtime directory is visible to the program.
    push(&mut a, "--tmpfs");
    a.push(layout.runtime.as_os_str().to_owned());
    for path in [&layout.wayland, &layout.pipewire, &layout.pulse]
        .into_iter()
        .flatten()
    {
        bind_same(&mut a, "--ro-bind", path);
    }
    if let Some(proxy) = &layout.bus_proxy {
        bind(&mut a, "--bind", proxy, &layout.runtime.join("bus"));
    }

    bind(
        &mut a,
        "--ro-bind",
        &layout.flatpak_info,
        Path::new("/.flatpak-info"),
    );

    push(&mut a, "--setenv");
    push(&mut a, "HOME");
    a.push(layout.home.as_os_str().to_owned());
    push(&mut a, "--setenv");
    push(&mut a, "XDG_RUNTIME_DIR");
    a.push(layout.runtime.as_os_str().to_owned());
    push(&mut a, "--setenv");
    push(&mut a, "DBUS_SESSION_BUS_ADDRESS");
    // Kept pointing at the proxy even when the proxy is missing: the address
    // then names a path inside the runtime tmpfs, where there is nothing. The
    // program finds no bus, which is the intended degradation — the one thing it
    // must never do is find the REAL one.
    let mut addr = OsString::from("unix:path=");
    addr.push(layout.runtime.join("bus"));
    a.push(addr);
    push(&mut a, "--setenv");
    push(&mut a, "FLATPAK_ID");
    push(&mut a, &portal_app_id(&layout.app_id));
    push(&mut a, "--setenv");
    push(&mut a, "ELECTRON_OZONE_PLATFORM_HINT");
    push(&mut a, "auto");
    push(&mut a, "--setenv");
    push(&mut a, "NIXOS_OZONE_WL");
    push(&mut a, "1");
    push(&mut a, "--unsetenv");
    push(&mut a, "DBUS_SYSTEM_BUS_ADDRESS");

    match &layout.display {
        Some(display) => {
            push(&mut a, "--setenv");
            push(&mut a, "DISPLAY");
            push(&mut a, display);
        }
        // Without the x11 permission DISPLAY is dropped, or toolkits see the
        // inherited :0, go to X and die instead of falling back to Wayland.
        None => {
            push(&mut a, "--unsetenv");
            push(&mut a, "DISPLAY");
        }
    }

    if let Some(zone) = &layout.timezone {
        push(&mut a, "--setenv");
        push(&mut a, "TZ");
        a.push(zone.clone());
    }
    if let Some(hostname) = &layout.hostname {
        push(&mut a, "--setenv");
        push(&mut a, "HOSTNAME");
        a.push(hostname.clone());
    }

    if layout.hide_cellward {
        for name in [
            "FLATPAK_ID",
            "VPN_ZONE_APPID",
            "VPN_ZONE_COMPOSITOR",
            "VPN_ZONE_CURRENT",
            "VPN_ZONE_TOOLS",
            "VPN_ZONE_EXPECT_NETNS",
            "VPN_ZONE_EXPECT_PIDNS",
            "VPN_ZONE_STATUS_FD",
            "VPN_ZONE_CAMERA_FD",
        ] {
            push(&mut a, "--unsetenv");
            push(&mut a, name);
        }
    }

    push(&mut a, "--seccomp");
    push(&mut a, &layout.seccomp_fd.to_string());

    push(&mut a, "--unshare-pid");
    push(&mut a, "--unshare-ipc");
    push(&mut a, "--unshare-uts");
    if let Some(hostname) = &layout.hostname {
        push(&mut a, "--hostname");
        a.push(hostname.clone());
    }
    push(&mut a, "--unshare-cgroup-try");
    push(&mut a, "--die-with-parent");
    push(&mut a, "--");
    a.extend(cmd.iter().cloned());
    a
}

/// The real file behind `/etc/resolv.conf`, when it is not inside `/etc`.
///
/// `/etc` is bound into the sandbox whole, so a plain file there needs nothing
/// from here. On a systemd machine the path is a chain of symlinks ending in
/// `/run/systemd/resolve`, which is not passed in — that file has to be named
/// explicitly or the sandbox resolves nothing at all.
///
/// Inside a zone or a container's instance the name itself is the space's
/// own file, bound over it whatever the host made it (`crate::rebind`, D2,
/// 2026-09-28): not a link any more, it comes in with `/etc` (bwrap binds
/// recursively), and a copy of the space's own laid there again after the
/// host replaced the name reaches the sandbox too — its `/etc` is a slave of
/// the space's. The directory the host's chain led into is covered by the
/// space's tmpfs, its resolver's socket with it. Nothing to bind then means
/// exactly that: `None`, and `bwrap` is not asked for a source that is not
/// there.
fn resolv_file() -> Option<PathBuf> {
    let target = crate::sys::link_target(Path::new("/etc/resolv.conf"));
    (!target.starts_with("/etc") && target.is_file()).then_some(target)
}

/// The app id a sandbox shows the portals: the program's id in a namespace of
/// our own, `vpnzone.app.<id>`.
///
/// The portals take the id from `/.flatpak-info` and nothing else, and keep
/// what the user allowed — camera, location, screencast, background, the
/// Secret portal's key — under it. The id is the program's (`VPN_ZONE_APPID`,
/// the launcher entry's), and a program started into a zone can name itself:
/// with the bare id it could be `org.mozilla.firefox` and silently get what an
/// installed Flatpak of that name was once allowed. No Flatpak lives under
/// `vpnzone.`. Each element is made a valid one — letters, digits, `_`, a
/// hyphen in the last only, never a leading digit.
pub fn portal_app_id(app_id: &str) -> String {
    let parts: Vec<&str> = app_id.split('.').filter(|p| !p.is_empty()).collect();
    let last = parts.len().saturating_sub(1);
    let elements: Vec<String> = parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            let mut e: String = part
                .chars()
                .map(|c| match c {
                    'A'..='Z' | 'a'..='z' | '0'..='9' | '_' => c,
                    '-' if i == last => c,
                    _ => '_',
                })
                .collect();
            if e.starts_with(|c: char| c.is_ascii_digit()) {
                e.insert(0, '_');
            }
            e
        })
        .collect();
    let id = if elements.is_empty() {
        "program".to_owned()
    } else {
        elements.join(".")
    };
    let mut out = format!("vpnzone.app.{id}");
    out.truncate(255);
    out
}

/// The `/.flatpak-info` a toolkit looks at to decide it is sandboxed.
///
/// The minimal `[Application]` section is enough to switch GTK, Qt, Chromium and
/// Electron over to the portals. The name is [`portal_app_id`]'s.
pub fn flatpak_info(app_id: &str, instance: u32) -> String {
    let app_id = portal_app_id(app_id);
    format!(
        "[Application]\n\
         name={app_id}\n\
         \n\
         [Instance]\n\
         instance-id={instance}\n\
         session-bus-proxy=true\n\
         system-bus-proxy=false\n"
    )
}

/// A display number for the sandbox's own X server, `:100`…`:499`.
///
/// The randomness is inherited from the shell version and costs nothing;
/// collisions are impossible anyway, because the satellite creates its socket in
/// the sandbox's own `/tmp`, which is a fresh tmpfs with nothing in it.
pub fn pick_display(seed: u64) -> String {
    format!(":{}", DISPLAY_BASE + seed % DISPLAY_SPAN)
}

/// The cameras' nodes under `dev`: `v4l/` (their links by id and path) and
/// every `video<N>`, `media<N>` — for a launch let the cameras, whose own
/// mount namespace has them bound in (`profile::give_capture`).
pub fn capture_nodes(dev: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match fs::read_dir(dev) {
        Ok(entries) => entries
            .flatten()
            .filter(|e| crate::zone::is_capture_node(&e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    out.sort();
    let v4l = dev.join("v4l");
    if v4l.is_dir() {
        out.insert(0, v4l);
    }
    out
}

/// `/dev/dri` and every `/dev/nvidia*` node, in that order.
///
/// One `/dev/dri` is not enough on NVIDIA: without the `/dev/nvidia*` nodes EGL
/// inside the sandbox fails with "failed to create dri2 screen" and Electron
/// hangs on its splash screen (measured on Discord).
///
/// The directory is a parameter so that a test can hand over one it built.
/// Sorted by bytes: `read_dir` has no order of its own, and a stable list is
/// what makes the argument list comparable.
pub fn dev_nodes(dev: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dri = dev.join("dri");
    if dri.symlink_metadata().is_ok() {
        out.push(dri);
    }
    let mut nvidia: Vec<PathBuf> = match fs::read_dir(dev) {
        Ok(entries) => entries
            .flatten()
            .filter(|e| e.file_name().as_bytes().starts_with(b"nvidia"))
            .map(|e| e.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    nvidia.sort_by(|a, b| a.as_os_str().as_bytes().cmp(b.as_os_str().as_bytes()));
    out.extend(nvidia);
    out
}

// --- RUNNING -----------------------------------------------------------------

/// The bus proxy, its filter and the sandbox, so that a signal can be passed
/// on to them.
static PROXY_PID: AtomicI32 = AtomicI32::new(0);
static FILTER_PID: AtomicI32 = AtomicI32::new(0);
static BWRAP_PID: AtomicI32 = AtomicI32::new(0);
/// Were we asked to stop before the sandbox even started?
static ASKED_TO_STOP: AtomicBool = AtomicBool::new(false);

/// Pass a TERM/INT on to the sandbox and the proxy.
///
/// The shell version could not do this: its `trap` lived in a subshell, and a
/// signal that took the subshell out left `xdg-dbus-proxy` running with nobody
/// to collect it. bwrap's `--die-with-parent` covers the sandbox but not the
/// proxy, which is a process of ours and not of bwrap's.
extern "C" fn forward_stop(sig: libc::c_int) {
    ASKED_TO_STOP.store(true, Ordering::SeqCst);
    for slot in [&BWRAP_PID, &FILTER_PID, &PROXY_PID] {
        let pid = slot.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: kill(2) is async-signal-safe and takes no pointers.
            unsafe { libc::kill(pid, sig) };
        }
    }
}

fn on_term_and_int(handler: extern "C" fn(libc::c_int)) {
    let handler = handler as libc::sighandler_t;
    // SAFETY: signal(2) with a plain function pointer; the handler only touches
    // atomics and calls kill(2).
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
}

/// The scratch directory and the bus proxy, removed and killed on the way out —
/// including the way out through a signal, because the handler above turns a
/// signal into an ordinary return from [`run`].
struct Cleanup {
    dir: PathBuf,
    proxy: Option<Child>,
    filter: Option<Child>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        // The filter first: it is what the program talks to.
        if let Some(filter) = self.filter.take() {
            FILTER_PID.store(0, Ordering::SeqCst);
            stop(filter);
        }
        if let Some(proxy) = self.proxy.take() {
            PROXY_PID.store(0, Ordering::SeqCst);
            stop(proxy);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// TERM first, as the shell did; a KILL only for a helper that will not go, so
/// that the sandbox cannot be outlived by its own bus.
fn stop(mut child: Child) {
    // SAFETY: kill(2) takes no pointers and the child has not been waited for
    // yet, so the pid is still ours.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    // Not reaped yet, so the pidfd is this child's even if it is gone already.
    let gone = crate::sys::pidfd_open(child.id() as i32)
        .is_some_and(|fd| crate::sys::pidfd_wait(&fd, PROXY_GRACE));
    if !gone {
        let _ = child.kill();
    }
    let _ = child.wait();
}

fn runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    // SAFETY: getuid(2) cannot fail and takes no pointers.
    PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }))
}

/// Is there a graphical session to show a dialog in?
///
/// Without one there is nowhere to show the permission dialog and nobody to
/// answer it — the program would simply hang (measured). The same test the
/// picker and the "already running elsewhere" warning use.
fn has_graphics() -> bool {
    ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// The path, if there is a socket at it. `[ -S … ]`, symlinks followed.
fn socket_at(path: PathBuf) -> Option<PathBuf> {
    match fs::metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => Some(path),
        _ => None,
    }
}

/// The socket of a helper just started, once it is there: waited for as long
/// as that takes, or until the helper ends without it (`None`). No clock: on
/// a loaded machine a helper comes up late, and a deadline would start the
/// program without its bus exactly there.
fn helper_socket(socket: &Path, child: &mut Child) -> Option<PathBuf> {
    crate::sys::wait_for_child_entry(socket, child, |p| socket_at(p.to_path_buf()).is_some())
        .then(|| socket.to_path_buf())
}

/// Where the scratch directories go: below our part of the runtime directory
/// (`docs/LEAK-MODEL.md` §15). In a zone that is the zone's own runtime
/// directory, which no other zone sees and where the zone's holder made this
/// directory for us; on the host it is `vpn-zones/`, which is never bound into
/// a zone whole.
pub const SCRATCH_SUBDIR: &str = "vpn-zones/sandbox";

/// A private scratch directory for `/.flatpak-info` and the proxy socket, and
/// whether it is private enough for the socket.
///
/// Mode 0700 and never anything else: the filtered bus lives in here, and a
/// world-writable path would let anybody on the machine hand the sandbox a bus
/// of their own. It used to be in `/tmp`, which every zone without a sandbox
/// shares with the host: a program there could connect to the filter of a
/// sandbox in ANOTHER network and talk on the bus as that program, with its
/// rules and its upstream bus. `/tmp` is still where `/.flatpak-info` goes when
/// there is no runtime directory to use — but then without the socket: the
/// program runs without a session bus rather than with one anybody can reach.
fn scratch_dir(runtime: &Path) -> io::Result<(PathBuf, bool)> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let name = format!("vpn-fs-sandbox-{}-{nanos}", std::process::id());
    let base = runtime.join(SCRATCH_SUBDIR);
    let private = fs::create_dir_all(&base).is_ok() && is_ours_and_closed(&base);
    let path = if private {
        base.join(&name)
    } else {
        std::env::temp_dir().join(&name)
    };
    DirBuilder::new().mode(0o700).create(&path)?;
    // The mode above is still masked by the umask, so say it again outright.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok((path, private))
}

/// A directory of the caller's own that nobody else may enter — closed here if
/// it is ours and was not.
fn is_ours_and_closed(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid(2) cannot fail and takes no pointers.
    let uid = unsafe { libc::getuid() };
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.is_dir() || meta.uid() != uid {
        return false;
    }
    meta.mode() & 0o077 == 0 || fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_ok()
}

/// The compiled filter on a descriptor, or why there is none — in words for
/// the refusal (`фильтр seccomp {why}`).
///
/// **Fail-closed (2026-09-27).** It used to be soft degradation: a warning on
/// stderr and the program started without a filter. But the filter is one of
/// the walls the sandbox promises (`docs/THREAT-MODEL.md` K1 and X9: TIOCSTI
/// into the terminal it was started from, ptrace, the keyrings, io_uring),
/// and a sandbox without it looks exactly like a sandbox with it — nobody
/// reads a launcher's stderr. So a filter that does not build, does not
/// export or comes out empty stops the launch ([`run`]).
///
/// A rule this libseccomp does not know by name is still only reported: it
/// is a hole in one rule, not a missing filter, and the libseccomp the
/// package is built with knows every name on the list (a unit test of
/// `crate::seccomp` says so).
///
/// This is where the shell called `vpn-zone-seccomp export` as a subprocess
/// and redirected its output into a file; the filter is built in this
/// process, which removes both the fork and the temporary file from the
/// startup path of every sandboxed program.
fn seccomp_program() -> Result<File, String> {
    let filter =
        Filter::build(FilterOptions::default()).map_err(|e| format!("не собирается ({e})"))?;
    let unknown = filter.unknown_syscalls();
    if !unknown.is_empty() {
        eprintln!("fs-sandbox: unknown to libseccomp, rules skipped: {unknown:?}");
    }
    let file = filter
        .export_to_file()
        .map_err(|e| format!("не выгружается ({e})"))?;
    usable_program(file)
}

/// The exported program, when it is one.
///
/// The shell version's `[ -s "$info/seccomp.bpf" ]`, and worth keeping: an
/// empty program is accepted by bwrap and filters absolutely nothing, which
/// is the one failure that would look like success.
fn usable_program(file: File) -> Result<File, String> {
    match file.metadata() {
        Ok(meta) if meta.len() > 0 => Ok(file),
        Ok(_) => Err("вышел пустым".to_owned()),
        Err(e) => Err(format!("не прочитать ({e})")),
    }
}

/// Start the filtered session bus and wait for its socket.
///
/// Returns the proxy (to be killed later, whether or not it worked) and the
/// socket — and a socket of `None` is the fix this port carries: the shell bound
/// it unconditionally, so a proxy that never came up made bwrap fail with
/// "Can't find source path" and the program did not start at all. The intent was
/// always the opposite: no bus is a degradation, no program is a bug.
fn start_bus_proxy(tool: &Path, socket: &Path, runtime: &Path) -> (Option<Child>, Option<PathBuf>) {
    let address = std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| {
            let mut addr = OsString::from("unix:path=");
            addr.push(runtime.join("bus"));
            addr
        });
    // The output goes to /dev/null: an open stdout of the proxy makes the call
    // look like it is hanging long after the program has finished.
    let mut child = match Command::new(tool)
        .arg(address)
        .arg(socket)
        .arg("--filter")
        .args(BUS_TALK)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "fs-sandbox: cannot start {} ({e}) — the program gets no session bus",
                tool.display()
            );
            return (None, None);
        }
    };
    PROXY_PID.store(child.id() as i32, Ordering::SeqCst);

    // As long as it takes, or until the proxy ends without it — on a
    // machine with no session bus at all (a CI runner, a tty login) at once.
    if let Some(path) = helper_socket(socket, &mut child) {
        return (Some(child), Some(path));
    }
    eprintln!("fs-sandbox: the D-Bus proxy ended before its socket was there — the program gets no session bus");
    (Some(child), None)
}

/// Start `bus-filter` in front of the proxy's socket and wait for its own.
/// `None` means no bus for the program. `portal_app`: the id it registers
/// each connection with at the portal (`bus_filter::register`).
fn start_bus_filter(
    upstream: &Path,
    socket: &Path,
    opener: &Path,
    portal_app: Option<&str>,
) -> (Option<Child>, Option<PathBuf>) {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!(
                "fs-sandbox: cannot find our own binary ({e}) — the program gets no session bus"
            );
            return (None, None);
        }
    };
    let mut command = Command::new(exe);
    command
        .arg("bus-filter")
        .arg("--listen")
        .arg(socket)
        .arg("--upstream")
        .arg(upstream)
        .arg("--opener")
        .arg(opener);
    if let Some(app) = portal_app {
        command.arg("--portal-app").arg(app);
    }
    let mut child = match command.stdin(Stdio::null()).stdout(Stdio::null()).spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "fs-sandbox: cannot start the bus filter ({e}) — the program gets no session bus"
            );
            return (None, None);
        }
    };
    FILTER_PID.store(child.id() as i32, Ordering::SeqCst);
    if let Some(path) = helper_socket(socket, &mut child) {
        return (Some(child), Some(path));
    }
    eprintln!("fs-sandbox: the bus filter ended before its socket was there — the program gets no session bus");
    (Some(child), None)
}

/// Where a program's answers are kept, and a named sandbox's home: a named
/// sandbox keeps them per sandbox, not per program — its home is shared, so a
/// second program would otherwise be asked all over again about the very same
/// directory.
fn perm_paths(home: &Path, app_id: &str, sandbox: Option<&str>) -> (PathBuf, Option<PathBuf>) {
    match sandbox {
        Some(name) => (
            home.join(SANDBOX_POLICY_SUBDIR).join(name).join("perms"),
            Some(home.join(SANDBOX_SUBDIR).join(name).join("home")),
        ),
        None => (home.join(PERM_SUBDIR).join(app_id), None),
    }
}

/// Existing host-side filesystem policy, including pre-unified legacy grants.
pub fn saved_permissions(home: &Path, app: &str, sandbox: Option<&str>) -> Perms {
    let (path, _) = perm_paths(home, app, sandbox);
    fs::read_to_string(path)
        .map(|s| Perms::parse(&s))
        .unwrap_or_default()
}

/// The host launch dialog explicitly confirmed the displayed filesystem policy.
/// Preserve existing legacy access; new policies start with no extra host files.
/// This function is called only by the trusted picker after final confirmation.
pub fn confirm_permissions(home: &Path, app: &str, sandbox: Option<&str>) -> Result<(), String> {
    let (path, _) = perm_paths(home, app, sandbox);
    if path.is_file() {
        return Ok(());
    }
    fs::create_dir_all(path.parent().ok_or("нет каталога политики")?).map_err(|e| e.to_string())?;
    fs::write(path, Perms::default().render()).map_err(|e| e.to_string())
}

/// Ask a program's permissions once and remember them — on the host, before
/// the launch enters its zone, where the answers are read-only. Nothing to do
/// when they are known.
pub fn settle_permissions(
    home: &Path,
    app_id: &str,
    sandbox: Option<&str>,
    label: Option<&str>,
    kdialog: &Path,
    window: &Path,
) {
    crate::container::migrate_home(home);
    let (perm_file, _) = perm_paths(home, app_id, sandbox);
    if perm_file.is_file() {
        return;
    }
    if let Some(dir) = perm_file.parent() {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("fs-sandbox: cannot create {}: {e}", dir.display());
            return;
        }
    }
    let perms = if has_graphics() {
        ask_permissions(window, kdialog, label.unwrap_or(app_id))
    } else {
        Perms::default()
    };
    if let Err(e) = fs::write(&perm_file, perms.render()) {
        eprintln!("fs-sandbox: cannot write {}: {e}", perm_file.display());
    }
}

/// Everything `fs-sandbox` does, from the permissions to the exit code.
pub fn run(args: Args) -> u8 {
    if let Some(zone) = args.timezone.as_ref().filter(|zone| *zone != "system") {
        if !zone.to_str().is_some_and(crate::container::valid_timezone) {
            eprintln!("fs-sandbox: unknown IANA timezone {zone:?}");
            return EXIT_NOT_STARTED;
        }
    }
    let Some(home) = home_dir() else {
        eprintln!("fs-sandbox: no $HOME — there is nothing to sandbox");
        return EXIT_NOT_STARTED;
    };
    let runtime = runtime_dir();
    // The container's /tmp only where it is the instance's own (`Layout::share_tmp`).
    let share_tmp =
        args.share_tmp && tmp_is_the_instances(Path::new(crate::zone::PRIVATE_TMP_MARK));

    // --- SECCOMP ---
    // First, before anything is asked or started: no filter, no sandbox
    // ([`seccomp_program`]). The descriptor is close-on-exec, so the bus
    // proxy and filter started below do not inherit it; bwrap gets its copy
    // at SECCOMP_FD.
    let program = match seccomp_program() {
        Ok(program) => program,
        Err(why) => {
            eprintln!(
                "fs-sandbox: фильтр seccomp {why} — запуск остановлен: без фильтра свой дом \
                 контейнера не запускается"
            );
            return EXIT_NOT_STARTED;
        }
    };

    // --- PERMISSIONS ---
    // Asked once per program and remembered. Empty means "nothing beyond the
    // portal file exchange". A NAMED sandbox keeps them per sandbox, not per
    // program: its home is shared, so a second program would otherwise be asked
    // all over again about the very same directory.
    // Asked and remembered on the host, before the launch entered its zone
    // (`settle_permissions`): in a zone the store of answers is read-only
    // (`zone::hide_project_state`), so that no program answers for itself.
    // Here it is read — and asked, not remembered, only when that failed.
    let (perm_file, mut sandbox_home) = perm_paths(&home, &args.app_id, args.sandbox.as_deref());
    if let Some(dir) = &sandbox_home {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("fs-sandbox: cannot create {}: {e}", dir.display());
            return EXIT_NOT_STARTED;
        }
    }
    // A throwaway one in its instance: the home its keeper made, which every
    // program joined to it shares and which goes with the instance.
    if args.sandbox.is_none() && share_tmp {
        sandbox_home = throwaway_home(Path::new(crate::zone::THROWAWAY_HOME));
    }

    let mut asked = None;
    if !perm_file.is_file() {
        let perms = if has_graphics() {
            // In the zone, where the cellward window is not at hand: kdialog.
            ask_permissions(
                Path::new(""),
                &args.tools.kdialog,
                args.label.as_deref().unwrap_or(&args.app_id),
            )
        } else {
            Perms::default()
        };
        // Outside a zone the store is writable; in one it is not, and the
        // answer is kept for this launch only.
        if let Some(dir) = perm_file.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Err(e) = fs::write(&perm_file, perms.render()) {
            eprintln!(
                "fs-sandbox: cannot write {}: {e} — asking again next time",
                perm_file.display()
            );
            asked = Some(perms);
        }
    }
    let mut perms = match asked {
        Some(perms) => perms,
        None => Perms::parse(&fs::read_to_string(&perm_file).unwrap_or_default()),
    };
    perms.x11 = args.x11_override.unwrap_or(perms.x11 || args.x11);
    if !perms.home {
        for (allowed, name) in [
            (perms.downloads, "Downloads"),
            (perms.documents, "Documents"),
            (perms.pictures, "Pictures"),
        ] {
            if allowed && !home.join(name).is_dir() {
                eprintln!(
                    "fs-sandbox: доступ к ~/{name} выдан, но такого каталога нет — программа его не увидит"
                );
            }
        }
    }

    // --- SCRATCH: /.flatpak-info AND THE BUS SOCKET ---
    let (dir, private) = match scratch_dir(&runtime) {
        Ok(made) => made,
        Err(e) => {
            eprintln!("fs-sandbox: cannot create a scratch directory: {e}");
            return EXIT_NOT_STARTED;
        }
    };
    // From here on everything leaves through this guard.
    let mut cleanup = Cleanup {
        dir,
        proxy: None,
        filter: None,
    };
    on_term_and_int(forward_stop);

    let info = cleanup.dir.join("flatpak-info");
    if let Err(e) = fs::write(&info, flatpak_info(&args.app_id, std::process::id())) {
        eprintln!("fs-sandbox: cannot write {}: {e}", info.display());
        return EXIT_NOT_STARTED;
    }

    // --- THE BUS THROUGH A FILTER ---
    // program → bus-filter (links, LEAK-MODEL §2) → xdg-dbus-proxy (names) →
    // the session bus. Without the filter no bus at all: the proxy alone
    // would hand the program's links to the host's portal.
    //
    // In a hermetic zone the bus is filtered already — by the zone's own
    // xdg-dbus-proxy — and a second one on top of it does not work: the inner
    // proxy's own calls carry serials the outer one refuses ("Exceeds maximum
    // value"), and the program gets no bus at all (measured; it did not work
    // before the filter either). The filter goes straight onto the zone's bus,
    // and the zone's rules — a superset of a sandbox's: input methods, media
    // keys, the screensaver inhibitor on top — are the ones in force.
    //
    // Who the program is to the portal (LEAK-MODEL §23): its zone, registered
    // on each connection by the one filter right in front of the proxy. On a
    // hermetic zone's own bus filter that is the zone's, which registers the
    // very connection this filter makes up; a second `Register` from here it
    // would refuse as it refuses the program's. In front of our own proxy —
    // or of a zone's bare proxy, from before its filter — it is this one.
    let socket = cleanup.dir.join("bus");
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let zones_filter = runtime.join("bus");
    let portal_app = args.zone.as_deref().map(crate::desktop::zone_app_id);
    let bus_proxy = if private && crate::zone::bus_is_zones_filter(&mountinfo, &zones_filter) {
        let registers = !crate::zone::bus_is_zones_bus_filter(&mountinfo, &zones_filter);
        match socket_at(zones_filter) {
            Some(upstream) => {
                let (filter, at) = start_bus_filter(
                    &upstream,
                    &socket,
                    &args.tools.opener,
                    portal_app.as_deref().filter(|_| registers),
                );
                cleanup.filter = filter;
                at
            }
            None => None,
        }
    } else if private {
        let (proxy, filtered) = start_bus_proxy(
            &args.tools.dbus_proxy,
            &cleanup.dir.join("bus-filtered"),
            &runtime,
        );
        cleanup.proxy = proxy;
        match filtered {
            Some(upstream) => {
                let (filter, at) = start_bus_filter(
                    &upstream,
                    &socket,
                    &args.tools.opener,
                    portal_app.as_deref(),
                );
                cleanup.filter = filter;
                at
            }
            None => None,
        }
    } else {
        eprintln!(
            "fs-sandbox: no private directory in {} — running without a session bus \
             rather than with a filter in /tmp",
            runtime.join(SCRATCH_SUBDIR).display()
        );
        None
    };

    if ASKED_TO_STOP.load(Ordering::SeqCst) {
        // Signalled while the proxy was coming up: do not start a sandbox that
        // is only going to be torn down.
        return 128 + libc::SIGTERM as u8;
    }

    // --- X11 ---
    // The host's X socket is never passed in. With the permission the sandbox
    // gets a satellite of ITS OWN instead, on the already restricted Wayland
    // socket, so X is no way around the security context either. The satellite
    // has to run INSIDE the sandbox: its socket lives in /tmp, and /tmp in there
    // is a fresh tmpfs the host cannot see into.
    let mut cmd = args.cmd.clone();
    let mut display = None;
    if perms.x11 {
        match std::env::current_exe() {
            Ok(exe) => {
                let seed = u64::from(std::process::id())
                    ^ u64::from(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.subsec_nanos()),
                    );
                // One whose abstract name nobody holds in this network
                // namespace: the sandbox's clients try it first and, under
                // its Landlock scope, fail on somebody else's (review).
                let chosen = (0..DISPLAY_SPAN)
                    .map(|i| pick_display(seed.wrapping_add(i)))
                    .find(|d| {
                        d[1..].parse::<u32>().is_ok_and(|n| {
                            // In a shared /tmp another launch's server keeps
                            // its lock there too.
                            let locked =
                                share_tmp && Path::new(&format!("/tmp/.X{n}-lock")).exists();
                            !(crate::x11::abstract_name_taken(n) || locked)
                        })
                    })
                    .unwrap_or_else(|| pick_display(seed));
                let mut wrapped: Vec<OsString> = vec![
                    exe.into_os_string(),
                    OsString::from("fs-sandbox-x11"),
                    OsString::from("--xwayland"),
                    args.tools.xwayland.as_os_str().to_owned(),
                    OsString::from(&chosen),
                    OsString::from("--"),
                ];
                wrapped.extend(cmd);
                cmd = wrapped;
                display = Some(chosen);
            }
            Err(e) => eprintln!(
                "fs-sandbox: cannot find my own path ({e}) — starting without an X server"
            ),
        }
    }

    // Granted directories: checked as written AND as resolved — `~/games` may
    // be a symlink into the state of this project, where the zone keys live,
    // and bwrap follows symlinks — and only then created when missing, so that
    // bwrap has something to bind. The resolved directory is what gets bound.
    let real_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
    let mut granted = Vec::new();
    for path in &args.bind_paths {
        let checked = match crate::container::forbidden_path(&home, path) {
            Some(why) => Err(why),
            None => crate::container::resolved(path)
                .ok_or_else(|| "the path does not resolve".to_owned())
                .and_then(
                    |real| match crate::container::forbidden_path(&real_home, &real) {
                        Some(why) => Err(format!("{} → {}: {why}", path.display(), real.display())),
                        None => fs::create_dir_all(&real)
                            .map(|()| real)
                            .map_err(|e| e.to_string()),
                    },
                ),
        };
        match checked {
            Ok(real) => granted.push((real, crate::container::lexical(path))),
            Err(why) => eprintln!("fs-sandbox: {} is not granted: {why}", path.display()),
        }
    }

    let mut folder_rules = args.folder_rules.clone();
    let folder_mounts = if folder_rules.is_empty() {
        Vec::new()
    } else {
        for (_, path) in &granted {
            if !folder_rules.iter().any(|r| &r.path == path) {
                folder_rules.push(crate::folder_rules::Rule {
                    path: path.clone(),
                    mode: crate::folder_rules::Mode::Real,
                });
            }
        }
        let data = sandbox_home
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&cleanup.dir);
        match crate::folder_rules::prepare_for_launch(
            &home,
            data,
            &folder_rules,
            &args.folder_protected,
            args.folder_shared,
        ) {
            Ok(mounts) => {
                granted.clear();
                mounts
            }
            Err(why) => {
                eprintln!("fs-sandbox: folder policy failed: {why}");
                return EXIT_NOT_STARTED;
            }
        }
    };

    // The real home is bound whole with the `home` permission; nothing to add.
    let look = if perms.home {
        Vec::new()
    } else {
        appearance(&home, &real_home)
    };
    let timezone_file = args
        .timezone
        .as_ref()
        .filter(|zone| *zone != "system")
        .map(|zone| {
            let path = cleanup.dir.join("timezone");
            fs::write(&path, format!("{}\n", zone.to_string_lossy()))
                .map_err(|e| format!("cannot write the container's timezone: {e}"))
                .map(|()| path)
        })
        .transpose();
    let timezone_file = match timezone_file {
        Ok(path) => path,
        Err(error) => {
            eprintln!("fs-sandbox: {error}");
            return EXIT_NOT_STARTED;
        }
    };
    let hostname_file = args
        .hostname
        .as_ref()
        .map(|hostname| {
            let text = hostname.to_str().ok_or("hostname is not UTF-8")?;
            if !crate::container::valid_hostname(text) {
                return Err("invalid hostname".to_owned());
            }
            let path = cleanup.dir.join("hostname");
            fs::write(&path, format!("{text}\n"))
                .map_err(|e| format!("cannot write the container's hostname: {e}"))?;
            Ok(path)
        })
        .transpose();
    let hostname_file = match hostname_file {
        Ok(path) => path,
        Err(error) => {
            eprintln!("fs-sandbox: {error}");
            return EXIT_NOT_STARTED;
        }
    };
    let layout = Layout {
        app_id: args.app_id.clone(),
        home: home.clone(),
        runtime: runtime.clone(),
        perms,
        machine_id: sandbox_machine_id(
            sandbox_home.as_deref().and_then(Path::parent),
            &cleanup.dir,
        ),
        sandbox_home,
        granted,
        folder_mounts,
        mimeapps: home.join(MIMEAPPS).is_file().then(|| home.join(MIMEAPPS)),
        appearance: look,
        resolv: resolv_file(),
        timezone: args.timezone.clone().filter(|zone| *zone != "system"),
        timezone_file,
        hostname: args.hostname.clone(),
        hostname_file,
        mask_host_config: args.mask_host_config,
        hide_cellward: args.hide_cellward,
        dev_nodes: {
            let mut nodes = dev_nodes(Path::new("/dev"));
            if args.camera {
                nodes.extend(capture_nodes(Path::new("/dev")));
            }
            nodes.extend(args.devices.iter().cloned());
            nodes
        },
        // An absolute WAYLAND_DISPLAY is legal (libwayland accepts one) and is
        // then bound at its own path; the shell glued it onto the runtime
        // directory and silently lost it.
        wayland: std::env::var_os("WAYLAND_DISPLAY")
            .filter(|d| !d.is_empty())
            .and_then(|d| socket_at(runtime.join(d))),
        pipewire: socket_at(runtime.join("pipewire-0")),
        pulse: socket_at(runtime.join("pulse/native")),
        bus_proxy,
        flatpak_info: info,
        display,
        seccomp_fd: SECCOMP_FD,
        share_tmp,
    };

    let mut command = Command::new(&args.tools.bwrap);
    command.args(bwrap_args(&layout, &cmd));
    // No abstract Unix socket of the outside for the sandbox (review
    // 2026-09-27): those go by name in the network namespace, not by path,
    // and a sandbox in the host's network reached the host's X server by
    // `@/tmp/.X11-unix/X0` — the refusal of host X11 is a sandbox's
    // invariant. Its own, made inside (its satellite), it reaches. Where the
    // kernel cannot (before Linux 6.12), said so.
    let scope = crate::sys::abstract_socket_scope();
    match &scope {
        Some(fd) => {
            let fd = fd.as_raw_fd();
            // SAFETY: between fork and exec: prctl and a system call only.
            unsafe {
                command.pre_exec(move || crate::sys::enter_scope(fd));
            }
        }
        None => eprintln!(
            "fs-sandbox: this kernel cannot keep the sandbox off the abstract sockets of the \
             outside (Landlock scopes, Linux 6.12) — in the host's network it reaches them"
        ),
    }
    let raw = program.as_raw_fd();
    // SAFETY: the closure runs between fork and exec in the child. It calls
    // only dup2/fcntl, both async-signal-safe, and touches no allocator.
    unsafe {
        command.pre_exec(move || {
            if raw == SECCOMP_FD {
                // dup2 onto itself is a no-op and would NOT clear
                // FD_CLOEXEC, so the descriptor would be gone by the time
                // bwrap looked at it.
                if libc::fcntl(raw, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::dup2(raw, SECCOMP_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    // NOT exec: the bus proxy has to be killed after the program exits, and
    // after an exec there would be nobody left to do it.
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "fs-sandbox: cannot start {} ({e})",
                args.tools.bwrap.display()
            );
            return EXIT_NOT_STARTED;
        }
    };
    BWRAP_PID.store(child.id() as i32, Ordering::SeqCst);
    // Our copy of the program is not needed any more: the child has fd 34.
    drop(program);

    let status = match child.wait() {
        Ok(status) => status,
        Err(e) => {
            eprintln!("fs-sandbox: cannot wait for the sandbox: {e}");
            return 1;
        }
    };
    BWRAP_PID.store(0, Ordering::SeqCst);
    // `cleanup` goes out of scope here: proxy killed, scratch directory gone.
    exit_code_of(status.into_raw())
}

// --- THE IN-SANDBOX X11 LAUNCHER ---------------------------------------------

/// What `fs-sandbox-x11` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Args {
    pub xwayland: PathBuf,
    pub display: String,
    pub cmd: Vec<OsString>,
}

impl X11Args {
    /// Parse `[--xwayland P] <:display> -- cmd...`.
    pub fn parse(argv: &[OsString]) -> Result<Self, ArgError> {
        let split = argv
            .iter()
            .position(|a| a == "--")
            .ok_or(ArgError::NoSeparator)?;
        let cmd = argv[split + 1..].to_vec();
        if cmd.is_empty() {
            return Err(ArgError::EmptyCommand);
        }
        let mut xwayland = Tools::default().xwayland;
        let mut display: Option<String> = None;
        let mut rest = argv[..split].iter();
        while let Some(arg) = rest.next() {
            if arg.as_bytes().starts_with(b"--") {
                let flag = arg.to_string_lossy().into_owned();
                let value = rest
                    .next()
                    .ok_or_else(|| ArgError::MissingValue(flag.clone()))?;
                match flag.as_str() {
                    "--xwayland" => xwayland = PathBuf::from(value),
                    _ => return Err(ArgError::UnknownFlag(flag)),
                }
                continue;
            }
            if display.is_some() {
                return Err(ArgError::ExtraArguments);
            }
            display = Some(arg.to_string_lossy().into_owned());
        }
        let display = display
            .filter(|d| !d.is_empty())
            .ok_or(ArgError::MissingDisplay)?;
        Ok(Self {
            xwayland,
            display,
            cmd,
        })
    }
}

/// Start the sandbox's own X server, then become the program.
///
/// Runs INSIDE the sandbox, started by [`run`] as the first element of the bwrap
/// command line. It exists because the satellite's socket has to appear in the
/// sandbox's `/tmp`, which is a tmpfs nobody outside can write to — the shell
/// version did the same thing with an inline `bash -c`, and this is that script
/// without a shell in the sandbox.
///
/// Nothing kills the satellite here, and nothing has to: `--unshare-pid` makes
/// bwrap pid 1 of a namespace of its own, and when the program (its only child
/// that matters) exits, the kernel takes the whole namespace down with it.
pub fn run_x11(args: X11Args) -> u8 {
    // The display's socket is this launcher's own, by its path in the
    // sandbox's /tmp, handed to the satellite (`-listenfd`): Xwayland then
    // makes no socket in the abstract namespace, which the network
    // namespace — the zone's, or the host's — shows every program in it
    // (review 2026-09-27: the sandbox's X server was theirs to connect to,
    // and it asks for nothing). The sandbox's own clients reach no abstract
    // name of the outside (its Landlock scope, `crate::sys`).
    let socket = args
        .display
        .strip_prefix(':')
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map(|n| Path::new(crate::x11::X11_DIR).join(format!("X{n}")));
    let listener = socket.as_ref().and_then(|socket| {
        let dir = Path::new(crate::x11::X11_DIR);
        if fs::symlink_metadata(dir).is_err() {
            let _ = fs::create_dir(dir);
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o1777));
        }
        std::os::unix::net::UnixListener::bind(socket)
            .map_err(|e| eprintln!("fs-sandbox: cannot bind {}: {e}", socket.display()))
            .ok()
    });
    match (socket, listener) {
        (Some(socket), Some(listener)) => {
            let fd = listener.as_raw_fd();
            let mut satellite = Command::new(&args.xwayland);
            satellite
                .arg(&args.display)
                .arg("-listenfd")
                .arg(fd.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // SAFETY: fcntl in the child before exec, async-signal-safe.
            unsafe {
                satellite.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            match satellite.spawn() {
                Ok(_satellite) => {
                    // The satellite's copy is the only one: if it ends, the
                    // socket closes, and the wait with it. No clock.
                    drop(listener);
                    if !crate::x11::x_answers(&socket) {
                        eprintln!(
                            "fs-sandbox: the X server ended before it answered — the program starts without it"
                        );
                    }
                }
                Err(e) => eprintln!(
                    "fs-sandbox: cannot start {} ({e}) — the program gets no X server",
                    args.xwayland.display()
                ),
            }
        }
        _ => eprintln!("fs-sandbox: no socket for the X display — the program gets no X server"),
    }
    let e = crate::profile::exec_command(&args.cmd);
    eprintln!(
        "fs-sandbox: cannot start {}: {e}",
        args.cmd[0].to_string_lossy()
    );
    EXIT_NOT_STARTED
}

#[cfg(test)]
mod tests {

    #[test]
    fn integrated_confirmation_preserves_legacy_grants_and_records_explicit_empty_policy() {
        let dir = std::env::temp_dir().join(format!("cw-files-confirm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        confirm_permissions(&dir, "app", Some("own")).unwrap();
        let (path, _) = perm_paths(&dir, "app", Some("own"));
        assert!(path.is_file());
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        fs::write(&path, "home\ndocuments\n").unwrap();
        confirm_permissions(&dir, "other-app", Some("own")).unwrap();
        let legacy = saved_permissions(&dir, "other-app", Some("own"));
        assert!(legacy.home && legacy.documents);
        let _ = fs::remove_dir_all(dir);
    }
    use super::*;

    /// The bus filter's directory is in the runtime directory, closed, and
    /// never in /tmp: with nowhere private to put it there is no filter at all
    /// (`docs/LEAK-MODEL.md` §15).
    #[test]
    fn the_scratch_directory_is_private_or_the_bus_is_not_started() {
        use std::os::unix::fs::MetadataExt;
        let runtime = std::env::temp_dir().join(format!("vz-scratch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&runtime);
        fs::create_dir_all(&runtime).unwrap();
        let (dir, private) = scratch_dir(&runtime).unwrap();
        assert!(private);
        assert!(
            dir.starts_with(runtime.join(SCRATCH_SUBDIR)),
            "{}",
            dir.display()
        );
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        // Ours but left open by somebody: closed before use.
        fs::set_permissions(
            runtime.join(SCRATCH_SUBDIR),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let (again, private) = scratch_dir(&runtime).unwrap();
        assert!(private);
        assert_eq!(
            fs::metadata(runtime.join(SCRATCH_SUBDIR)).unwrap().mode() & 0o777,
            0o700
        );
        // No runtime directory to use: a scratch directory for /.flatpak-info
        // still, but it says the socket may not go there.
        let (fallback, private) = scratch_dir(Path::new("/proc/self/nonexistent")).unwrap();
        assert!(!private);
        assert!(!fallback.starts_with("/proc"), "{}", fallback.display());
        for d in [&dir, &again, &fallback] {
            let _ = fs::remove_dir_all(d);
        }
        let _ = fs::remove_dir_all(&runtime);
    }

    fn argv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn strs(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    // --- ARGUMENTS ---

    #[test]
    fn the_shape_nix_generates_is_parsed() {
        let a = Args::parse(&argv(&[
            "--bwrap",
            "/store/bwrap",
            "--dbus-proxy",
            "/store/xdg-dbus-proxy",
            "--kdialog",
            "/store/kdialog",
            "--xwayland",
            "/store/xwayland-satellite",
            "discord",
            "--name",
            "work",
            "--",
            "discord",
            "--start-minimized",
        ]))
        .unwrap();
        assert_eq!(a.app_id, "discord");
        assert_eq!(a.sandbox.as_deref(), Some("work"));
        assert_eq!(a.tools.bwrap, PathBuf::from("/store/bwrap"));
        assert_eq!(a.tools.xwayland, PathBuf::from("/store/xwayland-satellite"));
        assert_eq!(a.cmd, argv(&["discord", "--start-minimized"]));
    }

    #[test]
    fn without_a_name_the_home_is_a_throwaway_one() {
        let a = Args::parse(&argv(&["--bwrap", "/b", "app", "--", "prog"])).unwrap();
        assert_eq!(a.sandbox, None);
        // Tools that were not given are looked up on PATH.
        assert_eq!(a.tools.kdialog, PathBuf::from("kdialog"));
    }

    /// The shared home of a throwaway sandbox is taken only from a directory
    /// that is not ours: one a program could have made — every program runs
    /// as us — gives a home of its own instead. (Its keeper's directory, the
    /// one taken, is checked by the VM test, as only a namespace's root
    /// makes it.)
    #[test]
    fn a_throwaway_home_a_program_could_have_made_is_not_taken() {
        let base = std::env::temp_dir().join(format!("vz-tw-home-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("dir").join("home");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(throwaway_home(&home), None);
        // Nor a link in the home's place.
        let linked = base.join("dir").join("linked");
        std::os::unix::fs::symlink(&home, &linked).unwrap();
        assert_eq!(throwaway_home(&linked), None);
        assert_eq!(throwaway_home(&base.join("dir").join("none")), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn only_the_first_separator_splits() {
        let a = Args::parse(&argv(&["app", "--", "sh", "-c", "echo -- hi"])).unwrap();
        assert_eq!(a.cmd, argv(&["sh", "-c", "echo -- hi"]));
    }

    #[test]
    fn an_empty_name_is_no_named_sandbox() {
        // A launcher that lost the value must not create a directory called "".
        let a = Args::parse(&argv(&["app", "--name", "", "--", "prog"])).unwrap();
        assert_eq!(a.sandbox, None);
    }

    #[test]
    fn a_label_is_kept_and_an_empty_one_is_none() {
        // The label only feeds the dialogs; the permission KEY stays the id.
        let a = Args::parse(&argv(&["app", "--label", "Телеграм", "--", "prog"])).unwrap();
        assert_eq!(a.app_id, "app");
        assert_eq!(a.label.as_deref(), Some("Телеграм"));
        let a = Args::parse(&argv(&["app", "--label", "", "--", "prog"])).unwrap();
        assert_eq!(a.label, None);
    }

    /// The zone the launch runs in, for the portal; none for an unconfined
    /// launch, and an empty one is none.
    #[test]
    fn the_zone_is_kept_and_an_empty_one_is_none() {
        let a = Args::parse(&argv(&["app", "--zone", "nl", "--", "prog"])).unwrap();
        assert_eq!(a.zone.as_deref(), Some("nl"));
        let a = Args::parse(&argv(&["--zone", "", "app", "--", "prog"])).unwrap();
        assert_eq!(a.zone, None);
        let a = Args::parse(&argv(&["app", "--", "prog"])).unwrap();
        assert_eq!(a.zone, None);
    }

    #[test]
    fn broken_command_lines_are_rejected() {
        assert_eq!(
            Args::parse(&argv(&["app", "prog"])),
            Err(ArgError::NoSeparator)
        );
        assert_eq!(
            Args::parse(&argv(&["app", "--"])),
            Err(ArgError::EmptyCommand)
        );
        assert_eq!(
            Args::parse(&argv(&["--", "prog"])),
            Err(ArgError::MissingAppId)
        );
        assert_eq!(
            Args::parse(&argv(&["", "--", "prog"])),
            Err(ArgError::MissingAppId)
        );
        assert_eq!(
            Args::parse(&argv(&["app", "other", "--", "prog"])),
            Err(ArgError::ExtraArguments)
        );
        assert_eq!(
            Args::parse(&argv(&["app", "--frob", "x", "--", "prog"])),
            Err(ArgError::UnknownFlag("--frob".to_string()))
        );
    }

    #[test]
    fn a_flag_at_the_end_of_the_positionals_is_missing_its_value() {
        // `--` ends the positionals, so the flag before it never got a value.
        // Saying so beats swallowing the separator and starting the wrong
        // program, which is what a shell `shift` would have done.
        assert_eq!(
            Args::parse(&argv(&["app", "--name", "--", "prog"])),
            Err(ArgError::MissingValue("--name".to_string()))
        );
        assert_eq!(
            Args::parse(&argv(&["app", "--bwrap", "--", "prog"])),
            Err(ArgError::MissingValue("--bwrap".to_string()))
        );
        assert_eq!(
            Args::parse(&argv(&["--kdialog"])),
            Err(ArgError::NoSeparator)
        );
    }

    // --- PERMISSIONS ---

    #[test]
    fn the_current_file_format_is_one_token_per_line() {
        let p = Perms::parse("downloads\nx11\n");
        assert_eq!(
            p,
            Perms {
                downloads: true,
                x11: true,
                ..Perms::default()
            }
        );
    }

    #[test]
    fn old_permission_files_still_work() {
        // Written before `--separate-output`: space separated and quoted.
        let old = Perms::parse("\"downloads\" \"home\"\n");
        assert!(old.downloads && old.home);
        assert!(!old.pictures && !old.x11 && !old.documents);
        // And the shape a shell `$(…)` left behind: no trailing newline.
        assert!(Perms::parse("pictures").pictures);
    }

    #[test]
    fn an_empty_or_missing_file_allows_nothing() {
        assert_eq!(Perms::parse(""), Perms::default());
        assert_eq!(Perms::parse("\n"), Perms::default());
        assert_eq!(Perms::parse("   \n\n"), Perms::default());
    }

    #[test]
    fn no_token_is_hidden_inside_another() {
        // The substring matching inherited from the shell is only safe as long
        // as this holds; a new token would have to be checked against it.
        for (i, a) in PERM_TOKENS.iter().enumerate() {
            for (j, b) in PERM_TOKENS.iter().enumerate() {
                assert!(i == j || !a.contains(b), "{a} contains {b}");
            }
        }
    }

    #[test]
    fn rendering_round_trips_and_an_empty_set_is_an_empty_file() {
        let all = Perms {
            downloads: true,
            documents: true,
            pictures: true,
            x11: true,
            home: true,
        };
        assert_eq!(all.render(), "downloads\ndocuments\npictures\nx11\nhome\n");
        assert_eq!(Perms::parse(&all.render()), all);
        assert_eq!(Perms::default().render(), "");
        let some = Perms {
            pictures: true,
            ..Perms::default()
        };
        assert_eq!(some.render(), "pictures\n");
        assert_eq!(Perms::parse(&some.render()), some);
    }

    // --- THE ARGUMENT LIST ---

    #[test]
    fn explicit_folder_restriction_overrides_a_legacy_whole_home_grant() {
        let mut l = layout();
        l.perms.home = true;
        l.folder_mounts = vec![crate::folder_rules::Mount {
            shared: false,
            rule: crate::folder_rules::Rule {
                path: PathBuf::from("/home/u/secret"),
                mode: crate::folder_rules::Mode::ReadOnly,
            },
            source: PathBuf::from("/home/u/secret"),
            upper: PathBuf::new(),
            work: PathBuf::new(),
        }];
        let words = bwrap_args(&l, &["true".into()]);
        let home = words
            .windows(3)
            .position(|w| w == ["--bind", "/home/u", "/home/u"])
            .unwrap();
        let restricted = words
            .windows(3)
            .position(|w| w == ["--ro-bind", "/home/u/secret", "/home/u/secret"])
            .expect("legacy whole-home permission swallowed an explicit restriction");
        assert!(restricted > home);
    }

    fn layout() -> Layout {
        Layout {
            app_id: "discord".to_string(),
            home: PathBuf::from("/home/u"),
            runtime: PathBuf::from("/run/user/1000"),
            perms: Perms::default(),
            sandbox_home: None,
            granted: Vec::new(),
            folder_mounts: Vec::new(),
            machine_id: None,
            mimeapps: None,
            appearance: Vec::new(),
            resolv: Some(PathBuf::from("/run/systemd/resolve/stub-resolv.conf")),
            timezone: None,
            timezone_file: None,
            hostname: None,
            hostname_file: None,
            mask_host_config: false,
            hide_cellward: false,
            dev_nodes: Vec::new(),
            wayland: None,
            pipewire: None,
            pulse: None,
            bus_proxy: None,
            flatpak_info: PathBuf::from("/tmp/sb/flatpak-info"),
            display: None,
            seccomp_fd: SECCOMP_FD,
            share_tmp: false,
        }
    }

    /// The part of the list that never changes, up to the home.
    const PREFIX: [&str; 21] = [
        "--ro-bind",
        "/nix/store",
        "/nix/store",
        "--ro-bind-try",
        "/run/current-system",
        "/run/current-system",
        "--ro-bind-try",
        "/run/opengl-driver",
        "/run/opengl-driver",
        "--ro-bind-try",
        "/run/opengl-driver-32",
        "/run/opengl-driver-32",
        "--ro-bind",
        "/etc",
        "/etc",
        "--ro-bind-try",
        "/sys",
        "/sys",
        // The resolv.conf FILE. The directory around it holds the host
        // resolver's socket and must never appear in this list.
        "--ro-bind-try",
        "/run/systemd/resolve/stub-resolv.conf",
        "/run/systemd/resolve/stub-resolv.conf",
    ];

    /// The desktop's look in a home of its own: read-only, after the home is
    /// replaced (bound before, the tmpfs would cover it) and before the grants
    /// (a grant of the same place is the stronger word).
    #[test]
    fn a_private_home_gets_the_look_read_only_between_the_home_and_the_grants() {
        let l = Layout {
            appearance: vec![PathBuf::from("/home/u/.config/kdeglobals")],
            granted: vec![(PathBuf::from("/home/u/g"), PathBuf::from("/home/u/g"))],
            ..layout()
        };
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let at = |needle: &[&str]| {
            got.windows(needle.len())
                .position(|w| w == needle)
                .unwrap_or_else(|| panic!("{needle:?} not in {got:?}"))
        };
        let home = at(&["--tmpfs", "/home/u"]);
        let look = at(&[
            "--ro-bind",
            "/home/u/.config/kdeglobals",
            "/home/u/.config/kdeglobals",
        ]);
        let grant = at(&["--bind", "/home/u/g", "/home/u/g"]);
        assert!(home < look && look < grant, "{got:?}");
    }

    /// What of the real home counts as the look: the colours, GTK's settings and
    /// style sheets but not its bookmarks, themes and fonts — and nothing that
    /// resolves into the state of this project, where the zone keys are.
    #[test]
    fn the_look_is_theme_files_and_never_the_state_of_vpn_zones() {
        let dir = std::env::temp_dir().join(format!("vz-look-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("home");
        for d in [
            ".config/gtk-3.0",
            ".config/qt5ct",
            ".local/state/vpn-zones",
            ".icons",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in [
            ".config/kdeglobals",
            ".config/gtk-3.0/settings.ini",
            ".config/gtk-3.0/gtk.css",
            ".config/gtk-3.0/bookmarks",
            ".local/state/vpn-zones/zone.conf",
        ] {
            fs::write(home.join(f), "x").unwrap();
        }
        // A "theme" that is really the zones' keys.
        std::os::unix::fs::symlink(
            home.join(".local/state/vpn-zones"),
            home.join(".config/qt6ct"),
        )
        .unwrap();
        let got = appearance(&home, &home);
        let rel: Vec<String> = got
            .iter()
            .map(|p| p.strip_prefix(&home).unwrap().display().to_string())
            .collect();
        assert_eq!(
            rel,
            [
                ".config/gtk-3.0/gtk.css",
                ".config/gtk-3.0/settings.ini",
                ".config/kdeglobals",
                ".config/qt5ct",
                ".icons"
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The host resolver's socket lives in /run/systemd/resolve, and a
    /// sandbox that can reach it resolves names in the HOST's network however
    /// hermetic the zone around it is (`docs/GOTCHAS.md` §3). The file may go
    /// in; the directory may not, and a missing file costs the sandbox its
    /// names rather than the zone its hermeticity.
    #[test]
    fn the_directory_of_the_host_resolver_never_goes_into_the_sandbox() {
        let got = strs(&bwrap_args(&layout(), &argv(&["prog"])));
        assert!(
            !got.iter().any(|a| a == "/run/systemd/resolve"),
            "the host resolver's directory is in the sandbox: {got:?}"
        );
        assert!(got
            .iter()
            .any(|a| a == "/run/systemd/resolve/stub-resolv.conf"));

        let bare = Layout {
            resolv: None,
            ..layout()
        };
        let got = strs(&bwrap_args(&bare, &argv(&["prog"])));
        assert!(
            !got.iter().any(|a| a.starts_with("/run/systemd/resolve")),
            "nothing of the resolver may be bound when there is no file: {got:?}"
        );
    }

    #[test]
    fn the_default_sandbox_shows_nothing_of_the_home() {
        let args = bwrap_args(&layout(), &argv(&["prog"]));
        let got = strs(&args);
        assert_eq!(got[..PREFIX.len()], PREFIX);
        let rest: Vec<&str> = got[PREFIX.len()..].iter().map(String::as_str).collect();
        assert_eq!(
            rest,
            [
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                // The home is a tmpfs and nothing pokes through it.
                "--tmpfs",
                "/home/u",
                "--tmpfs",
                "/run/user/1000",
                "--ro-bind",
                "/tmp/sb/flatpak-info",
                "/.flatpak-info",
                "--setenv",
                "HOME",
                "/home/u",
                "--setenv",
                "XDG_RUNTIME_DIR",
                "/run/user/1000",
                "--setenv",
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/run/user/1000/bus",
                "--setenv",
                "FLATPAK_ID",
                "vpnzone.app.discord",
                "--setenv",
                "ELECTRON_OZONE_PLATFORM_HINT",
                "auto",
                "--setenv",
                "NIXOS_OZONE_WL",
                "1",
                "--unsetenv",
                "DBUS_SYSTEM_BUS_ADDRESS",
                "--unsetenv",
                "DISPLAY",
                // The filter, always: a sandbox without one is not started.
                "--seccomp",
                "34",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup-try",
                "--die-with-parent",
                "--",
                "prog",
            ]
        );
    }

    #[test]
    fn the_containers_timezone_is_not_the_hosts() {
        let l = Layout {
            timezone: Some(OsString::from("UTC")),
            ..layout()
        };
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        assert!(got
            .windows(3)
            .any(|words| { words == ["--ro-bind-try", "/etc/zoneinfo/UTC", "/etc/localtime"] }));
        assert!(got
            .windows(3)
            .any(|words| { words == ["--ro-bind-try", "/dev/null", "/etc/timezone"] }));
        assert!(got.windows(2).any(|words| words == ["TZ", "UTC"]));
        let named = Layout {
            timezone: Some(OsString::from("Europe/Kaliningrad")),
            timezone_file: Some(PathBuf::from("/tmp/cellward-test-timezone")),
            ..l
        };
        let got = strs(&bwrap_args(&named, &argv(&["prog"])));
        assert!(got.windows(3).any(|words| {
            words
                == [
                    "--ro-bind-try",
                    "/etc/zoneinfo/Europe/Kaliningrad",
                    "/etc/localtime",
                ]
        }));
        assert!(got.windows(3).any(|words| {
            words
                == [
                    "--ro-bind-try",
                    "/tmp/cellward-test-timezone",
                    "/etc/timezone",
                ]
        }));
        assert!(got
            .windows(2)
            .any(|words| words == ["TZ", "Europe/Kaliningrad"]));
    }

    #[test]
    fn privacy_settings_mask_host_identity_and_cellward_markers() {
        let l = Layout {
            hostname: Some("private-box".into()),
            hostname_file: Some(PathBuf::from("/tmp/cellward-test-hostname")),
            mask_host_config: true,
            hide_cellward: true,
            ..layout()
        };
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        for needle in [
            &["--hostname", "private-box"][..],
            &[
                "--ro-bind-try",
                "/tmp/cellward-test-hostname",
                "/etc/hostname",
            ][..],
            &["--setenv", "HOSTNAME", "private-box"][..],
            &["--tmpfs", "/etc/nixos-config"][..],
            &["--tmpfs", "/etc/sops"][..],
            &["--ro-bind-try", "/dev/null", "/etc/ipsec.secrets"][..],
            &["--tmpfs", "/etc/vpn-zones"][..],
            &["--unsetenv", "VPN_ZONE_CURRENT"][..],
            &["--unsetenv", "FLATPAK_ID"][..],
        ] {
            assert!(got.windows(needle.len()).any(|w| w == needle), "{needle:?}");
        }
        let original = Path::new("/etc/nixos-config");
        if let Some(target) = original
            .canonicalize()
            .ok()
            .filter(|target| target != original)
        {
            if target.is_dir() {
                let target = target.to_string_lossy();
                assert!(got.windows(2).any(|w| w == ["--tmpfs", target.as_ref()]));
            } else if target.is_file() {
                let target = target.to_string_lossy();
                assert!(got
                    .windows(3)
                    .any(|w| w == ["--ro-bind-try", "/dev/null", target.as_ref()]));
            }
        }
    }

    /// In its container's instance the sandbox takes the container's /tmp —
    /// where a single-instance program finds its first copy — but keeps its
    /// X server's sockets to itself (`Layout::share_tmp`).
    #[test]
    fn in_an_instance_the_containers_tmp_is_shared_but_not_its_x_sockets() {
        let l = Layout {
            share_tmp: true,
            ..layout()
        };
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let at = got
            .windows(3)
            .position(|w| w == ["--bind", "/tmp", "/tmp"])
            .expect("the instance's /tmp");
        assert_eq!(got[at + 3..at + 5], ["--tmpfs", "/tmp/.X11-unix"]);
        assert!(!got.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
        let own = strs(&bwrap_args(&layout(), &argv(&["prog"])));
        assert!(own.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
        assert!(!own.windows(3).any(|w| w == ["--bind", "/tmp", "/tmp"]));
        // The keeper's mark, absent or ours, is no mark: the host's /tmp.
        let dir = std::env::temp_dir().join(format!("vz-share-tmp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o1777)).unwrap();
        let mark = dir.join(".cellward-private-tmp");
        assert!(!tmp_is_the_instances(&mark));
        fs::write(&mark, "").unwrap();
        assert!(!tmp_is_the_instances(&mark), "a mark of our own");
        let _ = fs::remove_dir_all(&dir);
        let a = Args::parse(&argv(&["app", "--share-tmp", "on", "--", "prog"])).unwrap();
        assert!(a.share_tmp);
        assert!(
            !Args::parse(&argv(&["app", "--", "prog"]))
                .unwrap()
                .share_tmp
        );
    }

    #[test]
    fn the_home_permission_replaces_the_tmpfs_with_the_real_home() {
        let mut l = layout();
        l.perms.home = true;
        // The three directory permissions are meaningless next to it and must
        // not be added a second time.
        l.perms.downloads = true;
        l.perms.pictures = true;
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        // Right after `--tmpfs /tmp`, where the home block lives.
        let start = got.iter().position(|a| a == "/tmp").unwrap();
        assert_eq!(
            got[start..start + 4],
            ["/tmp", "--bind", "/home/u", "/home/u"]
        );
        // Nothing is bound a second time, and the home is NOT a tmpfs: the only
        // two tmpfs left are /tmp and the runtime directory.
        assert!(!got.iter().any(|a| a == "/home/u/Downloads"));
        assert_eq!(got.iter().filter(|a| *a == "--tmpfs").count(), 2);
    }

    #[test]
    fn directory_permissions_poke_through_the_tmpfs_in_dialog_order() {
        let mut l = layout();
        l.perms.downloads = true;
        l.perms.documents = true;
        l.perms.pictures = true;
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let start = got.iter().position(|a| a == "/home/u").unwrap() - 1;
        let slice: Vec<&str> = got[start..start + 11].iter().map(String::as_str).collect();
        assert_eq!(
            slice,
            [
                // The tmpfs comes FIRST; a bind listed before it would be
                // covered up and the permission would silently do nothing.
                "--tmpfs",
                "/home/u",
                "--bind-try",
                "/home/u/Downloads",
                "/home/u/Downloads",
                "--bind-try",
                "/home/u/Documents",
                "/home/u/Documents",
                "--bind-try",
                "/home/u/Pictures",
                "/home/u/Pictures",
            ]
        );
    }

    #[test]
    fn the_container_x11_permission_reaches_the_sandbox() {
        let a = Args::parse(&argv(&["app", "--x11", "on", "--", "prog"])).unwrap();
        assert!(a.x11);
        let a = Args::parse(&argv(&["app", "--x11", "off", "--", "prog"])).unwrap();
        assert!(!a.x11);
    }

    #[test]
    fn the_sandbox_shows_a_machine_id_of_its_own_right_after_etc() {
        let mut l = layout();
        l.machine_id = Some(PathBuf::from("/s/dev/machine-id"));
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let etc = got
            .windows(3)
            .position(|w| w == ["--ro-bind", "/etc", "/etc"])
            .unwrap()
            + 2;
        assert_eq!(
            &got[etc + 1..etc + 4],
            ["--ro-bind", "/s/dev/machine-id", "/etc/machine-id"]
        );
        let id = new_machine_id().unwrap();
        assert_eq!(id.len(), 33, "{id:?}");
        assert!(id
            .trim()
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(new_machine_id().unwrap(), id);
    }

    #[test]
    fn a_named_sandbox_gets_its_own_persistent_home() {
        let mut l = layout();
        l.sandbox_home = Some(PathBuf::from("/home/u/.local/state/vpn-profiles/work/home"));
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let start = got.iter().position(|a| a == "--bind").unwrap();
        assert_eq!(
            got[start..start + 3],
            [
                "--bind",
                "/home/u/.local/state/vpn-profiles/work/home",
                "/home/u"
            ]
        );
        // The home is a bind of the sandbox's own directory, not a tmpfs: the
        // only two tmpfs left are /tmp and the runtime directory.
        assert_eq!(got.iter().filter(|a| *a == "--tmpfs").count(), 2);
    }

    #[test]
    fn the_sockets_come_after_the_runtime_tmpfs_and_only_when_they_exist() {
        let mut l = layout();
        l.wayland = Some(PathBuf::from("/run/user/1000/wl-sandbox-42"));
        l.pulse = Some(PathBuf::from("/run/user/1000/pulse/native"));
        l.bus_proxy = Some(PathBuf::from("/tmp/sb/bus"));
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let start = got.iter().position(|a| a == "/run/user/1000").unwrap() - 1;
        let slice: Vec<&str> = got[start..start + 11].iter().map(String::as_str).collect();
        assert_eq!(
            slice,
            [
                "--tmpfs",
                "/run/user/1000",
                "--ro-bind",
                "/run/user/1000/wl-sandbox-42",
                "/run/user/1000/wl-sandbox-42",
                // pipewire is absent here and simply does not appear.
                "--ro-bind",
                "/run/user/1000/pulse/native",
                "/run/user/1000/pulse/native",
                "--bind",
                "/tmp/sb/bus",
                "/run/user/1000/bus",
            ]
        );
    }

    #[test]
    fn a_dead_dbus_proxy_costs_the_bus_and_not_the_program() {
        // The regression this port fixes: the shell bound the socket
        // unconditionally, bwrap failed with "Can't find source path" and the
        // program never started.
        let l = layout();
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        assert!(
            !got.iter().any(|a| a == "/run/user/1000/bus"),
            "a missing proxy must not be bound anywhere: {got:?}"
        );
        // …but the address still points into the runtime tmpfs, never at the
        // real session bus.
        let i = got
            .iter()
            .position(|a| a == "DBUS_SESSION_BUS_ADDRESS")
            .unwrap();
        assert_eq!(got[i + 1], "unix:path=/run/user/1000/bus");
    }

    #[test]
    fn the_gpu_nodes_are_dev_bind_try_right_after_dev() {
        let mut l = layout();
        l.dev_nodes = vec![
            PathBuf::from("/dev/dri"),
            PathBuf::from("/dev/nvidia0"),
            PathBuf::from("/dev/nvidiactl"),
        ];
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let start = got.iter().position(|a| a == "--dev").unwrap();
        let slice: Vec<&str> = got[start..start + 11].iter().map(String::as_str).collect();
        assert_eq!(
            slice,
            [
                "--dev",
                "/dev",
                "--dev-bind-try",
                "/dev/dri",
                "/dev/dri",
                "--dev-bind-try",
                "/dev/nvidia0",
                "/dev/nvidia0",
                "--dev-bind-try",
                "/dev/nvidiactl",
                "/dev/nvidiactl",
            ]
        );
    }

    #[test]
    fn mimeapps_is_read_only_and_lands_after_the_home() {
        let mut l = layout();
        l.mimeapps = Some(PathBuf::from("/home/u/.config/mimeapps.list"));
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let home = got.iter().position(|a| a == "--tmpfs").unwrap();
        let mime = got
            .iter()
            .position(|a| a == "/home/u/.config/mimeapps.list")
            .unwrap();
        assert!(mime > home, "the tmpfs would cover the file up");
        assert_eq!(got[mime - 1], "--ro-bind");
    }

    #[test]
    fn the_x11_permission_sets_display_and_the_filter_gets_a_number() {
        let mut l = layout();
        l.display = Some(":123".to_string());
        l.seccomp_fd = 7;
        let got = strs(&bwrap_args(&l, &argv(&["prog"])));
        let i = got.iter().position(|a| a == "DISPLAY").unwrap();
        assert_eq!(got[i - 1], "--setenv");
        assert_eq!(got[i + 1], ":123");
        let s = got.iter().position(|a| a == "--seccomp").unwrap();
        assert_eq!(got[s + 1], "7");
        // The filter must be in place before the namespaces are unshared, i.e.
        // before the trailing block bwrap applies last.
        assert!(s < got.iter().position(|a| a == "--unshare-pid").unwrap());
    }

    #[test]
    fn the_command_is_last_and_separated() {
        let got = strs(&bwrap_args(&layout(), &argv(&["sh", "-c", "echo -- hi"])));
        assert_eq!(got[got.len() - 4..], ["--", "sh", "-c", "echo -- hi"]);
    }

    // --- THE FILTER ---

    /// The sandbox's filter builds here, is a whole number of instructions
    /// and waits at its start for bwrap — and is close-on-exec, so that what
    /// `run` starts before bwrap does not inherit it.
    #[test]
    fn the_sandboxs_filter_is_a_program_on_a_private_descriptor() {
        use std::io::{Read, Seek};
        let mut file = seccomp_program().expect("the sandbox's filter did not build");
        assert_eq!(file.stream_position().unwrap(), 0, "not rewound for bwrap");
        let mut bpf = Vec::new();
        file.read_to_end(&mut bpf).unwrap();
        assert!(!bpf.is_empty() && bpf.len() % 8 == 0, "{} bytes", bpf.len());
        // SAFETY: fcntl(F_GETFD) on a descriptor this test owns.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "flags {flags}");
    }

    /// An empty program is no filter: bwrap would take it and filter nothing,
    /// so it is a refusal, never a sandbox without seccomp (fail-closed,
    /// 2026-09-27).
    #[test]
    fn an_empty_program_is_a_refusal_and_not_a_sandbox_without_a_filter() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("vz-empty-bpf-{}", std::process::id()));
        let empty = File::create(&path).unwrap();
        assert!(usable_program(empty).is_err());
        let mut one = File::create(&path).unwrap();
        one.write_all(&[0u8; 8]).unwrap();
        assert!(usable_program(one).is_ok());
        let _ = fs::remove_file(&path);
    }

    // --- THE REST ---

    #[test]
    fn flatpak_info_says_what_toolkits_look_for() {
        let text = flatpak_info("discord", 4242);
        assert_eq!(
            text,
            "[Application]\nname=vpnzone.app.discord\n\n[Instance]\ninstance-id=4242\n\
             session-bus-proxy=true\nsystem-bus-proxy=false\n"
        );
        // The two things a toolkit actually reads.
        assert!(text.starts_with("[Application]\n"));
        assert!(text.contains("\nname=vpnzone.app.discord\n"));
    }

    /// A program cannot take an installed Flatpak's id, and so its grants.
    #[test]
    fn the_portals_see_an_id_in_our_own_namespace() {
        assert_eq!(
            portal_app_id("org.mozilla.firefox"),
            "vpnzone.app.org.mozilla.firefox"
        );
        assert_eq!(portal_app_id("7zip"), "vpnzone.app._7zip");
        assert_eq!(portal_app_id("my-app.beta-1"), "vpnzone.app.my_app.beta-1");
        assert_eq!(portal_app_id(".."), "vpnzone.app.program");
        assert_eq!(portal_app_id("a b/c"), "vpnzone.app.a_b_c");
        assert!(portal_app_id(&"x".repeat(400)).len() <= 255);
    }

    #[test]
    fn display_numbers_stay_in_the_documented_range() {
        for seed in [0u64, 1, 399, 400, 12_345, u64::MAX] {
            let d = pick_display(seed);
            let n: u64 = d.strip_prefix(':').unwrap().parse().unwrap();
            assert!((100..500).contains(&n), "{d} is out of :100…:499");
        }
        assert_eq!(pick_display(0), ":100");
        assert_eq!(pick_display(399), ":499");
        assert_eq!(pick_display(400), ":100");
    }

    #[test]
    fn dev_nodes_are_dri_first_then_every_nvidia_node() {
        let dir = std::env::temp_dir().join(format!("vpn-zone-dev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("dri")).unwrap();
        for name in ["nvidiactl", "nvidia0", "nvidia-modeset", "null", "shm"] {
            fs::write(dir.join(name), "").unwrap();
        }
        let got: Vec<String> = dev_nodes(&dir)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            got,
            ["dri", "nvidia-modeset", "nvidia0", "nvidiactl"],
            "dri first, then the nvidia nodes in a stable order"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_machine_without_a_gpu_gets_no_dev_binds() {
        let dir = std::env::temp_dir().join(format!("vpn-zone-nodev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("null"), "").unwrap();
        assert!(dev_nodes(&dir).is_empty());
        assert!(dev_nodes(Path::new("/nonexistent/vpn-zone/dev")).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_x11_launcher_takes_the_display_and_the_command() {
        let a = X11Args::parse(&argv(&[
            "--xwayland",
            "/store/xwayland-satellite",
            ":123",
            "--",
            "wine",
            "notepad",
        ]))
        .unwrap();
        assert_eq!(a.xwayland, PathBuf::from("/store/xwayland-satellite"));
        assert_eq!(a.display, ":123");
        assert_eq!(a.cmd, argv(&["wine", "notepad"]));

        assert_eq!(
            X11Args::parse(&argv(&[":1", "wine"])),
            Err(ArgError::NoSeparator)
        );
        assert_eq!(
            X11Args::parse(&argv(&["--", "wine"])),
            Err(ArgError::MissingDisplay)
        );
        assert_eq!(
            X11Args::parse(&argv(&[":1", ":2", "--", "wine"])),
            Err(ArgError::ExtraArguments)
        );
    }

    /// A camera's nodes, for a launch let them: the directory of links
    /// first, then every `video<N>` and `media<N>` — nothing else.
    #[test]
    fn the_cameras_nodes_are_v4l_then_video_and_media() {
        let dir = std::env::temp_dir().join(format!("vpn-zone-cam-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("v4l")).unwrap();
        for name in ["video0", "media1", "videox", "video", "null", "snd"] {
            fs::write(dir.join(name), "").unwrap();
        }
        let got: Vec<String> = capture_nodes(&dir)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(got, ["v4l", "media1", "video0"]);
        let _ = fs::remove_dir_all(&dir);
        assert!(capture_nodes(Path::new("/nonexistent/vpn-zone/dev")).is_empty());
    }
}
