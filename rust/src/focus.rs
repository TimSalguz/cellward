//! Which launch the focused window belongs to: the network and the container
//! of the program in front (`docs/WINDOW-FRAME.md` §7б, §7в) — what the hotkey
//! menu acts on and what a panel shows.
//!
//! The compositor knows the window and the pid that opened its connection
//! (niri: `niri msg --json focused-window`; sway: the focused node of
//! `swaymsg -t get_tree`). vpn-zones knows its launches: the registry
//! (`crate::registry`) records the pid of each, and that pid is an ANCESTOR of
//! the window's — the launch becomes the program through wl-sandbox and
//! profile-run, and a program opens its windows from its own children too. So:
//! up the parent chain from the window's pid to a pid of the registry.
//!
//! **The network is the kernel's word, and only the kernel's.** It is the
//! network namespace of the window's own process, held against the host's (the
//! one this command runs in: a zone has no compositor IPC) and the zones' — a
//! user zone by its holder, checked by its start time (`crate::cli::zone_pid`),
//! a system zone by `/run/netns/vz-<name>`, which only root writes. The
//! registry is on disk: a record outlives its process, its pid comes round to
//! somebody else, and a program with the whole `$HOME` can write it
//! (`docs/LEAK-MODEL.md` §9). So it only ever adds the container and the
//! program — a record of a launch that is certainly still this process
//! (`crate::registry::launched`), and in the network the kernel says. A window
//! in the host's namespace is the host's, whatever any file claims. A namespace
//! that is none of these is not guessed at.
//!
//! A program that detached from its parent (a double fork, reparented to init)
//! is not found in the registry either: its network is known, its container is
//! not, and it is said so.
//!
//! A window cannot lie about its pid (the kernel's `SO_PEERCRED`), but a program
//! can call itself anything in its title and app id: nothing here trusts the
//! title, and the app id is only shown — cut clean — when nothing else names
//! the program.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::json::{self, Value};
use crate::registry;
use crate::tools::Tools;
pub(crate) mod paste;
pub(crate) mod record;
pub(crate) mod shot;

/// The focused window as the compositor tells it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Window {
    pub pid: i32,
    pub app_id: String,
    pub title: String,
}

/// The launch a window belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Launch {
    /// The network: a zone, `unconfined`, `offline`.
    pub zone: String,
    /// What was chosen for the container (`sb:<name>`, `__fs__`, a profile,
    /// empty for the main one); `None` when only the network is known.
    pub selector: Option<String>,
    /// The program's key — the registry file, the picker's `--id`.
    pub program: Option<String>,
}

/// The window of `niri msg --json focused-window`.
pub fn window_from_niri(v: &Value) -> Option<Window> {
    Some(Window {
        pid: i32::try_from(v.get("pid")?.as_i64()?).ok()?,
        app_id: v
            .get("app_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        title: v
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}

/// The focused window of `swaymsg -t get_tree`: the node with `focused`, where
/// a window is a node with a pid.
pub fn window_from_sway(v: &Value) -> Option<Window> {
    if v.get("focused").and_then(Value::as_bool) == Some(true) {
        if let Some(pid) = v.get("pid").and_then(Value::as_i64) {
            return Some(Window {
                pid: i32::try_from(pid).ok()?,
                app_id: v
                    .get("app_id")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        v.get("window_properties")
                            .and_then(|p| p.get("class"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("")
                    .to_owned(),
                title: v
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
        }
    }
    ["nodes", "floating_nodes"]
        .iter()
        .filter_map(|k| v.get(k).and_then(Value::as_array))
        .flatten()
        .find_map(window_from_sway)
}

/// Which compositor answers here, by the variable its IPC socket is named in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compositor {
    Niri,
    Sway,
}

pub fn compositor() -> Option<Compositor> {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("NIRI_SOCKET") {
        Some(Compositor::Niri)
    } else if set("SWAYSOCK") {
        Some(Compositor::Sway)
    } else {
        None
    }
}

fn run_json(program: &str, args: &[&str]) -> Result<Value, String> {
    let out = Command::new(program)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} {} failed", args.join(" ")));
    }
    json::parse(String::from_utf8_lossy(&out.stdout).trim())
}

/// The focused window, or `None` when nothing has the focus.
pub fn focused_window() -> Result<Option<Window>, String> {
    match compositor() {
        Some(Compositor::Niri) => {
            run_json("niri", &["msg", "--json", "focused-window"]).map(|v| window_from_niri(&v))
        }
        Some(Compositor::Sway) => {
            run_json("swaymsg", &["-t", "get_tree", "-r"]).map(|v| window_from_sway(&v))
        }
        None => {
            Err("композитор не отвечает: нужен niri (NIRI_SOCKET) или sway (SWAYSOCK)".to_owned())
        }
    }
}

/// The parent of a process, from `/proc/<pid>/status`.
fn parent(pid: i32) -> Option<i32> {
    crate::sys::parent_of(pid)
}

fn netns(pid: &str) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/ns/net"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Every launch of the registry by its pid: `(container dir, program, record)`.
fn registry_index(running: &Path) -> HashMap<i32, (String, String, registry::Record)> {
    let mut index = HashMap::new();
    for dir in registry::dirs(running) {
        let container = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for file in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let program = file.file_name().to_string_lossy().into_owned();
            if program.starts_with('.') {
                continue;
            }
            let Ok(text) = fs::read_to_string(file.path()) else {
                continue;
            };
            for record in text.lines().filter_map(registry::parse_record) {
                index.insert(record.pid, (container.clone(), program.clone(), record));
            }
        }
    }
    index
}

/// Which of our networks the namespace `ns` (`net:[…]`) is: the host's, a user
/// zone's, a container's instance's (the network it runs in), a system
/// zone's. `None` for any other.
fn network_of(state: &Path, ns: &str) -> Option<String> {
    if netns("self").as_deref() == Some(ns) {
        return Some(crate::launch::UNCONFINED.to_owned());
    }
    if let Some(network) = crate::place::network_of_netns(state, ns) {
        return Some(network);
    }
    for entry in fs::read_dir(state).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(zone_pid) = crate::cli::zone_pid(state, &name) else {
            continue;
        };
        if netns(&zone_pid.to_string()).as_deref() == Some(ns) {
            return Some(name.to_string_lossy().into_owned());
        }
    }
    crate::system::zone_of_netns(ns)
}

/// Whether `pid` is the supervisor of a launch behind the Wayland proxy
/// (`crate::wl_proxy`), and if so, the launch's network.
enum Proxied {
    No,
    /// The supervisor's program is in this network.
    Yes(String),
    /// A supervisor whose program's network cannot be told.
    Unknown,
}

/// A window behind the proxy has the SUPERVISOR's pid: upstream, the
/// supervisor (`wl-sandbox`, the pid of the registry record) makes the
/// connection the compositor takes the pid from, for every window of its
/// launch. It runs on the host, so its own namespace says nothing of the
/// program's. The kernel still does: its children are the program and the
/// orphans it adopted — in the program's network — and the proxy (not
/// dumpable, its namespace unread; and not counted). That network, when they
/// all agree on one we know; a nested one (a browser's sandbox) is not
/// counted, and two is not guessed between.
///
/// Known by its name ([`crate::wl_proxy::SUPERVISOR_NAME`]) — and not by
/// that alone, since a name is anybody's (review 2026-09-25): a process in a
/// zone's own namespace is taken by that namespace, whatever it is called;
/// one on the host counts only when the kernel says it runs our own
/// `vpn-zone-core` (`core`) and it is a launch on record. A host process that
/// merely calls itself so — one an ordinary zone started through
/// `systemd --user`, with a child put into that zone — gets no network at all
/// instead of its children's: its windows are its own, and they must not wear
/// the zone's label. A real supervisor passes on only the connections of its
/// own launch (`crate::wl_proxy`), and no process below it in a zone can bring
/// a host process into its subtree — so its children's network is its
/// windows'. After an update of the package a supervisor started before it
/// runs the old file: its windows show no network until the program is
/// started again — the safe way round.
///
/// Nor is the supervisor's own `systemd-run` counted, while it hands a
/// window menu of the frame's buttons to the manager (`crate::wl_proxy`):
/// a child in the host's network running `starter`, the manifest's
/// `systemd-run` (review 2026-09-27: one at a time, a moment long — and the
/// menu it starts looks at this launch at that very moment) — or, with
/// `--wait`, for as long as a notice of a request for the focus is up
/// (`crate::wl_focus`). No process of a zone is in the host's network, so
/// none of the launch's program is taken for it; and leaving a child out
/// never makes a network of none.
fn proxied(state: &Path, core: &Path, starter: Option<&Path>, pid: i32) -> Proxied {
    if comm(pid) != crate::wl_proxy::SUPERVISOR_NAME {
        return Proxied::No;
    }
    let own = netns(&pid.to_string()).and_then(|ns| network_of(state, &ns));
    if own.is_some_and(|zone| zone != crate::launch::UNCONFINED) {
        return Proxied::No;
    }
    if !runs_core(pid, core) || !registry::launched(&state.join(".running"), pid) {
        return Proxied::Unknown;
    }
    let host = netns("self");
    // A launch into a container's instance has its waiter for a child
    // (`crate::enter`): not dumpable, its namespace is nobody's to read —
    // its children, the program, are what counts then (as below it no
    // process can bring a host process in either).
    let programs = children(pid)
        .into_iter()
        .filter(|&child| comm(child) != crate::wl_proxy::PROCESS_NAME)
        .flat_map(|child| match netns(&child.to_string()) {
            Some(_) => vec![child],
            None => children(child),
        });
    let networks = programs
        .filter(|&child| {
            !starter.is_some_and(|starter| {
                netns(&child.to_string()) == host && runs_core(child, starter)
            })
        })
        .filter_map(|child| network_of(state, &netns(&child.to_string())?));
    match one_network(networks) {
        Some(zone) => Proxied::Yes(zone),
        None => Proxied::Unknown,
    }
}

fn comm(pid: i32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim_end().to_owned())
        .unwrap_or_default()
}

/// The one network all of these are in; `None` for none or several.
fn one_network(networks: impl IntoIterator<Item = String>) -> Option<String> {
    let mut networks = networks.into_iter();
    let first = networks.next()?;
    networks.all(|n| n == first).then_some(first)
}

fn children(pid: i32) -> Vec<i32> {
    crate::sys::children_of(pid)
}

/// Whether `pid` runs our own `vpn-zone-core` (`core`, as the tools manifest
/// names it) — or another file of the manifest: the file the kernel
/// executed, which a process cannot rename.
/// Readable for a process of the same user that is dumpable, as the
/// supervisor is.
fn runs_core(pid: i32, core: &Path) -> bool {
    let (Ok(exe), Ok(core)) = (
        fs::read_link(format!("/proc/{pid}/exe")),
        fs::canonicalize(core),
    ) else {
        return false;
    };
    exe == core
}

/// The launch of the process `pid`: its network by its namespace, its
/// container and program by the nearest launch up its parent chain — when that
/// launch is certainly still running and in the same network. A window of a
/// program behind the Wayland proxy has its supervisor's pid, whose network is
/// its children's ([`proxied`]); `core` is our `vpn-zone-core`, the file a
/// supervisor runs.
pub fn launch_of(state: &Path, core: &Path, pid: i32) -> Option<Launch> {
    launch_with(state, core, None, pid)
}

/// [`launch_of`] as the tools manifest has our files: the supervisor's
/// `systemd-run` starting a window menu is not taken for the launch's.
pub fn launch_with_tools(tools: &Tools, pid: i32) -> Option<Launch> {
    launch_with(&tools.state, &tools.core, Some(&tools.systemd_run), pid)
}

fn launch_with(state: &Path, core: &Path, starter: Option<&Path>, pid: i32) -> Option<Launch> {
    let zone = match proxied(state, core, starter, pid) {
        Proxied::No => network_of(state, &netns(&pid.to_string())?)?,
        Proxied::Yes(zone) => zone,
        Proxied::Unknown => return None,
    };
    let running = state.join(".running");
    let index = registry_index(&running);
    let mut at = pid;
    for _ in 0..64 {
        if let Some((_, program, record)) = index.get(&at) {
            // The user's own launch: one a program in a zone asked for runs
            // under an id of that program's choosing, and would get the user's
            // label for it and the "pin" and "restart" entries.
            if registry::launched_here(&running, at) {
                if record.zone == zone {
                    return Some(Launch {
                        zone,
                        selector: Some(record.selector.clone()),
                        program: Some(program.clone()),
                    });
                }
                // The nearest launch is somewhere else than the kernel says —
                // a program entered by hand into another network: its network
                // is known, its container is not.
                break;
            }
        }
        match parent(at) {
            Some(p) if p > 1 => at = p,
            _ => break,
        }
    }
    Some(Launch {
        zone,
        ..Launch::default()
    })
}

/// A name a program gave itself, fit to be shown: no control characters (a
/// line break would start a line of its own in a dialog), not endless.
fn shown(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !reorders(*c))
        .take(80)
        .collect()
}

/// Invisible characters that change the order text is shown in, or hide in
/// it: bidi marks, embeddings, isolates, zero-width joiners and spaces. With
/// them a name can make the network after it read as something else.
pub(crate) fn reorders(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Text for a markup parser: waybar reads `text` and `tooltip` as Pango
/// markup, and a container or a program is named by people and programs.
fn markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The network as a person says it.
pub fn zone_words(zone: &str) -> String {
    match zone {
        crate::launch::UNCONFINED => "без изоляции и без VPN".to_owned(),
        crate::launch::HOST => "сеть хоста".to_owned(),
        "offline" => "без сети".to_owned(),
        zone => zone.to_owned(),
    }
}

/// "сеть nl", "без сети", "сеть хоста" — the network in a sentence.
fn net_phrase(zone: &str) -> String {
    match zone {
        crate::launch::UNCONFINED | crate::launch::HOST | "offline" => zone_words(zone),
        zone => format!("сеть {zone}"),
    }
}

/// "в сети nl", "без сети", "без изоляции и без VPN" — where a program runs.
fn in_net(zone: &str) -> String {
    match zone {
        crate::launch::UNCONFINED | "offline" => zone_words(zone),
        zone => format!("в сети {zone}"),
    }
}

/// The program's name as the picker last showed it, or its key.
fn label(state: &Path, program: &str) -> String {
    crate::cli::read_setting(&state.join(".labels").join(program))
        .unwrap_or_else(|| program.to_owned())
}

/// The program of a window as a person knows it: its label, or else the app
/// id it gave itself, or else its pid.
fn window_name(state: &Path, window: &Window, launch: Option<&Launch>) -> String {
    launch
        .and_then(|l| l.program.as_deref())
        .map(|p| label(state, p))
        .map(|l| shown(&l))
        .unwrap_or_else(|| {
            // The window's own name, in quotes: nothing vouches for it.
            let app_id = shown(&window.app_id);
            if app_id.is_empty() {
                format!("pid {}", window.pid)
            } else {
                format!("«{app_id}»")
            }
        })
}

/// One line for a person.
pub fn describe(state: &Path, window: &Window, launch: Option<&Launch>) -> String {
    let name = window_name(state, window, launch);
    match launch {
        None => format!("{name}: сеть не известна — не хост и не подключение cellward"),
        Some(l) => {
            let container = match &l.selector {
                Some(s) => crate::picker::container_label(s),
                None => "контейнер не известен".to_owned(),
            };
            format!("{name}: {}, контейнер: {container}", net_phrase(&l.zone))
        }
    }
}

/// `{"zone":…,"container":…,"program":…,"label":…,"pid":…,"app_id":…}`, or
/// `{"window":null}` with nothing focused.
pub fn to_json(state: &Path, window: Option<&Window>, launch: Option<&Launch>) -> String {
    let Some(w) = window else {
        return "{\"window\":null}".to_owned();
    };
    let opt = |v: Option<&str>| v.map_or("null".to_owned(), json::quote);
    let program = launch.and_then(|l| l.program.as_deref());
    format!(
        "{{\"pid\":{},\"app_id\":{},\"zone\":{},\"container\":{},\"program\":{},\"label\":{}}}",
        w.pid,
        json::quote(&w.app_id),
        opt(launch.map(|l| l.zone.as_str())),
        opt(launch.and_then(|l| l.selector.as_deref())),
        opt(program),
        opt(program.map(|p| label(state, p)).as_deref()),
    )
}

/// One line for a status bar (waybar's `return-type: json`): the text, a
/// tooltip, and a class a style sheet can colour by zone.
pub fn bar_line(state: &Path, window: Option<&Window>, launch: Option<&Launch>) -> String {
    let (text, class) = match launch {
        None if window.is_none() => (String::new(), "none".to_owned()),
        None => ("?".to_owned(), "unknown".to_owned()),
        Some(l) => {
            let container = l
                .selector
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| format!(" · {}", crate::picker::container_label(s)))
                .unwrap_or_default();
            (
                format!("{}{container}", zone_words(&l.zone)),
                format!("zone-{}", l.zone),
            )
        }
    };
    let tooltip = window
        .map(|w| describe(state, w, launch))
        .unwrap_or_default();
    format!(
        "{{\"text\":{},\"tooltip\":{},\"class\":{}}}",
        json::quote(&markup(&text)),
        json::quote(&markup(&tooltip)),
        json::quote(&class)
    )
}

/// `vpn-zone focused [--json | --bar | --watch]`.
pub fn run(tools: &Tools, args: &[OsString]) -> u8 {
    let flag = args.first().and_then(|a| a.to_str()).unwrap_or("");
    if flag == "--watch" {
        return watch(tools);
    }
    let window = match focused_window() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("cellward focused: {e}");
            return 1;
        }
    };
    let launch = window
        .as_ref()
        .and_then(|w| launch_with_tools(tools, w.pid));
    match flag {
        "--json" => println!(
            "{}",
            to_json(&tools.state, window.as_ref(), launch.as_ref())
        ),
        "--bar" => println!(
            "{}",
            bar_line(&tools.state, window.as_ref(), launch.as_ref())
        ),
        "" => match &window {
            Some(w) => println!("{}", describe(&tools.state, w, launch.as_ref())),
            None => println!("нет окна в фокусе"),
        },
        other => {
            eprintln!("cellward focused [--json | --bar | --watch], не {other}");
            return 1;
        }
    }
    0
}

/// A bar line every time the focus moves: the compositor's event stream, and
/// a line printed only when it changed.
fn watch(tools: &Tools) -> u8 {
    let (program, args): (&str, &[&str]) = match compositor() {
        Some(Compositor::Niri) => ("niri", &["msg", "--json", "event-stream"]),
        Some(Compositor::Sway) => (
            "swaymsg",
            &["-t", "subscribe", "-m", "[\"window\",\"workspace\"]"],
        ),
        None => {
            eprintln!("cellward focused --watch: нужен niri или sway");
            return 1;
        }
    };
    let mut child = match Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cellward focused --watch: {program}: {e}");
            return 1;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        return 1;
    };
    let mut last = String::new();
    let mut show = || {
        let window = focused_window().ok().flatten();
        let launch = window
            .as_ref()
            .and_then(|w| launch_with_tools(tools, w.pid));
        let line = bar_line(&tools.state, window.as_ref(), launch.as_ref());
        if line != last {
            println!("{line}");
            last = line;
        }
    };
    show();
    for _ in BufReader::new(stdout).lines().map_while(Result::ok) {
        show();
    }
    let _ = child.wait();
    0
}

/// What "always" is for the program of a window: the network is its
/// container's, never the program's (`docs/PERMISSIONS.md` §11.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// A container with no network yet: bind it to the one it runs in.
    Bind(String),
    /// A container bound here (not in Nix): unbind it, and its network is
    /// asked at its next launch.
    Unbind { container: String, network: String },
    /// The main home: pin this program's network without making a container.
    Main,
    /// Nothing to pin: a throwaway container, a network declared in Nix, a
    /// launch not known.
    Nothing,
}

/// [`Pin`] for a launch.
pub fn pin_of(tools: &Tools, launch: &Launch) -> Pin {
    use crate::container::{Network, Source};
    match launch.selector.as_deref() {
        Some("") => Pin::Main,
        Some(selector) => match crate::container::load(tools, selector) {
            Some(c) => match (&c.network.value, c.network.source) {
                (_, Source::Nix) => Pin::Nothing,
                (Network::Ask, _) => Pin::Bind(c.name),
                (Network::Named(network), _) => Pin::Unbind {
                    network: network.clone(),
                    container: c.name,
                },
            },
            None => Pin::Nothing,
        },
        None => Pin::Nothing,
    }
}

/// What the person said no to for `launch`'s program in its container —
/// its network, its microphone, its camera —, each an entry of the window's
/// menu that
/// has it asked again (the owner, docs/PERMISSIONS.md §11.15: not asked
/// until it is changed in the window's ☰). Only the local record's words:
/// Nix's are Nix's to change.
pub fn refused_entries(
    tools: &Tools,
    label: &str,
    launch: Option<&Launch>,
) -> Vec<(String, String, bool)> {
    let Some((record, program)) = refused_record(tools, launch) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // The program's own network rule, where Nix said nothing of it: what it
    // is not yet, and back to asked.
    let rules = crate::netrules::Rules::load(&tools.config, &record);
    let rule = rules
        .programs
        .iter()
        .find(|(p, _, _)| *p == program)
        .map(|(_, verdict, source)| (*verdict, *source));
    // Offline there is no network to allow; «без изоляции» has it always.
    let networked = launch.is_some_and(|l| l.zone != "offline");
    if networked
        && !rule.is_some_and(|(_, source)| source == crate::container::Source::Nix)
        && record != crate::container::OPEN_RECORD
    {
        use crate::verdicts::Verdict;
        if rule.map(|(v, _)| v) != Some(Verdict::Allow) {
            out.push((
                "net-allow".to_owned(),
                format!("Сеть «{label}»: всегда разрешать"),
                false,
            ));
        }
        if rule.map(|(v, _)| v) != Some(Verdict::Deny) {
            out.push((
                "net-deny".to_owned(),
                format!("Сеть «{label}»: всегда запрещать"),
                false,
            ));
        }
        if rule.is_some() {
            out.push((
                "net-ask".to_owned(),
                format!("Сеть «{label}»: снова спрашивать"),
                false,
            ));
        }
    }
    if crate::microphone::denied(&tools.config, &record, &program) {
        out.push((
            "mic-ask".to_owned(),
            format!("Снова спрашивать о микрофоне для «{label}»"),
            false,
        ));
    }
    if crate::microphone::denied_as(&tools.config, &record, crate::camask::DENIED, &program) {
        out.push((
            "cam-ask".to_owned(),
            format!("Снова спрашивать о камере для «{label}»"),
            false,
        ));
    }
    out
}

/// The record of `launch`'s container: the real home's, a container's;
/// none for a throwaway's or a launch not known.
fn container_record(tools: &Tools, launch: Option<&Launch>) -> Option<String> {
    match launch?.selector.as_deref()? {
        "" => Some(crate::container::MAIN_RECORD.to_owned()),
        selector => crate::container::load(tools, selector).map(|c| c.name),
    }
}

/// The clipboard history of `launch`'s container (`crate::clip`): its
/// record's, as the launch told it to the history; none for a throwaway
/// container, whose copies are not kept, or a launch not known.
fn clip_history(tools: &Tools, launch: Option<&Launch>) -> Option<String> {
    let selector = launch?.selector.as_deref()?;
    if crate::launch::throwaway_of(selector).is_some() {
        return None;
    }
    container_record(tools, launch).filter(|r| r != crate::container::OPEN_RECORD)
}

/// The clipboard history's socket (`cellward-clip daemon`).
fn clip_socket() -> std::path::PathBuf {
    crate::broker::runtime_dir().join("cellward-clip.sock")
}

/// One request to the clipboard history: its answer's first line.
fn ask_clip(request: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(clip_socket())
        .map_err(|e| format!("история буфера не отвечает: {e}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut answer = String::new();
    let _ = stream.take(4096).read_to_string(&mut answer);
    Ok(answer.lines().next().unwrap_or_default().to_owned())
}

/// `cellward clip-window --pid <launch>` and the menu's «Вставить из
/// истории»: the history's window for the person to choose an entry in
/// (`vpn-zone-window clip`); the entry chosen made the selection by the
/// history (`select`), and pasted into the launch — its proxy presses
/// Shift+Insert for its program (`crate::wl_proxy::PASTE_ASK`). Nothing of the
/// history goes anywhere but where the person chose it to.
///
/// `--entry <history> <id>`: that entry, without the window — for scripts.
pub fn clip_window(tools: &Tools, args: &[OsString]) -> u8 {
    let (pid, entry) = match parse_clip_args(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let launch = launch_with_tools(tools, pid);
    let label = window_name(
        &tools.state,
        &Window {
            pid,
            ..Window::default()
        },
        launch.as_ref(),
    );
    if let Some((history, id)) = entry {
        return paste_entry(tools, pid, &label, &history, &id);
    }
    match clip_history(tools, launch.as_ref()) {
        Some(history) => paste_from_history(tools, pid, &label, &history),
        None => {
            crate::dialog::notify(
                &tools.notify_send,
                None,
                "5000",
                &label,
                "У этой программы нет истории буфера обмена: разовый контейнер или запуск не через cellward",
            );
            0
        }
    }
}

/// `--pid <pid> [--entry <history> <id>]`.
fn parse_clip_args(args: &[OsString]) -> Result<(i32, Option<(String, String)>), String> {
    let usage = "cellward clip-window --pid <pid> [--entry <история> <номер>]";
    let words: Vec<&str> = args
        .iter()
        .map(|a| a.to_str().ok_or(usage))
        .collect::<Result<_, _>>()?;
    let pid = match words.as_slice() {
        ["--pid", pid, ..] => pid.parse::<i32>().ok().filter(|p| *p > 0).ok_or(usage)?,
        _ => return Err(usage.to_owned()),
    };
    match &words[2..] {
        [] => Ok((pid, None)),
        ["--entry", history, id]
            if crate::clip::valid_entry_history(history) && id.parse::<u64>().is_ok() =>
        {
            Ok((pid, Some(((*history).to_owned(), (*id).to_owned()))))
        }
        _ => Err(usage.to_owned()),
    }
}

/// What the module says of the history's window (`clipboard.window.*`,
/// `declared/clip-window`): its flags.
fn clip_window_settings(state: &Path) -> Vec<String> {
    let text = fs::read_to_string(state.join("declared/clip-window")).unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once(' '))
        .filter(|(k, v)| {
            matches!(*k, "lines" | "image-lines")
                && v.parse::<u32>().is_ok_and(|n| (1..=30).contains(&n))
        })
        .flat_map(|(k, v)| [format!("--{k}"), v.to_owned()])
        .collect()
}

fn paste_from_history(tools: &Tools, pid: i32, label: &str, history: &str) -> u8 {
    let notify = |body: &str| {
        crate::dialog::notify(&tools.notify_send, None, "5000", label, body);
    };
    let mut command = Command::new(&tools.window);
    if let Some(instance) = private_clipboard_scope(tools, pid) {
        command.args(["clip", "--clipboard-instance", &instance]);
    } else {
        if !shared_host_clipboard(tools, pid) {
            notify("Не удалось подтвердить приватный буфер этого окна. Перезапустите приложение через обновлённый Cellward.");
            return 1;
        }
        command.arg("clip");
    }
    let out = command
        .args(["--history", history, "--launch"])
        .arg(pid.to_string())
        .args(clip_window_settings(&tools.state))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output();
    let out = match out {
        Ok(out) if out.status.success() => out,
        Ok(_) => return 0,
        Err(e) => {
            notify(&format!("Окно истории буфера не открылось: {e}"));
            return 1;
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let Some((from, id)) = text.lines().find_map(|l| {
        let mut words = l.split('\t');
        match (words.next(), words.next(), words.next(), words.next()) {
            (Some("paste"), Some(h), Some(id), None)
                if crate::clip::valid_entry_history(h) && id.parse::<u64>().is_ok() =>
            {
                Some((h.to_owned(), id.to_owned()))
            }
            _ => None,
        }
    }) else {
        return 0;
    };
    paste_entry(tools, pid, label, &from, &id)
}

/// Entry `id` of `history` made the selection, and pasted into the launch.
fn paste_entry(tools: &Tools, pid: i32, label: &str, from: &str, id: &str) -> u8 {
    let notify = |body: &str| {
        crate::dialog::notify(&tools.notify_send, None, "5000", label, body);
    };
    let request = match private_clipboard_scope(tools, pid) {
        Some(instance) => format!("copy-to\t{from}\t{id}\t{instance}\n"),
        None => {
            if !shared_host_clipboard(tools, pid) {
                notify("Приватный буфер этого окна не подтверждён; буфер хоста не изменён. Перезапустите приложение через обновлённый Cellward.");
                return 1;
            }
            format!("select\t{from}\t{id}\n")
        }
    };
    match ask_clip(&request) {
        Ok(answer) if answer == "ok" => {}
        Ok(answer) => {
            notify(&format!(
                "История буфера: {}",
                answer.strip_prefix("error\t").unwrap_or(&answer)
            ));
            return 1;
        }
        Err(e) => {
            notify(&e);
            return 1;
        }
    }
    if !paste_into(pid) {
        notify("Запись в буфере обмена — вставьте её сами: окна программы не нашлось");
    }
    0
}

fn clipboard_args(tools: &Tools, pid: i32) -> Option<crate::wl_sandbox::Args> {
    if !runs_core(pid, Path::new(&tools.core)) {
        return None;
    }
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let words: Vec<_> = bytes.split(|b| *b == 0).filter(|w| !w.is_empty()).collect();
    let at = words.iter().position(|w| *w == b"wl-sandbox")?;
    let args: Vec<OsString> = words[at + 1..]
        .iter()
        .map(|w| Some(OsString::from(std::str::from_utf8(w).ok()?)))
        .collect::<Option<_>>()?;
    crate::wl_sandbox::Args::parse(&args).ok()
}

fn shared_host_clipboard(tools: &Tools, pid: i32) -> bool {
    clipboard_args(tools, pid).is_some_and(|args| args.shares_host_clipboard())
}

/// Read the immutable scope from our actual host-side supervisor, never
/// infer a live instance from the current network or a history tab.
fn private_clipboard_scope(tools: &Tools, pid: i32) -> Option<String> {
    let held = crate::sys::pidfd_open(pid)?;
    let parsed = clipboard_args(tools, pid)?;
    if shared_host_clipboard(tools, pid) {
        return None;
    }
    let scope = match parsed.clipboard_scope {
        Some((scope, _, _)) => scope,
        None if parsed.zone == crate::wl_sandbox::NO_ZONE && parsed.proxy => {
            crate::wl_sandbox::unconfined_clipboard_scope_id(pid)
        }
        None => return None,
    };
    use std::os::fd::AsFd;
    crate::clipboard_endpoint::alive(held.as_fd()).then_some(scope)
}

/// The launch of supervisor `pid` asked to paste ([`crate::wl_proxy::PASTE_ASK`]):
/// whether its proxy took it.
fn paste_into(pid: i32) -> bool {
    use std::io::{Read, Write};
    let path = crate::wl_proxy::ask_path(&crate::broker::runtime_dir(), pid);
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    if stream.write_all(&crate::wl_proxy::paste_request()).is_err() {
        return false;
    }
    let mut answer = [0u8; 1];
    matches!(stream.read(&mut answer), Ok(1)) && answer[0] == crate::wl_proxy::ASK_YES
}

/// The record of `launch`'s container, and its program's key.
fn refused_record(tools: &Tools, launch: Option<&Launch>) -> Option<(String, String)> {
    let l = launch?;
    let program = l.program.clone()?;
    let record = match l.selector.as_deref()? {
        "" => crate::container::MAIN_RECORD.to_owned(),
        selector => crate::container::load(tools, selector)?.name,
    };
    Some((record, program))
}

/// The tag of a heading of the menu: a line that is no entry
/// (`crate::window::HEADING`).
const HEADING: &str = crate::window::HEADING;

/// What the menu is to show of a window's container besides what its launch
/// says: its name as a heading says it (none: not known, a throwaway's),
/// whether its permissions can be changed here, and the program's own
/// entries ([`refused_entries`]).
#[derive(Debug, Clone, Default)]
pub struct MenuParts {
    pub container: Option<String>,
    pub perms: bool,
    /// The container keeps a clipboard history, and the history runs.
    pub clip: bool,
    /// The frame's settings offered (`crate::frame_window`).
    pub frame: bool,
    pub program: Vec<(String, String, bool)>,
}

/// The entries of the hotkey menu for the program of a window: `(tag, label,
/// danger)`, in three parts under their headings — the program alone, its
/// container (every program of it), its network (every program of that) —
/// so that what is changed for whom is said where it is chosen (the owner,
/// 2026-10-15).
pub fn menu_entries(
    label: &str,
    launch: Option<&Launch>,
    pin: &Pin,
    parts: &MenuParts,
) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let entry = |tag: &str, text: String, danger: bool| (tag.to_owned(), text, danger);
    out.push(entry(HEADING, format!("Программа «{label}»"), false));
    // The real home's "always" is the program's: it moves to a container of
    // its own network, nobody else does.
    if let (Some(l), Pin::Main) = (launch.filter(|l| l.program.is_some()), pin) {
        out.push(entry(
            "pin",
            format!(
                "Всегда запускать «{label}» в настоящем доме {}",
                in_net(&l.zone)
            ),
            false,
        ));
    }
    out.extend(parts.program.iter().cloned());
    if parts.clip {
        out.push(entry(
            "clip",
            "Вставить из истории буфера обмена…".to_owned(),
            false,
        ));
    }
    if launch.is_some_and(|l| l.program.is_some()) {
        out.push(entry(
            "restart",
            format!("Закрыть «{label}» и запустить снова — выбрать сеть и контейнер…"),
            true,
        ));
    }
    out.push(entry("close", format!("Закрыть «{label}»"), true));
    let mut container = Vec::new();
    if parts.perms {
        container.push(entry(
            "perms",
            "Разрешения: X-сервер, камера, микрофон, экран, сеть, фокус…".to_owned(),
            false,
        ));
    }
    if let Some(l) = launch.filter(|l| l.program.is_some()) {
        match pin {
            Pin::Unbind {
                container: name,
                network,
            } => container.push(entry(
                "unpin",
                format!(
                    "Спрашивать сеть контейнера «{name}» при запуске (сейчас всегда {})",
                    in_net(network)
                ),
                false,
            )),
            Pin::Bind(name) => container.push(entry(
                "pin",
                format!("Контейнер «{name}» — всегда {}", in_net(&l.zone)),
                false,
            )),
            Pin::Main | Pin::Nothing => {}
        }
    }
    if !container.is_empty() {
        let heading = match &parts.container {
            Some(name) => format!("{name} — для всех его программ"),
            None => "Контейнер — для всех его программ".to_owned(),
        };
        out.push(entry(HEADING, heading, false));
        out.extend(container);
    }
    if let Some(l) = launch.filter(|l| l.zone != crate::launch::UNCONFINED && l.zone != "offline") {
        out.push(entry(
            HEADING,
            format!("Сеть «{}» — для всех её программ", l.zone),
            false,
        ));
        out.push(entry(
            "kill-zone",
            format!(
                "Оборвать сеть {}: все её программы останутся без сети",
                l.zone
            ),
            true,
        ));
    }
    if parts.frame {
        out.push(entry(HEADING, "Рамка — для всех окон".to_owned(), false));
        out.push(entry(
            "frame",
            "Вид рамки: толщина, скругления, цвет сети и контейнера…".to_owned(),
            false,
        ));
    }
    out
}

/// Ask with the launch window in its menu mode, or with a kdialog menu where
/// the window is missing. The chosen tag.
fn ask_menu(tools: &Tools, menu: &crate::window::Menu) -> Option<String> {
    if !tools.window.as_os_str().is_empty() {
        if let Ok(mut child) = Command::new(&tools.window)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = std::io::Write::write_all(
                    &mut stdin,
                    crate::window::render_menu(menu).as_bytes(),
                );
            }
            let out = child.wait_with_output().ok()?;
            if !out.status.success() {
                return None;
            }
            return crate::window::parse_menu_reply(&String::from_utf8_lossy(&out.stdout));
        }
    }
    let mut argv: Vec<OsString> = vec![
        "--title".into(),
        menu.title.clone().into(),
        "--menu".into(),
        // kdialog shows it in a QLabel, which takes `<` for rich text: a
        // window's own name must not restyle, or hide, what follows it.
        menu.notes
            .join("\n")
            .replace('<', "‹")
            .replace('>', "›")
            .replace('&', "＆")
            .into(),
    ];
    // kdialog has no headings: their entries go without them.
    for (tag, label, _) in menu.actions.iter().filter(|(t, _, _)| t != HEADING) {
        argv.push(tag.into());
        argv.push(label.into());
    }
    crate::dialog::ask(&tools.kdialog, &argv)
}

/// When a restart asks what to do about a program still closing. Only that:
/// no clock decides — the program closing does, or the person.
const SAY_CLOSING_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

/// A program asked to close for a restart that has not closed yet: the
/// person decides, while it goes on closing (it may be asking whether to
/// save). Asked in the launch window as a guarded question
/// (`crate::window`): nothing is taken until the person has been still with
/// it in view; kdialog only where there is no window — there a "close now"
/// sooner than [`crate::dialog::TOO_FAST`] after its start is taken for a
/// stray key, and the question comes again. Enter — the default — cancels
/// the restart, which is always safe; "close now" kills it, and what is
/// unsaved is lost; Esc (or closing the question) waits for it, and the
/// restart follows. The program closing
/// meanwhile answers the question: it goes. `true`: it closed, and the
/// restart goes on — its launch window asks, and can be closed.
fn closed_after_all(tools: &Tools, label: &str, program: &OwnedFd) -> bool {
    let shown = label.replace('<', "‹").replace('>', "›").replace('&', "＆");
    let text = format!(
        "«{shown}» ещё не закрылась — может быть, спрашивает, сохранить ли. \
         «Ждать» (Esc): перезапуск будет, когда она закроется."
    );
    let pollin = |fd: &OwnedFd| libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // In the launch window first, guarded (`crate::window::question`): a
    // press counts only after the person has been still with the question in
    // view — the dangerous answer too. kdialog where there is no window, and
    // there a press sooner than `dialog::TOO_FAST` after its start is taken
    // for a stray key and asked again.
    let menu = crate::window::Menu {
        title: crate::dialog::APP.to_owned(),
        notes: text.lines().map(str::to_owned).collect(),
        actions: vec![
            ("cancel".to_owned(), "Отменить перезапуск".to_owned(), false),
            ("wait".to_owned(), "Ждать".to_owned(), false),
            ("kill".to_owned(), "Закрыть сразу".to_owned(), true),
        ],
        guard_ms: crate::dialog::TOO_FAST.as_millis() as u64,
        ..Default::default()
    };
    loop {
        let asked = std::time::Instant::now();
        let (dialog, via_window) = match crate::window::spawn_menu(&tools.window, &menu) {
            Some(child) => (Ok(child), true),
            None => (
                Command::new(&tools.kdialog)
                    .args(["--title", crate::dialog::APP, "--warningyesnocancel"])
                    .arg(&text)
                    .args([
                        "--yes-label",
                        "Отменить перезапуск",
                        "--no-label",
                        "Закрыть сразу",
                        "--cancel-label",
                        "Ждать",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn(),
                false,
            ),
        };
        let (mut dialog, dialog_fd) = match dialog {
            Ok(child) => match crate::sys::pidfd_open(child.id() as i32) {
                Some(fd) => (child, fd),
                None => {
                    let mut child = child;
                    let _ = child.kill();
                    let _ = child.wait();
                    crate::sys::pidfd_wait_end(program);
                    return true;
                }
            },
            // Nowhere to ask: waited for, as the restart asked.
            Err(_) => {
                crate::sys::pidfd_wait_end(program);
                return true;
            }
        };
        let mut fds = [pollin(program), pollin(&dialog_fd)];
        loop {
            // SAFETY: two valid pollfds for the duration of the call.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if rc < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents != 0 {
            let _ = dialog.kill();
            let _ = dialog.wait();
            return true;
        }
        // 0 cancel, 1 kill, anything else wait — as kdialog's buttons are.
        let answer = if via_window {
            match crate::window::menu_answer(dialog).as_deref() {
                Some("cancel") => Some(0),
                Some("kill") => Some(1),
                _ => Some(2),
            }
        } else {
            dialog.wait().ok().and_then(|s| s.code())
        };
        match answer {
            Some(0) => return false,
            Some(1) if via_window || crate::dialog::not_too_soon(asked).is_ok() => {
                crate::sys::pidfd_signal(program, libc::SIGKILL);
                crate::sys::pidfd_wait_end(program);
                return true;
            }
            // Too soon: asked again.
            Some(1) => continue,
            // "Wait", Esc, the question closed — or the dialog gone some
            // other way: the restart waits for the program.
            _ => {
                crate::sys::pidfd_wait_end(program);
                return true;
            }
        }
    }
}

/// What `window-menu` is asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MenuArgs {
    /// The launch of this pid (`--pid`) — a window's pid as the compositor
    /// has it; behind the Wayland proxy, its supervisor's, which is what the
    /// frame's buttons pass (`crate::wl_proxy`). Without it: the focused
    /// window's.
    pub pid: Option<i32>,
    /// Straight to "restart with a network chosen" (`--restart`), with no
    /// menu first: the frame's ⇄ until stage 5 of the container design —
    /// still taken from a supervisor of a previous build.
    pub restart: bool,
    /// The frame's ⇄ (`--network`, stage 5 of the container design,
    /// 2026-09-28): the container's network switched live where its
    /// instance can be ([`switch_network`]), else the restart as above.
    pub network: bool,
    pub permissions: bool,
    pub pin: bool,
    pub kill_zone: bool,
    pub frame: bool,
}

/// `[--pid <pid>] [--restart|--network|--permissions|--pin|--kill-zone|--frame]`.
pub fn parse_menu_args(args: &[OsString]) -> Result<MenuArgs, String> {
    let mut out = MenuArgs::default();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.to_str() {
            Some("--pid") => {
                let pid = words
                    .next()
                    .and_then(|p| p.to_str())
                    .and_then(|p| p.parse::<i32>().ok())
                    .filter(|&p| p > 0)
                    .ok_or("--pid: нужен номер процесса")?;
                out.pid = Some(pid);
            }
            Some("--restart") => out.restart = true,
            Some("--network") => out.network = true,
            Some("--permissions") => out.permissions = true,
            Some("--pin") => out.pin = true,
            Some("--kill-zone") => out.kill_zone = true,
            Some("--frame") => out.frame = true,
            _ => {
                return Err(format!(
                    "cellward window-menu [--pid <pid>] [--restart|--network|--permissions|--pin|--kill-zone|--frame], не {}",
                    word.to_string_lossy()
                ))
            }
        }
    }
    Ok(out)
}

/// `vpn-zone window-menu [--pid <pid>] [--restart|--network|--permissions|--pin|--kill-zone|--frame]`: what can be done with the
/// program of the focused window — for a key binding of the compositor —,
/// or of the launch of `--pid` — for the frame's buttons, whose window may
/// not have the focus.
pub fn menu(tools: &Tools, args: &[OsString]) -> u8 {
    let notify = |title: &str, body: &str| {
        crate::dialog::notify(&tools.notify_send, None, "5000", title, body);
    };
    let args = match parse_menu_args(args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let window = match args.pid {
        // Nothing of the window but its pid: its launch names the program.
        Some(pid) => Window {
            pid,
            ..Window::default()
        },
        None => match focused_window() {
            Ok(Some(w)) => w,
            Ok(None) => {
                notify(crate::dialog::APP, "Нет окна в фокусе");
                return 0;
            }
            Err(e) => {
                eprintln!("cellward window-menu: {e}");
                notify(crate::dialog::APP, &e);
                return 1;
            }
        },
    };
    // Held from here on: the menu may stay open a while, and a number can
    // change hands in that time — "close" reaches this process or nobody.
    let target = crate::sys::pidfd_open(window.pid);
    if args.pid.is_some() && target.is_none() {
        notify(crate::dialog::APP, "Программа уже закрылась");
        return 0;
    }
    let launch = launch_with_tools(tools, window.pid);
    let program = launch.as_ref().and_then(|l| l.program.clone());
    let label = window_name(&tools.state, &window, launch.as_ref());
    let pin = launch.as_ref().map_or(Pin::Nothing, |l| pin_of(tools, l));
    let record = container_record(tools, launch.as_ref());
    let parts = MenuParts {
        container: record.as_deref().map(|r| match r {
            crate::container::MAIN_RECORD => "Настоящий дом".to_owned(),
            name => format!("Контейнер «{name}»"),
        }),
        perms: record
            .as_deref()
            .is_some_and(|r| r != crate::container::OPEN_RECORD),
        clip: clip_history(tools, launch.as_ref()).is_some() && clip_socket().exists(),
        frame: true,
        program: refused_entries(tools, &label, launch.as_ref()),
    };
    let entries = menu_entries(&label, launch.as_ref(), &pin, &parts);
    // Not offered for a system zone's window: see "kill-zone" below — its
    // heading with it.
    let system = launch
        .as_ref()
        .is_some_and(|l| crate::system::run_dir(&l.zone).exists());
    let menu = crate::window::Menu {
        title: label.clone(),
        notes: vec![describe(&tools.state, &window, launch.as_ref())],
        actions: entries
            .into_iter()
            .filter(|(tag, text, _)| {
                !system || (tag != "kill-zone" && !(tag == HEADING && text.starts_with("Сеть «")))
            })
            .collect(),
        ..Default::default()
    };
    let choice = if args.restart || args.network {
        // The frame's ⇄ (`--network`, stage 5 of the container design): the
        // container's network switched live where its instance can be
        // (`switch_network`), which says what it did. Anywhere else — or
        // from a supervisor of before (`--restart`), or asked for there —
        // the restart with a network chosen, where the menu would offer it
        // (a program of the registry); still confirmed below.
        if args.network {
            if let Some(code) = switch_network(tools, &label, launch.as_ref()) {
                return code;
            }
        }
        if !menu.actions.iter().any(|(tag, _, _)| tag == "restart") {
            notify(
                &label,
                "Не известно, какая это программа, — её не перезапустить с выбором сети",
            );
            return 1;
        }
        "restart".to_owned()
    } else if args.permissions {
        "perms".to_owned()
    } else if args.pin {
        match &pin {
            Pin::Unbind { .. } => "unpin".to_owned(),
            _ => "pin".to_owned(),
        }
    } else if args.kill_zone {
        "kill-zone".to_owned()
    } else if args.frame {
        "frame".to_owned()
    } else {
        let Some(choice) = ask_menu(tools, &menu) else {
            return 0;
        };
        choice
    };
    let confirm = |text: String| {
        crate::dialog::confirm(
            &tools.kdialog,
            [
                "--title",
                crate::dialog::APP,
                "--warningcontinuecancel",
                text.as_str(),
            ],
        )
    };
    match choice.as_str() {
        "pin" => {
            let (Some(p), Some(l)) = (&program, &launch) else {
                return 0;
            };
            let network = crate::container::Network::Named(l.zone.clone());
            let done = match &pin {
                Pin::Bind(container) => crate::container::set_network(tools, container, &network)
                    .map(|()| format!("Контейнер «{container}» теперь всегда {}", in_net(&l.zone))),
                Pin::Main => {
                    let state = &tools.state;
                    fs::create_dir_all(state.join(".pinned"))
                        .and_then(|()| fs::create_dir_all(state.join(".pinnedprofile")))
                        .and_then(|()| fs::write(state.join(".pinned").join(p), &l.zone))
                        .and_then(|()| fs::write(state.join(".pinnedprofile").join(p), "__main__"))
                        .map_err(|e| e.to_string())
                        .map(|()| format!("Настоящий дом, всегда {}", in_net(&l.zone)))
                }
                _ => return 0,
            };
            match done {
                Ok(text) => notify(&label, &text),
                Err(e) => notify(&label, &e),
            }
        }
        "unpin" => {
            if let Pin::Unbind { container, .. } = &pin {
                match crate::container::set_network(
                    tools,
                    container,
                    &crate::container::Network::Ask,
                ) {
                    Ok(()) => notify(
                        &label,
                        &format!("Сеть контейнера «{container}» спросится при следующем запуске"),
                    ),
                    Err(e) => notify(&label, &e),
                }
            }
        }
        "close" => {
            if !target
                .as_ref()
                .is_some_and(|fd| crate::sys::pidfd_signal(fd, libc::SIGTERM))
            {
                notify(&label, "Программа уже закрылась");
            }
        }
        "restart" => {
            let Some(p) = &program else { return 0 };
            if !confirm(format!(
                "«{label}» закроется и запустится снова с выбором сети и контейнера. \
                 Несохранённое в ней может пропасть."
            )) {
                return 0;
            }
            // No descriptor: the process was gone before the menu came up.
            // Waited for as long as closing takes, no clock of ours: a program
            // asking whether to save, or slow on a loaded machine, is closing
            // all the same, and a deadline would cancel the restart exactly
            // then. When it is not quick, the person decides
            // (`closed_after_all`).
            if let Some(fd) = &target {
                crate::sys::pidfd_signal(fd, libc::SIGTERM);
                if !crate::sys::pidfd_wait(fd, SAY_CLOSING_AFTER)
                    && !closed_after_all(tools, &label, fd)
                {
                    return 0;
                }
            }
            // Through the picker, asked: the launch window with both questions.
            let started = Command::new(&tools.runner)
                .args(["launch", p.as_str()])
                .env(crate::picker::ENV_ASK, "1")
                .stdin(Stdio::null())
                .spawn();
            if let Err(e) = started {
                notify(&label, &format!("Не запустилась: {e}"));
                return 1;
            }
        }
        "clip" => {
            if let Some(history) = clip_history(tools, launch.as_ref()) {
                return paste_from_history(tools, window.pid, &label, &history);
            }
        }
        "frame" => {
            let record = record
                .as_deref()
                .filter(|r| *r != crate::container::OPEN_RECORD);
            let zone = launch.as_ref().map(|l| l.zone.as_str());
            let Some(said) = crate::frame_window::edit(tools, zone, record) else {
                return 0;
            };
            if !said.is_empty() {
                notify(&label, &said.join("\n"));
            }
        }
        "perms" => {
            let Some(record) = &record else { return 0 };
            let rows = crate::launch_perms::rows(tools);
            let of = crate::launch_perms::perm_of(
                "this",
                crate::launch_perms::scope(match record.as_str() {
                    crate::container::MAIN_RECORD => crate::launch_perms::Scope::Main,
                    name => crate::launch_perms::Scope::Named(name, &[]),
                }),
                crate::launch_perms::of_record(tools, record),
            );
            let request = crate::window::render_perms(
                &format!(
                    "Разрешения — {}",
                    parts.container.clone().unwrap_or_default()
                ),
                &[
                    "Действует для программ, запущенных после этого; камера, микрофон и \
                   экран — со следующего вопроса"
                        .to_owned(),
                ],
                &rows,
                &of,
            );
            let Some(changes) = crate::window::ask_perms(&tools.window, &request) else {
                return 0;
            };
            let mut said = Vec::new();
            for done in crate::launch_perms::apply(tools, record, &changes) {
                match done {
                    Ok(line) | Err(line) => said.push(line),
                }
            }
            if !said.is_empty() {
                notify(&label, &said.join("\n"));
            }
        }
        "net-allow" | "net-deny" | "net-ask" | "mic-ask" | "cam-ask" => {
            let Some((record, program)) = refused_record(tools, launch.as_ref()) else {
                return 0;
            };
            let done = if choice.starts_with("net-") {
                let file = crate::container::policy_dir_in(&tools.config, &record)
                    .join(crate::container::FILE);
                let (verdict, said) = match choice.as_str() {
                    "net-allow" => (
                        Some(crate::verdicts::Verdict::Allow),
                        "Сеть ей разрешена — с её следующего соединения",
                    ),
                    "net-deny" => (
                        Some(crate::verdicts::Verdict::Deny),
                        "Сеть ей запрещена — с её следующего соединения",
                    ),
                    _ => (None, "О сети спросят при её следующем соединении"),
                };
                crate::netrules::write_line(&file, &program, verdict).map(|()| said)
            } else if choice == "mic-ask" {
                crate::microphone::set_denied(&tools.config, &record, &program, false)
                    .map(|()| "О микрофоне спросят, когда она попросит его снова")
            } else {
                crate::microphone::set_denied_as(
                    &tools.config,
                    &record,
                    crate::camask::DENIED,
                    &program,
                    false,
                )
                .map(|()| "О камере спросят, когда она начнёт снимать в следующий раз")
            };
            match done {
                Ok(text) => notify(&label, text),
                Err(e) => notify(&label, &e),
            }
        }
        "kill-zone" => {
            let Some(l) = &launch else { return 0 };
            // A system zone goes by its bare name too, and is no user's to
            // cut: `kill` knows user zones only, and would have cut one of
            // the same name, or nothing at all, without a word (review
            // 2026-09-27).
            if crate::system::run_dir(&l.zone).exists() {
                notify(
                    &label,
                    &format!(
                        "{} — системное подключение: оборвать его отсюда нельзя",
                        l.zone
                    ),
                );
                return 1;
            }
            if !confirm(format!(
                "Оборвать сеть {}? Все её программы сразу останутся без сети, подключение опустится.",
                l.zone
            )) {
                return 0;
            }
            let done = Command::new(&tools.runner)
                .args(["kill", l.zone.as_str()])
                .status();
            if !done.as_ref().is_ok_and(|s| s.success()) {
                let why = done.map_or_else(|e| e.to_string(), |s| s.to_string());
                notify(&label, &format!("Сеть {} не оборвана ({why})", l.zone));
                return 1;
            }
        }
        other => eprintln!("cellward window-menu: неизвестный выбор {other}"),
    }
    0
}

/// Where a container's network may be switched live to from `current`
/// (the frame's ⇄, [`switch_network`]): `offline`, the host network with an
/// instance's containment, and every published zone; never `unconfined` — no
/// instance has that network, only a restart takes a container there — nor the
/// network it is in. An unreadable or invalid route policy offers no VPN zone
/// rather than falling back to all.
pub fn switch_targets(state: &Path, current: &str) -> Vec<String> {
    let mut out = vec![crate::launch::OFFLINE.to_owned()];
    for dir in crate::cli::visible_entries(state) {
        if !dir.join("config.conf").is_file() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == crate::launch::OFFLINE
            || crate::launch::is_unconfined_name(name)
            || (name != crate::launch::HOST
                && !crate::chain::published_zone(state, name).unwrap_or(false))
        {
            continue;
        }
        out.push(name.to_owned());
    }
    out.retain(|network| network != current);
    out
}

/// The other programs of `container` running now, by the names a person
/// knows them by — whose connections a switch of its network breaks too
/// (`docs/PERMISSIONS.md` §11.16, step 5). Not `program`, the one asking:
/// it is the switch's own.
pub fn others_in(state: &Path, container: &str, program: Option<&str>) -> Vec<String> {
    let running = state.join(".running");
    let mut out: Vec<String> = registry::live_records(&running.join(container), &|pid| {
        registry::alive(&running, pid)
    })
    .into_iter()
    .filter(|(p, r)| {
        Some(p.as_str()) != program
            && if container == crate::container::MAIN_RECORD {
                r.selector.is_empty() || r.selector == crate::container::MAIN_RECORD
            } else {
                r.selector == container
            }
    })
    .map(|(p, _)| shown(&label(state, &p)))
    .collect();
    out.sort();
    out.dedup();
    out
}

/// The container whose network the frame's ⇄ can switch live for this
/// launch: a named container's own, or the built-in real home's current
/// `main:<network>`, whose keeper permits a live switch. `None` for another
/// per-network instance, a throwaway, anything not in an instance, and an
/// instance that must restart.
pub fn switchable(
    launch: Option<&Launch>,
    running: &[crate::instance::Running],
) -> Option<(String, String)> {
    let name = match launch?.selector.as_deref() {
        None => return None,
        Some("") => crate::container::MAIN_RECORD,
        Some(selector) if crate::container::valid_name(selector) => selector,
        Some(_) => return None,
    };
    running
        .iter()
        .find(|i| {
            (i.id == name || (name == crate::container::MAIN_RECORD && i.id.starts_with("main:")))
                && crate::epoch::read_live(&i.dir).is_some_and(|live| live.reason().is_none())
        })
        .map(|i| (name.to_owned(), i.network.clone()))
}

/// The frame's ⇄ for a launch whose container's network can be switched
/// live (stage 5 of the container design, 2026-09-28; the switch is stage
/// 4's): the network chosen in the launch window's menu — `offline`, `host`
/// and the published zones, never the one it is in ([`switch_targets`]) —,
/// then, after what a
/// switch breaks and what it cannot (`switch::warning`), how: now, with its
/// programs restarted — the other programs it takes along named (step 5 of
/// `docs/PERMISSIONS.md` §11.16) —, or only this one, into another
/// container: the restart, which asks the container. A guarded question,
/// as every question of the window is: keys typed on, meant for another
/// window, do not answer it. `cellward container set <c> network <net>
/// --yes [--restart]` does it — the keeper's preconditions, the lock, the
/// journal — and the person is told what came of it. `None`: not such a
/// launch ([`switchable`]), or the person chose the restart instead — the
/// restart with a network chosen, as the ⇄ was until then.
fn switch_settings_refusal_menu(
    container: &str,
    current: &str,
    target: &str,
    stderr: &str,
) -> Option<crate::window::Menu> {
    let reason = stderr
        .lines()
        .find_map(|line| line.strip_prefix("сеть не сменена (settings): "))?;
    let mut notes = vec![format!(
        "Контейнер «{container}» остаётся в сети «{current}». Переход в «{target}» не выполнен."
    )];
    if let Some((summary, details)) = reason.split_once(". Подробности: ") {
        notes.push(summary.to_owned());
        notes.extend(details.split("; ").map(str::to_owned));
    } else {
        notes.push(reason.to_owned());
    }
    notes.push("Повторная попытка без перезапуска не уберёт открытые каналы. Перезапуск требует отдельного подтверждения и закроет программы контейнера: сначала сохраните работу. Ограничения автоматически не снимаются.".into());
    Some(crate::window::Menu {
        title: format!("Сеть контейнера «{container}» не изменена"),
        notes,
        actions: vec![("keep".into(), "Оставить текущую сеть".into(), false)],
        ..Default::default()
    })
}

fn switch_network(tools: &Tools, label: &str, launch: Option<&Launch>) -> Option<u8> {
    let (container, current) = switchable(launch, &crate::instance::running(&tools.state))?;
    let targets = switch_targets(&tools.state, &current);
    // In the journal of the menu's unit: which way the ⇄ went.
    eprintln!(
        "cellward window-menu: {label}: сеть контейнера «{container}» ({}) меняется на ходу",
        zone_words(&current)
    );
    let others = others_in(
        &tools.state,
        &container,
        launch.and_then(|l| l.program.as_deref()),
    );
    let along = (!others.is_empty()).then(|| {
        let names: Vec<String> = others.iter().map(|o| format!("«{o}»")).collect();
        format!("Сеть сменится и у: {}.", names.join(", "))
    });
    if let Some(along) = &along {
        eprintln!("cellward window-menu: {label}: {along}");
    }
    let alone = format!("Только «{label}» — в другой контейнер…");
    let mut actions: Vec<(String, String, bool)> = targets
        .iter()
        .enumerate()
        .map(|(i, network)| {
            let shown = match network.as_str() {
                crate::launch::OFFLINE => "Без сети".to_owned(),
                zone => format!("Сеть {zone}"),
            };
            (format!("net{i}"), shown, false)
        })
        .collect();
    actions.push(("restart".to_owned(), alone.clone(), true));
    let mut notes = vec![format!(
        "Сейчас {}. Программы контейнера останутся работать, их соединения разорвутся.",
        in_net(&current)
    )];
    if container == crate::container::MAIN_RECORD {
        notes.push("Смена затронет все программы настоящего дома в этом общем экземпляре.".into());
    }
    notes.extend(along.clone());
    let choose = crate::window::Menu {
        title: format!("Сеть контейнера «{container}»"),
        notes,
        actions,
        ..Default::default()
    };
    // Closed without a choice: nothing is done — not the restart either.
    let Some(choice) = ask_menu(tools, &choose) else {
        return Some(0);
    };
    if choice == "restart" {
        return None;
    }
    let Some(to) = choice
        .strip_prefix("net")
        .and_then(|i| i.parse::<usize>().ok())
        .and_then(|i| targets.get(i))
    else {
        return Some(0);
    };
    let warning = crate::switch::warning(&container, &current, to);
    let mut notes = vec![warning.clone()];
    if container == crate::container::MAIN_RECORD {
        notes.push("Смена затронет все программы настоящего дома в этом общем экземпляре.".into());
    }
    notes.extend(along);
    let how = crate::window::Menu {
        title: format!("Сеть контейнера «{container}»"),
        notes,
        actions: vec![
            ("now".to_owned(), "Сменить сейчас".to_owned(), true),
            (
                "restart".to_owned(),
                "Сменить и перезапустить программы".to_owned(),
                true,
            ),
            ("other".to_owned(), alone, false),
        ],
        guard_ms: crate::dialog::TOO_FAST.as_millis() as u64,
        ..Default::default()
    };
    let title = format!("Сеть контейнера «{container}»");
    let notify = |body: &str| {
        crate::dialog::notify(&tools.notify_send, None, "8000", &title, body);
    };
    let mut args: Vec<&str> = vec![
        "container",
        "set",
        container.as_str(),
        "network",
        to.as_str(),
        "--yes",
    ];
    match ask_menu(tools, &how).as_deref() {
        Some("now") => {}
        Some("restart") => args.push("--restart"),
        // Only this one, into another container: the restart, whose launch
        // window asks the container (and the network).
        Some("other") => return None,
        _ => return Some(0),
    }
    let restart = args.contains(&"--restart");
    let done = Command::new(&tools.runner)
        .args(&args)
        .stdin(Stdio::null())
        .output();
    let out = match done {
        Ok(out) => out,
        Err(e) => {
            notify(&format!(
                "Сеть не сменена: не запустить {} ({e})",
                tools.runner.display()
            ));
            return Some(1);
        }
    };
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    // The warning the command says first was read already, above.
    let said = text.strip_prefix(warning.as_str()).unwrap_or(&text).trim();
    if out.status.success() {
        let actual = crate::instance::running(&tools.state)
            .into_iter()
            .find(|instance| instance.id == container)
            .map(|instance| instance.network);
        if !restart && actual.as_deref() != Some(to.as_str()) {
            notify(&format!(
                "Команда завершилась, но контейнер не подтверждает новую сеть «{to}» (сейчас: {}). {said}",
                actual.as_deref().unwrap_or("не запущен")
            ));
            Some(1)
        } else {
            let detail = if !said.is_empty() {
                format!(" {said}")
            } else {
                Default::default()
            };
            let state = if restart {
                format!("Смена сети контейнера «{container}» на «{to}» и перезапуск запрошены.")
            } else {
                format!("Сеть контейнера «{container}» теперь «{to}».")
            };
            notify(&format!("{state}{detail}"));
            Some(0)
        }
    } else {
        if let Some(menu) = switch_settings_refusal_menu(
            &container,
            &current,
            to,
            &String::from_utf8_lossy(&out.stderr),
        ) {
            // Full diagnostics remain readable, rather than being truncated
            // in an eight-second notification after a startup progress line.
            let _ = ask_menu(tools, &menu);
        } else {
            notify(&format!("Сеть не сменена. {said}"));
        }
        Some(1)
    }
}

/// What `window-focus` is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttentionArgs {
    /// The launch of this pid (`--pid`): its supervisor's, which every window
    /// of a program behind the Wayland proxy has (`crate::wl_proxy`).
    pub pid: i32,
    /// A question (`--ask`) rather than a notification.
    pub ask: bool,
}

/// `--pid <pid> [--ask]`.
pub fn parse_attention_args(args: &[OsString]) -> Result<AttentionArgs, String> {
    const USAGE: &str = "cellward window-focus --pid <pid> [--ask]";
    let mut pid = None;
    let mut ask = false;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.to_str() {
            Some("--pid") => {
                pid = Some(
                    words
                        .next()
                        .and_then(|p| p.to_str())
                        .and_then(|p| p.parse::<i32>().ok())
                        .filter(|&p| p > 0)
                        .ok_or("--pid: нужен номер процесса")?,
                );
            }
            Some("--ask") => ask = true,
            _ => return Err(format!("{USAGE}, не {}", word.to_string_lossy())),
        }
    }
    Ok(AttentionArgs {
        pid: pid.ok_or(USAGE)?,
        ask,
    })
}

/// The windows of the process `pid` in `niri msg --json windows`: their ids.
pub fn windows_of_niri(v: &Value, pid: i32) -> Vec<i64> {
    v.as_array()
        .unwrap_or(&[])
        .iter()
        .filter(|w| w.get("pid").and_then(Value::as_i64) == Some(i64::from(pid)))
        .filter_map(|w| w.get("id").and_then(Value::as_i64))
        .collect()
}

/// The windows of the process `pid` in `swaymsg -t get_tree`: the ids of the
/// nodes with that pid, tiled and floating.
pub fn windows_of_sway(v: &Value, pid: i32) -> Vec<i64> {
    let mut out = Vec::new();
    sway_nodes_of(v, i64::from(pid), &mut out);
    out
}

fn sway_nodes_of(v: &Value, pid: i64, out: &mut Vec<i64>) {
    if v.get("pid").and_then(Value::as_i64) == Some(pid) {
        if let Some(id) = v.get("id").and_then(Value::as_i64) {
            out.push(id);
        }
    }
    for child in ["nodes", "floating_nodes"]
        .iter()
        .filter_map(|k| v.get(k).and_then(Value::as_array))
        .flatten()
    {
        sway_nodes_of(child, pid, out);
    }
}

/// Give the focus to a window of the launch `pid` (a window's pid as the
/// compositor has it) through the compositor's IPC: the newest of them, by
/// the compositor's numbering — niri does not promise to keep its ids in
/// order, and at worst it is another window of the same launch.
const NO_WINDOW: &str = "у программы нет окна";

pub fn focus_launch(pid: i32) -> Result<(), String> {
    focus_launch_with_niri_socket(pid, None)
}

/// Focus through an explicit niri IPC socket, discovered from the display when
/// a broker was started before the compositor exported NIRI_SOCKET.
pub fn focus_launch_niri(pid: i32, socket: &std::ffi::OsStr) -> Result<(), String> {
    focus_launch_with_niri_socket(pid, Some(socket))
}

fn focus_launch_with_niri_socket(pid: i32, socket: Option<&std::ffi::OsStr>) -> Result<(), String> {
    let (program, args): (&str, Vec<String>) =
        match socket.map(|_| Compositor::Niri).or_else(compositor) {
            Some(Compositor::Niri) => {
                let windows = if let Some(socket) = socket {
                    let out = Command::new("niri")
                        .args(["msg", "--json", "windows"])
                        .env("NIRI_SOCKET", socket)
                        .output()
                        .map_err(|e| format!("niri: {e}"))?;
                    if !out.status.success() {
                        return Err("niri msg --json windows failed".to_owned());
                    }
                    json::parse(String::from_utf8_lossy(&out.stdout).trim())?
                } else {
                    run_json("niri", &["msg", "--json", "windows"])?
                };
                let id = windows_of_niri(&windows, pid)
                    .into_iter()
                    .max()
                    .ok_or(NO_WINDOW)?;
                (
                    "niri",
                    vec![
                        "msg".into(),
                        "action".into(),
                        "focus-window".into(),
                        "--id".into(),
                        id.to_string(),
                    ],
                )
            }
            Some(Compositor::Sway) => {
                let tree = run_json("swaymsg", &["-t", "get_tree", "-r"])?;
                let id = windows_of_sway(&tree, pid)
                    .into_iter()
                    .max()
                    .ok_or(NO_WINDOW)?;
                ("swaymsg", vec![format!("[con_id={id}] focus")])
            }
            None => {
                return Err(
                    "композитор не отвечает: нужен niri (NIRI_SOCKET) или sway (SWAYSOCK)"
                        .to_owned(),
                )
            }
        };
    let mut command = Command::new(program);
    command
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(socket) = socket {
        command.env("NIRI_SOCKET", socket);
    }
    let done = command.status().map_err(|e| format!("{program}: {e}"))?;
    if !done.success() {
        return Err(format!("{program} {} — не вышло", args.join(" ")));
    }
    Ok(())
}

/// An explicit user action: focus an existing window, or ask only the
/// selected launch's tray item to remap, then focus that launch. The original
/// process reference stays held across discovery and the remap wait.
pub(crate) fn restore_launch(pid: i32, held: &OwnedFd) -> Result<(), String> {
    let alive = || crate::tray_restore::held_pid(held) == Some(pid);
    if !alive() {
        return Err("экземпляр программы завершился".into());
    }
    match focus_launch(pid) {
        Ok(()) => {
            return if alive() {
                Ok(())
            } else {
                Err("экземпляр программы завершился".into())
            }
        }
        Err(why) if why == NO_WINDOW => (),
        Err(why) => return Err(why),
    }
    crate::tray_restore::activate(pid, held)?;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if !alive() {
            return Err("экземпляр программы завершился".into());
        }
        match focus_launch(pid) {
            Ok(()) => {
                return if alive() {
                    Ok(())
                } else {
                    Err("экземпляр программы завершился".into())
                }
            }
            Err(why) if why == NO_WINDOW && std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(100))
            }
            Err(why) => {
                return Err(format!(
                    "программа не показала окно после активации трея: {why}"
                ))
            }
        }
    }
}

/// `vpn-zone window-focus --pid <pid> [--ask]`: a program of the launch of
/// `pid` asked for the focus, and its container's policy held the request
/// back (`notify`, `ask`; `crate::wl_focus`). The person is told — a
/// notification «<программа> просит внимания» with «Перейти» — or asked
/// («Переключить фокус на <программа>?»), and the focus goes to a window of
/// that launch on their word alone, through the compositor's IPC
/// ([`focus_launch`]).
///
/// Started by the launch's supervisor in a unit of `systemd --user`
/// (`crate::wl_proxy`), one at a time: the manager's environment has the
/// compositor's IPC, where the launch's has none — niri gives the manager
/// its `NIRI_SOCKET` itself, sway's `SWAYSOCK` comes from the module's
/// snippet or home-manager's sway module. The notification goes with the
/// program it is about, and nothing is focused for a program that has
/// ended: the process is held by a pidfd from the start, not by its
/// number.
pub fn attention(tools: &Tools, args: &[OsString]) -> u8 {
    let args = match parse_attention_args(args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let Some(target) = crate::sys::pidfd_open(args.pid) else {
        return 0;
    };
    let window = Window {
        pid: args.pid,
        ..Window::default()
    };
    let launch = launch_with_tools(tools, args.pid);
    let label = window_name(&tools.state, &window, launch.as_ref());
    let about = describe(&tools.state, &window, launch.as_ref());
    let yes = if args.ask {
        ask_focus(tools, &label, &about)
    } else {
        notify_focus(tools, &target, &label, &about)
    };
    // Signal 0: whether it is still there, as the same process.
    if !yes || !crate::sys::pidfd_signal(&target, 0) {
        return 0;
    }
    match restore_launch(args.pid, &target) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("cellward window-focus: {e}");
            crate::dialog::notify(&tools.notify_send, None, "5000", &label, &e);
            1
        }
    }
}

/// The notification, with «Перейти»: whether the person chose it before it
/// closed — and before the program ended, which ends it.
fn notify_focus(tools: &Tools, target: &OwnedFd, label: &str, about: &str) -> bool {
    // `-A` waits for the answer and prints the action's name.
    let child = Command::new(&tools.notify_send)
        .arg("-a")
        .arg(crate::dialog::APP)
        .arg("--action=focus=Перейти")
        // `--`: a label may start with a dash.
        .arg("--")
        .arg(format!("{label} просит внимания"))
        // The body is markup to most notification daemons.
        .arg(markup(about))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(child) = child else {
        return false;
    };
    while_alive(target, child)
        .and_then(|child| child.wait_with_output().ok())
        .is_some_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "focus")
}

/// The question: whether the person said to switch. In the launch window as
/// a guarded question (`crate::window::question`): nothing is taken until
/// the person has been still with it focused — it takes the focus itself,
/// and keys typed on, meant for another window, must not answer it; Enter,
/// the default, leaves the focus where it was. kdialog where there is no
/// window: its default button leaves it too, and a "switch" sooner than
/// [`crate::dialog::TOO_FAST`] after its start is taken for a stray key.
fn ask_focus(tools: &Tools, label: &str, about: &str) -> bool {
    let question = format!("Переключить фокус на {label}?");
    let answers = [
        ("stay", "Не переключать", false),
        ("focus", "Переключить", false),
    ];
    match crate::window::question(
        &tools.window,
        crate::dialog::APP,
        &format!("{question}\n{about}"),
        None,
        &answers,
        None,
    ) {
        crate::window::Asked::Chose(tag) => return tag == "focus",
        crate::window::Asked::NotShown => {}
        _ => return false,
    }
    let asked = std::time::Instant::now();
    // kdialog shows it in a QLabel, which takes `<` for rich text.
    let text = format!("{question}\n{about}")
        .replace('<', "‹")
        .replace('>', "›")
        .replace('&', "＆");
    let answer = Command::new(&tools.kdialog)
        .args(["--title", crate::dialog::APP, "--yesno"])
        .arg(text)
        .args(["--yes-label", "Не переключать", "--no-label", "Переключить"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    answer.is_ok_and(|s| s.code() == Some(1)) && crate::dialog::not_too_soon(asked).is_ok()
}

/// Wait for `dialog` to end, or for the process `target` to: a notice goes
/// with the program it is about. The dialog, ended, to be read; `None` when
/// the program ended first — the dialog is ended then.
fn while_alive(target: &OwnedFd, mut dialog: Child) -> Option<Child> {
    let Some(ended) = crate::sys::pidfd_open(dialog.id() as i32) else {
        // No descriptor to wait on: the dialog alone decides.
        return Some(dialog);
    };
    let pollin = |fd: &OwnedFd| libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds = [pollin(target), pollin(&ended)];
    loop {
        // SAFETY: two valid pollfds for the duration of the call.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
    if fds[1].revents == 0 && fds[0].revents != 0 {
        let _ = dialog.kill();
        let _ = dialog.wait();
        return None;
    }
    Some(dialog)
}

#[cfg(test)]
mod tests {
    #[test]
    fn settings_refusal_keeps_the_old_network_and_never_offers_a_silent_bypass() {
        let stderr = "поднимаю зону ch\nсеть не сменена (settings): нужны новые настройки. Подробности: nix_daemon: включено, требуется выключено (ограничение сети, Nix); audio_manager: нет достоверной записи\n";
        let menu = super::switch_settings_refusal_menu("app-helium", "nl", "ch", stderr).unwrap();
        assert!(menu.notes[0].contains("остаётся в сети «nl»"));
        assert!(menu
            .notes
            .iter()
            .any(|n| n.contains("nix_daemon") && n.contains("Nix")));
        assert!(menu
            .notes
            .iter()
            .any(|n| n.contains("audio_manager") && n.contains("нет достоверной записи")));
        assert!(!menu.notes.iter().any(|n| n.contains("поднимаю")));
        assert_eq!(
            menu.actions,
            [("keep".into(), "Оставить текущую сеть".into(), false)]
        );
        assert!(super::switch_settings_refusal_menu(
            "app",
            "nl",
            "ch",
            "сеть не сменена (locked): замок\n"
        )
        .is_none());
    }
    use super::*;

    #[test]
    fn the_focused_window_is_found_in_what_niri_and_sway_say() {
        let niri =
            json::parse(r#"{"id":3,"title":"t","app_id":"firefox","pid":77,"is_focused":true}"#)
                .unwrap();
        assert_eq!(
            window_from_niri(&niri),
            Some(Window {
                pid: 77,
                app_id: "firefox".to_owned(),
                title: "t".to_owned()
            })
        );
        assert_eq!(window_from_niri(&Value::Null), None);
        let sway = json::parse(
            r#"{"type":"root","focused":false,"nodes":[{"type":"output","focused":false,"nodes":[
                {"type":"workspace","focused":false,"nodes":[
                   {"type":"con","focused":false,"pid":10,"app_id":"foot","name":"a"},
                   {"type":"con","focused":true,"pid":11,"app_id":null,"name":"b",
                    "window_properties":{"class":"Steam"}}]}]}],"floating_nodes":[]}"#,
        )
        .unwrap();
        let w = window_from_sway(&sway).unwrap();
        assert_eq!(
            (w.pid, w.app_id.as_str(), w.title.as_str()),
            (11, "Steam", "b")
        );
    }

    /// What the menu offers follows what is known: a program of the registry
    /// can be pinned or restarted; a real zone can be cut off; the host cannot.
    /// Each under the heading of whom it is for: the program, its container,
    /// its network.
    #[test]
    fn the_menu_offers_what_is_known_of_the_window() {
        let launch = Launch {
            zone: "nl".to_owned(),
            selector: Some(String::new()),
            program: Some("firefox".to_owned()),
        };
        let tags =
            |e: Vec<(String, String, bool)>| e.into_iter().map(|(t, _, _)| t).collect::<Vec<_>>();
        let none = MenuParts::default();
        assert_eq!(
            tags(menu_entries("Лис", Some(&launch), &Pin::Main, &none)),
            ["#", "pin", "restart", "close", "#", "kill-zone"]
        );
        let work = MenuParts {
            container: Some("Контейнер «work»".to_owned()),
            perms: true,
            clip: true,
            frame: true,
            program: vec![("net-allow".to_owned(), "Сеть".to_owned(), false)],
        };
        let entries = menu_entries("Лис", Some(&launch), &Pin::Bind("work".into()), &work);
        assert_eq!(
            tags(entries.clone()),
            [
                "#",
                "net-allow",
                "clip",
                "restart",
                "close",
                "#",
                "perms",
                "pin",
                "#",
                "kill-zone",
                "#",
                "frame"
            ]
        );
        assert_eq!(entries[0].1, "Программа «Лис»");
        assert_eq!(entries[5].1, "Контейнер «work» — для всех его программ");
        assert_eq!(entries[8].1, "Сеть «nl» — для всех её программ");
        let unbind = Pin::Unbind {
            container: "work".into(),
            network: "nl".into(),
        };
        let entries = menu_entries("Лис", Some(&launch), &unbind, &none);
        assert_eq!(
            tags(entries.clone()),
            ["#", "restart", "close", "#", "unpin", "#", "kill-zone"]
        );
        assert!(entries[4].1.contains("«work»"), "{entries:?}");
        // A throwaway container, a network from Nix: nothing to pin.
        assert_eq!(
            tags(menu_entries("Лис", Some(&launch), &Pin::Nothing, &none)),
            ["#", "restart", "close", "#", "kill-zone"]
        );
        let host = Launch {
            zone: crate::launch::UNCONFINED.to_owned(),
            ..Launch::default()
        };
        assert_eq!(
            tags(menu_entries("x", Some(&host), &Pin::Nothing, &none)),
            ["#", "close"]
        );
        assert_eq!(
            tags(menu_entries("x", None, &Pin::Nothing, &none)),
            ["#", "close"]
        );
        let entries = menu_entries("Лис", Some(&launch), &Pin::Main, &none);
        assert!(entries[5].2, "cutting a zone off is marked as dangerous");
        assert!(entries[5].1.contains("nl"));
    }

    #[test]
    fn the_clip_windows_settings_are_the_modules() {
        let dir = std::env::temp_dir().join(format!("vz-clipwin-{}", std::process::id()));
        fs::create_dir_all(dir.join("declared")).unwrap();
        assert!(clip_window_settings(&dir).is_empty());
        fs::write(
            dir.join("declared/clip-window"),
            "lines 5\nimage-lines 4\nother 1\nlines x\nimage-lines 999\n",
        )
        .unwrap();
        assert_eq!(
            clip_window_settings(&dir),
            ["--lines", "5", "--image-lines", "4"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_clip_window_takes_a_pid_and_maybe_an_entry() {
        let parse =
            |args: &[&str]| parse_clip_args(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(parse(&["--pid", "7"]), Ok((7, None)));
        assert_eq!(
            parse(&["--pid", "7", "--entry", "work", "12"]),
            Ok((7, Some(("work".to_owned(), "12".to_owned()))))
        );
        for bad in [
            &[][..],
            &["--pid", "0"],
            &["--pid", "7", "--entry", "-", "1"],
            &["--pid", "7", "--entry", "../x", "1"],
            &["--pid", "7", "--entry", "work", "x"],
            &["--pid", "7", "extra"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// `window-menu`: the focused window's by default, a launch's by
    /// `--pid`, straight to the restart by `--restart`; anything else is
    /// refused, not guessed at.
    #[test]
    fn the_window_menu_takes_a_pid_and_a_restart() {
        let parse =
            |args: &[&str]| parse_menu_args(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(parse(&[]), Ok(MenuArgs::default()));
        assert_eq!(
            parse(&["--pid", "4242"]),
            Ok(MenuArgs {
                pid: Some(4242),
                restart: false,
                network: false,
                ..MenuArgs::default()
            })
        );
        assert_eq!(
            parse(&["--pid", "4242", "--restart"]),
            Ok(MenuArgs {
                pid: Some(4242),
                restart: true,
                network: false,
                ..MenuArgs::default()
            })
        );
        assert_eq!(
            parse(&["--restart"]),
            Ok(MenuArgs {
                pid: None,
                restart: true,
                network: false,
                ..MenuArgs::default()
            })
        );
        // The frame's ⇄ since stage 5: the network, switched live where it
        // can be.
        assert_eq!(
            parse(&["--pid", "4242", "--network"]),
            Ok(MenuArgs {
                pid: Some(4242),
                restart: false,
                network: true,
                ..MenuArgs::default()
            })
        );
        for (flag, expected) in [
            (
                "--permissions",
                MenuArgs {
                    permissions: true,
                    ..MenuArgs::default()
                },
            ),
            (
                "--pin",
                MenuArgs {
                    pin: true,
                    ..MenuArgs::default()
                },
            ),
            (
                "--kill-zone",
                MenuArgs {
                    kill_zone: true,
                    ..MenuArgs::default()
                },
            ),
            (
                "--frame",
                MenuArgs {
                    frame: true,
                    ..MenuArgs::default()
                },
            ),
        ] {
            assert_eq!(parse(&[flag]), Ok(expected));
        }
        for bad in [
            &["--pid"][..],
            &["--pid", "x"],
            &["--pid", "0"],
            &["--pid", "-5"],
            &["--pid", ""],
            &["--menu"],
            &["4242"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// The frame's ⇄ (stage 5): switched live for a named container or the
    /// built-in real home when the running keeper permits it, to `offline`,
    /// `host` or a published zone, never `unconfined` nor the current network.
    #[test]
    fn the_network_button_switches_a_named_containers_instance() {
        let live_dir = std::env::temp_dir().join(format!("vz-switchable-{}", std::process::id()));
        let _ = fs::remove_dir_all(&live_dir);
        fs::create_dir_all(&live_dir).unwrap();
        crate::epoch::write_live(&live_dir, &crate::epoch::LiveSwitch::Yes).unwrap();
        let running = |id: &str, network: &str| crate::instance::Running {
            id: id.to_owned(),
            dir: live_dir.clone(),
            pid: 1,
            network: network.to_owned(),
        };
        let launch = |selector: Option<&str>| Launch {
            zone: "nl".to_owned(),
            selector: selector.map(str::to_owned),
            program: Some("tg".to_owned()),
        };
        let up = [
            running("work", "nl"),
            running("chat:nl", "nl"),
            running("main:host", "host"),
        ];
        assert_eq!(
            switchable(Some(&launch(Some("work"))), &up),
            Some(("work".to_owned(), "nl".to_owned()))
        );
        assert_eq!(
            switchable(Some(&launch(Some(""))), &up),
            Some(("main".to_owned(), "host".to_owned()))
        );
        let moved = [running("main:host", "offline")];
        assert_eq!(
            switchable(Some(&launch(Some(""))), &moved),
            Some(("main".to_owned(), "offline".to_owned())),
            "the instance's id does not change with its network"
        );
        // Its instance not running, or its keeper refusing live switching:
        // nothing to switch live.
        assert_eq!(switchable(Some(&launch(Some("work"))), &[]), None);
        let previous = [crate::instance::Running {
            dir: std::path::PathBuf::new(),
            ..running("work", "nl")
        }];
        assert_eq!(switchable(Some(&launch(Some("work"))), &previous), None);
        // A throwaway, another per-network instance and an unknown launch:
        // the restart, as before.
        for selector in [Some("__fs__"), Some("chat"), None] {
            assert_eq!(
                switchable(Some(&launch(selector)), &up),
                None,
                "{selector:?}"
            );
        }
        assert_eq!(switchable(None, &up), None);

        let state = std::env::temp_dir().join(format!("vz-switch-targets-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        for zone in ["nl", "de", "host", "unconfined", "offline", "noconf"] {
            fs::create_dir_all(state.join(zone)).unwrap();
        }
        for zone in ["nl", "de", "host", "unconfined"] {
            fs::write(state.join(zone).join("config.conf"), "").unwrap();
        }
        fs::create_dir_all(state.join(".instances")).unwrap();
        let mut from_nl = switch_targets(&state, "nl");
        from_nl.sort();
        assert_eq!(from_nl, ["de", "host", "offline"]);
        let mut from_offline = switch_targets(&state, "offline");
        from_offline.sort();
        assert_eq!(from_offline, ["de", "host", "nl"]);
        let mut from_host = switch_targets(&state, "host");
        from_host.sort();
        assert_eq!(from_host, ["de", "nl", "offline"]);

        fs::create_dir_all(state.join("unpublished")).unwrap();
        fs::write(state.join("unpublished/config.conf"), "").unwrap();
        fs::write(state.join(crate::chain::ROUTES), "de\nnl\n").unwrap();
        let mut strict = switch_targets(&state, "offline");
        strict.sort();
        assert_eq!(strict, ["de", "host", "nl"]);
        fs::write(state.join(crate::chain::ROUTES), "not a valid route\n").unwrap();
        assert_eq!(switch_targets(&state, "offline"), ["host"]);
        let _ = fs::remove_dir_all(&state);
        let _ = fs::remove_dir_all(&live_dir);
    }

    /// Whose connections a switch breaks too: the container's other live
    /// programs, by their labels — not the one asking, not a dead one, not
    /// another container's.
    #[test]
    fn the_other_programs_of_a_container_are_named() {
        let state = std::env::temp_dir().join(format!("vz-others-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let me = std::process::id() as i32;
        let dir = state.join(".running/work");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("firefox"), format!("{me} nl work\n")).unwrap();
        fs::write(
            dir.join("telegram"),
            format!("{me} nl work\n{me} nl work\n"),
        )
        .unwrap();
        fs::write(dir.join("gone"), "2147483000 nl work\n").unwrap();
        fs::create_dir_all(state.join(".labels")).unwrap();
        fs::write(state.join(".labels/telegram"), "Telegram\n").unwrap();
        let bank = state.join(".running/bank");
        fs::create_dir_all(&bank).unwrap();
        fs::write(bank.join("wine"), format!("{me} nl bank\n")).unwrap();
        assert_eq!(others_in(&state, "work", Some("firefox")), ["Telegram"]);
        assert_eq!(others_in(&state, "work", None), ["Telegram", "firefox"]);
        assert!(others_in(&state, "empty", None).is_empty());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn one_network_is_all_of_them_agreeing() {
        let n = |v: &[&str]| one_network(v.iter().map(|s| s.to_string()));
        assert_eq!(n(&["nl", "nl"]).as_deref(), Some("nl"));
        assert_eq!(n(&["nl"]).as_deref(), Some("nl"));
        assert_eq!(n(&["nl", "de"]), None);
        assert_eq!(n(&[]), None);
    }

    /// A window behind the Wayland proxy has the supervisor's pid: its launch is
    /// that pid's record, its network the one of the supervisor's children.
    #[test]
    fn a_window_of_a_proxied_program_is_found_through_the_supervisor() {
        let state = std::env::temp_dir().join(format!("vz-focus-proxy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let running = state.join(".running");
        let dir = running.join("sb:work");
        fs::create_dir_all(&dir).unwrap();
        let find = |name: &str| {
            std::env::var_os("PATH")
                .and_then(|p| {
                    std::env::split_paths(&p)
                        .map(|d| d.join(name))
                        .find(|p| p.is_file())
                })
                .unwrap()
        };
        // The supervisor: a shell under the supervisor's name (the kernel
        // takes the name of the file run), with a `sleep` for its program and
        // one more under the proxy's name.
        let supervisor_name = state.join(crate::wl_proxy::SUPERVISOR_NAME);
        let proxy_name = state.join(crate::wl_proxy::PROCESS_NAME);
        std::os::unix::fs::symlink(find("bash"), &supervisor_name).unwrap();
        std::os::unix::fs::symlink(find("sleep"), &proxy_name).unwrap();
        let mut supervisor = Command::new(&supervisor_name)
            .args(["-c", "(exec -a sleep \"$0\" 5) & sleep 5 & wait"])
            .arg(&proxy_name)
            .spawn()
            .unwrap();
        let sup = supervisor.id() as i32;
        for _ in 0..200 {
            if children(sup).len() == 2 && comm(sup) == crate::wl_proxy::SUPERVISOR_NAME {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        fs::write(
            dir.join("foot"),
            format!("{sup} {} sb:work\n", crate::launch::UNCONFINED),
        )
        .unwrap();
        // The file the kernel runs for it: "our vpn-zone-core" in this test.
        let core = find("bash");
        // The name alone is not a supervisor: no launch on record yet, and
        // then a file that is not ours — no network, not the children's.
        assert!(matches!(
            proxied(&state, &core, None, sup),
            Proxied::Unknown
        ));
        registry::note_start(&running, sup, false).unwrap();
        assert!(matches!(
            proxied(&state, &find("sleep"), None, sup),
            Proxied::Unknown
        ));
        assert!(launch_of(&state, &find("sleep"), sup).is_none());
        // Taken for a supervisor, its network is its children's; a child is
        // taken for itself.
        assert!(
            matches!(proxied(&state, &core, None, sup), Proxied::Yes(ref z) if z == crate::launch::UNCONFINED)
        );
        assert!(matches!(
            proxied(&state, &core, None, children(sup)[0]),
            Proxied::No
        ));
        let launch = launch_of(&state, &core, sup).unwrap();
        assert_eq!(launch.zone, crate::launch::UNCONFINED);
        // A child in the host's network running the starter — the
        // supervisor's `systemd-run` of a window menu — is not counted: here
        // the "program" runs `sleep`, and taken for the starter, no child is
        // left to tell the network by.
        assert!(matches!(
            proxied(&state, &core, Some(&find("sleep")), sup),
            Proxied::Unknown
        ));
        assert!(matches!(
            proxied(&state, &core, Some(&find("bash")), sup),
            Proxied::Yes(_)
        ));
        assert_eq!(launch.program.as_deref(), Some("foot"));
        assert_eq!(launch.selector.as_deref(), Some("sb:work"));
        for child in children(sup) {
            // SAFETY: a plain signal to a child of our child, still running.
            unsafe { libc::kill(child, libc::SIGKILL) };
        }
        let _ = supervisor.kill();
        let _ = supervisor.wait();
        let _ = fs::remove_dir_all(&state);
    }

    /// Up the parent chain to the registry: a child of the recorded launch is
    /// that launch — when the record is certainly still that process and in
    /// the network the kernel says.
    #[test]
    fn a_window_of_a_child_is_found_through_its_parents() {
        let state = std::env::temp_dir().join(format!("vz-focus-parents-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let running = state.join(".running");
        let dir = running.join("sb:work");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(state.join(".labels")).unwrap();
        fs::write(state.join(".labels").join("firefox"), "Огненный <лис>").unwrap();
        // This test process is "the launch"; a child of it is "the window".
        // Both are in our own namespace — the host's, to this command.
        let me = std::process::id() as i32;
        let record = |zone: &str| {
            fs::write(dir.join("firefox"), format!("{me} {zone} sb:work\n")).unwrap();
        };
        let mut child = Command::new("sleep").arg("5").spawn().unwrap();
        let window = child.id() as i32;

        // A record from before start times were kept: its pid may be anybody's
        // by now. The network is still the kernel's; the container is unknown.
        record(crate::launch::UNCONFINED);
        let bare = launch_of(&state, Path::new(""), window).unwrap();
        assert_eq!(bare.zone, crate::launch::UNCONFINED);
        assert_eq!((bare.selector, bare.program), (None, None));

        // With its start time on record: the launch.
        registry::note_start(&running, me, false).unwrap();
        let launch = launch_of(&state, Path::new(""), window).unwrap();
        assert_eq!(launch.zone, crate::launch::UNCONFINED);
        assert_eq!(launch.selector.as_deref(), Some("sb:work"));
        assert_eq!(launch.program.as_deref(), Some("firefox"));

        // A record that says "nl" of a process in the host's namespace does
        // not make the window a zone's: the kernel says host, and host it is.
        record("nl");
        let host = launch_of(&state, Path::new(""), window).unwrap();
        assert_eq!(host.zone, crate::launch::UNCONFINED);
        assert_eq!(host.program, None);

        // A start time of somebody else: the number was reused.
        record(crate::launch::UNCONFINED);
        fs::write(running.join(registry::STARTED).join(me.to_string()), "1\n").unwrap();
        assert_eq!(
            launch_of(&state, Path::new(""), window).unwrap().program,
            None
        );
        let _ = child.kill();
        let _ = child.wait();

        let w = Window {
            pid: 1,
            app_id: "fire\nfox".to_owned(),
            title: String::new(),
        };
        assert_eq!(
            describe(&state, &w, Some(&launch)),
            "Огненный <лис>: без изоляции и без VPN, контейнер: work — свой дом"
        );
        // Markup is escaped for the bar: waybar parses it.
        assert_eq!(
            bar_line(&state, Some(&w), Some(&launch)),
            "{\"text\":\"без изоляции и без VPN · work — свой дом\",\"tooltip\":\"Огненный &lt;лис&gt;: без изоляции и без VPN, контейнер: work — свой дом\",\"class\":\"zone-unconfined\"}"
        );
        // Nothing but the app id: shown without its line break.
        assert!(describe(&state, &w, None).starts_with("«firefox»: "));
        // Bidi controls are cut: they could make the network read otherwise.
        assert_eq!(shown("a\u{202E}b\u{2066}c"), "abc");
        let _ = fs::remove_dir_all(&state);
    }

    /// `window-focus`: a launch's pid, and a question by `--ask`; anything
    /// else is refused, not guessed at.
    #[test]
    fn the_focus_notice_takes_a_pid_and_a_question() {
        let parse = |args: &[&str]| {
            parse_attention_args(&args.iter().map(OsString::from).collect::<Vec<_>>())
        };
        assert_eq!(
            parse(&["--pid", "4242"]),
            Ok(AttentionArgs {
                pid: 4242,
                ask: false
            })
        );
        assert_eq!(
            parse(&["--ask", "--pid", "7"]),
            Ok(AttentionArgs { pid: 7, ask: true })
        );
        for bad in [
            &[][..],
            &["--ask"],
            &["--pid"],
            &["--pid", "0"],
            &["--pid", "x"],
            &["--pid", "7", "--restart"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// The windows of a launch in what niri and sway say: every one with its
    /// pid, tiled or floating, and none of another's.
    #[test]
    fn the_windows_of_a_launch_are_found_by_its_pid() {
        let niri = json::parse(
            r#"[{"id":3,"pid":77,"app_id":"a"},{"id":9,"pid":77,"app_id":"b"},
                {"id":5,"pid":78},{"id":6,"pid":null}]"#,
        )
        .unwrap();
        assert_eq!(windows_of_niri(&niri, 77), [3, 9]);
        assert!(windows_of_niri(&niri, 1).is_empty());
        assert!(windows_of_niri(&Value::Null, 77).is_empty());
        let sway = json::parse(
            r#"{"id":1,"type":"root","nodes":[{"id":2,"type":"output","nodes":[
                {"id":3,"type":"workspace","nodes":[
                   {"id":10,"type":"con","pid":77,"app_id":"a"},
                   {"id":11,"type":"con","pid":78}],
                 "floating_nodes":[{"id":12,"type":"floating_con","pid":77}]}]}],
               "floating_nodes":[]}"#,
        )
        .unwrap();
        assert_eq!(windows_of_sway(&sway, 77), [10, 12]);
        assert_eq!(windows_of_sway(&sway, 78), [11]);
        assert!(windows_of_sway(&sway, 1).is_empty());
    }
}
