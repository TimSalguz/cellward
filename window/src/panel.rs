//! `vpn-zone-window panel --cellward <cellward>
//! [--tab network|tasks|containers|zones|settings] [--dirs <kdialog>]` — the
//! cellward window (2026-09-28): the network monitor, the containers, the
//! zones and the settings, on the toolkit of the launch window, in place of
//! the chains of kdialog menus `cellward-gui` was.
//!
//! It keeps nothing of the project's and decides nothing: every second it
//! reads `cellward _panel` again (the contract is `rust/src/panel.rs` of
//! vpn-zones, repeated in [`parse`]), and it acts through `cellward`'s own
//! verbs — `container set … network`, `container stop`, `container grant`,
//! `container revoke`, `container merge`, `container rm` —, which check and
//! refuse as they do from a terminal; what they say is shown. `--dirs`: the
//! kdialog it chooses a directory to grant, or a zone's config, with — a
//! file dialog, not a menu.
//!
//! **Сеть**: what each running container sends and receives now (the
//! difference of two readings a second apart), since it came up, today and
//! over 30 days (`crate::traffic` of vpn-zones), each by its frame's colour;
//! and their latest connections — which program, to where (the name a DNS
//! answer gave), how much each way, how long ago (`crate::flows`,
//! `crate::owners`) — a tree since 2026-10-15: a program of a container,
//! and under it the sites it talks to, a site's names under it; each to be
//! blocked for that container (`container net <c> block <target>`) once the
//! person confirms, and what is blocked listed with the way back.
//! **Контейнеры**: the list, and for the one chosen its home, network and
//! state, its network to change (live, with a word on what that breaks,
//! when its programs run in another), its granted directories, and what
//! `cellward explain` says of its permissions; a new container.
//! **Зоны**: each zone up or down, its tunnel as the watch last found it,
//! locked or not — to bring up, down, restart, check, lock, cut off, remove;
//! a new zone from its config. **Настройки**: appearance. **По умолчанию**:
//! launch defaults with their sources and local reset, plus per-program
//! remembered container choices, each of which can be forgotten.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::appearance::{self, ThemeChoice};
use iced::keyboard::{self, key, Key};
use iced::widget::{
    button, checkbox, column, container, pick_list, row, scrollable, text, text_input, tooltip,
};
use iced::{Alignment, Color, Element, Length, Size, Subscription, Task};

/// A container, as `cellward _panel` says it.
#[derive(Debug, Clone, Default, PartialEq)]
struct Cont {
    name: String,
    home: String,
    network: String,
    timezone: String,
    timezone_source: String,
    hostname: String,
    hostname_source: String,
    mask_host_config: bool,
    mask_host_config_source: String,
    hide_cellward: bool,
    hide_cellward_source: String,
    color: Option<Color>,
    /// Granted directories, with when they are taken back (0: never).
    paths: Vec<(String, u64)>,
    folder_rules: Vec<(String, String)>,
    path_sources: HashMap<String, String>,
    folder_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Net {
    name: String,
    kind: String,
    up: bool,
    color: Option<Color>,
    locked: bool,
    /// What the tunnel watch last found: `alive`, `idle`, `dead`,
    /// `suspect`, `unknown`; `-` not looked at.
    tunnel: String,
    /// The immediate upstream zone, system or user, if it has one.
    upstream: String,
    /// `chain`: over a system VPN; `chain-user`: over another user VPN;
    /// `system`: it borrows the outer tunnel directly.
    route: String,
    published: bool,
}

/// The route represented by a zone. Show both namespace and remote-server
/// boundaries: the inner encrypted packet passes through the outer tunnel,
/// then each server removes only its own layer. A response follows the same
/// path backwards; this is not a second exit from the host network.
fn route_path(net: &Net, networks: &[Net], who: &str) -> String {
    if net.route == "system" {
        return format!(
            "{who} → системная зона {} (VPN-туннель) → Интернет",
            net.upstream
        );
    }
    if net.route != "chain" && net.route != "chain-user" {
        return format!("{who} → {} → Интернет", network_text(&net.name));
    }
    let mut inner_to_outer = vec![net.name.clone()];
    let mut current = net;
    for _ in 0..networks.len() + 1 {
        if current.route != "chain" && current.route != "chain-user" {
            break;
        }
        if current.upstream.is_empty() || inner_to_outer.contains(&current.upstream) {
            return format!(
                "{who} → {} → маршрут недоступен (цикл или отсутствует звено)",
                net.name
            );
        }
        inner_to_outer.push(current.upstream.clone());
        if current.route == "chain" {
            break;
        }
        let Some(next) = networks.iter().find(|n| n.name == current.upstream) else {
            return format!(
                "{who} → {} → маршрут недоступен (нет внешней зоны)",
                net.name
            );
        };
        current = next;
    }
    let hops = inner_to_outer;
    let mut path = who.to_owned();
    for (index, hop) in hops.iter().enumerate() {
        if index > 0 {
            path.push_str(" → uplink (hostif)");
        }
        path.push_str(&format!(" → {hop} (VPN-туннель: слой {})", index + 1));
    }
    for (index, hop) in hops.iter().enumerate().rev() {
        path.push_str(&format!(" → сервер {hop} (снят слой {})", index + 1));
    }
    path.push_str(" → Интернет\nОтвет ← теми же звеньями в обратном порядке");
    path
}

/// Names in packet order, from the outer tunnel's server to the innermost
/// one. A missing/cyclic prefix must never be drawn as a working route.
fn route_servers(net: &Net, networks: &[Net]) -> Result<Vec<String>, &'static str> {
    if net.route == "system" {
        return if net.upstream.is_empty() {
            Err("не указана системная VPN-зона")
        } else {
            Ok(vec![net.upstream.clone()])
        };
    }
    let mut inner_to_outer = vec![net.name.clone()];
    let mut current = net;
    for _ in 0..=networks.len() {
        if current.route != "chain" && current.route != "chain-user" {
            inner_to_outer.reverse();
            return Ok(inner_to_outer);
        }
        if current.upstream.is_empty() || inner_to_outer.contains(&current.upstream) {
            return Err("цикл или отсутствует внешнее звено");
        }
        inner_to_outer.push(current.upstream.clone());
        if current.route == "chain" {
            inner_to_outer.reverse();
            return Ok(inner_to_outer);
        }
        current = networks
            .iter()
            .find(|n| n.name == current.upstream)
            .ok_or("внешняя пользовательская VPN-зона не найдена")?;
    }
    Err("слишком длинная или циклическая цепочка")
}

/// A compact, truthful schematic for the connection manager. It distinguishes
/// namespace crossings from remote servers; arrows on the second half do not
/// mean a new plaintext exit through the host interface.
fn route_diagram(net: &Net, networks: &[Net]) -> Vec<String> {
    if net.kind != "zone" {
        return Vec::new();
    }
    let servers = match route_servers(net, networks) {
        Ok(servers) => servers,
        Err(why) => return vec![format!("⚠ Схема неполна: {why}")],
    };
    let mut lines = if net.route == "system" {
        vec![format!(
            "Программа → зона {} → системный VPN {}",
            net.name, servers[0]
        )]
    } else {
        vec![format!("Программа → зона {} → её VPN-туннель", net.name)]
    };
    if net.route != "system" {
        for pair in servers.iter().rev().collect::<Vec<_>>().windows(2) {
            lines.push(format!(
                "Локальный uplink зоны {} → туннель зоны {} · пакет остаётся зашифрованным",
                pair[0], pair[1]
            ));
        }
        lines.push(format!(
            "Uplink внешней зоны {} → физический интерфейс",
            servers[0]
        ));
    }
    lines.push(format!(
        "Физический интерфейс → сервер {} · для этой цепочки провайдер видит адрес первого сервера",
        servers[0]
    ));
    for pair in servers.windows(2) {
        lines.push(format!(
            "Сервер {} → сервер {} · первое звено видит адрес следующего, не его полезную нагрузку",
            pair[0], pair[1]
        ));
    }
    lines.push(format!(
        "Сервер {} → сайт · последнее звено видит адрес назначения; содержимое HTTPS защищено отдельно",
        servers.last().unwrap()
    ));
    lines.push("Ответ ← теми же звеньями в обратном порядке; на физическом интерфейсе остаётся внешний туннель".into());
    lines.push("DNS программ: через выбранную зону; внешний резолвер, если выбран, видит имена. Задержка каждого звена суммируется; ping здесь не измеряется.".into());
    lines
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Inst {
    id: String,
    container: String,
    network: String,
    out: u64,
    inb: u64,
    since: u64,
    /// The instance's keeper permits a live switch. Absent in old output: no.
    live_switch: bool,
}

/// A connection of a running instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Conn {
    instance: String,
    proto: String,
    remote: String,
    port: String,
    /// What a DNS answer said of the address; empty: none.
    name: String,
    /// The program that holds it; empty: none found.
    who: String,
    out: u64,
    inb: u64,
    last: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Use {
    container: String,
    network: String,
    out: u64,
    inb: u64,
}

/// A destination blocked for a container (`container net <c> block`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Block {
    container: String,
    /// A site, a name or an address, as it was blocked.
    target: String,
    /// `local`: blocked here, unblocked here; `nix`: declared in the
    /// configuration, changed there.
    source: String,
}

/// A launch of an instance, by its cgroup (`task`, `crate::tasks` of
/// vpn-zones).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TaskRow {
    instance: String,
    leaf: String,
    /// Its program, for a person; empty: not known.
    name: String,
    frozen: bool,
    rss_kib: u64,
    ticks: u64,
    hz: u64,
}

/// A process of a launch (`tproc`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ProcRow {
    instance: String,
    leaf: String,
    pid: u32,
    comm: String,
    rss_kib: u64,
    ticks: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Data {
    host_home: String,
    /// Where each zone's names go past its tunnel: `zone → (vpn|public|-,
    /// words)` (`dns` lines).
    dns: HashMap<String, (String, String)>,
    tasks: Vec<TaskRow>,
    procs: Vec<ProcRow>,
    containers: Vec<Cont>,
    networks: Vec<Net>,
    route_policy: String,
    nodes: Vec<String>,
    system_vpns: Vec<String>,
    user_vpns: Vec<String>,
    instances: Vec<Inst>,
    flows: Vec<Conn>,
    /// What each program of each container used today: `(container,
    /// program, out, in)`.
    programs: Vec<(String, String, u64, u64)>,
    today: Vec<Use>,
    month: Vec<Use>,
    /// `(name, value, source)`.
    settings: Vec<(String, String, String)>,
    /// `(key, name, container)`.
    pins: Vec<(String, String, String)>,
    blocks: Vec<Block>,
}

fn color_of(hex: &str) -> Option<Color> {
    let hex = hex.strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
    Some(Color::from_rgb8(byte(0)?, byte(2)?, byte(4)?))
}

/// `cellward _panel`'s lines (`rust/src/panel.rs` of vpn-zones); a line of
/// another shape is skipped.
fn parse(text: &str) -> Data {
    let mut d = Data::default();
    let num = |s: &str| s.parse::<u64>().unwrap_or(0);
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["host-home", path] => d.host_home = (*path).into(),
            ["route-policy", value] => d.route_policy = (*value).to_owned(),
            ["node", name] if !name.is_empty() => d.nodes.push((*name).to_owned()),
            ["system-vpn", name] if !name.is_empty() => d.system_vpns.push((*name).to_owned()),
            ["user-vpn", name] if !name.is_empty() => d.user_vpns.push((*name).to_owned()),
            ["container", name, home, network, color] => d.containers.push(Cont {
                name: (*name).to_owned(),
                home: (*home).to_owned(),
                network: (*network).to_owned(),
                timezone: "UTC".to_owned(),
                timezone_source: "default".to_owned(),
                hostname: String::new(),
                hostname_source: "default".to_owned(),
                mask_host_config: false,
                mask_host_config_source: "default".to_owned(),
                hide_cellward: false,
                hide_cellward_source: "default".to_owned(),
                color: color_of(color),
                paths: Vec::new(),
                folder_rules: Vec::new(),
                path_sources: HashMap::new(),
                folder_error: None,
            }),
            ["container-timezone", of, zone, source] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    c.timezone = (*zone).into();
                    c.timezone_source = (*source).into();
                }
            }
            ["container-hostname", of, hostname, source] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    c.hostname = (*hostname).into();
                    c.hostname_source = (*source).into();
                }
            }
            ["container-privacy", of, key, value, source] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    match *key {
                        "mask-host-config" => {
                            c.mask_host_config = *value == "1";
                            c.mask_host_config_source = (*source).into();
                        }
                        "hide-cellward" => {
                            c.hide_cellward = *value == "1";
                            c.hide_cellward_source = (*source).into();
                        }
                        _ => {}
                    }
                }
            }
            ["path-source", of, path, source] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    c.path_sources.insert((*path).into(), (*source).into());
                }
            }
            ["folder-error", of, why] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    c.folder_error = Some((*why).into());
                }
            }
            ["folder-rule", of, mode, path] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    c.folder_rules.push(((*mode).into(), (*path).into()));
                }
            }
            ["path", of, path, until] => {
                if let Some(c) = d.containers.iter_mut().find(|c| c.name == *of) {
                    c.paths.push(((*path).to_owned(), num(until)));
                }
            }
            ["network", name, kind, up, color, locked, tunnel, upstream, route, published] => {
                d.networks.push(Net {
                    name: (*name).to_owned(),
                    kind: (*kind).to_owned(),
                    up: *up == "1",
                    color: color_of(color),
                    locked: *locked == "1",
                    tunnel: (*tunnel).to_owned(),
                    upstream: (*upstream).to_owned(),
                    route: (*route).to_owned(),
                    published: *published == "1",
                })
            }
            ["network", name, kind, up, color, locked, tunnel, upstream, route] => {
                d.networks.push(Net {
                    name: (*name).to_owned(),
                    kind: (*kind).to_owned(),
                    up: *up == "1",
                    color: color_of(color),
                    locked: *locked == "1",
                    tunnel: (*tunnel).to_owned(),
                    upstream: (*upstream).to_owned(),
                    route: (*route).to_owned(),
                    published: true,
                })
            }
            // A panel backend from the previous generation, while a
            // home-manager switch replaces the window and backend in either
            // order. It has no chain field, but its networks must not vanish.
            ["network", name, kind, up, color, locked, tunnel] => d.networks.push(Net {
                name: (*name).to_owned(),
                kind: (*kind).to_owned(),
                up: *up == "1",
                color: color_of(color),
                locked: *locked == "1",
                tunnel: (*tunnel).to_owned(),
                upstream: String::new(),
                route: String::new(),
                published: true,
            }),
            ["setting", name, value, source] => d.settings.push((
                (*name).to_owned(),
                (*value).to_owned(),
                (*source).to_owned(),
            )),
            ["pin", key, name, to] => {
                d.pins
                    .push(((*key).to_owned(), (*name).to_owned(), (*to).to_owned()))
            }
            ["dns", zone, side, words] => {
                d.dns.insert(
                    (*zone).to_owned(),
                    ((*side).to_owned(), (*words).to_owned()),
                );
            }
            ["task", id, leaf, name, frozen, rss, ticks, hz] => d.tasks.push(TaskRow {
                instance: (*id).to_owned(),
                leaf: (*leaf).to_owned(),
                name: (*name).to_owned(),
                frozen: *frozen == "1",
                rss_kib: num(rss),
                ticks: num(ticks),
                hz: num(hz).max(1),
            }),
            ["tproc", id, leaf, pid, comm, rss, ticks] => d.procs.push(ProcRow {
                instance: (*id).to_owned(),
                leaf: (*leaf).to_owned(),
                pid: pid.parse().unwrap_or(0),
                comm: (*comm).to_owned(),
                rss_kib: num(rss),
                ticks: num(ticks),
            }),
            ["instance", id, of, network, out, inb, since, live_switch] => d.instances.push(Inst {
                id: (*id).to_owned(),
                container: (*of).to_owned(),
                network: (*network).to_owned(),
                out: num(out),
                inb: num(inb),
                since: num(since),
                live_switch: *live_switch == "1",
            }),
            ["instance", id, of, network, out, inb, since] => d.instances.push(Inst {
                id: (*id).to_owned(),
                container: (*of).to_owned(),
                network: (*network).to_owned(),
                out: num(out),
                inb: num(inb),
                since: num(since),
                live_switch: false,
            }),
            ["flow", id, proto, remote, port, name, who, out, inb, last] => d.flows.push(Conn {
                instance: (*id).to_owned(),
                proto: (*proto).to_owned(),
                remote: (*remote).to_owned(),
                port: (*port).to_owned(),
                name: (*name).to_owned(),
                who: (*who).to_owned(),
                out: num(out),
                inb: num(inb),
                last: num(last),
            }),
            ["program", of, name, out, inb] => {
                d.programs
                    .push(((*of).to_owned(), (*name).to_owned(), num(out), num(inb)))
            }
            ["block", of, target, source] => d.blocks.push(Block {
                container: (*of).to_owned(),
                target: (*target).to_owned(),
                source: (*source).to_owned(),
            }),
            [kind @ ("today" | "month"), of, network, out, inb] => {
                let u = Use {
                    container: (*of).to_owned(),
                    network: (*network).to_owned(),
                    out: num(out),
                    inb: num(inb),
                };
                if *kind == "today" {
                    d.today.push(u);
                } else {
                    d.month.push(u);
                }
            }
            _ => {}
        }
    }
    d
}

/// A count of bytes for a person: `crate::traffic::bytes_text` of vpn-zones.
fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} {}", UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// How long ago, for a person.
fn ago(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} с назад"),
        60..=3599 => format!("{} мин назад", secs / 60),
        3600..=86399 => format!("{} ч назад", secs / 3600),
        _ => format!("{} дн назад", secs / 86400),
    }
}

/// Where a connection goes, for a person: the name its address was given,
/// or the address; the port where it has one.
fn destination(c: &Conn) -> String {
    let host = if c.name.is_empty() {
        &c.remote
    } else {
        &c.name
    };
    match c.proto.as_str() {
        "tcp" | "udp" if host.contains(':') => format!("[{host}]:{}", c.port),
        "tcp" | "udp" => format!("{host}:{}", c.port),
        _ => format!("{host} ({})", c.proto),
    }
}

/// Second levels under a country's domain that are no site of their own
/// (`bbc.co.uk`, `example.com.au`, `city.ac.jp`): a short list, not the
/// Public Suffix List — the tree groups by it and nothing else does. A site
/// it gets wrong is shown under a name too short or too long, and its block
/// blocks what the row says, no more.
const SECOND_LEVELS: [&str; 12] = [
    "ac", "co", "com", "edu", "go", "gov", "mil", "ne", "net", "nic", "or", "org",
];

/// The site a name is of — its registrable domain: the last two labels, the
/// last three under a two-letter country's generic second level. An
/// address, or a name of one or two labels, is itself.
fn site_of(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n < 3 {
        return host;
    }
    let keep = if labels[n - 1].len() == 2 && SECOND_LEVELS.contains(&labels[n - 2]) {
        3
    } else {
        2
    };
    labels[n - keep..].join(".")
}

/// An address of no name, for a person: the address alone on the web's
/// own ports, else as [`destination`] says it.
fn address_text(c: &Conn) -> String {
    let web = matches!(c.proto.as_str(), "tcp" | "udp") && matches!(c.port.as_str(), "80" | "443");
    if web {
        c.remote.clone()
    } else {
        destination(c)
    }
}

/// One destination of a program's connections, summed over them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Dest {
    /// As shown.
    label: String,
    /// What blocking it blocks: the site, the name, the address.
    target: String,
    out: u64,
    inb: u64,
    /// The latest of its connections' last activity.
    last: u64,
    /// A site's names, when it has one other than itself.
    subs: Vec<Dest>,
}

impl Dest {
    fn total(&self) -> u64 {
        self.out.saturating_add(self.inb)
    }

    fn add(&mut self, c: &Conn) {
        self.out = self.out.saturating_add(c.out);
        self.inb = self.inb.saturating_add(c.inb);
        self.last = self.last.max(c.last);
    }
}

/// The entry of `all` shown as `label`, made if there is none.
fn dest_entry<'a>(all: &'a mut Vec<Dest>, label: &str, target: &str) -> &'a mut Dest {
    let at = match all.iter().position(|d| d.label == label) {
        Some(at) => at,
        None => {
            all.push(Dest {
                label: label.to_owned(),
                target: target.to_owned(),
                ..Dest::default()
            });
            all.len() - 1
        }
    };
    &mut all[at]
}

/// The most bytes first; equals by name, so that a reload does not
/// shuffle them.
fn by_bytes(all: &mut [Dest]) {
    all.sort_by(|a, b| {
        b.total()
            .cmp(&a.total())
            .then_with(|| a.label.cmp(&b.label))
    });
}

/// A program of a container, and where its connections go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Group {
    /// What its fold is kept by across reloads: the container (an
    /// instance of none: its id) and the program.
    key: String,
    /// `-`: an instance of no container.
    container: String,
    /// One of its instances: its colour.
    instance: String,
    /// The program; empty: none found.
    who: String,
    out: u64,
    inb: u64,
    dests: Vec<Dest>,
}

impl Group {
    fn total(&self) -> u64 {
        self.out.saturating_add(self.inb)
    }
}

/// The connections as a tree: by container and program, the most bytes
/// first (one with none yet last), and under each its sites by bytes — a
/// site's names under it when it has others than itself; an address of no
/// name, a row of its own.
fn groups(d: &Data) -> Vec<Group> {
    let mut all: Vec<Group> = Vec::new();
    for c in &d.flows {
        let container = d
            .instances
            .iter()
            .find(|i| i.id == c.instance)
            .map_or("-", |i| i.container.as_str());
        let holder = if container == "-" {
            c.instance.as_str()
        } else {
            container
        };
        let key = format!("{holder}\t{}", c.who);
        let at = match all.iter().position(|g| g.key == key) {
            Some(at) => at,
            None => {
                all.push(Group {
                    key,
                    container: container.to_owned(),
                    instance: c.instance.clone(),
                    who: c.who.clone(),
                    ..Group::default()
                });
                all.len() - 1
            }
        };
        let g = &mut all[at];
        g.out = g.out.saturating_add(c.out);
        g.inb = g.inb.saturating_add(c.inb);
        if c.name.is_empty() {
            dest_entry(&mut g.dests, &address_text(c), &c.remote).add(c);
        } else {
            let name = c.name.trim_end_matches('.').to_ascii_lowercase();
            let site = site_of(&name);
            let s = dest_entry(&mut g.dests, &site, &site);
            s.add(c);
            dest_entry(&mut s.subs, &name, &name).add(c);
        }
    }
    for g in &mut all {
        for s in &mut g.dests {
            if s.subs.len() == 1 && s.subs[0].label == s.label {
                s.subs.clear();
            }
            by_bytes(&mut s.subs);
        }
        by_bytes(&mut g.dests);
    }
    all.sort_by(|a, b| {
        b.total()
            .cmp(&a.total())
            .then_with(|| a.who.is_empty().cmp(&b.who.is_empty()))
            .then_with(|| a.who.cmp(&b.who))
            .then_with(|| a.key.cmp(&b.key))
    });
    all
}

/// The container of the built-in «без изоляции» (`container::OPEN_RECORD`
/// of vpn-zones): nothing of its network is walled, nothing to block in it.
const OPEN: &str = "open";

/// A program's container, in words.
fn container_words(container: &str) -> String {
    match container {
        "-" => "без контейнера".to_owned(),
        OPEN => "без изоляции".to_owned(),
        // `picker::own_name` of vpn-zones.
        c if c.starts_with("app-") => "свой контейнер".to_owned(),
        c => format!("контейнер «{c}»"),
    }
}

/// Whether a destination can be blocked for a container: one with a name,
/// and not «без изоляции».
fn blockable(container: &str) -> bool {
    container != "-" && container != OPEN
}

/// A long name shortened in its middle: its start, and its end — the site.
fn shortened(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max || max < 16 {
        return s.to_owned();
    }
    let head: String = s.chars().take(10).collect();
    let tail: String = s.chars().skip(n - (max - 11)).collect();
    format!("{head}…{tail}")
}

/// Words of less weight — the tree's glyphs, a container in words, how long
/// ago: the text's own colour, fainter, in either theme.
fn dim(theme: &iced::Theme) -> text::Style {
    text::Style {
        color: Some(
            theme
                .extended_palette()
                .background
                .base
                .text
                .scale_alpha(0.6),
        ),
    }
}

fn rate(per_second: f64) -> String {
    format!("{}/с", bytes(per_second.max(0.0).round() as u64))
}

/// A home, for a person.
fn home_text(home: &str) -> &'static str {
    match home {
        "private" => "свой дом",
        "layer" => "слой над настоящим домом",
        "main" => "настоящий дом",
        _ => "?",
    }
}

/// A network, for a person.
fn network_text(network: &str) -> String {
    match network {
        "ask" => "спрашивать при запуске".to_owned(),
        "offline" => "без сети".to_owned(),
        "unconfined" => "без изоляции и без VPN".to_owned(),
        "host" => "сеть хоста (без VPN)".to_owned(),
        zone => format!("VPN: {zone}"),
    }
}

/// Networks offered as container targets. Unpublished routes remain visible on
/// the Connections tab, but are not choices that would be refused on use.
fn container_network_choices(data: &Data) -> Vec<(String, String)> {
    let mut choices = vec![("ask".into(), "Спрашивать".into())];
    for n in data
        .networks
        .iter()
        .filter(|n| n.kind != "zone" || n.published)
    {
        let label = match n.kind.as_str() {
            "offline" => "Без сети".to_owned(),
            "unconfined" => "Без изоляции и без VPN".to_owned(),
            "host" => "Сеть хоста (без VPN)".to_owned(),
            _ if n.up => n.name.clone(),
            _ => format!("{} (опущена)", n.name),
        };
        choices.push((n.name.clone(), label));
    }
    choices
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Tab {
    Network,
    Scheme,
    Tasks,
    Containers,
    Files,
    Zones,
    Settings,
    Defaults,
}

const TABS: [Tab; 8] = [
    Tab::Network,
    Tab::Scheme,
    Tab::Tasks,
    Tab::Containers,
    Tab::Files,
    Tab::Zones,
    Tab::Settings,
    Tab::Defaults,
];

/// A launch's name for the person: its program's, else its cgroup's.
fn task_name(t: &TaskRow) -> String {
    if t.name.is_empty() {
        format!("запуск {}", t.leaf)
    } else {
        t.name.clone()
    }
}

/// KiB as MiB, for a person.
fn mib(kib: u64) -> String {
    format!("{} МБ", kib.div_ceil(1024))
}

/// The name a zone made of this config is offered: the file's without
/// `.conf`, anything but letters, digits, `_` and `-` a dash —
/// `gui::suggested_zone_name` of vpn-zones.
fn zone_name_of(conf: &str) -> String {
    let base = conf.rsplit('/').next().unwrap_or(conf);
    let base = base.strip_suffix(".conf").unwrap_or(base);
    base.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// The route builder offers existing, published VPN routes instead of asking
/// for an unverified name. An unpublished outer hop cannot start the inner
/// one, so publish it first; system VPNs are a separate namespace.
fn route_sources(data: &Data, kind: &str) -> Vec<String> {
    match kind {
        "user" => data
            .user_vpns
            .iter()
            .filter(|name| {
                data.networks
                    .iter()
                    .any(|n| n.kind == "zone" && n.published && &n.name == *name)
            })
            .cloned()
            .collect(),
        "system" => data.system_vpns.clone(),
        _ => Vec::new(),
    }
}

fn route_name_ok(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Only construct a command for a route the builder can actually identify.
/// The backend still validates the node, full chain and publication policy.
fn route_args(data: &Data, name: &str, node: &str, kind: &str, via: &str) -> Option<Vec<String>> {
    if !route_name_ok(name)
        || !data.nodes.iter().any(|n| n == node)
        || data.networks.iter().any(|n| n.name == name)
    {
        return None;
    }
    let mut args = vec!["route".into(), "add".into(), name.into(), node.into()];
    match kind {
        "direct" => {}
        "user" | "system" if route_sources(data, kind).iter().any(|n| n == via) => {
            args.push(
                if kind == "user" {
                    "--via-user"
                } else {
                    "--via"
                }
                .into(),
            );
            args.push(via.into());
        }
        _ => return None,
    }
    Some(args)
}

fn route_commands(
    data: &Data,
    name: &str,
    node: &str,
    kind: &str,
    via: &str,
) -> Option<Vec<Vec<String>>> {
    let add = route_args(data, name, node, kind, via)?;
    let mut commands = vec![add];
    if data.route_policy == "strict" {
        commands.push(vec!["routes".into(), "allow".into(), name.into()]);
    }
    commands.push(vec!["up".into(), name.into()]);
    commands.push(vec!["sync".into()]);
    Some(commands)
}

fn route_preview(data: &Data, name: &str, node: &str, kind: &str, via: &str) -> String {
    let shown = if name.is_empty() {
        "новый маршрут"
    } else {
        name
    };
    match kind {
        "direct" => {
            let net = Net {
                name: shown.into(),
                kind: "zone".into(),
                ..Net::default()
            };
            format!(
                "VPN-узел: {node}\n{}",
                route_diagram(&net, &data.networks).join("\n")
            )
        }
        "user" | "system" if !via.is_empty() => {
            let net = Net {
                name: shown.into(),
                kind: "zone".into(),
                upstream: via.into(),
                route: if kind == "user" {
                    "chain-user"
                } else {
                    "chain"
                }
                .into(),
                ..Net::default()
            };
            format!(
                "VPN-узел: {node}\n{}\n{}",
                route_path(&net, &data.networks, "Программа"),
                route_diagram(&net, &data.networks).join("\n")
            )
        }
        _ => "Выбери внешнее звено — тогда появится путь пакетов".into(),
    }
}

/// A tunnel, for a person.
fn tunnel_text(net: &Net) -> String {
    let state = if net.up {
        "поднята"
    } else {
        "опущена"
    };
    let tunnel = match net.tunnel.as_str() {
        "alive" => " · туннель жив",
        "idle" => " · туннель молчит (без трафика)",
        "dead" => " · туннель не отвечает",
        "throttled" => " · похоже, душат",
        "suspect" => " · туннель под сомнением",
        "unknown" => " · туннель ещё не проверен",
        _ => "",
    };
    let lock = if net.locked { " · заперта" } else { "" };
    format!("{state}{tunnel}{lock}")
}

/// What waits for the person's word before it is done.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pending {
    /// Its programs run in another network: switch now, or with a restart.
    Switch(String),
    /// A directory chosen: for how long.
    Grant(String, String),
    /// Merge into which one.
    Merge,
    /// Merge into this one, the person agreeing.
    MergeInto(String),
    /// And to the other's root certificates (`container merge --yes`).
    MergeCertificates(String, String),
    Remove,
    /// A zone to cut off: its programs killed at once.
    Kill(String),
    /// Launches to end, every process of each: `(instance, launch, name)`.
    EndTasks(Vec<(String, String, String)>),
    /// A zone to remove, its config's copy with it.
    RemoveZone(String),
    /// A zone to make of this config, by this name.
    AddZone {
        conf: String,
        name: String,
    },
    EnableRoutes,
    AddNode {
        conf: String,
        name: String,
    },
    AddRoute {
        name: String,
        node: String,
        via: String,
        kind: &'static str,
    },
    /// A container to make.
    NewContainer {
        name: String,
        home: &'static str,
    },
    /// Every program's pin forgotten.
    ForgetAll,
    /// A destination blocked for a container: asked on its row first — a
    /// program cut off from a site by a stray click is worse than a click
    /// more.
    Block {
        container: String,
        target: String,
    },
}

#[derive(Debug, Clone)]
enum Msg {
    Tab(Tab),
    Loaded(Result<String, String>),
    Select(String),
    Explained(String, Result<String, String>),
    SetNetwork(String),
    TimezoneEdit(String),
    TimezoneSave,
    HostnameEdit(String),
    HostnameSave,
    PrivacyToggle(&'static str, bool),
    Switch(bool),
    Stop,
    GrantAsk,
    Chosen(String, Option<String>),
    GrantFor(&'static str),
    Revoke(String),
    FolderRule(String, String),
    FilesEdit(String),
    FolderDraft(String),
    SaveFolder(&'static str),
    BrowseFolder(String),
    FolderPicked(String, Option<String>),
    BrowseInline(String),
    FolderListed(String, String, u64, Result<(Vec<String>, bool), String>),
    FilesStopAsk(String),
    FilesStopConfirm(String),
    FilesStopCancel,
    MergeAsk,
    MergeInto(String),
    MergeGo,
    MergeCertificatesGo,
    RemoveAsk,
    RemoveGo,
    Cancel,
    Done(Result<String, String>),
    MergeDone(String, Result<String, String>),
    Escape,
    /// ←/→: the tab before or after.
    TabStep(i32),
    /// ↑/↓ in the containers: the one before or after the chosen one.
    Step(i32),
    /// The choice that is already made, pressed: nothing — it is shown
    /// bright, as chosen, and not as a button that cannot be pressed.
    Nothing,
    /// `cellward <verb> <zone>`: up, down, restart, check, lock, unlock.
    ZoneDo(String, &'static str),
    KillAsk(String),
    KillGo,
    RemoveZoneAsk(String),
    RemoveZoneGo,
    AddZoneAsk,
    ConfChosen(Option<String>),
    ZoneName(String),
    AddZoneGo,
    EnableRoutesAsk,
    EnableRoutesGo,
    AddNodeAsk,
    NodeConfChosen(Option<String>),
    NodeName(String),
    AddNodeGo,
    AddRouteAsk,
    ExtendRoute(String),
    RouteName(String),
    RouteNode(String),
    RouteKind(&'static str),
    RouteVia(String),
    AddRouteGo,
    RouteAllow(String),
    RouteDeny(String),
    RouteDetails(String),
    NewContainerAsk,
    NewName(String),
    NewHome(&'static str),
    NewContainerGo,
    /// `cellward <setting> <value>`.
    SetSetting(&'static str, String),
    ResetSetting(&'static str),
    SetTheme(ThemeChoice),
    Forget(String),
    ForgetAllAsk,
    ForgetAllGo,
    /// A program's row in the connections, folded or unfolded (its key).
    Fold(String),
    /// A site's row, its names shown or not (its program's key and the site).
    FoldSite(String),
    /// A program's every destination shown, or the first ones only.
    Whole(String),
    /// `(container, target)`: to block, asked first.
    BlockAsk(String, String),
    BlockGo,
    /// `(container, target)`.
    Unblock(String, String),
    /// A launch clicked: chosen alone, or added to (Ctrl) the chosen.
    TaskPick(String, String),
    /// A launch's processes shown or not.
    TaskOpen(String, String),
    /// `cellward tasks pause|resume` of every chosen launch.
    TasksDo(&'static str),
    TasksEndAsk,
    TasksEndGo,
    /// Space and Delete, outside a field.
    TasksSpace,
    TasksDelete,
    /// `cellward scheme --lines`, read and laid out off the UI thread.
    SchemeLoaded(Result<Box<crate::metro::Metro>, String>),
    /// A row of the scheme chosen, or let go (chosen again).
    SchemePin(String),
    /// The stretch under the pointer: `(row, hop)`.
    SchemeHover(Option<(String, usize)>),
    /// The row under the pointer in the list beside the scheme.
    SchemeFocus(Option<String>),
    Modifiers(keyboard::Modifiers),
}

struct Panel {
    theme_choice: ThemeChoice,
    cellward: PathBuf,
    dirs: Option<PathBuf>,
    tab: Tab,
    data: Data,
    /// The last reading of each instance, and when it was taken.
    last: HashMap<String, (u64, u64, u64, Instant)>,
    /// What each instance sends and receives now, per second.
    rates: HashMap<String, (f64, f64)>,
    selected: Option<String>,
    timezone_draft: Option<(String, String)>,
    hostname_draft: Option<(String, String)>,
    folder_draft: Option<(String, String)>,
    folder_browser: Option<(String, Vec<String>, bool)>,
    folder_loading: bool,
    folder_generation: u64,
    folder_trouble: Option<String>,
    folder_stop: Option<(String, Instant)>,
    explained: Option<(String, Result<String, String>)>,
    pending: Option<Pending>,
    /// What the last action said: `Ok` done, `Err` refused.
    said: Option<Result<String, String>>,
    /// An action runs: nothing else is started meanwhile.
    busy: bool,
    /// What reading `cellward _panel` said, when it failed.
    trouble: Option<String>,
    /// The connections' tree as the person left it, by [`Group::key`]
    /// (sites: the key, a tab, the site) — kept across the reloads, which
    /// make the tree anew every second: programs folded, sites unfolded,
    /// programs with every destination shown.
    folded: HashSet<String>,
    unfolded: HashSet<String>,
    whole: HashSet<String>,
    /// The last reading of each launch's and each process's CPU ticks, and
    /// what they used since the one before, in percent of a core.
    task_ticks: HashMap<(String, String), (u64, Instant)>,
    task_cpu: HashMap<(String, String), f64>,
    proc_ticks: HashMap<u32, (u64, Instant)>,
    proc_cpu: HashMap<u32, f64>,
    /// The launches chosen, and those whose processes are shown.
    picked: HashSet<(String, String)>,
    opened: HashSet<(String, String)>,
    ctrl: bool,
    /// The scheme as last read, laid out; why not, when reading failed.
    metro: Option<crate::metro::Metro>,
    metro_trouble: Option<String>,
    scheme_pin: Option<String>,
    scheme_hover: Option<(String, usize)>,
    scheme_focus: Option<String>,
    /// A connection's schematic, kept open across the once-a-second reload.
    route_details: HashSet<String>,
}

fn cellward_read(path: &std::path::Path, args: &[String]) -> Result<String, String> {
    match Command::new(path).args(args).stdin(Stdio::null()).output() {
        Ok(out) => {
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .trim()
            .to_owned();
            if out.status.success() {
                Ok(said)
            } else {
                Err(said)
            }
        }
        Err(e) => Err(format!("cellward не запустился: {e}")),
    }
}

/// Run `cellward <args>` off the window's threads; its output, or why not.
async fn cellward(path: PathBuf, args: Vec<String>) -> Result<String, String> {
    let (done, over) = iced::futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(cellward_read(&path, &args));
    });
    over.await
        .unwrap_or_else(|_| Err("cellward не ответил".to_owned()))
}

/// `cellward` once for each command line, in turn, while each is done: what
/// they said, or at the first refusal what it said.
async fn cellward_all(path: PathBuf, all: Vec<Vec<String>>) -> Result<String, String> {
    let mut said = Vec::new();
    for args in all {
        match cellward(path.clone(), args).await {
            Ok(t) => said.push(t),
            Err(t) => {
                said.push(t);
                return Err(said.join("\n").trim().to_owned());
            }
        }
    }
    Ok(said.join("\n").trim().to_owned())
}

/// A zone's config to make a zone of, chosen in the file dialog of `dirs`.
fn choose_conf(dirs: PathBuf, answer: fn(Option<String>) -> Msg) -> Task<Msg> {
    Task::perform(
        async move {
            let (done, over) = iced::futures::channel::oneshot::channel();
            std::thread::spawn(move || {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/".to_owned());
                let chosen = Command::new(&dirs)
                    .args([
                        "--title",
                        "Конфиг VPN",
                        "--getopenfilename",
                        home.as_str(),
                        "*.conf|Конфигурация WireGuard, AmneziaWG, OpenConnect (*.conf)",
                    ])
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                    .filter(|d| !d.is_empty());
                let _ = done.send(chosen);
            });
            over.await.ok().flatten()
        },
        answer,
    )
}

/// `cellward _panel`: its lines — a line of anything else it says is
/// skipped by [`parse`].
fn load(path: PathBuf) -> Task<Msg> {
    Task::perform(cellward(path, vec!["_panel".to_owned()]), Msg::Loaded)
}

/// Polling off the UI thread. The scheme sends only changed readings; the
/// other tabs keep their once-a-second clock for rates and relative times.
#[derive(Default)]
struct Readings {
    panel: Option<Result<String, String>>,
    scheme: Option<Result<String, String>>,
}

impl Readings {
    fn panel(&mut self, tab: Tab, said: Result<String, String>) -> Option<Msg> {
        let changed = self.panel.as_ref() != Some(&said);
        self.panel = Some(said.clone());
        (tab != Tab::Scheme || changed).then_some(Msg::Loaded(said))
    }

    fn scheme(&mut self, said: Result<String, String>) -> Option<Msg> {
        if self.scheme.as_ref() == Some(&said) {
            return None;
        }
        self.scheme = Some(said.clone());
        let result =
            said.map(|lines| Box::new(crate::metro::Metro::new(crate::metro::parse(&lines))));
        Some(Msg::SchemeLoaded(result))
    }
}

fn polling(data: &(PathBuf, Tab)) -> impl iced::futures::Stream<Item = Msg> {
    let (path, tab) = data.clone();
    let (sender, receiver) = iced::futures::channel::mpsc::unbounded();
    std::thread::spawn(move || {
        let mut readings = Readings::default();
        let mut scheme_at: Option<Instant> = None;
        loop {
            if sender.is_closed() {
                return;
            }
            let said = cellward_read(&path, &["_panel".to_owned()]);
            if let Some(msg) = readings.panel(tab, said) {
                if sender.unbounded_send(msg).is_err() {
                    return;
                }
            }

            if tab == Tab::Scheme
                && scheme_at.is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(3))
            {
                let said = cellward_read(&path, &["scheme".to_owned(), "--lines".to_owned()]);
                if let Some(msg) = readings.scheme(said) {
                    if sender.unbounded_send(msg).is_err() {
                        return;
                    }
                }
                scheme_at = Some(Instant::now());
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    });
    receiver
}

/// A directory to grant, chosen in the file dialog of `dirs` (kdialog);
/// `None` when none was.
fn choose_dir(dirs: PathBuf, target: String, legacy: bool) -> Task<Msg> {
    Task::perform(
        async move {
            let (done, over) = iced::futures::channel::oneshot::channel();
            std::thread::spawn(move || {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/".to_owned());
                let chosen = Command::new(&dirs)
                    .args([
                        "--title",
                        "Какой каталог выдать?",
                        "--getexistingdirectory",
                        home.as_str(),
                    ])
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                    .filter(|d| !d.is_empty());
                let _ = done.send(chosen);
            });
            over.await.ok().flatten()
        },
        move |path| {
            if legacy {
                Msg::Chosen(target.clone(), path)
            } else {
                Msg::FolderPicked(target.clone(), path)
            }
        },
    )
}

/// Bound work; directory I/O runs on a worker, never in the UI event loop.
fn list_folders(path: &str) -> Result<(Vec<String>, bool), String> {
    let mut entries = Vec::new();
    for (examined, entry) in std::fs::read_dir(path)
        .map_err(|e| e.to_string())?
        .enumerate()
    {
        if examined >= 4096 {
            entries.sort();
            return Ok((entries, true));
        }
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.path().is_dir() {
            if let Some(path) = entry.path().to_str() {
                entries.push(path.to_owned());
            }
        }
    }
    entries.sort();
    Ok((entries, false))
}

/// Lexical configured inheritance, not the mounts of running applications.
fn folder_mode<'a>(c: &'a Cont, path: &str, home: &str) -> &'a str {
    let path = std::path::Path::new(path);
    if c.folder_error.is_some() {
        return "invalid";
    }
    if home.is_empty() || !path.starts_with(home) {
        return "outside-home";
    }
    c.folder_rules
        .iter()
        .filter(|(_, p)| path.starts_with(p))
        .max_by_key(|(_, p)| std::path::Path::new(p).components().count())
        .map(|(mode, _)| mode.as_str())
        .unwrap_or_else(|| {
            if c.paths.iter().any(|(p, _)| path.starts_with(p)) {
                "rw"
            } else {
                match c.home.as_str() {
                    "private" => "private",
                    "layer" => "overlay",
                    "main" => "rw",
                    _ => "unknown",
                }
            }
        })
}

impl Panel {
    fn new(cellward: PathBuf, dirs: Option<PathBuf>, tab: Tab) -> Self {
        Self {
            theme_choice: appearance::load(),
            cellward,
            dirs,
            tab,
            data: Data::default(),
            last: HashMap::new(),
            rates: HashMap::new(),
            selected: None,
            timezone_draft: None,
            hostname_draft: None,
            folder_draft: None,
            folder_browser: None,
            folder_loading: false,
            folder_generation: 0,
            folder_trouble: None,
            folder_stop: None,
            explained: None,
            pending: None,
            said: None,
            busy: false,
            trouble: None,
            folded: HashSet::new(),
            unfolded: HashSet::new(),
            whole: HashSet::new(),
            task_ticks: HashMap::new(),
            task_cpu: HashMap::new(),
            proc_ticks: HashMap::new(),
            proc_cpu: HashMap::new(),
            picked: HashSet::new(),
            opened: HashSet::new(),
            ctrl: false,
            metro: None,
            metro_trouble: None,
            scheme_pin: None,
            scheme_hover: None,
            scheme_focus: None,
            route_details: HashSet::new(),
        }
    }

    /// CPU use of each launch and process since the reading before, in
    /// percent of a core: the ticks between two readings.
    fn count_cpu(&mut self, data: &Data, now: Instant) {
        let pct = |ticks: u64, was: Option<&(u64, Instant)>, hz: u64| {
            was.and_then(|(t, at)| {
                let dt = now.duration_since(*at).as_secs_f64();
                (dt > 0.2).then(|| ticks.saturating_sub(*t) as f64 / hz as f64 / dt * 100.0)
            })
        };
        let hz = data.tasks.first().map_or(100, |t| t.hz);
        let mut ticks = HashMap::new();
        let mut cpu = HashMap::new();
        for t in &data.tasks {
            let key = (t.instance.clone(), t.leaf.clone());
            if let Some(c) = pct(t.ticks, self.task_ticks.get(&key), t.hz) {
                cpu.insert(key.clone(), c);
            }
            ticks.insert(key, (t.ticks, now));
        }
        self.task_ticks = ticks;
        self.task_cpu = cpu;
        let mut ticks = HashMap::new();
        let mut cpu = HashMap::new();
        for p in &data.procs {
            if let Some(c) = pct(p.ticks, self.proc_ticks.get(&p.pid), hz) {
                cpu.insert(p.pid, c);
            }
            ticks.insert(p.pid, (p.ticks, now));
        }
        self.proc_ticks = ticks;
        self.proc_cpu = cpu;
        // A launch gone: not chosen any more.
        let alive: HashSet<(String, String)> = data
            .tasks
            .iter()
            .map(|t| (t.instance.clone(), t.leaf.clone()))
            .collect();
        self.picked.retain(|k| alive.contains(k));
        self.opened.retain(|k| alive.contains(k));
    }

    /// The launches chosen, in the order they are shown, with their names.
    fn picked_sorted(&self) -> Vec<(String, String, String)> {
        self.data
            .tasks
            .iter()
            .filter(|t| self.picked.contains(&(t.instance.clone(), t.leaf.clone())))
            .map(|t| (t.instance.clone(), t.leaf.clone(), task_name(t)))
            .collect()
    }

    fn chosen(&self) -> Option<&Cont> {
        let name = self.selected.as_deref()?;
        self.data.containers.iter().find(|c| c.name == name)
    }

    /// The instance a container runs in now, if it runs.
    fn running(&self, name: &str) -> Option<&Inst> {
        self.data.instances.iter().find(|i| i.container == name)
    }

    fn act(&mut self, args: Vec<String>) -> Task<Msg> {
        self.busy = true;
        self.said = None;
        self.pending = None;
        Task::perform(cellward(self.cellward.clone(), args), Msg::Done)
    }

    /// What `cellward explain` says of the container `name`: in the
    /// network it runs in, or is bound to; one that asks on every launch and
    /// runs nowhere has none to be explained in — said so.
    fn explain(&self, name: String) -> Task<Msg> {
        let asks = self
            .data
            .containers
            .iter()
            .any(|c| c.name == name && c.network == "ask");
        let mut args = vec!["explain".to_owned(), name.clone()];
        match self.running(&name) {
            Some(i) => args.push(i.network.clone()),
            None if asks => {
                return Task::done(Msg::Explained(
                    name,
                    Ok(
                        "Сеть спрашивают при запуске, а разрешения зависят от сети: выбери сеть \
                        контейнера выше — или запусти его — и они будут здесь."
                            .to_owned(),
                    ),
                ))
            }
            None => {}
        }
        let path = self.cellward.clone();
        Task::perform(cellward(path, args), move |r| {
            Msg::Explained(name.clone(), r)
        })
    }

    fn update(&mut self, msg: Msg) -> Task<Msg> {
        match msg {
            Msg::SetTheme(choice) => {
                match appearance::save(choice) {
                    Ok(()) => {
                        self.theme_choice = choice;
                        self.said = None;
                    }
                    Err(error) => {
                        self.said = Some(Err(format!("Could not save appearance: {error}")))
                    }
                }
                Task::none()
            }
            Msg::Tab(tab) => {
                self.tab = tab;
                // A block asked on the network's tab is not left waiting
                // behind another.
                if matches!(self.pending, Some(Pending::Block { .. })) {
                    self.pending = None;
                }
                Task::none()
            }
            Msg::Fold(key) => {
                if !self.folded.remove(&key) {
                    self.folded.insert(key);
                }
                Task::none()
            }
            Msg::RouteDetails(name) => {
                if !self.route_details.remove(&name) {
                    self.route_details.insert(name);
                }
                Task::none()
            }
            Msg::FoldSite(key) => {
                if !self.unfolded.remove(&key) {
                    self.unfolded.insert(key);
                }
                Task::none()
            }
            Msg::Whole(key) => {
                if !self.whole.remove(&key) {
                    self.whole.insert(key);
                }
                Task::none()
            }
            Msg::BlockAsk(container, target) => {
                if !self.busy {
                    self.said = None;
                    self.pending = Some(Pending::Block { container, target });
                }
                Task::none()
            }
            Msg::BlockGo => match self.pending.clone() {
                Some(Pending::Block { container, target }) => self.act(vec![
                    "container".into(),
                    "net".into(),
                    container,
                    "block".into(),
                    target,
                ]),
                _ => Task::none(),
            },
            Msg::Unblock(container, target) => self.act(vec![
                "container".into(),
                "net".into(),
                container,
                "unblock".into(),
                target,
            ]),
            Msg::Loaded(Ok(text)) => {
                let now = Instant::now();
                let data = parse(&text);
                let mut last = HashMap::new();
                let mut rates = HashMap::new();
                for i in &data.instances {
                    if let Some((out, inb, since, at)) = self.last.get(&i.id) {
                        let dt = now.duration_since(*at).as_secs_f64();
                        if *since == i.since && dt > 0.2 {
                            rates.insert(
                                i.id.clone(),
                                (
                                    i.out.saturating_sub(*out) as f64 / dt,
                                    i.inb.saturating_sub(*inb) as f64 / dt,
                                ),
                            );
                        }
                    }
                    last.insert(i.id.clone(), (i.out, i.inb, i.since, now));
                }
                self.last = last;
                self.rates = rates;
                self.count_cpu(&data, now);
                self.data = data;
                self.trouble = None;
                // A container gone: nothing chosen.
                if self.chosen().is_none() {
                    self.selected = None;
                }
                Task::none()
            }
            Msg::Loaded(Err(why)) => {
                self.trouble = Some(why);
                Task::none()
            }
            Msg::Select(name) => {
                self.selected = Some(name.clone());
                self.timezone_draft = self
                    .data
                    .containers
                    .iter()
                    .find(|container| container.name == name)
                    .map(|container| (name.clone(), container.timezone.clone()));
                self.hostname_draft = self
                    .data
                    .containers
                    .iter()
                    .find(|container| container.name == name)
                    .map(|container| (name.clone(), container.hostname.clone()));
                self.pending = None;
                self.said = None;
                self.explained = None;
                self.explain(name)
            }
            Msg::Explained(name, result) => {
                if self.selected.as_deref() == Some(name.as_str()) {
                    self.explained = Some((name, result));
                }
                Task::none()
            }
            Msg::SetNetwork(to) => {
                let Some(c) = self.chosen().cloned() else {
                    return Task::none();
                };
                if !container_network_choices(&self.data)
                    .iter()
                    .any(|(name, _)| name == &to)
                {
                    return Task::none();
                }
                let elsewhere = self
                    .running(&c.name)
                    .is_some_and(|i| i.network != to && to != "ask");
                if elsewhere {
                    self.pending = Some(Pending::Switch(to));
                    Task::none()
                } else {
                    self.act(vec![
                        "container".into(),
                        "set".into(),
                        c.name,
                        "network".into(),
                        to,
                    ])
                }
            }
            Msg::TimezoneEdit(value) => {
                if let Some((name, zone)) = &mut self.timezone_draft {
                    if self.selected.as_deref() == Some(name.as_str()) {
                        *zone = value;
                    }
                }
                Task::none()
            }
            Msg::TimezoneSave => {
                let Some(c) = self.chosen().cloned() else {
                    return Task::none();
                };
                let Some((name, zone)) = self.timezone_draft.clone() else {
                    return Task::none();
                };
                let zone = zone.trim().to_owned();
                if name != c.name || zone.is_empty() || c.timezone_source == "nix" {
                    return Task::none();
                }
                self.act(vec![
                    "container".into(),
                    "set".into(),
                    c.name,
                    "timezone".into(),
                    zone,
                ])
            }
            Msg::HostnameEdit(value) => {
                if let Some((name, hostname)) = &mut self.hostname_draft {
                    if self.selected.as_deref() == Some(name.as_str()) {
                        *hostname = value;
                    }
                }
                Task::none()
            }
            Msg::HostnameSave => {
                let Some(c) = self.chosen().cloned() else {
                    return Task::none();
                };
                let Some((name, hostname)) = self.hostname_draft.clone() else {
                    return Task::none();
                };
                let hostname = hostname.trim().to_owned();
                if name != c.name || c.hostname_source == "nix" {
                    return Task::none();
                }
                self.act(vec![
                    "container".into(),
                    "set".into(),
                    c.name,
                    "hostname".into(),
                    if hostname.is_empty() {
                        "default".into()
                    } else {
                        hostname
                    },
                ])
            }
            Msg::PrivacyToggle(key, on) => {
                let Some(c) = self.chosen().cloned() else {
                    return Task::none();
                };
                let source = match key {
                    "mask-host-config" => &c.mask_host_config_source,
                    "hide-cellward" => &c.hide_cellward_source,
                    _ => return Task::none(),
                };
                if source == "nix" {
                    return Task::none();
                }
                self.act(vec![
                    "container".into(),
                    "set".into(),
                    c.name,
                    key.into(),
                    if on { "on".into() } else { "off".into() },
                ])
            }
            Msg::Switch(restart) => {
                let (Some(c), Some(Pending::Switch(to))) =
                    (self.chosen().cloned(), self.pending.clone())
                else {
                    return Task::none();
                };
                if !container_network_choices(&self.data)
                    .iter()
                    .any(|(name, _)| name == &to)
                    || (!restart
                        && !self
                            .running(&c.name)
                            .is_some_and(|instance| instance.live_switch))
                {
                    return Task::none();
                }
                let mut args = vec![
                    "container".into(),
                    "set".into(),
                    c.name,
                    "network".into(),
                    to,
                ];
                if restart {
                    args.push("--restart".into());
                }
                args.push("--yes".into());
                self.act(args)
            }
            Msg::Stop => match self.chosen().cloned() {
                Some(c) => self.act(vec!["container".into(), "stop".into(), c.name]),
                None => Task::none(),
            },
            Msg::GrantAsk => match (self.dirs.clone(), self.chosen().map(|c| c.name.clone())) {
                (Some(dirs), Some(target)) => choose_dir(dirs, target, true),
                _ => {
                    self.said = Some(Err("Выберите контейнер и каталог; при отсутствии диалога используйте cellward container grant <контейнер> <каталог>".into()));
                    Task::none()
                }
            },
            Msg::Chosen(target, Some(dir)) => {
                if self.selected.as_deref() == Some(target.as_str()) {
                    self.pending = Some(Pending::Grant(target, dir));
                }
                Task::none()
            }
            Msg::Chosen(_, None) => Task::none(),
            Msg::GrantFor(term) => {
                let Some(Pending::Grant(target, dir)) = self.pending.clone() else {
                    return Task::none();
                };
                let mut args = vec!["container".into(), "grant".into(), target, dir];
                if term != "always" {
                    args.push("--for".into());
                    args.push(term.to_owned());
                }
                self.act(args)
            }
            Msg::FilesStopAsk(name) => {
                if !self.busy && self.running(&name).is_some() {
                    self.folder_stop = Some((name, Instant::now()));
                }
                Task::none()
            }
            Msg::FilesStopCancel => {
                self.folder_stop = None;
                Task::none()
            }
            Msg::FilesStopConfirm(name) => {
                if self.busy
                    || self.folder_stop.as_ref().is_none_or(|(target, since)| {
                        target != &name || since.elapsed() < std::time::Duration::from_secs(3)
                    })
                {
                    return Task::none();
                }
                self.folder_stop = None;
                self.act(vec!["container".into(), "stop".into(), name])
            }
            Msg::FilesEdit(name) => {
                if !self.busy
                    && self
                        .data
                        .containers
                        .iter()
                        .any(|c| c.name == name && matches!(c.home.as_str(), "private" | "layer"))
                {
                    self.folder_generation = self.folder_generation.saturating_add(1);
                    self.folder_draft = Some((name, String::new()));
                    self.folder_browser = None;
                    self.folder_trouble = None;
                }
                Task::none()
            }
            Msg::BrowseInline(path) => {
                let Some((target, _)) = self.folder_draft.clone() else {
                    return Task::none();
                };
                if self.folder_loading {
                    return Task::none();
                }
                let Some(generation) = self.folder_generation.checked_add(1) else {
                    return Task::none();
                };
                self.folder_generation = generation;
                self.folder_loading = true;
                self.folder_trouble = None;
                Task::perform(
                    async move {
                        let (tx, rx) = iced::futures::channel::oneshot::channel();
                        let requested = path.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send(list_folders(&requested));
                        });
                        (
                            target,
                            path,
                            generation,
                            rx.await
                                .unwrap_or_else(|_| Err("Чтение папки прервано".into())),
                        )
                    },
                    |(target, path, generation, result)| {
                        Msg::FolderListed(target, path, generation, result)
                    },
                )
            }
            Msg::FolderListed(target, path, generation, result) => {
                self.folder_loading = false;
                if generation == self.folder_generation
                    && self
                        .folder_draft
                        .as_ref()
                        .is_some_and(|(name, _)| name == &target)
                {
                    match result {
                        Ok((entries, limited)) => {
                            self.folder_browser = Some((path.clone(), entries, limited));
                            self.folder_draft = Some((target, path));
                        }
                        Err(why) => self.folder_trouble = Some(why),
                    }
                }
                Task::none()
            }
            Msg::BrowseFolder(name) => {
                if self.busy
                    || self
                        .folder_draft
                        .as_ref()
                        .is_none_or(|(target, _)| target != &name)
                {
                    return Task::none();
                }
                match self.dirs.clone() {
                    Some(dirs) => choose_dir(dirs, name, false),
                    None => {
                        self.said =
                            Some(Err("Выбор папок недоступен; введите путь вручную.".into()));
                        Task::none()
                    }
                }
            }
            Msg::FolderPicked(name, Some(path)) => {
                if let Some((target, draft)) = &mut self.folder_draft {
                    if target == &name {
                        self.folder_generation = self.folder_generation.saturating_add(1);
                        *draft = path;
                    }
                }
                Task::none()
            }
            Msg::FolderPicked(_, None) => Task::none(),
            Msg::FolderDraft(path) => {
                self.folder_generation = self.folder_generation.saturating_add(1);
                if let Some((_, draft)) = &mut self.folder_draft {
                    *draft = path;
                }
                Task::none()
            }
            Msg::SaveFolder(mode) => {
                let Some((name, path)) = self.folder_draft.clone() else {
                    return Task::none();
                };
                if self.busy
                    || path.trim().is_empty()
                    || !matches!(mode, "ro" | "rw" | "overlay" | "inherit")
                {
                    return Task::none();
                }
                // The draft owns its target. Changing another tab's selection
                // or refreshing data cannot redirect this filesystem grant.
                self.act(vec![
                    "container".into(),
                    "folder".into(),
                    name,
                    mode.into(),
                    path,
                ])
            }
            Msg::FolderRule(path, mode) => match self.chosen().cloned() {
                Some(c) => self.act(vec![
                    "container".into(),
                    "folder".into(),
                    c.name,
                    mode,
                    path,
                ]),
                None => Task::none(),
            },
            Msg::Revoke(path) => match self.chosen().cloned() {
                Some(c) => self.act(vec!["container".into(), "revoke".into(), c.name, path]),
                None => Task::none(),
            },
            Msg::MergeAsk => {
                self.pending = Some(Pending::Merge);
                Task::none()
            }
            Msg::MergeInto(into) => {
                self.pending = Some(Pending::MergeInto(into));
                Task::none()
            }
            Msg::MergeGo => {
                let (Some(c), Some(Pending::MergeInto(into))) =
                    (self.chosen().cloned(), self.pending.clone())
                else {
                    return Task::none();
                };
                self.busy = true;
                self.said = None;
                self.pending = None;
                let args = vec!["container".into(), "merge".into(), c.name, into.clone()];
                Task::perform(cellward(self.cellward.clone(), args), move |r| {
                    Msg::MergeDone(into.clone(), r)
                })
            }
            Msg::MergeDone(into, Err(said)) if said.contains("--yes") => {
                self.busy = false;
                self.pending = Some(Pending::MergeCertificates(into, said));
                Task::none()
            }
            Msg::MergeDone(_, result) => self.update(Msg::Done(result)),
            Msg::MergeCertificatesGo => {
                let (Some(c), Some(Pending::MergeCertificates(into, _))) =
                    (self.chosen().cloned(), self.pending.clone())
                else {
                    return Task::none();
                };
                self.act(vec![
                    "container".into(),
                    "merge".into(),
                    c.name,
                    into,
                    "--yes".into(),
                ])
            }
            Msg::RemoveAsk => {
                self.pending = Some(Pending::Remove);
                Task::none()
            }
            Msg::RemoveGo => match self.chosen().cloned() {
                Some(c) => {
                    self.selected = None;
                    self.explained = None;
                    self.act(vec!["container".into(), "rm".into(), c.name])
                }
                None => Task::none(),
            },
            Msg::Cancel => {
                self.pending = None;
                Task::none()
            }
            Msg::Nothing => Task::none(),
            Msg::Done(result) => {
                self.busy = false;
                self.said = Some(result);
                let mut tasks = vec![load(self.cellward.clone())];
                if let Some(name) = self.selected.clone() {
                    tasks.push(self.explain(name));
                }
                Task::batch(tasks)
            }
            Msg::TabStep(by) => {
                if self.pending.is_some() {
                    return Task::none();
                }
                let at = TABS.iter().position(|t| *t == self.tab).unwrap_or(0) as i32;
                let next = (at + by).rem_euclid(TABS.len() as i32) as usize;
                self.tab = TABS[next];
                Task::none()
            }
            Msg::ZoneDo(zone, verb) => self.act(vec![verb.to_owned(), zone]),
            Msg::SchemeLoaded(said) => {
                match said {
                    Ok(metro) => {
                        let mut metro = *metro;
                        if self
                            .metro
                            .as_ref()
                            .is_some_and(|old| old.scheme == metro.scheme)
                        {
                            self.metro_trouble = None;
                            return Task::none();
                        }
                        if let Some(old) = &self.metro {
                            if old.same_drawing(&metro) {
                                metro.stamp = old.stamp;
                            }
                        }
                        // What was chosen, gone: let go.
                        let there = |id: &Option<String>| {
                            id.as_ref().is_some_and(|id| metro.row(id).is_some())
                        };
                        if !there(&self.scheme_pin) {
                            self.scheme_pin = None;
                        }
                        if !there(&self.scheme_focus) {
                            self.scheme_focus = None;
                        }
                        if !there(&self.scheme_hover.as_ref().map(|h| h.0.clone())) {
                            self.scheme_hover = None;
                        }
                        self.metro = Some(metro);
                        self.metro_trouble = None;
                    }
                    Err(why) => self.metro_trouble = Some(why),
                }
                Task::none()
            }
            Msg::SchemePin(id) => {
                self.scheme_pin = if self.scheme_pin.as_ref() == Some(&id) {
                    None
                } else {
                    Some(id)
                };
                Task::none()
            }
            Msg::SchemeHover(under) => {
                self.scheme_hover = under;
                Task::none()
            }
            Msg::SchemeFocus(id) => {
                self.scheme_focus = id;
                Task::none()
            }
            Msg::Modifiers(m) => {
                self.ctrl = m.control();
                Task::none()
            }
            Msg::TaskPick(instance, leaf) => {
                let key = (instance, leaf);
                if self.ctrl {
                    if !self.picked.remove(&key) {
                        self.picked.insert(key);
                    }
                } else {
                    self.picked = HashSet::from([key]);
                }
                Task::none()
            }
            Msg::TaskOpen(instance, leaf) => {
                let key = (instance, leaf);
                if !self.opened.remove(&key) {
                    self.opened.insert(key);
                }
                Task::none()
            }
            Msg::TasksDo(verb) => {
                let all: Vec<Vec<String>> = self
                    .picked_sorted()
                    .into_iter()
                    .map(|(i, l, _)| vec!["tasks".into(), verb.into(), i, l])
                    .collect();
                if all.is_empty() {
                    return Task::none();
                }
                self.busy = true;
                self.said = None;
                Task::perform(cellward_all(self.cellward.clone(), all), Msg::Done)
            }
            Msg::TasksEndAsk => {
                let picked = self.picked_sorted();
                if !picked.is_empty() {
                    self.pending = Some(Pending::EndTasks(picked));
                }
                Task::none()
            }
            Msg::TasksEndGo => match self.pending.take() {
                Some(Pending::EndTasks(all)) => {
                    self.busy = true;
                    self.said = None;
                    self.picked.clear();
                    let all = all
                        .into_iter()
                        .map(|(i, l, _)| vec!["tasks".into(), "kill".into(), i, l])
                        .collect();
                    Task::perform(cellward_all(self.cellward.clone(), all), Msg::Done)
                }
                other => {
                    self.pending = other;
                    Task::none()
                }
            },
            Msg::KillAsk(zone) => {
                self.pending = Some(Pending::Kill(zone));
                Task::none()
            }
            Msg::KillGo => match self.pending.clone() {
                Some(Pending::Kill(zone)) => self.act(vec!["kill".into(), zone]),
                _ => Task::none(),
            },
            Msg::RemoveZoneAsk(zone) => {
                self.pending = Some(Pending::RemoveZone(zone));
                Task::none()
            }
            Msg::RemoveZoneGo => match self.pending.clone() {
                Some(Pending::RemoveZone(zone)) => self.act(vec!["rm".into(), zone]),
                _ => Task::none(),
            },
            Msg::AddZoneAsk => match self.dirs.clone() {
                Some(dirs) => choose_conf(dirs, Msg::ConfChosen),
                None => {
                    self.said = Some(Err(
                        "выбрать файл нечем — в терминале: cellward add <имя> <файл.conf>"
                            .to_owned(),
                    ));
                    Task::none()
                }
            },
            Msg::ConfChosen(Some(conf)) => {
                let name = zone_name_of(&conf);
                self.pending = Some(Pending::AddZone { conf, name });
                Task::none()
            }
            Msg::ConfChosen(None) => Task::none(),
            Msg::ZoneName(typed) => {
                if let Some(Pending::AddZone { name, .. }) = &mut self.pending {
                    *name = typed;
                }
                Task::none()
            }
            Msg::AddZoneGo => {
                let Some(Pending::AddZone { conf, name }) = self.pending.clone() else {
                    return Task::none();
                };
                self.busy = true;
                self.said = None;
                self.pending = None;
                let all = vec![
                    vec!["add".to_owned(), name.clone(), conf],
                    vec!["up".to_owned(), name],
                    vec!["sync".to_owned()],
                ];
                Task::perform(cellward_all(self.cellward.clone(), all), Msg::Done)
            }
            Msg::EnableRoutesAsk => {
                self.pending = Some(Pending::EnableRoutes);
                Task::none()
            }
            Msg::EnableRoutesGo => self.act(vec!["routes".into(), "enable".into()]),
            Msg::AddNodeAsk => match self.dirs.clone() {
                Some(dirs) => choose_conf(dirs, Msg::NodeConfChosen),
                None => {
                    self.said = Some(Err(
                        "выбрать файл нечем — в терминале: cellward node add <узел> <файл.conf>"
                            .to_owned(),
                    ));
                    Task::none()
                }
            },
            Msg::NodeConfChosen(Some(conf)) => {
                let name = zone_name_of(&conf);
                self.pending = Some(Pending::AddNode { conf, name });
                Task::none()
            }
            Msg::NodeConfChosen(None) => Task::none(),
            Msg::NodeName(typed) => {
                if let Some(Pending::AddNode { name, .. }) = &mut self.pending {
                    *name = typed;
                }
                Task::none()
            }
            Msg::AddNodeGo => match self.pending.clone() {
                Some(Pending::AddNode { conf, name }) if route_name_ok(name.trim()) => {
                    self.act(vec!["node".into(), "add".into(), name.trim().into(), conf])
                }
                _ => Task::none(),
            },
            Msg::AddRouteAsk => {
                self.pending = Some(Pending::AddRoute {
                    name: String::new(),
                    node: self.data.nodes.first().cloned().unwrap_or_default(),
                    via: String::new(),
                    kind: "direct",
                });
                Task::none()
            }
            Msg::ExtendRoute(via) => {
                if !route_sources(&self.data, "user").contains(&via) {
                    return Task::none();
                }
                self.pending = Some(Pending::AddRoute {
                    name: String::new(),
                    node: self.data.nodes.first().cloned().unwrap_or_default(),
                    via,
                    kind: "user",
                });
                Task::none()
            }
            Msg::RouteName(typed) => {
                if let Some(Pending::AddRoute { name, .. }) = &mut self.pending {
                    *name = typed;
                }
                Task::none()
            }
            Msg::RouteNode(chosen) => {
                if let Some(Pending::AddRoute { node, .. }) = &mut self.pending {
                    *node = chosen;
                }
                Task::none()
            }
            Msg::RouteKind(chosen) => {
                if let Some(Pending::AddRoute { kind, via, .. }) = &mut self.pending {
                    *kind = chosen;
                    via.clear();
                }
                Task::none()
            }
            Msg::RouteVia(typed) => {
                if let Some(Pending::AddRoute { via, kind, .. }) = &mut self.pending {
                    if route_sources(&self.data, kind).contains(&typed) {
                        *via = typed;
                    }
                }
                Task::none()
            }
            Msg::AddRouteGo => match self.pending.clone() {
                Some(Pending::AddRoute {
                    name,
                    node,
                    via,
                    kind,
                }) => route_commands(&self.data, name.trim(), &node, kind, &via).map_or_else(
                    Task::none,
                    |all| {
                        self.busy = true;
                        self.said = None;
                        self.pending = None;
                        Task::perform(cellward_all(self.cellward.clone(), all), Msg::Done)
                    },
                ),
                _ => Task::none(),
            },
            Msg::RouteAllow(name) => self.act(vec!["routes".into(), "allow".into(), name]),
            Msg::RouteDeny(name) => self.act(vec!["routes".into(), "deny".into(), name]),
            Msg::NewContainerAsk => {
                self.pending = Some(Pending::NewContainer {
                    name: String::new(),
                    home: "private",
                });
                Task::none()
            }
            Msg::NewName(typed) => {
                if let Some(Pending::NewContainer { name, .. }) = &mut self.pending {
                    *name = typed;
                }
                Task::none()
            }
            Msg::NewHome(which) => {
                if let Some(Pending::NewContainer { home, .. }) = &mut self.pending {
                    *home = which;
                }
                Task::none()
            }
            Msg::NewContainerGo => match self.pending.clone() {
                Some(Pending::NewContainer { name, home }) if !name.trim().is_empty() => {
                    self.act(vec![
                        "container".into(),
                        "create".into(),
                        name.trim().to_owned(),
                        "--home".into(),
                        home.to_owned(),
                    ])
                }
                _ => Task::none(),
            },
            Msg::SetSetting(name, value) => self.act(vec![name.to_owned(), value]),
            Msg::ResetSetting(name) => self.act(vec!["setting-reset".into(), name.into()]),
            Msg::Forget(key) => self.act(vec!["forget".into(), key]),
            Msg::ForgetAllAsk => {
                self.pending = Some(Pending::ForgetAll);
                Task::none()
            }
            Msg::ForgetAllGo => self.act(vec!["forget".into(), "--all".into()]),
            Msg::Step(by) if self.tab == Tab::Tasks => {
                if self.pending.is_some() {
                    return Task::none();
                }
                let keys: Vec<(String, String)> = self
                    .data
                    .tasks
                    .iter()
                    .map(|t| (t.instance.clone(), t.leaf.clone()))
                    .collect();
                if keys.is_empty() {
                    return Task::none();
                }
                // From the last chosen, in the order shown.
                let at = keys.iter().rposition(|k| self.picked.contains(k));
                let next = match at {
                    None => 0,
                    Some(i) => (i as i64 + i64::from(by)).clamp(0, keys.len() as i64 - 1) as usize,
                };
                let key = keys[next].clone();
                if self.ctrl {
                    self.picked.insert(key);
                } else {
                    self.picked = HashSet::from([key]);
                }
                Task::none()
            }
            // Space: the chosen paused, or resumed where they all are paused.
            Msg::TasksSpace => {
                if self.tab != Tab::Tasks || self.pending.is_some() || self.busy {
                    return Task::none();
                }
                let all_paused = self
                    .data
                    .tasks
                    .iter()
                    .filter(|t| self.picked.contains(&(t.instance.clone(), t.leaf.clone())))
                    .all(|t| t.frozen);
                self.update(Msg::TasksDo(if all_paused { "resume" } else { "pause" }))
            }
            Msg::TasksDelete => {
                if self.tab != Tab::Tasks || self.busy {
                    return Task::none();
                }
                self.update(Msg::TasksEndAsk)
            }
            Msg::Step(by) => {
                if self.tab != Tab::Containers || self.pending.is_some() {
                    return Task::none();
                }
                let names: Vec<String> = self
                    .data
                    .containers
                    .iter()
                    .map(|c| c.name.clone())
                    .collect();
                if names.is_empty() {
                    return Task::none();
                }
                let at = self
                    .selected
                    .as_ref()
                    .and_then(|s| names.iter().position(|n| n == s));
                let next = match at {
                    None => 0,
                    Some(i) => (i as i64 + i64::from(by)).clamp(0, names.len() as i64 - 1) as usize,
                };
                self.update(Msg::Select(names[next].clone()))
            }
            Msg::Escape => {
                if self.pending.is_some() {
                    self.pending = None;
                    Task::none()
                } else {
                    std::process::exit(0)
                }
            }
        }
    }

    fn color_of_instance(&self, i: &Inst) -> Color {
        self.data
            .containers
            .iter()
            .find(|c| c.name == i.container)
            .and_then(|c| c.color)
            .or_else(|| {
                self.data
                    .networks
                    .iter()
                    .find(|n| n.name == i.network)
                    .and_then(|n| n.color)
            })
            .unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88))
    }

    fn view(&self) -> Element<'_, Msg> {
        let tab = |label: &'static str, which: Tab| {
            button(text(label).size(15))
                .padding([6, 14])
                .style(if self.tab == which {
                    crate::appearance::primary_button
                } else {
                    crate::appearance::secondary_button
                })
                .on_press(Msg::Tab(which))
        };
        let note = self
            .trouble
            .as_deref()
            .map_or(String::new(), |t| format!("⚠ {t}"));
        let top = row![
            tab("Сеть", Tab::Network),
            tab("Схема", Tab::Scheme),
            tab("Задачи", Tab::Tasks),
            tab("Контейнеры", Tab::Containers),
            tab("Файлы", Tab::Files),
            tab("Подключения", Tab::Zones),
            tab("Настройки", Tab::Settings),
            tab("По умолчанию", Tab::Defaults),
            button(text("Закрыть  Esc").size(14))
                .padding([6, 14])
                .style(crate::appearance::secondary_button)
                .on_press(Msg::Escape),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap()
        .vertical_spacing(6);
        let body = match self.tab {
            Tab::Network => self.view_network(),
            Tab::Tasks => self.view_tasks(),
            Tab::Scheme => self.view_scheme(),
            Tab::Containers => self.view_containers(),
            Tab::Files => self.view_files(),
            Tab::Zones => self.view_zones(),
            Tab::Settings => self.view_settings(),
            Tab::Defaults => self.view_defaults(),
        };
        let mut page = column![top].spacing(12).padding(16);
        if !note.is_empty() {
            page = page.push(text(note).size(13));
        }
        // What the last action said, whichever tab it was in.
        if let Some(said) = &self.said {
            let (mark, what, color) = match said {
                Ok(t) => ("✓", t.as_str(), Color::from_rgb8(0x2e, 0x9d, 0x55)),
                Err(t) => ("⚠", t.as_str(), Color::from_rgb8(0xd0, 0x3a, 0x3a)),
            };
            let what = if what.is_empty() {
                "готово"
            } else {
                what
            };
            page = page.push(
                text(format!("{mark} {what}"))
                    .size(13)
                    .color(color)
                    .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
            );
        }
        page.push(body).into()
    }

    fn use_rows<'a>(&'a self, title: &'a str, uses: &'a [Use]) -> Element<'a, Msg> {
        let mut block = column![text(title).size(17)].spacing(4);
        if uses.is_empty() {
            block = block.push(text("ничего не записано").size(13));
        }
        for u in uses {
            let color = self
                .data
                .containers
                .iter()
                .find(|c| c.name == u.container)
                .and_then(|c| c.color)
                .unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88));
            block = block.push(
                row![
                    text("●").size(14).color(color),
                    text(u.container.as_str())
                        .size(14)
                        .width(Length::Fixed(260.0)),
                    text(network_text(&u.network))
                        .size(14)
                        .width(Length::Fixed(200.0)),
                    text(format!("↑ {}", bytes(u.out)))
                        .size(14)
                        .width(Length::Fixed(120.0)),
                    text(format!("↓ {}", bytes(u.inb))).size(14),
                ]
                .spacing(8),
            );
        }
        block.into()
    }

    fn view_network(&self) -> Element<'_, Msg> {
        let mut paths = column![text("Путь трафика").size(17)].spacing(4);
        let has_paths = self.data.networks.iter().any(|n| !n.route.is_empty())
            || !self.data.instances.is_empty();
        let configured = self.data.networks.iter().filter(|n| !n.route.is_empty());
        for net in configured {
            let users: Vec<&str> = self
                .data
                .instances
                .iter()
                .filter(|i| i.network == net.name)
                .map(|i| {
                    if i.container == "-" {
                        i.id.as_str()
                    } else {
                        i.container.as_str()
                    }
                })
                .collect();
            let who = if users.is_empty() {
                "Приложение".to_owned()
            } else {
                users.join(", ")
            };
            let state = if net.up {
                "поднята"
            } else {
                "опущена"
            };
            paths = paths.push(
                row![
                    text("●")
                        .size(14)
                        .color(net.color.unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88))),
                    text(format!(
                        "{} ({state})",
                        route_path(net, &self.data.networks, &who)
                    ))
                    .size(14)
                ]
                .spacing(8),
            );
            if net.route == "chain" || net.route == "chain-user" {
                paths = paths.push(
                    text(
                        "Провайдер видит только первый VPN. Каждый промежуточный VPN видит адрес \
                         следующего сервера, но не содержимое следующего туннеля; последний VPN \
                         видит назначения. DNS программ идёт через последний VPN, адреса внутренних \
                         серверов заданы без DNS хоста. Ping здесь не измеряется: каждое звено может \
                         увеличить задержку.",
                    )
                    .size(12),
                );
            }
        }
        for i in self.data.instances.iter().filter(|i| {
            !self
                .data
                .networks
                .iter()
                .any(|n| n.name == i.network && !n.route.is_empty())
        }) {
            let who = if i.container == "-" {
                &i.id
            } else {
                &i.container
            };
            paths = paths.push(
                row![
                    text("●").size(14).color(self.color_of_instance(i)),
                    text(format!("{who} → {} → Интернет", network_text(&i.network))).size(14)
                ]
                .spacing(8),
            );
        }
        if !has_paths {
            paths =
                paths.push(text("появится после добавления сети или запуска контейнера").size(13));
        }
        let mut now = column![text("Сейчас").size(17)].spacing(4);
        if self.data.instances.is_empty() {
            now = now.push(text("ни один контейнер сейчас не работает").size(13));
        }
        for i in &self.data.instances {
            let (up, down) = self.rates.get(&i.id).copied().unwrap_or((0.0, 0.0));
            let who = if i.container == "-" {
                i.id.as_str()
            } else {
                i.container.as_str()
            };
            now = now.push(
                row![
                    text("●").size(14).color(self.color_of_instance(i)),
                    text(who).size(14).width(Length::Fixed(260.0)),
                    text(network_text(&i.network))
                        .size(14)
                        .width(Length::Fixed(200.0)),
                    text(format!("↑ {}", rate(up)))
                        .size(14)
                        .width(Length::Fixed(120.0)),
                    text(format!("↓ {}", rate(down)))
                        .size(14)
                        .width(Length::Fixed(120.0)),
                    text(format!("всего ↑ {} ↓ {}", bytes(i.out), bytes(i.inb))).size(13),
                ]
                .spacing(8),
            );
        }
        let page = column![
            paths,
            now,
            self.view_flows(),
            self.view_programs(),
            self.use_rows("Сегодня", &self.data.today),
            self.use_rows("За 30 дней", &self.data.month),
        ]
        .push(self.view_blocks(None))
        .spacing(18);
        scrollable(page).height(Length::Fill).into()
    }

    /// What each program used today, the most first.
    fn view_programs(&self) -> Element<'_, Msg> {
        const SHOWN: usize = 20;
        let mut block = column![text("Программы сегодня").size(17)].spacing(4);
        if self.data.programs.is_empty() {
            block = block.push(text("ничего не записано").size(13));
        }
        let mut rows: Vec<_> = self.data.programs.iter().collect();
        rows.sort_by_key(|(_, _, o, i)| std::cmp::Reverse(o.saturating_add(*i)));
        for (of, name, out, inb) in rows.into_iter().take(SHOWN) {
            let color = self
                .data
                .containers
                .iter()
                .find(|c| c.name == *of)
                .and_then(|c| c.color)
                .unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88));
            block = block.push(
                row![
                    text("●").size(14).color(color),
                    text(name.as_str()).size(14).width(Length::Fixed(260.0)),
                    text(of.as_str()).size(14).width(Length::Fixed(200.0)),
                    text(format!("↑ {}", bytes(*out)))
                        .size(14)
                        .width(Length::Fixed(120.0)),
                    text(format!("↓ {}", bytes(*inb))).size(14),
                ]
                .spacing(8),
            );
        }
        block.into()
    }

    /// Whether `target` is blocked for `container` already: itself, or a
    /// name it is under (a name's block takes its subdomains, `netrules`
    /// of vpn-zones). A network's block is not looked into: its addresses
    /// keep their ⊘, and the core says what is so.
    fn blocked(&self, container: &str, target: &str) -> bool {
        self.data.blocks.iter().any(|b| {
            b.container == container
                && (b.target == target
                    || target
                        .strip_suffix(b.target.as_str())
                        .is_some_and(|rest| rest.ends_with('.')))
        })
    }

    /// «Блокировать X для контейнера «c»?», on the row it was asked on.
    fn block_question(container_name: &str, target: &str) -> Element<'static, Msg> {
        container(
            row![
                text(format!(
                    "Блокировать {target} для контейнера «{container_name}»? Программы \
                     контейнера перестанут до него доходить."
                ))
                .size(13)
                .width(Length::Fill)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                button(text("Блокировать").size(13))
                    .padding([4, 10])
                    .style(crate::appearance::danger_button)
                    .on_press(Msg::BlockGo),
                button(text("Отмена  Esc").size(13))
                    .padding([4, 10])
                    .style(crate::appearance::secondary_button)
                    .on_press(Msg::Cancel),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding(8)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
    }

    /// A destination's row under its program: the tree's glyphs, its bytes
    /// each way, its name — a site's to unfold to its names —, how long ago,
    /// and its block.
    fn dest_row(
        &self,
        glyphs: String,
        fold: Option<(bool, Msg)>,
        d: &Dest,
        of: &str,
        now: u64,
        idle: bool,
    ) -> Element<'static, Msg> {
        let label = text(shortened(&d.label, 56))
            .size(14)
            .wrapping(iced::widget::text::Wrapping::Glyph);
        let name: Element<'static, Msg> = match fold {
            Some((open, msg)) => button(
                row![
                    text(if open { "▼" } else { "▶" })
                        .size(11)
                        .width(Length::Fixed(16.0)),
                    label,
                ]
                .align_y(Alignment::Center),
            )
            .padding(0)
            .width(Length::Fill)
            .style(crate::appearance::text_button)
            .on_press(msg)
            .into(),
            None => row![iced::widget::space().width(Length::Fixed(16.0)), label]
                .width(Length::Fill)
                .into(),
        };
        let action: Element<'static, Msg> = if self.blocked(of, &d.target) {
            text("заблокировано").size(12).style(text::danger).into()
        } else if blockable(of) {
            tooltip(
                button(text("⊘").size(14))
                    .padding([0, 8])
                    .style(crate::appearance::secondary_button)
                    .on_press_maybe(idle.then(|| Msg::BlockAsk(of.to_owned(), d.target.clone()))),
                container(text("Блокировать").size(12))
                    .padding([2, 6])
                    .style(container::rounded_box),
                tooltip::Position::Left,
            )
            .into()
        } else {
            iced::widget::space().into()
        };
        row![
            text(glyphs).size(14).width(Length::Fixed(44.0)).style(dim),
            text(format!("↓ {}", bytes(d.inb)))
                .size(13)
                .width(Length::Fixed(88.0)),
            text(format!("↑ {}", bytes(d.out)))
                .size(13)
                .width(Length::Fixed(88.0))
                .style(dim),
            name,
            text(ago(now.saturating_sub(d.last)))
                .size(12)
                .width(Length::Fixed(96.0))
                .style(dim),
            container(action)
                .width(Length::Fixed(96.0))
                .align_x(iced::alignment::Horizontal::Right),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    }

    /// The connections of every running container as a tree: a program of
    /// a container — folded by a click on its row, and kept so across the
    /// reloads —, under it where it talks to, the most first, a site's
    /// names under the site; each to be blocked for the container, asked on
    /// its row first.
    fn view_flows(&self) -> Element<'_, Msg> {
        const SHOWN: usize = 15;
        let mut block = column![text("Соединения").size(17)].spacing(2);
        if self.data.flows.is_empty() {
            block = block.push(text("соединений не было").size(13));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let idle = !self.busy && self.pending.is_none();
        let asked = match &self.pending {
            Some(Pending::Block { container, target }) => Some((container, target)),
            _ => None,
        };
        let mut asked_shown = false;
        let mut tree = column![].spacing(4);
        for g in groups(&self.data) {
            let color = self
                .data
                .instances
                .iter()
                .find(|i| i.id == g.instance)
                .map_or(Color::from_rgb8(0x88, 0x88, 0x88), |i| {
                    self.color_of_instance(i)
                });
            let open = !self.folded.contains(&g.key);
            let who = if g.who.is_empty() {
                "неизвестная программа".to_owned()
            } else {
                g.who.clone()
            };
            tree = tree.push(
                row![
                    button(
                        row![
                            text(if open { "▼" } else { "▶" })
                                .size(11)
                                .width(Length::Fixed(14.0)),
                            text("●").size(14).color(color),
                            text(who).size(15),
                            text(format!("({})", container_words(&g.container)))
                                .size(13)
                                .style(dim),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .padding([3, 4])
                    .width(Length::Fill)
                    .style(crate::appearance::text_button)
                    .on_press(Msg::Fold(g.key.clone())),
                    text(format!("↓ {}", bytes(g.inb)))
                        .size(14)
                        .width(Length::Fixed(96.0)),
                    text(format!("↑ {}", bytes(g.out)))
                        .size(14)
                        .width(Length::Fixed(96.0)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            );
            if !open {
                continue;
            }
            let whole = self.whole.contains(&g.key);
            let shown = if whole {
                g.dests.len()
            } else {
                g.dests.len().min(SHOWN)
            };
            let more = g.dests.len() > SHOWN;
            let mut children = column![].spacing(3);
            for (n, d) in g.dests.iter().take(shown).enumerate() {
                let last = n + 1 == shown && !more;
                let site_key = format!("{}\t{}", g.key, d.label);
                let unfolded = self.unfolded.contains(&site_key);
                let fold = (!d.subs.is_empty()).then_some((unfolded, Msg::FoldSite(site_key)));
                let glyph = if last { "└─" } else { "├─" };
                children = children.push(self.dest_row(
                    glyph.to_owned(),
                    fold,
                    d,
                    &g.container,
                    now,
                    idle,
                ));
                if !asked_shown && asked == Some((&g.container, &d.target)) {
                    asked_shown = true;
                    children = children.push(Self::block_question(&g.container, &d.target));
                }
                if !unfolded {
                    continue;
                }
                let stem = if last { "   " } else { "│  " };
                for (m, s) in d.subs.iter().enumerate() {
                    let glyph = if m + 1 == d.subs.len() {
                        "└─"
                    } else {
                        "├─"
                    };
                    children = children.push(self.dest_row(
                        format!("{stem}{glyph}"),
                        None,
                        s,
                        &g.container,
                        now,
                        idle,
                    ));
                    if !asked_shown && asked == Some((&g.container, &s.target)) {
                        asked_shown = true;
                        children = children.push(Self::block_question(&g.container, &s.target));
                    }
                }
            }
            if more {
                let label = if whole {
                    "свернуть".to_owned()
                } else {
                    format!("ещё {}…", g.dests.len() - SHOWN)
                };
                children = children.push(
                    row![
                        text("└─").size(14).width(Length::Fixed(44.0)).style(dim),
                        button(text(label).size(13))
                            .padding([1, 6])
                            .style(crate::appearance::text_button)
                            .on_press(Msg::Whole(g.key.clone())),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }
            tree = tree.push(container(children).padding(iced::Padding {
                left: 22.0,
                ..iced::Padding::ZERO
            }));
        }
        // Its row folded away, or gone with the reload: the question stays,
        // above the tree.
        if let (Some((of, target)), false) = (asked, asked_shown) {
            block = block.push(Self::block_question(of, target));
        }
        block.push(tree).into()
    }

    /// What is blocked: of the container `only`, or of every one with the
    /// container's name; none when nothing is.
    fn view_blocks(&self, only: Option<&str>) -> Option<Element<'_, Msg>> {
        let blocks: Vec<&Block> = self
            .data
            .blocks
            .iter()
            .filter(|b| only.is_none_or(|o| b.container == o))
            .collect();
        if blocks.is_empty() {
            return None;
        }
        let idle = !self.busy && self.pending.is_none();
        let mut block =
            column![text("Заблокировано").size(if only.is_some() { 16 } else { 17 })].spacing(4);
        for b in blocks {
            let mut line = row![].spacing(8).align_y(Alignment::Center);
            if only.is_none() {
                let color = self
                    .data
                    .containers
                    .iter()
                    .find(|c| c.name == b.container)
                    .and_then(|c| c.color)
                    .unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88));
                line = line.push(text("●").size(14).color(color)).push(
                    text(b.container.as_str())
                        .size(14)
                        .width(Length::Fixed(200.0)),
                );
            }
            line = line.push(
                text(b.target.as_str())
                    .size(14)
                    .width(Length::Fill)
                    .wrapping(iced::widget::text::Wrapping::Glyph),
            );
            let undo: Element<'_, Msg> = if b.source == "nix" {
                text("задано в Nix").size(12).style(dim).into()
            } else {
                button(text("Разблокировать").size(13))
                    .padding([3, 8])
                    .style(crate::appearance::secondary_button)
                    .on_press_maybe(
                        idle.then(|| Msg::Unblock(b.container.clone(), b.target.clone())),
                    )
                    .into()
            };
            block = block.push(line.push(undo));
        }
        Some(block.into())
    }

    fn view_containers(&self) -> Element<'_, Msg> {
        let mut list = column![].spacing(4);
        if self.data.containers.is_empty() {
            list = list.push(
                text("Контейнеров нет: их заводит окно запуска («Новый контейнер…»)").size(13),
            );
        }
        for c in &self.data.containers {
            let chosen = self.selected.as_deref() == Some(c.name.as_str());
            let running = if self.running(&c.name).is_some() {
                " ▶"
            } else {
                ""
            };
            list = list.push(
                button(
                    row![
                        text("●")
                            .size(14)
                            .color(c.color.unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88))),
                        text(format!("{}{running}", c.name)).size(14),
                    ]
                    .spacing(6),
                )
                .width(Length::Fill)
                .padding([6, 10])
                .style(if chosen {
                    crate::appearance::primary_button
                } else {
                    crate::appearance::text_button
                })
                .on_press(Msg::Select(c.name.clone())),
            );
        }
        list = list.push(
            button(text("Новый контейнер…").size(13))
                .padding([4, 10])
                .style(crate::appearance::secondary_button)
                .on_press_maybe((!self.busy).then_some(Msg::NewContainerAsk)),
        );
        let left = container(scrollable(list).height(Length::Fill)).width(Length::FillPortion(2));
        if let Some(block) = self.pending.as_ref().and_then(|p| self.view_general(p)) {
            return row![left, container(block).width(Length::FillPortion(5))]
                .spacing(16)
                .height(Length::Fill)
                .into();
        }
        let right = container(scrollable(self.view_chosen()).height(Length::Fill))
            .width(Length::FillPortion(5));
        row![left, right].spacing(16).height(Length::Fill).into()
    }

    fn view_chosen(&self) -> Element<'_, Msg> {
        let Some(c) = self.chosen() else {
            return text("Выбери контейнер слева").size(14).into();
        };
        let running = self.running(&c.name);
        let mut page = column![text(c.name.as_str()).size(20)].spacing(10);
        page = page.push(text(format!("Дом: {}", home_text(&c.home))).size(14));
        page = page.push(text(format!("Сеть: {}", network_text(&c.network))).size(14));
        page = page.push(
            text(match running {
                Some(i) => format!(
                    "Работает в сети «{}»: всего ↑ {} ↓ {}",
                    i.network,
                    bytes(i.out),
                    bytes(i.inb)
                ),
                None => "Не работает".to_owned(),
            })
            .size(14),
        );
        if let Some(pending) = &self.pending {
            if let Some(block) = self.view_pending(c, pending) {
                page = page.push(block);
                return page.into();
            }
        }
        let idle = !self.busy;
        // Its network.
        let mut nets = column![].spacing(4);
        for (name, label) in container_network_choices(&self.data) {
            let current = c.network == name;
            nets = nets.push(
                button(text(label).size(13))
                    .padding([4, 10])
                    .style(if current {
                        crate::appearance::primary_button
                    } else {
                        crate::appearance::secondary_button
                    })
                    .on_press_maybe(if current {
                        Some(Msg::Nothing)
                    } else {
                        idle.then(|| Msg::SetNetwork(name.clone()))
                    }),
            );
        }
        page = page.push(text("Сеть контейнера").size(16));
        page = page.push(nets);
        page = page.push(text("Часовой пояс внутри контейнера").size(16));
        let timezone = self
            .timezone_draft
            .as_ref()
            .filter(|(name, _)| name == &c.name)
            .map(|(_, zone)| zone.as_str())
            .unwrap_or(c.timezone.as_str());
        if c.timezone_source == "nix" {
            page = page.push(text(format!("{timezone} (задано в Nix)")).size(14));
        } else {
            page = page.push(
                row![
                    text_input("UTC, system или Europe/Kaliningrad", timezone)
                        .on_input(Msg::TimezoneEdit)
                        .width(Length::Fill),
                    button(text("Сохранить").size(13))
                        .padding([4, 10])
                        .style(crate::appearance::secondary_button)
                        .on_press_maybe(
                            (idle && !timezone.trim().is_empty() && timezone != c.timezone)
                                .then_some(Msg::TimezoneSave),
                        ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
            page = page.push(
                text("UTC — всегда UTC; system — пояс хоста; иначе установленная IANA-зона. Изменение действует на следующий запуск/подъём контейнера.")
                    .size(12)
                    .style(dim),
            );
        }
        page = page.push(text("Hostname внутри контейнера").size(16));
        let hostname = self
            .hostname_draft
            .as_ref()
            .filter(|(name, _)| name == &c.name)
            .map(|(_, hostname)| hostname.as_str())
            .unwrap_or(c.hostname.as_str());
        if c.hostname_source == "nix" {
            page = page.push(text(format!("{hostname} (задано в Nix)")).size(14));
        } else {
            page = page.push(
                row![
                    text_input("Пусто — hostname хоста", hostname)
                        .on_input(Msg::HostnameEdit)
                        .width(Length::Fill),
                    button(text("Сохранить").size(13))
                        .padding([4, 10])
                        .style(crate::appearance::secondary_button)
                        .on_press_maybe(
                            (idle && hostname != c.hostname).then_some(Msg::HostnameSave)
                        ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        page = page.push(text("Приватность и идентификаторы").size(16));
        for (key, label, value, source) in [
            (
                "mask-host-config",
                "Скрывать приватную конфигурацию хоста",
                c.mask_host_config,
                c.mask_host_config_source.as_str(),
            ),
            (
                "hide-cellward",
                "Скрывать маркеры Cellward (может отключить вложенные запуски и часть порталов)",
                c.hide_cellward,
                c.hide_cellward_source.as_str(),
            ),
        ] {
            let mut toggle = checkbox(value).label(label).size(18);
            if idle && source != "nix" {
                toggle = toggle.on_toggle(move |on| Msg::PrivacyToggle(key, on));
            }
            page = page.push(toggle);
        }
        page = page.push(
            text("Собственный machine-id и отдельный sysfs уже используются. Маскирование конфигов действует на следующий запуск/подъём; оно не подменяет ответ ядра и не ограничивает весь /nix/store.")
                .size(12)
                .style(dim),
        );
        // Its granted directories.
        if c.home != "main" {
            page = page.push(text("Выданные каталоги").size(16));
            if c.paths.is_empty() {
                page = page.push(text("нет").size(13));
            }
            for (path, until) in &c.paths {
                let term = if *until == 0 {
                    String::new()
                } else {
                    " (на срок)".to_owned()
                };
                page = page.push(
                    row![
                        text(format!("{path}{term}")).size(13).width(Length::Fill),
                        button(text("Забрать").size(13))
                            .padding([3, 8])
                            .style(crate::appearance::secondary_button)
                            .on_press_maybe(idle.then(|| Msg::Revoke(path.clone()))),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
            for (mode, path) in &c.folder_rules {
                let mut choices =
                    row![container(text(path).size(13)).width(Length::Fill)].spacing(4);
                for (word, label) in [
                    ("ro", "Чтение"),
                    ("rw", "Запись"),
                    ("overlay", "Слой"),
                    ("inherit", "Наследовать"),
                ] {
                    choices = choices.push(
                        button(text(label).size(12))
                            .style(if mode == word {
                                crate::appearance::primary_button
                            } else {
                                crate::appearance::secondary_button
                            })
                            .on_press_maybe(
                                idle.then(|| Msg::FolderRule(path.clone(), word.into())),
                            ),
                    );
                }
                page = page.push(choices);
            }
            page = page.push(text("Правила общие для контейнера, применяются к новым запускам. Для отзыва доступа у работающих программ остановите контейнер. Вложенные правила переопределяют родительские.").size(12));
            page = page.push(
                button(text("Выдать каталог…").size(13))
                    .padding([4, 10])
                    .style(crate::appearance::secondary_button)
                    .on_press_maybe(idle.then_some(Msg::GrantAsk)),
            );
        }
        // What else.
        let mut acts = row![].spacing(6);
        if running.is_some() {
            acts = acts.push(
                button(text("Остановить").size(13))
                    .padding([4, 10])
                    .style(crate::appearance::secondary_button)
                    .on_press_maybe(idle.then_some(Msg::Stop)),
            );
        }
        acts = acts.push(
            button(text("Объединить с…").size(13))
                .padding([4, 10])
                .style(crate::appearance::secondary_button)
                .on_press_maybe(idle.then_some(Msg::MergeAsk)),
        );
        if c.name != "open" {
            acts = acts.push(
                button(text("Удалить…").size(13))
                    .padding([4, 10])
                    .style(crate::appearance::danger_button)
                    .on_press_maybe(idle.then_some(Msg::RemoveAsk)),
            );
        }
        page = page.push(text("Действия").size(16));
        page = page.push(acts);
        // What is blocked for it (blocked on the network's tab).
        page = page.push(self.view_blocks(Some(&c.name)));
        // Its permissions, as cellward explains them.
        page = page.push(text("Разрешения").size(16));
        let explained = match &self.explained {
            Some((_, Ok(t))) | Some((_, Err(t))) => t.as_str(),
            None => "…",
        };
        page = page.push(
            container(
                text(explained)
                    .size(12)
                    .font(iced::Font::MONOSPACE)
                    .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
            )
            .padding(8)
            .width(Length::Fill)
            .style(container::bordered_box),
        );
        page.into()
    }

    fn view_pending<'a>(&'a self, c: &'a Cont, pending: &'a Pending) -> Option<Element<'a, Msg>> {
        let cancel = button(text("Отмена  Esc").size(13))
            .padding([4, 10])
            .style(crate::appearance::secondary_button)
            .on_press(Msg::Cancel);
        let go = |label: String, msg: Msg, danger: bool| {
            button(text(label).size(13))
                .padding([4, 10])
                .style(if danger {
                    crate::appearance::danger_button
                } else {
                    crate::appearance::primary_button
                })
                .on_press(msg)
        };
        let question = |t: String| {
            text(t)
                .size(14)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
        };
        let block: Element<'a, Msg> = match pending {
            Pending::Switch(to) => {
                let live = self
                    .running(&c.name)
                    .is_some_and(|instance| instance.live_switch);
                let mut actions = row![].spacing(6);
                if live {
                    actions = actions.push(go("Сменить сейчас".into(), Msg::Switch(false), false));
                }
                actions = actions
                    .push(go(
                        "Сменить и перезапустить программы".into(),
                        Msg::Switch(true),
                        false,
                    ))
                    .push(cancel);
                column![
                    question(if live {
                        format!(
                            "Программы «{}» работают в другой сети. Сменить её на «{to}» на ходу? \
                             Программы останутся, их соединения оборвутся, и ничего из прежней сети \
                             в новой не заговорит. Или закрыть их и открыть уже в новой.",
                            c.name
                        )
                    } else {
                        format!(
                            "Программы «{}» работают в другой сети. Этот экземпляр не может \
                             сменить её на «{to}» на ходу. Закрыть программы и открыть их уже \
                             в новой сети?",
                            c.name
                        )
                    }),
                    actions
                ]
                .spacing(8)
                .into()
            }
            Pending::Grant(target, dir) => column![
                question(format!(
                    "Надолго ли выдать «{dir}» контейнеру «{}»? По истечении срока каталог \
                     отмонтируется и у уже запущенных программ.",
                    target
                )),
                row![
                    go("Бессрочно".into(), Msg::GrantFor("always"), false),
                    go("На час".into(), Msg::GrantFor("1h"), false),
                    go("На сутки".into(), Msg::GrantFor("1d"), false),
                    go("На неделю".into(), Msg::GrantFor("7d"), false),
                    cancel
                ]
                .spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::Merge => {
                let mut targets = column![question(format!(
                    "В какой контейнер перенести данные и программы «{}»? Только того же вида.",
                    c.name
                ))]
                .spacing(6);
                let same: Vec<&Cont> = self
                    .data
                    .containers
                    .iter()
                    .filter(|o| o.home == c.home && o.name != c.name)
                    .collect();
                if same.is_empty() {
                    targets = targets.push(text("другого контейнера того же вида нет").size(13));
                }
                for o in same {
                    targets =
                        targets.push(go(o.name.clone(), Msg::MergeInto(o.name.clone()), false));
                }
                targets.push(cancel).into()
            }
            Pending::MergeInto(into) => column![
                question(format!(
                    "Перенести «{0}» в «{into}»? Совпавшие файлы останутся у «{into}», версии из \
                     «{0}» лягут рядом, в .merged-from-{0}. Программы «{0}» перейдут в «{into}». \
                     Сам «{0}» останется — удалишь, когда проверишь.",
                    c.name
                )),
                row![go("Объединить".into(), Msg::MergeGo, true), cancel].spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::MergeCertificates(into, said) => column![
                question(format!(
                    "{said}\n\n⚠ Программы «{into}» начнут доверять этим корневым сертификатам: \
                     их владелец сможет читать их TLS-трафик. Принять?"
                )),
                row![
                    go("Принять сертификаты".into(), Msg::MergeCertificatesGo, true),
                    cancel
                ]
                .spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::Remove => column![
                question(format!(
                    "Удалить контейнер «{}» вместе с его данными? Это не отменить.",
                    c.name
                )),
                row![go("Удалить".into(), Msg::RemoveGo, true), cancel].spacing(6)
            ]
            .spacing(8)
            .into(),
            _ => return None,
        };
        Some(
            container(block)
                .padding(10)
                .width(Length::Fill)
                .style(container::bordered_box)
                .into(),
        )
    }

    /// What waits for a word outside one container: a zone's cut or
    /// removal, a new zone, a new container, every pin forgotten.
    fn view_general<'a>(&'a self, pending: &'a Pending) -> Option<Element<'a, Msg>> {
        let cancel = button(text("Отмена  Esc").size(13))
            .padding([4, 10])
            .style(crate::appearance::secondary_button)
            .on_press(Msg::Cancel);
        let go = |label: &'static str, msg: Option<Msg>, danger: bool| {
            button(text(label).size(13))
                .padding([4, 10])
                .style(if danger {
                    crate::appearance::danger_button
                } else {
                    crate::appearance::primary_button
                })
                .on_press_maybe(msg)
        };
        let question = |t: String| {
            text(t)
                .size(14)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
        };
        let block: Element<'a, Msg> = match pending {
            Pending::EndTasks(all) => {
                let names: Vec<&str> = all.iter().map(|(_, _, n)| n.as_str()).collect();
                column![
                    question(format!(
                        "Завершить {}: {}? Каждый запуск — со всеми его процессами сразу, \
                         несохранённое пропадёт.",
                        if all.len() == 1 {
                            "запуск"
                        } else {
                            "запуски"
                        },
                        names.join(", ")
                    )),
                    row![go("Завершить", Some(Msg::TasksEndGo), true), cancel].spacing(6)
                ]
                .spacing(8)
                .into()
            }
            Pending::Kill(zone) => column![
                question(format!(
                    "Оборвать подключение «{zone}»? Все его программы — удалённый доступ, \
                     браузеры, всё, что в нём запущено, — будут заморожены и убиты, \
                     несохранённое пропадёт."
                )),
                row![go("Оборвать", Some(Msg::KillGo), true), cancel].spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::RemoveZone(zone) => column![
                question(format!(
                    "Удалить подключение «{zone}»? Оно будет остановлено и удалено вместе с \
                     копией конфига — в нём приватный ключ. Программы, закреплённые за ним, \
                     снова начнут спрашивать сеть."
                )),
                row![go("Удалить", Some(Msg::RemoveZoneGo), true), cancel].spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::AddZone { conf, name } => column![
                question(format!(
                    "Подключение из «{conf}». Как его назвать? Имя попадёт в ярлыки и окна."
                )),
                text_input("имя подключения: буквы, цифры, _ и -", name)
                    .on_input(Msg::ZoneName)
                    .on_submit(Msg::AddZoneGo)
                    .size(14)
                    .padding(6),
                row![
                    go(
                        "Создать и поднять",
                        (!name.trim().is_empty()).then_some(Msg::AddZoneGo),
                        false
                    ),
                    cancel
                ]
                .spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::EnableRoutes => column![
                question(
                    "Включить строгий список маршрутов? Сначала опусти все пользовательские VPN-зоны. После включения ни одна зона не поднимется, пока ты отдельно не разрешишь её маршрут. Само включение ничего не подключает.".into()
                ),
                row![go("Включить", Some(Msg::EnableRoutesGo), false), cancel].spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::AddNode { conf, name } => column![
                question(format!(
                    "Сохранить VPN-конфиг «{conf}» в закрытом пуле. Как назвать узел? Узел не подключится и не появится в выборе сети, пока ты не создашь и не разрешишь маршрут."
                )),
                text_input("имя узла", name)
                    .on_input(Msg::NodeName)
                    .on_submit(Msg::AddNodeGo)
                    .size(14)
                    .padding(6),
                text("Имя: латинские буквы, цифры, _ и -; не начинай с -.").size(12),
                row![
                    go("Сохранить без подключения", route_name_ok(name.trim()).then_some(Msg::AddNodeGo), false),
                    cancel
                ]
                .spacing(6)
            ]
            .spacing(8)
            .into(),
            Pending::AddRoute { name, node, via, kind } => {
                let route_kind = |label: &'static str, value: &'static str| {
                    button(text(label).size(13))
                        .padding([4, 10])
                        .style(if *kind == value { crate::appearance::primary_button } else { crate::appearance::secondary_button })
                        .on_press(Msg::RouteKind(value))
                };
                let sources = route_sources(&self.data, kind);
                let mut form = column![
                    question("Собери путь снаружи внутрь. Конфиг узла хранится один раз; этот маршрут лишь выбирает, через какое звено подключаться. После проверки маршрут будет поднят, а при строгом списке — сначала разрешён.".into()),
                    text("1 · Как будет называться сеть в выборе программ?").size(13),
                    text_input("имя маршрута (для выбора программой)", name)
                        .on_input(Msg::RouteName)
                        .size(14)
                        .padding(6),
                    text("2 · Какой VPN добавить в конец цепочки?").size(13),
                    pick_list(self.data.nodes.clone(), Some(node.clone()), Msg::RouteNode).text_size(14),
                    text("3 · Через какую сеть подключаться к его серверу?").size(13),
                    row![
                        route_kind("Напрямую — провайдер видит сервер", "direct"),
                        route_kind("Через мой VPN-маршрут", "user"),
                        route_kind("Через системный VPN", "system")
                    ]
                    .spacing(6),
                ]
                .spacing(8);
                if *kind != "direct" {
                    if sources.is_empty() {
                        form = form.push(text(if *kind == "user" {
                            "Нет разрешённого внешнего VPN-маршрута. Создай и разреши его сначала."
                        } else {
                            "Системных VPN-зон не найдено. Добавь их в конфигурацию NixOS сначала."
                        }).size(12));
                    } else {
                        form = form.push(
                            pick_list(sources, (!via.is_empty()).then(|| via.clone()), Msg::RouteVia)
                                .text_size(14)
                        );
                    }
                }
                form = form.push(
                    text(route_preview(&self.data, name, node, kind, via))
                        .size(12)
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                );
                if !name.is_empty() && !route_name_ok(name.trim()) {
                    form = form.push(text("Имя: только латинские буквы, цифры, _ и -; не начинай с -.").size(12));
                } else if self.data.networks.iter().any(|n| n.name == name.trim()) {
                    form = form.push(text("Маршрут с таким именем уже существует.").size(12));
                }
                form = form.push(text("Внешние звенья создавай первыми. Если разрешение или подъём отклонены, следующие шаги не выполняются; причина будет показана.").size(12));
                form.push(
                    row![
                        go(
                            "Создать и поднять",
                            route_args(&self.data, name.trim(), node, kind, via).map(|_| Msg::AddRouteGo),
                            false
                        ),
                        cancel
                    ]
                    .spacing(6)
                )
                .into()
            }
            Pending::NewContainer { name, home } => {
                let kind = |label: &'static str, which: &'static str| {
                    button(text(label).size(13))
                        .padding([4, 10])
                        .style(if *home == which {
                            crate::appearance::primary_button
                        } else {
                            crate::appearance::secondary_button
                        })
                        .on_press(Msg::NewHome(which))
                };
                column![
                    question(
                        "Новый контейнер: имя и дом. Свой дом — пустой, программа не видит \
                         настоящего; слой — видит настоящий дом, а пишет в свой слой; \
                         настоящий дом — сам дом, со своими сетью и разрешениями."
                            .to_owned()
                    ),
                    text_input("имя: буквы, цифры, дефис", name)
                        .on_input(Msg::NewName)
                        .on_submit(Msg::NewContainerGo)
                        .size(14)
                        .padding(6),
                    row![
                        kind("Свой дом", "private"),
                        kind("Слой над домом", "layer"),
                        kind("Настоящий дом", "main"),
                    ]
                    .spacing(6),
                    row![
                        go(
                            "Создать",
                            (!name.trim().is_empty()).then_some(Msg::NewContainerGo),
                            false
                        ),
                        cancel
                    ]
                    .spacing(6)
                ]
                .spacing(8)
                .into()
            }
            Pending::ForgetAll => column![
                question(
                    "Забыть контейнер у всех закреплённых программ? Он снова будет \
                     спрашиваться при запуске; сети контейнеров останутся их."
                        .to_owned()
                ),
                row![go("Забыть у всех", Some(Msg::ForgetAllGo), true), cancel].spacing(6)
            ]
            .spacing(8)
            .into(),
            _ => return None,
        };
        Some(
            container(block)
                .padding(10)
                .width(Length::Fill)
                .style(container::bordered_box)
                .into(),
        )
    }

    /// **Схема**: every flow and every kind of packet, each a line from its
    /// source to its end (`crate::metro`); the rows listed beside it, the
    /// one chosen or pointed at told in full under it.
    fn view_scheme(&self) -> Element<'_, Msg> {
        let Some(metro) = &self.metro else {
            let said = match &self.metro_trouble {
                Some(why) => format!("Схема не читается: {why}"),
                None => "Читаю схему…".to_owned(),
            };
            return text(said).size(14).into();
        };
        let hover_row = self.scheme_hover.as_ref().map(|h| h.0.as_str());
        let focus = hover_row
            .or(self.scheme_focus.as_deref())
            .or(self.scheme_pin.as_deref());
        let mut list = column![].spacing(2);
        let mut group: Option<&str> = None;
        for lane in &metro.lanes {
            let r = &metro.scheme.rows[lane.row];
            if group != Some(r.group.as_str()) {
                group = Some(&r.group);
                list = list.push(
                    container(text(metro.group_title(&r.group)).size(12))
                        .padding(iced::Padding::new(0.0).top(8.0)),
                );
            }
            // Its colour as the theme is, light or dark.
            let (mark, _) = crate::metro::list_mark(r, &iced::Theme::Light);
            let of = r.clone();
            let color = move |theme: &iced::Theme| text::Style {
                color: Some(crate::metro::list_mark(&of, theme).1),
            };
            let count = if r.count > 0 {
                format!(" ×{}", r.count)
            } else {
                String::new()
            };
            let line = row![
                text(mark).size(13).style(color).width(16),
                text(format!(
                    "{} · {}{count}",
                    r.name,
                    crate::metro::kind_words(&r.kind)
                ))
                .size(12),
            ]
            .spacing(4);
            let chosen = self.scheme_pin.as_deref() == Some(r.id.as_str());
            list = list.push(
                iced::widget::mouse_area(
                    button(line)
                        .padding([2, 6])
                        .width(Length::Fill)
                        .style(if chosen {
                            crate::appearance::primary_button
                        } else {
                            crate::appearance::text_button
                        })
                        .on_press(Msg::SchemePin(r.id.clone())),
                )
                .on_enter(Msg::SchemeFocus(Some(r.id.clone())))
                .on_exit(Msg::SchemeFocus(None)),
            );
        }
        let canvas = iced::widget::canvas(crate::metro::View {
            metro,
            focus,
            pinned: self.scheme_pin.as_deref(),
            hover: Msg::SchemeHover,
            pin: Msg::SchemePin,
        })
        .width(metro.width)
        .height(metro.height);
        let map = scrollable(canvas)
            .direction(scrollable::Direction::Both {
                vertical: scrollable::Scrollbar::default(),
                horizontal: scrollable::Scrollbar::default(),
            })
            .width(Length::Fill)
            .height(Length::FillPortion(3));
        let detail = container(scrollable(self.scheme_detail(metro)).height(Length::Fill))
            .padding(8)
            .width(Length::Fill)
            .height(Length::FillPortion(1))
            .style(container::bordered_box);
        let mut right = column![map, detail].spacing(8);
        if let Some(why) = &self.metro_trouble {
            right = right.push(text(format!("Последнее чтение не удалось: {why}")).size(12));
        }
        row![
            container(scrollable(list).height(Length::Fill)).width(300),
            right
        ]
        .spacing(10)
        .into()
    }

    /// The stretch pointed at, else the row pointed at or chosen, in full.
    fn scheme_detail<'a>(&self, metro: &'a crate::metro::Metro) -> Element<'a, Msg> {
        let focus = self
            .scheme_hover
            .as_ref()
            .map(|h| h.0.as_str())
            .or(self.scheme_focus.as_deref())
            .or(self.scheme_pin.as_deref());
        let Some(r) = focus.and_then(|id| metro.row(id)) else {
            return text("Выберите поток слева или наведите на участок линии.")
                .size(13)
                .into();
        };
        let mut page = column![].spacing(4);
        if let Some((_, i)) = &self.scheme_hover {
            if let Some(h) = r.hops.get(*i) {
                let from = if *i == 0 {
                    r.from.as_str()
                } else {
                    r.hops[*i - 1].to.as_str()
                };
                page = page.push(
                    text(format!(
                        "{}: {} → {}",
                        r.name,
                        metro.name_of(from),
                        metro.name_of(&h.to)
                    ))
                    .size(13),
                );
                page = page.push(text(format!("что: {}", h.what)).size(12));
                page = page.push(text(format!("в чём: {}", h.wrap)).size(12));
                page = page.push(
                    text(format!(
                        "видит: {} ({})",
                        h.seen_by,
                        crate::metro::sees_words(&h.sees)
                    ))
                    .size(12),
                );
                return page.into();
            }
        }
        let bytes = if r.count > 0 {
            format!(
                " · {} соед., ↑ {} Б ↓ {} Б",
                r.count, r.out_bytes, r.in_bytes
            )
        } else {
            String::new()
        };
        let by_design = if r.observed {
            ""
        } else {
            " · так пойдёт, ещё не видели"
        };
        page = page.push(text(format!("{}{bytes}{by_design}", r.name)).size(13));
        page = page.push(text(format!("от: {}", metro.name_of(&r.from))).size(12));
        for (n, h) in r.hops.iter().enumerate() {
            page = page.push(
                text(format!(
                    "{}. {} — {} · в: {} · видит: {}",
                    n + 1,
                    metro.name_of(&h.to),
                    h.what,
                    h.wrap,
                    h.seen_by
                ))
                .size(12),
            );
        }
        page = page.push(text(format!("Конец: {}", r.end_text)).size(12));
        page.into()
    }

    /// **Задачи**: each container's launches by their cgroups, what they
    /// use now, and their processes when unfolded; chosen by a click, more
    /// with Ctrl, paused, resumed, ended (asked first).
    fn view_tasks(&self) -> Element<'_, Msg> {
        let mut page = column![].spacing(8);
        if let Some(block) = self.pending.as_ref().and_then(|p| self.view_general(p)) {
            page = page.push(block);
        }
        let idle = !self.busy && self.pending.is_none();
        let some = !self.picked.is_empty();
        let act = |label: &'static str, msg: Msg, danger: bool| {
            button(text(label).size(13))
                .padding([4, 10])
                .style(if danger {
                    crate::appearance::danger_button
                } else {
                    crate::appearance::secondary_button
                })
                .on_press_maybe((idle && some).then_some(msg))
        };
        page = page.push(
            row![
                act("Пауза", Msg::TasksDo("pause"), false),
                act("Продолжить", Msg::TasksDo("resume"), false),
                act("Завершить…", Msg::TasksEndAsk, true),
                text(if some {
                    format!("выбрано: {}", self.picked.len())
                } else {
                    "щелчок или ↑/↓ — выбрать запуск, с Ctrl — ещё один; Пробел — пауза, \
                     Delete — завершить"
                        .to_owned()
                })
                .size(12),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
        let mut instances: Vec<&str> = self
            .data
            .tasks
            .iter()
            .map(|t| t.instance.as_str())
            .collect();
        instances.dedup();
        if instances.is_empty() {
            page = page.push(text("Ни одна программа не запущена в контейнере").size(14));
        }
        for id in instances {
            let tasks: Vec<&TaskRow> = self
                .data
                .tasks
                .iter()
                .filter(|t| t.instance == id)
                .collect();
            let network = self
                .data
                .instances
                .iter()
                .find(|i| i.id == id)
                .map(|i| i.network.clone())
                .unwrap_or_default();
            let color = self
                .data
                .containers
                .iter()
                .find(|c| c.name == id.split(':').next().unwrap_or(id))
                .and_then(|c| c.color)
                .unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88));
            let rss: u64 = tasks.iter().map(|t| t.rss_kib).sum();
            let cpu: f64 = tasks
                .iter()
                .filter_map(|t| self.task_cpu.get(&(t.instance.clone(), t.leaf.clone())))
                .sum();
            page = page.push(
                row![
                    text("●").size(14).color(color),
                    text(if network.is_empty() {
                        id.to_owned()
                    } else {
                        format!("{id} · {network}")
                    })
                    .size(15)
                    .width(Length::Fill),
                    text(format!("{} · ЦП {:.0}%", mib(rss), cpu)).size(13),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
            for t in tasks {
                let key = (t.instance.clone(), t.leaf.clone());
                let chosen = self.picked.contains(&key);
                let open = self.opened.contains(&key);
                let procs: Vec<&ProcRow> = self
                    .data
                    .procs
                    .iter()
                    .filter(|p| p.instance == t.instance && p.leaf == t.leaf)
                    .collect();
                let cpu = self
                    .task_cpu
                    .get(&key)
                    .map_or("—".to_owned(), |c| format!("{c:.0}%"));
                let line = row![
                    button(text(if open { "▾" } else { "▸" }).size(13))
                        .padding([0, 4])
                        .style(crate::appearance::text_button)
                        .on_press(Msg::TaskOpen(t.instance.clone(), t.leaf.clone())),
                    text(format!(
                        "{}{}",
                        task_name(t),
                        if t.frozen { " — на паузе" } else { "" }
                    ))
                    .size(14)
                    .width(Length::Fill),
                    text(mib(t.rss_kib)).size(13).width(Length::Fixed(80.0)),
                    text(format!("ЦП {cpu}"))
                        .size(13)
                        .width(Length::Fixed(70.0)),
                    text(format!("процессов {}", procs.len())).size(12),
                ]
                .spacing(8)
                .align_y(Alignment::Center);
                page = page.push(
                    button(line)
                        .padding([2, 6])
                        .width(Length::Fill)
                        .style(if chosen {
                            crate::appearance::primary_button
                        } else {
                            crate::appearance::text_button
                        })
                        .on_press(Msg::TaskPick(t.instance.clone(), t.leaf.clone())),
                );
                if open {
                    for p in procs {
                        let cpu = self
                            .proc_cpu
                            .get(&p.pid)
                            .map_or("—".to_owned(), |c| format!("{c:.0}%"));
                        page = page.push(
                            row![
                                text(format!("{} · {}", p.comm, p.pid))
                                    .size(12)
                                    .width(Length::Fill),
                                text(mib(p.rss_kib)).size(12).width(Length::Fixed(80.0)),
                                text(format!("ЦП {cpu}"))
                                    .size(12)
                                    .width(Length::Fixed(70.0)),
                            ]
                            .spacing(8)
                            .padding(iced::Padding {
                                left: 40.0,
                                ..iced::Padding::ZERO
                            }),
                        );
                    }
                }
            }
        }
        page = page.push(
            text(
                "Память — сумма по процессам: общая между ними считается не раз. Пауза \
                 замораживает все процессы запуска сразу; завершить — убить их все.",
            )
            .size(12),
        );
        scrollable(page).height(Length::Fill).into()
    }

    fn view_zones(&self) -> Element<'_, Msg> {
        let mut page = column![text("Подключения и цепочки").size(18)].spacing(10);
        if let Some(block) = self.pending.as_ref().and_then(|p| self.view_general(p)) {
            page = page.push(block);
        }
        let idle = !self.busy && self.pending.is_none();
        match self.data.route_policy.as_str() {
            "strict" => {
                page = page.push(text("Строгий список маршрутов включён: конфиг в пуле сам по себе не подключается.").size(13));
                page = page.push(
                    row![
                        button(text("1 · Добавить VPN-узел…").size(13))
                            .padding([4, 10])
                            .style(crate::appearance::secondary_button)
                            .on_press_maybe(idle.then_some(Msg::AddNodeAsk)),
                        button(text("2 · Создать маршрут…").size(13))
                            .padding([4, 10])
                            .style(crate::appearance::secondary_button)
                            .on_press_maybe((idle && !self.data.nodes.is_empty()).then_some(Msg::AddRouteAsk)),
                    ]
                    .spacing(6),
                );
                page = page.push(text(format!(
                    "Узлы в пуле: {}. Создавай маршруты сначала для внешнего звена, затем для внутренних по порядку. Каждый будет поднят после проверок; при строгом списке он сначала разрешается и лишь затем появится в окне запуска.",
                    if self.data.nodes.is_empty() { "пока нет".into() } else { self.data.nodes.join(", ") }
                )).size(12));
            }
            "legacy" => {
                page = page.push(text("Сейчас любой сохранённый VPN-конфиг может быть запущен напрямую. Для безопасного пула и цепочек включи строгую публикацию; сначала опусти работающие зоны.").size(13));
                page = page.push(
                    row![
                        button(text("Включить список маршрутов…").size(13))
                            .padding([4, 10])
                            .style(crate::appearance::secondary_button)
                            .on_press_maybe(idle.then_some(Msg::EnableRoutesAsk)),
                        button(text("Добавить прямую VPN-зону (старый режим)…").size(13))
                            .padding([4, 10])
                            .style(crate::appearance::secondary_button)
                            .on_press_maybe(idle.then_some(Msg::AddZoneAsk)),
                    ]
                    .spacing(6),
                );
            }
            "invalid" => {
                page = page.push(text("⚠ Список маршрутов не читается или повреждён. Запуск новых VPN-маршрутов закрыт; исправь политику до изменений.").size(13).color(Color::from_rgb8(0xd0, 0x3a, 0x3a)));
            }
            _ => page = page.push(text("Эта версия backend ещё не сообщает состояние маршрутов. Обнови cellward, чтобы управлять цепочками здесь.").size(13)),
        }
        page = page.push(text("SOCKS5/HTTP-прокси пока нельзя добавить как звено: транспорт, UDP и DNS ещё не реализованы. Здесь создаются только VPN-цепочки.").size(12));
        let act = |label: &'static str, msg: Msg, danger: bool| {
            button(text(label).size(13))
                .padding([4, 10])
                .style(if danger {
                    crate::appearance::danger_button
                } else {
                    crate::appearance::secondary_button
                })
                .on_press_maybe(idle.then_some(msg))
        };
        for n in &self.data.networks {
            if n.kind == "unconfined" {
                continue;
            }
            let color = n.color.unwrap_or(Color::from_rgb8(0x88, 0x88, 0x88));
            let title = match n.kind.as_str() {
                "offline" => "offline (без сети)".to_owned(),
                "host" => "host (сеть хоста, без VPN)".to_owned(),
                _ => n.name.clone(),
            };
            let mut state = if n.kind == "offline" {
                if n.locked {
                    "заперта".to_owned()
                } else {
                    String::new()
                }
            } else {
                tunnel_text(n)
            };
            if !n.upstream.is_empty() {
                state.push_str(&format!(" · через {}", n.upstream));
            }
            if !n.published {
                state.push_str(" · маршрут не разрешён");
            }
            let mut buttons = row![].spacing(6);
            if n.kind == "zone" || n.kind == "host" {
                if n.up {
                    buttons = buttons
                        .push(act("Опустить", Msg::ZoneDo(n.name.clone(), "down"), false))
                        .push(act(
                            "Перезапустить",
                            Msg::ZoneDo(n.name.clone(), "restart"),
                            false,
                        ))
                        .push(act(
                            "Проверить туннель",
                            Msg::ZoneDo(n.name.clone(), "check"),
                            false,
                        ));
                } else if n.published {
                    buttons =
                        buttons.push(act("Поднять", Msg::ZoneDo(n.name.clone(), "up"), false));
                }
            }
            buttons = buttons.push(if n.locked {
                act("Отпереть", Msg::ZoneDo(n.name.clone(), "unlock"), false)
            } else {
                act("Запереть", Msg::ZoneDo(n.name.clone(), "lock"), false)
            });
            if n.up {
                buttons = buttons.push(act("Оборвать…", Msg::KillAsk(n.name.clone()), true));
            }
            if n.kind == "zone" {
                if self.data.route_policy == "strict" && !n.up {
                    buttons = buttons.push(if n.published {
                        act("Запретить маршрут", Msg::RouteDeny(n.name.clone()), false)
                    } else {
                        act(
                            "3 · Разрешить маршрут",
                            Msg::RouteAllow(n.name.clone()),
                            false,
                        )
                    });
                }
                buttons = buttons.push(act("Удалить…", Msg::RemoveZoneAsk(n.name.clone()), true));
            }
            let next_hop: Element<'_, Msg> = if self.data.route_policy == "strict"
                && n.kind == "zone"
                && n.published
                && !self.data.nodes.is_empty()
                && self.data.user_vpns.contains(&n.name)
            {
                act(
                    "Добавить следующее звено к этой цепочке…",
                    Msg::ExtendRoute(n.name.clone()),
                    false,
                )
                .into()
            } else {
                column![].into()
            };
            let route_detail: Element<'_, Msg> = if n.kind == "zone" {
                let open = self.route_details.contains(&n.name);
                let mut details = column![button(
                    text(if open {
                        "▾ Скрыть схему пути"
                    } else {
                        "▸ Показать схему пути"
                    })
                    .size(12)
                )
                .padding([2, 6])
                .style(crate::appearance::text_button)
                .on_press(Msg::RouteDetails(n.name.clone()))]
                .spacing(3);
                if open {
                    for line in route_diagram(n, &self.data.networks) {
                        details = details.push(
                            text(line)
                                .size(12)
                                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                        );
                    }
                }
                details.into()
            } else {
                column![].into()
            };
            // Where its programs' names go past the tunnel: a public
            // resolver is asked in clear by the VPN's server — said in red.
            let dns: Element<'_, Msg> = match self.data.dns.get(&n.name) {
                Some((side, words)) => {
                    let t = text(words.as_str())
                        .size(12)
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph);
                    if side == "public" {
                        t.color(Color::from_rgb8(0xd0, 0x3a, 0x3a)).into()
                    } else {
                        t.into()
                    }
                }
                None => column![].into(),
            };
            page = page.push(
                column![
                    row![
                        text("●").size(14).color(color),
                        text(title).size(15).width(Length::Fixed(220.0)),
                        text(state).size(13),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    dns,
                    route_detail,
                    buttons,
                    next_hop,
                ]
                .spacing(4),
            );
        }
        page = page.push(
            text(
                "Запертое подключение не выпускает свои программы в другие сети. Оборвать — \
                 убить все его программы сразу и опустить его.",
            )
            .size(12),
        );
        scrollable(page).height(Length::Fill).into()
    }

    fn setting(&self, name: &str) -> (String, String) {
        self.data
            .settings
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, v, s)| (v.clone(), s.clone()))
            .unwrap_or_default()
    }

    /// One setting's choices, the current one marked. A local override can
    /// be removed; a Nix declaration is read-only here.
    fn setting_row<'a>(
        &'a self,
        title: &'a str,
        name: &'static str,
        choices: Vec<(String, String)>,
    ) -> Element<'a, Msg> {
        let (value, source) = self.setting(name);
        let declared = source == "nix";
        let idle = !self.busy && self.pending.is_none() && !declared;
        let mut buttons = column![].spacing(4);
        for (tag, label) in choices {
            let current = tag == value;
            buttons = buttons.push(
                button(text(label).size(13))
                    .padding([4, 10])
                    .style(if current {
                        crate::appearance::primary_button
                    } else {
                        crate::appearance::secondary_button
                    })
                    .on_press_maybe(if current {
                        Some(Msg::Nothing)
                    } else {
                        idle.then(|| Msg::SetSetting(name, tag.clone()))
                    }),
            );
        }
        let mut block = column![text(title).size(16)].spacing(6);
        if declared {
            block = block.push(text("задано в Nix — меняется там").size(12));
        } else if source == "local" {
            block = block.push(
                button(text("Отменить своё значение · вернуть исходное").size(12))
                    .style(crate::appearance::secondary_button)
                    .on_press_maybe(idle.then_some(Msg::ResetSetting(name))),
            );
        } else {
            block = block.push(text("исходное значение cellward").size(12));
        }
        block.push(buttons).into()
    }

    /// Configured policy, not a claim about mounts of already-running apps.
    fn view_files(&self) -> Element<'_, Msg> {
        let mut page = column![
            text("Доступ контейнеров к файлам").size(20),
            text("Настроенный доступ. Уже запущенные программы сохраняют свои монтирования и открытые файлы; для полного применения изменений остановите и запустите контейнер.").size(13),
            text("Ближайшее вложенное правило переопределяет родительское. Слой читает исходные файлы, но хранит изменения отдельно; это не скрытие папки и не снимок данных.").size(13),
        ].spacing(12);
        for c in &self.data.containers {
            let base = match c.home.as_str() {
                "private" => "Свой дом: обычные файлы настоящего дома не предоставляются; исключения ниже.",
                "layer" => "Слой над домом: обычные файлы хоста читаются, изменения хранятся отдельно; исключения ниже.",
                "main" => "Настоящий дом: обычные файлы хоста доступны на чтение и запись. Сетевая изоляция — отдельная настройка.",
                _ => "Неизвестный вид дома: доступ нельзя определить по этому обзору.",
            };
            let mut block = column![text(&c.name).size(17), text(base).size(13)].spacing(6);
            if c.name == "open" {
                block = block.push(text("Без изоляции: полный доступ хоста; список исключений не ограничивает этот режим.").size(13));
            }
            for (path, until) in &c.paths {
                let source = match c.path_sources.get(path).map(String::as_str) {
                    Some("nix") => "Nix",
                    Some("local") => "локально",
                    Some("default") => "по умолчанию",
                    _ => "источник неизвестен",
                };
                let term = if *until == 0 {
                    String::new()
                } else {
                    format!("; срок до Unix {until}")
                };
                block = block.push(
                    text(format!(
                        "{path} — реальные файлы, чтение и запись · {source}{term}"
                    ))
                    .size(13),
                );
            }
            for (mode, path) in &c.folder_rules {
                let access = match mode.as_str() {
                    "ro" => "чтение",
                    "rw" => "реальные файлы, чтение и запись",
                    "overlay" => "отдельный слой изменений",
                    _ => "неизвестный режим",
                };
                block = block.push(text(format!("{path} — {access} · локальное правило")).size(13));
            }
            if let Some(why) = &c.folder_error {
                block = block.push(
                    text(format!(
                        "⚠ Не удалось прочитать правила папок: {why}. Обзор неполон."
                    ))
                    .size(13),
                );
            } else if c.paths.is_empty() && c.folder_rules.is_empty() {
                block = block.push(text("Явных исключений нет.").size(13));
            }
            if matches!(c.home.as_str(), "private" | "layer") && c.name != "open" {
                block = block.push(
                    button(text("Добавить или изменить правило папки…").size(13))
                        .on_press_maybe((!self.busy).then(|| Msg::FilesEdit(c.name.clone()))),
                );
                if let Some((target, path)) = &self.folder_draft {
                    if target == &c.name {
                        let home = if self.data.host_home.is_empty() {
                            "/"
                        } else {
                            self.data.host_home.as_str()
                        };
                        block = block.push(
                            button(text("Папки настоящего дома").size(13)).on_press_maybe(
                                (!self.folder_loading).then(|| Msg::BrowseInline(home.into())),
                            ),
                        );
                        if self.folder_loading {
                            block = block.push(text("Чтение каталога…").size(12));
                        }
                        if let Some(why) = &self.folder_trouble {
                            block = block.push(
                                text(format!("Не удалось прочитать каталог: {why}")).size(12),
                            );
                        }
                        if let Some((current, entries, limited)) = &self.folder_browser {
                            block = block.push(
                                text(format!(
                                    "{current} · настроенный режим: {}",
                                    folder_mode(c, current, home)
                                ))
                                .size(13),
                            );
                            if let Some(parent) = std::path::Path::new(current)
                                .parent()
                                .and_then(|p| p.to_str())
                            {
                                block = block.push(
                                    button(text("↑ На уровень выше").size(13)).on_press_maybe(
                                        (!self.folder_loading)
                                            .then(|| Msg::BrowseInline(parent.into())),
                                    ),
                                );
                            }
                            let mut dirs = column![].spacing(3);
                            for entry in entries {
                                dirs = dirs.push(
                                    button(
                                        text(format!(
                                            "{} · {}",
                                            entry,
                                            folder_mode(c, entry, home)
                                        ))
                                        .size(13),
                                    )
                                    .on_press_maybe(
                                        (!self.folder_loading)
                                            .then(|| Msg::BrowseInline(entry.clone())),
                                    ),
                                );
                            }
                            block = block.push(scrollable(dirs).height(180));
                            if *limited {
                                block = block.push(text("Показана часть каталога (предел 4096 записей); другую папку можно указать точным путём.").size(12));
                            }
                            block = block.push(text("private — свой дом, ro — чтение, rw — реальные записи, overlay — слой. Это наследование настроек; защищённые пути и Nix проверяются при сохранении.").size(12));
                        }
                        block = block.push(button(text("Выбрать папку…").size(13)).on_press_maybe(
                            (!self.busy).then(|| Msg::BrowseFolder(c.name.clone())),
                        ));
                        block = block.push(
                            text_input("Абсолютный путь или ~/папка", path)
                                .on_input(Msg::FolderDraft),
                        );
                        let mut modes = row![].spacing(6);
                        for (mode, label) in [
                            ("ro", "Только чтение"),
                            ("rw", "Чтение и запись хоста"),
                            ("overlay", "Отдельный слой"),
                            ("inherit", "Убрать правило"),
                        ] {
                            modes = modes.push(
                                button(text(label).size(13)).on_press_maybe(
                                    (!self.busy && !path.trim().is_empty())
                                        .then_some(Msg::SaveFolder(mode)),
                                ),
                            );
                        }
                        block = block.push(modes.wrap().vertical_spacing(6));
                        block = block.push(text("Нажатие применяет правило ко всему контейнеру. Убрать правило — наследовать доступ родителя, а не обязательно закрыть доступ. Защищённые пути и пересечения с Nix проверяются перед сохранением. Режима полного скрытия пока нет.").size(12));
                    }
                }
            }
            if self.running(&c.name).is_some() {
                if let Some((target, since)) = self
                    .folder_stop
                    .as_ref()
                    .filter(|(target, _)| target == &c.name)
                {
                    block = block.push(text(format!("Остановить все программы контейнера «{target}»? Несохранённая работа может потеряться. Следующий запуск создаст новое представление файлов по текущим правилам.")).size(13));
                    let left = std::time::Duration::from_secs(3).saturating_sub(since.elapsed());
                    let label = if left.is_zero() {
                        "Остановить программы".to_owned()
                    } else {
                        format!("Остановить через {} с", left.as_secs() + 1)
                    };
                    block = block.push(
                        row![
                            button(text(label).size(13))
                                .style(crate::appearance::danger_button)
                                .on_press_maybe(
                                    (!self.busy && left.is_zero())
                                        .then(|| Msg::FilesStopConfirm(target.clone()))
                                ),
                            button(text("Отмена").size(13)).on_press(Msg::FilesStopCancel)
                        ]
                        .spacing(8)
                        .wrap(),
                    );
                } else {
                    block = block.push(
                        button(text("Остановить контейнер для применения правил…").size(13))
                            .on_press_maybe(
                                (!self.busy).then(|| Msg::FilesStopAsk(c.name.clone())),
                            ),
                    );
                }
            }
            page = page.push(container(block).padding(12).width(Length::Fill));
        }
        if self.data.containers.is_empty() {
            page = page.push(text("Данные контейнеров пока не загружены.").size(13));
        }
        scrollable(
            container(page.width(Length::Fill))
                .padding(iced::Padding {
                    right: 16.0,
                    ..iced::Padding::ZERO
                })
                .width(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_settings(&self) -> Element<'_, Msg> {
        let mut page = column![].spacing(16);
        page = page.push(column![
            text("Appearance / Оформление").size(16),
            text("Window colours only; network colours keep their meaning. Changes apply immediately.").size(12),
            pick_list(ThemeChoice::ALL.as_slice(), Some(self.theme_choice), Msg::SetTheme),
        ].spacing(6));
        scrollable(page).height(Length::Fill).into()
    }

    fn view_defaults(&self) -> Element<'_, Msg> {
        let mut page = column![
            text("Настройки запуска и запомненные программы").size(18),
            text("Изменения применяются к следующим запускам; уже открытые программы не переносятся в другой контейнер.").size(12),
        ].spacing(16);
        if let Some(block) = self.pending.as_ref().and_then(|p| self.view_general(p)) {
            page = page.push(block);
        }
        let mut nets = vec![
            (
                "offline".to_owned(),
                "Без сети — безопасно для незнакомой программы".to_owned(),
            ),
            (
                "host".to_owned(),
                "Сеть хоста — без VPN, в своём контейнере".to_owned(),
            ),
            ("unconfined".to_owned(), "Без изоляции и без VPN".to_owned()),
        ];
        for n in self
            .data
            .networks
            .iter()
            .filter(|n| n.kind == "zone" && n.published)
        {
            nets.push((n.name.clone(), format!("VPN: {}", n.name)));
        }
        page = page.push(self.setting_row(
            "Сеть, которую предлагать программе, запущенной впервые",
            "default",
            nets,
        ));
        let mut homes = vec![
            ("ask".to_owned(), "Спрашивать каждый раз".to_owned()),
            ("main".to_owned(), "Всегда настоящий дом".to_owned()),
            (
                "own".to_owned(),
                "У каждой программы свой контейнер".to_owned(),
            ),
        ];
        for c in &self.data.containers {
            homes.push((c.name.clone(), format!("Всегда «{}»", c.name)));
        }
        page = page.push(self.setting_row("Контейнер по умолчанию", "default-profile", homes));
        let (mode, _) = self.setting("mode");
        let mut modes = vec![
            (
                "picker".to_owned(),
                "Один ярлык, спрашивает сеть при запуске".to_owned(),
            ),
            ("off".to_owned(), "Не трогать ярлыки".to_owned()),
        ];
        if mode == "per-zone" || mode == "both" {
            modes.push((mode.clone(), format!("{mode} (устарел, будет убран)")));
        }
        page = page.push(self.setting_row("Ярлыки программ", "mode", modes));
        page = page.push(self.setting_row(
            "Экран и ввод: отбирать ли у программ захват экрана, чтение буфера в фоне и \
             эмуляцию ввода",
            "wayland-sandbox",
            vec![
                (
                    "on".to_owned(),
                    "Отбирать — программа видит только свои окна".to_owned(),
                ),
                ("off".to_owned(), "Не отбирать".to_owned()),
            ],
        ));
        let idle = !self.busy && self.pending.is_none();
        let mut pins =
            column![text("Запомненный выбор для отдельных программ").size(16)].spacing(4);
        if self.data.pins.is_empty() {
            pins = pins.push(text("нет — контейнер спрашивается при каждом запуске").size(13));
        }
        for (key, name, to) in &self.data.pins {
            let to = if to.is_empty() { "—" } else { to.as_str() };
            pins = pins.push(
                row![
                    text(format!("{name} → {to}")).size(13).width(Length::Fill),
                    button(text("Отменить выбор").size(13))
                        .padding([3, 8])
                        .style(crate::appearance::secondary_button)
                        .on_press_maybe(idle.then(|| Msg::Forget(key.clone()))),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        if !self.data.pins.is_empty() {
            pins = pins.push(
                button(text("Забыть у всех…").size(13))
                    .padding([4, 10])
                    .style(crate::appearance::danger_button)
                    .on_press_maybe(idle.then_some(Msg::ForgetAllAsk)),
            );
        }
        page = page.push(pins);
        scrollable(page).height(Length::Fill).into()
    }

    fn subscription(&self) -> Subscription<Msg> {
        Subscription::batch([
            Subscription::run_with((self.cellward.clone(), self.tab), polling),
            iced::event::listen_with(|event, status, _window| match event {
                iced::Event::Keyboard(keyboard::Event::ModifiersChanged(m)) => {
                    Some(Msg::Modifiers(m))
                }
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Named(named),
                    ..
                }) => {
                    // An arrow a field took (a name being typed) is the field's.
                    let free = status == iced::event::Status::Ignored;
                    match named {
                        key::Named::Escape => Some(Msg::Escape),
                        key::Named::ArrowLeft if free => Some(Msg::TabStep(-1)),
                        key::Named::ArrowRight if free => Some(Msg::TabStep(1)),
                        key::Named::ArrowUp if free => Some(Msg::Step(-1)),
                        key::Named::ArrowDown if free => Some(Msg::Step(1)),
                        key::Named::Space if free => Some(Msg::TasksSpace),
                        key::Named::Delete if free => Some(Msg::TasksDelete),
                        _ => None,
                    }
                }
                _ => None,
            }),
        ])
    }
}

/// `panel …`: the window, until it is closed.
pub fn run(args: &[String]) -> iced::Result {
    let mut cellward: Option<PathBuf> = None;
    let mut dirs: Option<PathBuf> = None;
    let mut tab = Tab::Network;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().cloned().unwrap_or_default();
        match flag.as_str() {
            "--cellward" => cellward = Some(PathBuf::from(value)),
            "--dirs" if !value.is_empty() => dirs = Some(PathBuf::from(value)),
            "--tab" if value == "tasks" => tab = Tab::Tasks,
            "--tab" if value == "scheme" => tab = Tab::Scheme,
            "--tab" if value == "containers" => tab = Tab::Containers,
            "--tab" if value == "files" => tab = Tab::Files,
            "--tab" if value == "zones" => tab = Tab::Zones,
            "--tab" if value == "settings" => tab = Tab::Settings,
            "--tab" if value == "defaults" => tab = Tab::Defaults,
            _ => {}
        }
    }
    let Some(cellward) = cellward else {
        eprintln!("vpn-zone-window panel: needs --cellward <path>");
        std::process::exit(2);
    };
    iced::application(
        move || {
            let panel = Panel::new(cellward.clone(), dirs.clone(), tab);
            (panel, Task::none())
        },
        Panel::update,
        Panel::view,
    )
    .title(|_: &Panel| "cellward".to_owned())
    .theme(|panel: &Panel| panel.theme_choice.theme())
    .subscription(Panel::subscription)
    .window(iced::window::Settings {
        size: Size::new(980.0, 640.0),
        position: iced::window::Position::Centered,
        #[cfg(target_os = "linux")]
        platform_specific: iced::window::settings::PlatformSpecific {
            application_id: "cellward".to_owned(),
            ..Default::default()
        },
        ..iced::window::Settings::default()
    })
    .run()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = "container\twork\tlayer\tnl\t#3366ff\n\
        path\twork\t/home/a/share\t0\n\
        path\tnobody\t/x\t0\n\
        container\tbank\tprivate\task\t#808080\n\
        network\tnl\tzone\t1\t#3366ff\t0\talive\tcorp\tchain\n\
        network\tch\tzone\t0\t#808080\t0\t-\tnl\tchain\t0\n\
        network\toffline\toffline\t1\t#808080\t1\t-\t\t\n\
        network\told\tzone\t1\t#808080\t0\tunknown\n\
        setting\tdefault\toffline\tdefault\n\
        pin\tfirefox\tFirefox\twork\n\
        instance\twork\twork\tnl\t1500\t3000\t1790000000\n\
        flow\twork\ttcp\t149.154.167.50\t443\tapi.telegram.org\tTelegram\t2048\t10\t1790000100\n\
        flow\twork\ticmpv6\t2001:db8::1\t0\t\t\t64\t64\t1790000050\n\
        program\twork\tTelegram\t4096\t8192\n\
        today\twork\tnl\t1500\t3000\n\
        month\twork\tnl\t9000\t12000\n\
        what\tever\n";

    /// The task lines read, CPU made of two readings' ticks, launches
    /// chosen alone or with Ctrl, and what is ended asked first.
    #[test]
    fn file_policy_stop_confirmation_is_guarded_and_pinned_to_its_container() {
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Files);
        panel.folder_stop = Some(("a".into(), Instant::now()));
        let _ = panel.update(Msg::FilesStopConfirm("a".into()));
        assert!(!panel.busy);
        panel.folder_stop = Some((
            "a".into(),
            Instant::now() - std::time::Duration::from_secs(4),
        ));
        let _ = panel.update(Msg::FilesStopConfirm("b".into()));
        assert!(!panel.busy);
        let _ = panel.update(Msg::FilesStopCancel);
        assert!(panel.folder_stop.is_none());
        let _ = panel.update(Msg::FilesStopConfirm("a".into()));
        assert!(!panel.busy);
    }

    #[test]
    fn legacy_directory_grant_ignores_a_result_after_container_selection_changes() {
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Containers);
        panel.selected = Some("b".into());
        let _ = panel.update(Msg::Chosen("a".into(), Some("/home/u/shared".into())));
        assert!(panel.pending.is_none());
        panel.selected = Some("a".into());
        let _ = panel.update(Msg::Chosen("a".into(), Some("/home/u/shared".into())));
        assert_eq!(
            panel.pending,
            Some(Pending::Grant("a".into(), "/home/u/shared".into()))
        );
    }

    #[test]
    fn late_directory_read_cannot_replace_a_manually_edited_path() {
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Files);
        panel.folder_draft = Some(("a".into(), "~/before".into()));
        panel.folder_generation = 4;
        panel.folder_loading = true;
        let _ = panel.update(Msg::FolderDraft("~/after".into()));
        let _ = panel.update(Msg::FolderListed(
            "a".into(),
            "/host/old".into(),
            4,
            Ok((vec![], false)),
        ));
        assert_eq!(panel.folder_draft, Some(("a".into(), "~/after".into())));
        assert!(panel.folder_browser.is_none());
        assert!(!panel.folder_loading);
    }

    #[test]
    fn configured_folder_mode_uses_component_ancestry_and_reports_unknown_views() {
        let mut c = Cont {
            home: "private".into(),
            folder_rules: vec![
                ("overlay".into(), "/home/u/project".into()),
                ("ro".into(), "/home/u/project/ref".into()),
            ],
            ..Default::default()
        };
        assert_eq!(folder_mode(&c, "/home/u/project/ref/a", "/home/u"), "ro");
        assert_eq!(folder_mode(&c, "/home/u/project/new", "/home/u"), "overlay");
        assert_eq!(
            folder_mode(&c, "/home/u/project-other", "/home/u"),
            "private"
        );
        assert_eq!(folder_mode(&c, "/etc", "/home/u"), "outside-home");
        c.folder_error = Some("bad rules".into());
        assert_eq!(folder_mode(&c, "/home/u", "/home/u"), "invalid");
    }

    #[test]
    fn folder_chooser_cannot_redirect_a_draft_to_another_container() {
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Files);
        panel.data =
            parse("container\ta\tprivate\thost\t789abc\ncontainer\tb\tprivate\thost\t789abc\n");
        let _ = panel.update(Msg::FilesEdit("a".into()));
        let _ = panel.update(Msg::FolderDraft("~/project".into()));
        let _ = panel.update(Msg::Select("b".into()));
        assert_eq!(panel.folder_draft, Some(("a".into(), "~/project".into())));
        let _ = panel.update(Msg::FilesEdit("b".into()));
        let _ = panel.update(Msg::FolderPicked("a".into(), Some("~/wrong".into())));
        assert_eq!(panel.folder_draft, Some(("b".into(), String::new())));
        let _ = panel.update(Msg::FolderPicked("b".into(), Some("~/right".into())));
        assert_eq!(panel.folder_draft, Some(("b".into(), "~/right".into())));
        let _ = panel.view_files();
    }

    #[test]
    fn file_access_overview_retains_provenance_and_rule_failures() {
        let data = parse("container\twork\tprivate\thost\t789abc\npath\twork\t/home/u/shared\t0\npath-source\twork\t/home/u/shared\tnix\nfolder-rule\twork\toverlay\t/home/u/project\nfolder-error\twork\tinvalid policy\n");
        let c = &data.containers[0];
        assert_eq!(
            c.path_sources.get("/home/u/shared").map(String::as_str),
            Some("nix")
        );
        assert_eq!(
            c.folder_rules,
            [("overlay".into(), "/home/u/project".into())]
        );
        assert_eq!(c.folder_error.as_deref(), Some("invalid policy"));
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Files);
        panel.data = data;
        let _ = panel.view_files();
        let _ = panel.view();
        // Old core output must not invent provenance.
        assert!(
            parse("container\told\tprivate\thost\t789abc\npath\told\t/home/u/shared\t0\n")
                .containers[0]
                .path_sources
                .is_empty()
        );
    }

    #[test]
    fn container_timezone_is_read_and_edited_without_losing_the_selection() {
        let data = parse("container\twork\tprivate\toffline\t789abc\ncontainer-timezone\twork\tEurope/Kaliningrad\tlocal\n");
        assert_eq!(data.containers[0].timezone, "Europe/Kaliningrad");
        assert_eq!(data.containers[0].timezone_source, "local");
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Containers);
        panel.data = data;
        let _ = panel.update(Msg::Select("work".into()));
        let _ = panel.update(Msg::TimezoneEdit("UTC".into()));
        assert_eq!(panel.timezone_draft, Some(("work".into(), "UTC".into())));
        let _ = panel.view();
        assert!(parse("container\told\tprivate\thost\t789abc\n").containers[0].timezone == "UTC");
    }

    #[test]
    fn privacy_controls_follow_the_selected_container() {
        let data = parse("container\twork\tprivate\toffline\t789abc\ncontainer-hostname\twork\tprivate-box\tlocal\ncontainer-privacy\twork\tmask-host-config\t1\tlocal\ncontainer-privacy\twork\thide-cellward\t1\tnix\n");
        let c = &data.containers[0];
        assert_eq!(c.hostname, "private-box");
        assert!(c.mask_host_config && c.hide_cellward);
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Containers);
        panel.data = data;
        let _ = panel.update(Msg::Select("work".into()));
        let _ = panel.update(Msg::HostnameEdit("other-box".into()));
        assert_eq!(
            panel.hostname_draft,
            Some(("work".into(), "other-box".into()))
        );
        let _ = panel.update(Msg::PrivacyToggle("mask-host-config", false));
        let _ = panel.view();
    }

    #[test]
    fn the_tasks_are_read_counted_and_chosen() {
        let reading = |ticks: u64| {
            format!(
                "task\twork\tl10-20\tFirefox\t0\t204800\t{ticks}\t100\n\
                 tproc\twork\tl10-20\t42\tfirefox\t204800\t{ticks}\n\
                 task\twork\tl11-21\t\t1\t1024\t5\t100\n"
            )
        };
        let d = parse(&reading(100));
        assert_eq!(d.tasks.len(), 2);
        assert_eq!(d.procs[0].comm, "firefox");
        assert!(d.tasks[1].frozen && task_name(&d.tasks[1]) == "запуск l11-21");
        assert_eq!(mib(204800), "200 МБ");
        let mut p = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Tasks);
        let then = Instant::now();
        p.count_cpu(&d, then);
        assert!(p.task_cpu.is_empty(), "one reading says no CPU yet");
        p.count_cpu(
            &parse(&reading(150)),
            then + std::time::Duration::from_secs(1),
        );
        let firefox = p.task_cpu[&("work".to_owned(), "l10-20".to_owned())];
        assert!((firefox - 50.0).abs() < 0.5, "{firefox}");
        assert!((p.proc_cpu[&42] - 50.0).abs() < 0.5);
        p.data = parse(&reading(150));
        let _ = p.update(Msg::TaskPick("work".into(), "l10-20".into()));
        let _ = p.update(Msg::TaskPick("work".into(), "l11-21".into()));
        assert_eq!(p.picked.len(), 1, "a click alone chooses one");
        let _ = p.update(Msg::Modifiers(keyboard::Modifiers::CTRL));
        let _ = p.update(Msg::TaskPick("work".into(), "l10-20".into()));
        assert_eq!(p.picked.len(), 2);
        let _ = p.update(Msg::TasksEndAsk);
        assert!(
            matches!(&p.pending, Some(Pending::EndTasks(all)) if all.len() == 2),
            "ended only once asked"
        );
        let _ = p.update(Msg::Cancel);
        assert!(p.pending.is_none());
        // A launch gone: not chosen.
        p.count_cpu(
            &parse("task\twork\tl10-20\tFirefox\t0\t1\t1\t100\n"),
            Instant::now(),
        );
        assert_eq!(p.picked.len(), 1);
    }

    /// The panel's lines read back: each kind in its place, a path of a
    /// container not listed and a line of no kind skipped.
    #[test]
    fn the_panels_lines_are_read() {
        let d = parse(DATA);
        assert_eq!(d.containers.len(), 2);
        assert_eq!(d.containers[0].paths, vec![("/home/a/share".to_owned(), 0)]);
        assert_eq!(
            d.containers[0].color,
            Some(Color::from_rgb8(0x33, 0x66, 0xff))
        );
        // The previous generation's seven-field network line stays readable
        // while a home-manager switch replaces backend and window in either
        // order; it simply has no upstream yet.
        assert_eq!(d.networks.len(), 4);
        assert!(!d.networks[1].published);
        assert!(d.networks[3].upstream.is_empty());
        assert!(d.networks[0].up && !d.networks[0].locked);
        assert_eq!(d.networks[0].route, "chain");
        let path = route_path(&d.networks[0], &d.networks, "work");
        assert!(path.contains(
            "work → nl (VPN-туннель: слой 1) → uplink (hostif) → corp (VPN-туннель: слой 2)"
        ));
        assert!(path.contains("сервер corp (снят слой 2) → сервер nl (снят слой 1)"));
        assert!(path.contains("Ответ ← теми же звеньями в обратном порядке"));
        assert!(d.networks[2].locked);
        assert_eq!(tunnel_text(&d.networks[0]), "поднята · туннель жив");
        assert_eq!(
            d.settings,
            vec![(
                "default".to_owned(),
                "offline".to_owned(),
                "default".to_owned()
            )]
        );
        assert_eq!(
            d.pins,
            vec![(
                "firefox".to_owned(),
                "Firefox".to_owned(),
                "work".to_owned()
            )]
        );
        assert_eq!(zone_name_of("/home/a/nl de.conf"), "nl-de");
        assert_eq!(zone_name_of("x"), "x");
        assert_eq!(d.instances[0].inb, 3000);
        assert_eq!(d.flows.len(), 2);
        assert_eq!(d.flows[0].who, "Telegram");
        assert_eq!(destination(&d.flows[0]), "api.telegram.org:443");
        assert_eq!(destination(&d.flows[1]), "2001:db8::1 (icmpv6)");
        assert_eq!(d.flows[1].last, 1790000050);
        assert_eq!(
            d.programs,
            vec![("work".to_owned(), "Telegram".to_owned(), 4096, 8192)]
        );
        assert_eq!(d.today.len(), 1);
        assert_eq!(d.month[0].out, 9000);
        assert_eq!(color_of("#12345"), None);
        assert_eq!(color_of("123456"), None);
    }

    #[test]
    fn route_policy_and_pooled_nodes_are_read_without_secrets() {
        let d =
            parse("route-policy\tstrict\nnode\thome\nnode\tnl\nsystem-vpn\touter\nuser-vpn\tnl\n");
        assert_eq!(d.route_policy, "strict");
        assert_eq!(d.nodes, ["home", "nl"]);
        assert_eq!(d.system_vpns, ["outer"]);
        assert_eq!(d.user_vpns, ["nl"]);
        assert_eq!(parse("route-policy\tinvalid\n").route_policy, "invalid");
    }

    #[test]
    fn the_route_builder_uses_existing_hops_and_never_guesses_a_direct_exit() {
        let d = parse(
            "route-policy\tstrict\nnode\tinner\nsystem-vpn\touter\nuser-vpn\tnl\n\
             network\tnl\tzone\t0\t#112233\t0\t-\t-\t-\t1\n\
             network\tunpublished\tzone\t0\t#112233\t0\t-\t-\t-\t0\n\
             network\tborrowed\tzone\t0\t#112233\t0\t-\touter\tsystem\t1\n",
        );
        assert_eq!(route_sources(&d, "user"), ["nl"]);
        assert_eq!(route_sources(&d, "system"), ["outer"]);
        assert_eq!(route_sources(&d, "direct"), Vec::<String>::new());
        assert_eq!(
            route_args(&d, "ch-via-nl", "inner", "user", "nl"),
            Some(
                vec!["route", "add", "ch-via-nl", "inner", "--via-user", "nl"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            )
        );
        assert!(route_args(&d, "ch", "inner", "user", "unpublished").is_none());
        assert!(route_args(&d, "ch", "inner", "system", "typo").is_none());
        assert!(route_args(&d, "nl", "inner", "direct", "").is_none());
        assert!(route_args(&d, "-bad", "inner", "direct", "").is_none());
        assert!(route_preview(&d, "ch", "inner", "user", "nl")
            .contains("ch (VPN-туннель: слой 1) → uplink (hostif) → nl (VPN-туннель: слой 2)"));
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Zones);
        panel.data = d;
        let _ = panel.update(Msg::ExtendRoute("unpublished".into()));
        assert!(panel.pending.is_none());
        let _ = panel.update(Msg::ExtendRoute("nl".into()));
        assert!(matches!(
            panel.pending,
            Some(Pending::AddRoute { ref via, kind: "user", .. }) if via == "nl"
        ));
    }

    #[test]
    fn route_creation_publishes_and_starts_only_after_each_step_succeeds() {
        let d = parse(
            "route-policy\tstrict\nnode\tinner\nuser-vpn\touter\n\
                       network\touter\tzone\t1\t#112233\t0\talive\t\t\t1\n",
        );
        assert_eq!(
            route_commands(&d, "inner-via-outer", "inner", "user", "outer"),
            Some(vec![
                vec![
                    "route",
                    "add",
                    "inner-via-outer",
                    "inner",
                    "--via-user",
                    "outer"
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
                vec!["routes", "allow", "inner-via-outer"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                vec!["up", "inner-via-outer"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                vec!["sync".to_owned()],
            ])
        );
    }

    #[test]
    fn legacy_route_creation_does_not_enable_strict_publication() {
        let d = parse(
            "route-policy\tlegacy\nnode\tinner\nuser-vpn\touter\n\
                       network\touter\tzone\t1\t#112233\t0\talive\t\t\t1\n",
        );
        let commands = route_commands(&d, "inner-via-outer", "inner", "user", "outer").unwrap();
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[1], ["up", "inner-via-outer"]);
        assert_eq!(commands[2], ["sync"]);
    }

    #[test]
    fn unpublished_networks_are_not_container_or_live_switch_targets() {
        let d = parse(
            "container\twork\tprivate\tnl\t#3366ff\n\
             network\tnl\tzone\t1\t#112233\t0\talive\t\t\t1\n\
             network\tsecret\tzone\t0\t#112233\t0\t-\t\t\t0\n\
             network\toffline\toffline\t1\t#808080\t0\t-\t\t\t1\n\
             instance\twork\twork\tnl\t0\t0\t1\t0\n",
        );
        assert_eq!(
            container_network_choices(&d)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            ["ask", "nl", "offline"]
        );
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Containers);
        panel.data = d;
        panel.selected = Some("work".into());
        let _ = panel.update(Msg::SetNetwork("secret".into()));
        assert!(panel.pending.is_none());
        assert!(!panel.busy);
        let _ = panel.update(Msg::SetNetwork("offline".into()));
        assert_eq!(panel.pending, Some(Pending::Switch("offline".into())));
        let _ = panel.update(Msg::Switch(false));
        assert!(!panel.busy, "an unavailable live switch was not started");
        assert!(!panel.data.instances[0].live_switch);
        assert!(!parse("instance\told\told\tnl\t0\t0\t1\n").instances[0].live_switch);
        assert!(parse("instance\tnew\tnew\tnl\t0\t0\t1\t1\n").instances[0].live_switch);
    }

    /// Two programs of a container, one of another, one of none found, one
    /// with no traffic yet; names of one site, an address on the web's port
    /// and one on another.
    const TREE: &str = "container\twork\tlayer\tnl\t#3366ff\n\
        container\tapp-chat\tprivate\tnl\t#33ff66\n\
        instance\tw1\twork\tnl\t0\t0\t1\n\
        instance\tc1\tapp-chat\tnl\t0\t0\t1\n\
        flow\tw1\ttcp\t10.0.0.1\t443\trr4sn-2o.googlevideo.com\tBrowser\t10\t5000\t100\n\
        flow\tw1\ttcp\t10.0.0.2\t443\trr2.googlevideo.com.\tBrowser\t10\t3000\t300\n\
        flow\tw1\ttcp\t10.0.0.3\t443\tgithub.com\tBrowser\t5\t100\t200\n\
        flow\tw1\ttcp\t10.0.0.4\t443\t\tBrowser\t1\t1\t50\n\
        flow\tw1\tudp\t10.0.0.4\t3478\t\tBrowser\t1\t9000\t60\n\
        flow\tw1\ttcp\t10.0.0.5\t443\t\tEditor\t0\t0\t70\n\
        flow\tc1\tudp\t2001:db8::1\t443\t\tChat\t100\t100\t80\n\
        flow\tc1\ttcp\t10.0.0.6\t443\t\t\t50\t50\t90\n\
        block\twork\tgithub.com\tlocal\n\
        block\twork\tads.example\tnix\n\
        block\tnobody\n";

    /// Programs by container, the most first and the silent last; under
    /// each, sites by bytes, a site's names under it, an address with its
    /// port where it is not the web's.
    #[test]
    fn connections_are_a_tree_by_container_and_program() {
        let g = groups(&parse(TREE));
        let heads: Vec<(&str, &str)> = g
            .iter()
            .map(|g| (g.container.as_str(), g.who.as_str()))
            .collect();
        assert_eq!(
            heads,
            vec![
                ("work", "Browser"),
                ("app-chat", "Chat"),
                ("app-chat", ""),
                ("work", "Editor"),
            ]
        );
        let b = &g[0];
        assert_eq!((b.out, b.inb), (27, 17101));
        let rows: Vec<(&str, &str, u64)> = b
            .dests
            .iter()
            .map(|d| (d.label.as_str(), d.target.as_str(), d.total()))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("10.0.0.4:3478", "10.0.0.4", 9001),
                ("googlevideo.com", "googlevideo.com", 8020),
                ("github.com", "github.com", 105),
                ("10.0.0.4", "10.0.0.4", 2),
            ]
        );
        // The site sums its names and keeps the latest; its names under it,
        // the trailing dot of a DNS name gone.
        let site = &b.dests[1];
        assert_eq!(site.last, 300);
        let names: Vec<&str> = site.subs.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(
            names,
            vec!["rr4sn-2o.googlevideo.com", "rr2.googlevideo.com"]
        );
        // A site that is only itself has nothing to unfold.
        assert!(b.dests[2].subs.is_empty());
        assert_eq!(g[1].dests[0].label, "2001:db8::1");
        assert_eq!(container_words(&g[1].container), "свой контейнер");
        assert_eq!(container_words("work"), "контейнер «work»");
        assert!(!blockable(OPEN) && !blockable("-") && blockable("work"));
        assert_eq!(
            shortened("rr4sn-2oxxxxxxxxxxxxxxxxxxxxxxxxxx.googlevideo.com", 32),
            "rr4sn-2oxx…xxxxx.googlevideo.com"
        );
    }

    #[test]
    fn a_name_is_grouped_by_its_site() {
        assert_eq!(site_of("rr4sn-2o.googlevideo.com"), "googlevideo.com");
        assert_eq!(site_of("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(site_of("bbc.co.uk"), "bbc.co.uk");
        assert_eq!(site_of("github.com"), "github.com");
        assert_eq!(site_of("API.GitHub.com."), "github.com");
        assert_eq!(site_of("a.b.example.com.au"), "example.com.au");
        // A three-letter country code is no country's: two labels.
        assert_eq!(site_of("www.example.co.org"), "co.org");
        assert_eq!(site_of("149.154.167.50"), "149.154.167.50");
        assert_eq!(site_of("2001:db8::1"), "2001:db8::1");
        assert_eq!(site_of("localhost"), "localhost");
    }

    /// What the person folded and unfolded stays so when the panel reads
    /// its lines again, as it does every second.
    #[test]
    fn the_tree_stays_as_it_was_left_across_a_reload() {
        let mut p = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Network);
        let _ = p.update(Msg::Loaded(Ok(TREE.to_owned())));
        let g = groups(&p.data);
        let _ = p.update(Msg::Fold(g[1].key.clone()));
        let site = format!("{}\t{}", g[0].key, "googlevideo.com");
        let _ = p.update(Msg::FoldSite(site.clone()));
        let _ = p.update(Msg::Loaded(Ok(TREE.to_owned())));
        assert!(p.folded.contains(&groups(&p.data)[1].key));
        assert!(!p.folded.contains(&groups(&p.data)[0].key));
        assert!(p.unfolded.contains(&site));
        // Folded again: open.
        let _ = p.update(Msg::Fold(g[1].key.clone()));
        assert!(p.folded.is_empty());
        // A block is asked, not done; Esc's cancel and another tab drop it.
        let _ = p.update(Msg::BlockAsk("work".into(), "googlevideo.com".into()));
        assert_eq!(
            p.pending,
            Some(Pending::Block {
                container: "work".into(),
                target: "googlevideo.com".into()
            })
        );
        assert!(!p.busy);
        let _ = p.update(Msg::Tab(Tab::Containers));
        assert_eq!(p.pending, None);
        let _ = p.update(Msg::Tab(Tab::Network));
        let _ = p.update(Msg::BlockAsk("work".into(), "github.com".into()));
        let _ = p.update(Msg::BlockGo);
        assert!(p.busy && p.pending.is_none());
        // The view is drawn, the question's row and all.
        p.busy = false;
        let _ = p.update(Msg::BlockAsk("work".into(), "github.com".into()));
        let _ = p.view();
    }

    #[test]
    fn blocks_are_read() {
        let d = parse(TREE);
        assert_eq!(
            d.blocks,
            vec![
                Block {
                    container: "work".into(),
                    target: "github.com".into(),
                    source: "local".into()
                },
                Block {
                    container: "work".into(),
                    target: "ads.example".into(),
                    source: "nix".into()
                },
            ]
        );
        assert!(parse(DATA).blocks.is_empty());
        // A name's block takes its subdomains, and only them.
        let mut p = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Network);
        p.data = d;
        assert!(p.blocked("work", "github.com"));
        assert!(p.blocked("work", "api.github.com"));
        assert!(!p.blocked("work", "notgithub.com"));
        assert!(!p.blocked("app-chat", "github.com"));
    }

    #[test]
    fn a_three_hop_route_shows_every_namespace_and_server_in_order() {
        let networks = vec![
            Net {
                name: "vps".into(),
                kind: "zone".into(),
                upstream: "ch".into(),
                route: "chain-user".into(),
                ..Net::default()
            },
            Net {
                name: "ch".into(),
                kind: "zone".into(),
                upstream: "nl".into(),
                route: "chain".into(),
                ..Net::default()
            },
        ];
        let path = route_path(&networks[0], &networks, "game");
        assert!(path.contains("game → vps (VPN-туннель: слой 1) → uplink (hostif) → ch (VPN-туннель: слой 2) → uplink (hostif) → nl (VPN-туннель: слой 3)"));
        assert!(path.contains(
            "сервер nl (снят слой 3) → сервер ch (снят слой 2) → сервер vps (снят слой 1)"
        ));
        assert_eq!(
            route_servers(&networks[0], &networks),
            Ok(vec!["nl".into(), "ch".into(), "vps".into()])
        );
        let diagram = route_diagram(&networks[0], &networks).join("\n");
        assert!(diagram.contains("Физический интерфейс → сервер nl"));
        assert!(diagram.contains("Сервер nl → сервер ch"));
        assert!(diagram.contains("Сервер ch → сервер vps"));
        assert!(diagram.contains("Ответ ← теми же звеньями"));
        assert!(diagram.contains("DNS программ"));
    }

    #[test]
    fn route_schematic_does_not_draw_a_broken_prefix_as_working() {
        let broken = Net {
            name: "inner".into(),
            kind: "zone".into(),
            route: "chain-user".into(),
            upstream: "missing".into(),
            ..Net::default()
        };
        assert!(route_diagram(&broken, std::slice::from_ref(&broken))[0].starts_with("⚠"));
        let mut cycle = broken;
        cycle.upstream = "inner".into();
        assert!(route_servers(&cycle, &[cycle.clone()]).is_err());
        let borrowed = Net {
            name: "apps".into(),
            kind: "zone".into(),
            route: "system".into(),
            upstream: "home".into(),
            ..Net::default()
        };
        assert_eq!(route_servers(&borrowed, &[]), Ok(vec!["home".into()]));
        assert!(route_diagram(&borrowed, &[])[0].contains("системный VPN home"));
        assert!(!route_diagram(&borrowed, &[])
            .join("\n")
            .contains("её VPN-туннель"));

        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Zones);
        let _ = panel.update(Msg::RouteDetails("apps".into()));
        assert!(panel.route_details.contains("apps"));
        let _ = panel.update(Msg::RouteDetails("apps".into()));
        assert!(!panel.route_details.contains("apps"));
    }

    #[test]
    fn identical_scheme_readings_do_not_enter_the_ui() {
        let mut readings = Readings::default();
        assert!(matches!(
            readings.panel(Tab::Scheme, Ok("same".into())),
            Some(Msg::Loaded(_))
        ));
        assert!(readings.panel(Tab::Scheme, Ok("same".into())).is_none());
        assert!(matches!(
            readings.panel(Tab::Scheme, Ok("changed".into())),
            Some(Msg::Loaded(_))
        ));
        assert!(matches!(
            readings.panel(Tab::Network, Ok("changed".into())),
            Some(Msg::Loaded(_))
        ));
        assert!(readings.scheme(Ok(String::new())).is_some());
        assert!(readings.scheme(Ok(String::new())).is_none());
        assert!(readings.scheme(Ok("\n".into())).is_some());
    }

    #[test]
    fn unchanged_and_traffic_only_readings_keep_the_canvas_cache() {
        let sample = include_str!("../tests/scheme.lines");
        let first = crate::metro::Metro::new(crate::metro::parse(sample));
        let mut p = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Scheme);
        let _ = p.update(Msg::SchemeLoaded(Ok(Box::new(first.clone()))));
        let stamp = p.metro.as_ref().unwrap().stamp;
        let _ = p.update(Msg::SchemeLoaded(Ok(Box::new(first.clone()))));
        assert_eq!(p.metro.as_ref().unwrap().stamp, stamp);

        let mut traffic = crate::metro::Metro::new(first.scheme.clone());
        traffic.scheme.rows[0].out_bytes += 500;
        traffic.scheme.rows[0].in_bytes += 300;
        traffic.scheme.rows[0].count += 1;
        let bytes = (
            traffic.scheme.rows[0].out_bytes,
            traffic.scheme.rows[0].in_bytes,
        );
        let _ = p.update(Msg::SchemeLoaded(Ok(Box::new(traffic))));
        let current = p.metro.as_ref().unwrap();
        assert_eq!(current.stamp, stamp);
        assert_eq!(
            (
                current.scheme.rows[0].out_bytes,
                current.scheme.rows[0].in_bytes
            ),
            bytes
        );

        let mut changed = crate::metro::Metro::new(first.scheme.clone());
        changed.scheme.rows[0].hops[0].sees = "stranger".into();
        let _ = p.update(Msg::SchemeLoaded(Ok(Box::new(changed))));
        assert_ne!(p.metro.as_ref().unwrap().stamp, stamp);
    }

    #[test]
    fn counts_are_said_as_the_cli_says_them() {
        assert_eq!(bytes(1536), "1.5 КБ");
        assert_eq!(rate(2048.4), "2.0 КБ/с");
        assert_eq!(rate(-5.0), "0 Б/с");
        assert_eq!(ago(59), "59 с назад");
        assert_eq!(ago(3600), "1 ч назад");
    }

    #[test]
    #[ignore = "performance measurement; run explicitly with --nocapture"]
    fn scheme_performance_panel() {
        fn median(mut samples: Vec<f64>) -> f64 {
            samples.sort_by(f64::total_cmp);
            samples[samples.len() / 2]
        }

        let sample = include_str!("../tests/scheme.lines");
        let scheme = crate::metro::many_flows(crate::metro::parse(sample), 500);
        let mut panel = Panel::new(PathBuf::from("/nonexistent"), None, Tab::Scheme);
        let _ = panel.update(Msg::SchemeLoaded(Ok(Box::new(crate::metro::Metro::new(
            scheme,
        )))));
        let renderer = iced::Renderer::new(iced::Font::default(), iced::Pixels(16.0));
        let limits = iced::advanced::layout::Limits::new(Size::ZERO, Size::new(1600.0, 1000.0));
        let mut cached = None;
        let mut views = Vec::new();
        let mut layouts = Vec::new();
        for n in 0..15 {
            let started = Instant::now();
            let mut page = panel.view();
            views.push(started.elapsed().as_secs_f64() * 1000.0);
            let started = Instant::now();
            let mut tree = cached
                .take()
                .unwrap_or_else(|| iced::advanced::widget::Tree::new(&page));
            if n > 0 {
                tree.diff(page.as_widget());
            }
            std::hint::black_box(
                page.as_widget_mut()
                    .layout(&mut tree, &renderer, &limits)
                    .size(),
            );
            layouts.push(started.elapsed().as_secs_f64() * 1000.0);
            cached = Some(tree);
            drop(page);
            let id = panel.metro.as_ref().unwrap().scheme.rows[n % 500]
                .id
                .clone();
            let _ = panel.update(Msg::SchemeHover(Some((id, 0))));
        }
        println!("panel view / hover: {:.3} ms", median(views));
        println!(
            "panel tree diff + layout / hover: {:.3} ms",
            median(layouts)
        );
    }
}
