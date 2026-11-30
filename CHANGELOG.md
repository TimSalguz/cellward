# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Containers expose IANA timezone, hostname (including `/etc/hostname` and
  `HOSTNAME`), host-config masking and Cellward-marker hiding in Nix, CLI and the
  GUI. Masking covers canonical symlink targets too; it does not claim a VM,
  a spoofed kernel or a restricted `/nix/store`.
- Passwords can be added directly to the selected buffer's encrypted shelf,
  edited without revealing the old value, moved and copied with confirmation.
- Clipboard calendar dates jump to that day in the unified history. Bound idle
  containers can deliberately change network after confirmation; main-home
  instances can live-switch without changing their stable ids.
- Launches and containers can be marked as automation: their selections stay
  local instead of replacing the latest user-copy candidate for cross-container paste.
- Cross-container paste confirmation renders a bounded PNG preview from an
  inherited memfd, without temporary files; secret images remain hidden.
- The frame dropdown now opens container permissions, network pinning, frame
  settings and network shutdown directly, without a separate "all actions"
  window.
- Frozen screenshot selection supports pointer-anchored wheel zoom, middle-button
  panning and `0` to fit. Crops retain original pixels at every view scale.
- Frame controls capture a visible window, a frozen region, or a region after
  hovering. The hover mode forwards real motion only in the originating window
  and swallows the freezing click. A trusted editor confirms the private PNG
  copy; Escape or source exit preserves the previous selection. Captures stay
  in memory and never write the desktop clipboard. Window geometry is supported
  through Sway and niri: direct toplevel capture where available, otherwise only
  an exact, fully visible and unoccluded IPC rectangle. Unsupported niri layouts
  fail instead of silently capturing a full frame. The host manifest pins `grim`,
  without granting capture to apps.

### Fixed
- Frame corners no longer enter desynchronized mode on scale changes; they are
  applied with the root window's next commit. GUI button styles share 10 px radii.
- Dim the target and block its pointer/keyboard input during character typing,
  while Cellward's synthetic events continue and the original keymap is restored.
- Keep the Nix daemon's resolver bound on `/etc/resolv.conf` itself rather than at
  the end of its symlink chain. Atomic resolved-stub replacement no longer exposes
  the host loopback stub inside the daemon; plain-zone resolver changes reach the
  running daemon without a restart.
- Cross-network application warnings compare the actual container selector.
  Fresh throwaway containers no longer conflict with home or other throwaway
  launches sharing a legacy registry directory; same-container and real-home
  guards remain effective, and unrelated live records are preserved.
- A physical paste in a private container can preview the latest copy from
  another private instance: Enter confirms transfer and insertion, Escape
  cancels. Repeated local pastes stay direct; secrets need separate consent.
  Copy epochs prevent fast pastes and delayed MIME captures from selecting an
  older copy. Confirmation and replay bind both revisions and the exact target
  window, surface, keyboard and shortcut; desktop clipboard contents stay private.
- Open clipboard windows automatically refresh their current history without
  resetting searches or a deliberately selected older row. Newest-page following
  stays bounded, and large bursts are paged without gaps.
- PNG thumbnails open an original-resolution viewer with wheel zoom, panning,
  fit/actual size and window maximization. Escape returns to the history; secret
  shelves cannot open previews. PNG decode/allocation limits remain enforced.
- Private clipboard capture retains complete text/image formats when another
  advertised format stalls, fails, or exceeds its budget. CLIPBOARD and PRIMARY
  no longer block one another; incomplete prefixes are discarded, secret and
  restored-entry hints remain effective, and a wholly failed copy preserves
  the previous selection. Existing application proxies require a restart.
- History opened from a frame can explicitly copy regular entries and images
  to the desktop clipboard without pasting or closing the manager. The action
  also stays available with typing controls open. Its label/warning identifies
  the shared desktop target; it is not private instance publication.
- Rounded top frames keep buttons anchored to the window edge and clip their
  pixels to the arc. Their border, corner caps, title and buttons share one
  alpha image, removing overlapping top backgrounds exposed by opacity and
  the inset rectangular ends of the hover title. A bounded legacy fallback
  remains for windows wider than 8192 logical pixels or without a font.
- A hover title stays available across the first click's compositor move
  grab, so synthetic pointer-leave does not destroy the double-click target.
  Its brief hold expires through the existing event-loop timer.

### Security
- Add a bounded, nonblocking client for pre-scoped private-clipboard FDs and
  test it against the real broker transport. This is adapter groundwork;
  desktop clipboard isolation is not enabled by this change.
- Strict launch-bound network ownership is now the default for new container
  instances. Missing prerequisites fail closed; only an explicit off selects
  legacy compatibility. Existing instances are not silently restarted.
- Active-selection model and IPC buffers erase their full allocated capacity,
  not only visible bytes, covering truncated secret tails. The new scoped
  transport is internal groundwork, not yet the desktop clipboard path.
- Move clipboard history, favourites, passwords and their master key into
  `~/.local/state/vpn-zones/.clipboard`, covered by the existing container
  mount boundary even for real-home containers. The old store outside that
  boundary could expose both encrypted history and its key to those programs;
  mode 0600 did not isolate processes sharing the host uid. The daemon migrates
  the whole old store with atomic no-replace rename, keeps the key unchanged,
  and refuses conflicting stores, unsafe paths or cross-filesystem migration.
  Restart the updated host daemon to migrate; existing backups are not covered.
  Migration tests and a real isolated mount-namespace test exercise this fix.

### Added
- Opt-in startup tracing (`CELLWARD_TRACE_STARTUP=1`) and a disposable Wayland
  VM benchmark distinguish picker preparation from GUI mapping latency.

- Internal nonblocking socket-pair transport for the private active-selection
  broker: immutable instance scopes, separate CLIPBOARD/PRIMARY, revision-pinned
  reads, bounded I/O and timeouts, and explicit controller-only transfers.
  Real socket tests cover scope isolation and revocation. Wayland/X11, recorder
  and manager adapters are still pending: this does not enable private buffers
  or stop ordinary CopyQ capture yet (`docs/PRIVATE-CLIPBOARD-BROKER.md`).
- Frame settings now expose the hover trigger depth (1–12 logical px) and
  diagonal resize-corner span (0–64 px), with live cosmetic previews and Nix
  overrides/reset. The app's top two pointer pixels remain accessible; the
  resize band's thickness still follows the visible border, not hidden input
  over the app's controls.
- Frame thickness and inner/outer radii now have live sliders: dragging previews
  the change on open frames, Save commits the local override, and Cancel restores
  the previous settings, including Nix declarations. Permission editors do not
  participate in cosmetic previews.
- The System theme reads actual KDE/GTK colours or an explicit
  `cellward/palette.json`, using the same bounded-reader approach as stillconf.
  Open windows, including the clipboard manager, follow palette changes.
- Stored passwords can be relabelled or replaced without revealing their
  current text, and transferred to another buffer's encrypted password shelf
  with explicit confirmation. Copy/paste timestamps survive edits and moves.
  Marking or editing a password removes matching ordinary-history and favourite
  copies in that buffer, including alternative text MIME representations.
- The clipboard manager has a separate per-buffer Passwords tab. Marking a
  text clip moves it out of ordinary history into encrypted storage with an
  optional label. Preview text is hidden; explicit paste from a launch or
  confirmed copy from the host manager still uses the clipboard. Recopying
  the same password is omitted from ordinary history without changing the
  current selection or recording a copy event.
- The clipboard manager can select a point in an updated Cellward window
  through a white overlay, then type a chosen text or password directly into
  that launch's Wayland connection. Unicode and physical US keycode modes,
  initial/character/key-hold delays and cancellation are available. Typing
  leaves the clipboard selection unchanged and restores the original keymap.
- A remembered network for a program in the built-in main home now stays a
  per-program choice; it no longer creates `main-<network>` containers.
  Existing named main-home containers are preserved. The built-in host network
  and the `open` container cannot be removed as ordinary user resources.
- The cellward panel now has a separate launch-defaults tab: it shows where
  each value comes from, allows a local override to be reset, and lets a
  remembered container choice be forgotten for one program. Nix-declared
  values remain read-only. `cellward setting-reset <name>` offers the same
  local reset for the four panel launch settings.
- Each clipboard buffer now has a Favourites tab. Saving a clip copies it to
  encrypted per-buffer storage without changing the Wayland selection; the
  original and saved copy can be removed independently.
- The clipboard recorder has a host tray item that opens one manager window
  with tabs for the host and existing container histories. Moving between
  histories is an explicit copy and never changes the current selection.
- Frame-menu appearance controls, including `always`/`hover` title mode,
  can now preview local values over Nix declarations. A separate override
  file avoids activating old shadowed local settings; Reset restores the Nix
  value. This applies to frame width, radii, style, buttons, fullscreen
  button, double-click action and network colour, without changing the
  precedence of isolation/security settings.
- The frame's own menu now offers both inner and outer corner radii and
  separate colours for the current network and its container. Changes take
  effect on open windows after Save; the network colour can be previewed
  over a Nix declaration without changing the declaration itself.
- Each VPN route in Connections and chains now has an expandable packet-path
  schematic. It separates local zone/uplink crossings from remote VPN servers,
  shows the return path, DNS and latency caveats, and flags a missing or cyclic
  outer route rather than presenting it as working. The route-creation preview
  shows the same details. Invalid pooled-node names cannot be submitted.
- The Connections and chains window now offers configured system VPNs and
  published user VPN routes as selectable outer hops, previews each new
  route's packet path, and checks names and prerequisites before creation.
  Proxy hops remain unavailable until their backend exists.

### Changed
- Window frames now name the network and container explicitly. A program's
  own container uses its remembered application label instead of the ambiguous
  word "свой"; the network label still updates after a live switch.
- Launching a program that is already running now asks whether to focus its
  existing window, open another in the same container, or choose a different
  container/network for an independent copy. This uses live launch records,
  not a browser/terminal allowlist. The launch window keeps optional preset
  permissions on a separate page instead of showing them below every launch.
- Fullscreen windows now reveal the zone/container title when the pointer
  reaches their top edge by default. The initial three-second label remains;
  `cellward frame fullscreen title off` still disables hover explicitly.

### Fixed
- The GUI's bounded font configuration no longer includes system or user font
  directories indirectly. This prevents loading a large desktop font collection
  for every new dialog while retaining text, monospace and emoji fallbacks.
- A windowless X11 copier that has never received keyboard focus can now
  publish CLIPBOARD text/images to native readers of its own launch through
  Cellward's patched private Satellite. The fallback is launch-local, not
  exported to the host compositor. A private headless regression checks
  repeated valid PNG/text copies, late readers, clear/owner exit, foreign
  paste gating, and separation from the host and another launch, with and
  without a frame. PRIMARY, cross-launch private buffers and global CopyQ
  exclusion remain separate unfinished work.
- X11 clipboard readers inside a native Wayland terminal now receive current
  CLIPBOARD offers through the same launch's proxy without requiring a visible
  or focused X11 window. Payload reads remain ownership/paste-gesture gated,
  including with no cosmetic frame; another launch's gesture grants no access.
  A private headless test checks changed valid PNG payloads with a windowless
  Xlib reader. Cross-launch private buffers and PRIMARY
  synchronization are not part of this fix.
- Clipboard drag/history authorization uses proxy-wide offer identities rather
  than connection-local Wayland object ids, preventing accidental permission
  aliasing between a launch's connections.
- Live-switch compatibility refusals distinguish frozen host service/file
  channels from VPN permissions, list their actual or unknown launch values
  and configuration provenance, and keep the previous network explicit in a
  persistent frame dialog. No policy is silently widened or app restarted.
- A nested-niri pointer regression test covers frame-menu dismissal over
  the app and frame, checking that the closing click is consumed and the
  next app click arrives, with thin/thick and always/hover headers.
- Launch permissions have one authoritative control each: camera, microphone,
  screen capture and home access no longer reappear as later-applied preset
  checkboxes. The supplementary page is labelled Files and other resources;
  existing grants are preserved, and replies cannot add unoffered preset grants.
- Rounded title bars reserve only the space required by the arc, rather than
  shifting buttons inward by the whole radius. The title and its buttons stay
  above the corner pieces and share consistent drawing and input bounds.
- Niri-following inner corners no longer truncate radii above 16 px. The
  always-visible title offsets the top arc's centre instead of substituting a
  smaller circle. Rendering buffers account for the larger supported radius.
- Explicit `wl-sandbox --frame` widths remain intact when no settings directory
  is supplied, instead of silently reverting to the default border width.
- Character typing no longer cancels on keyboard focus enter/leave, including
  changes during a run. The original keymap and actual focus are restored on
  completion; Escape and the manager's Stop button remain explicit cancellation.
- Target selection uses a translucent highlight rather than hiding the field
  behind opaque white. Clipboard windows honour Cellward's appearance setting
  after reopening, and a right click on the tray item no longer opens them.
- Thin rounded frames draw a curved border ring rather than clipping two
  straight strips, which previously removed most of the one-pixel corner arc.
- A live container network switch now updates both the frame colour and its
  network label; the switch menu checks the resulting live network before
  reporting success. The fullscreen title accepts double-click to leave
  fullscreen and a drag to move after leaving it, while keeping the top
  pointer edge available to an application's own fullscreen toolbar.
- **OpenConnect login after a rejected password works again**: Enter submits
  the connect window even after Tab moves focus to its button. A rejected
  password is not prefilled or replayed; when the gateway repeats the same
  password step, the corrected answer is used in a fresh authentication
  exchange, with a bounded number of retries.
- **The window VM test matches the current three-choice network panel** and
  sends its too-early click before the guard expires, even under slow VM
  emulation.
- **A launch right after a container's last program no longer fails**: the
  container, stopping as that program ended, had its space gone while its
  unit was still active, so the launch's start did nothing and it said «не
  поднимается». A launch now waits for a container on its way out, then
  starts it again.
- **A program denied the network is held back in the kernel**
  (`FIREWALL.md` §9): its launch lives in its epoch's `denied` cgroup, and
  the container's rules drop every packet of a socket made there, at the
  send — the gate's look for its owner is no longer what stops it. A rule
  changed for a running program moves its launches in or out at the keeper's
  next round of new flows.
- **A program too short to be found no longer passes its denial**
  (`FIREWALL.md` §9): a flow whose program the keeper could not find — a
  datagram sent and the program gone, a raw socket — took the container's
  default, so with "yes" a denied program's datagram went out. Now such a
  flow is denied where any program of the container is; a ping is also
  found by its raw socket.
- **The firewall's gate holds a ping and DNS too** (`FIREWALL.md` §9): a
  program denied the network could still ping, carrying data in the pings,
  and ask the container's DNS forwarder names, carrying it in the names.
  Pings are flows by their identifier, owned by their ping socket; DNS to the
  forwarder follows the program's rule ("ask" lets it, the connection after
  is asked about). The gate drops fragments, other protocols, other ICMP
  messages and frames that do not read, and reads IPv6's extension headers
  through to the protocol (a TCP segment behind a destination option went by
  undecided). Broadcast, the container's own subnet's included, and IPv6
  multicast of any scope no longer go into the tunnel.
- **The VPN server's name is resolved once** (`LEAK-MODEL.md` §5): its address
  is kept in the zone's directory and used at every later `up`, with no query
  to the host's resolver; `cellward endpoint <zone> [refresh]` shows it or
  forgets it.
- **Editors' settings and the desktop shell's scripts are among what the host
  runs**: `~/.config/Code/User` (and VSCodium's, Cursor's, Code OSS's), Zed's,
  JetBrains', lazygit's, KWin's scripts and Plasma's widgets are read-only in
  a hermetic container of the real home — a task or a git path there is code
  the host's editor runs. An IDE belongs in a container of its own.
- **The machine's fingerprint in a container's sysfs** (`LEAK-MODEL.md` §10):
  an instance has a sysfs of its own network namespace (no host device, no
  hardware address of them), DMI and the firmware's tables covered, monitors'
  EDID, disks' and USB serials and radios' addresses read as empty; and a
  machine-id of its own — kept for a container, new for a throwaway.
- **A launcher's descriptors no longer reach a container's program**
  (`LEAK-MODEL.md` §15а): a socket left open by whatever ran `cellward run`
  was the program's way out; `container-enter` closes every descriptor from
  3 but the status pipe at the exec, and `doctor` checks it (`inherited`).

### Added
- **The window's scheme is the whole network, as a metro**: the «Схема» tab
  draws `cellward scheme --lines` (read every few seconds while shown) —
  every zone, every flow and kind of packet, each a lane from its source to
  its end; the host's networks each in a frame of their own, the unknown
  beyond in another. The rows are listed beside it; a row pointed at or
  chosen is shown alone, each stretch told in full under it. It replaces the
  one zone's drawing of before.
- **Whose each broadcast and multicast was**: a counting table in each
  container (decides nothing) counts every launch's broadcast and multicast
  by its cgroup; the keeper keeps each launch's totals with its program, and
  the scheme names them. The VPN's client is a source of its own (its
  handshakes and keepalives); places that make packets anew — the relay,
  passt, the encryptor, pasta — are marked as such.
- **Every kind of packet in the scheme**: the relay notes ARP and other
  frames that are not IP; the container's rules count each drop by name
  (broadcast, IPv4 and IPv6 multicast, denied launches, the rest), read by
  `cellward scheme` in the container's namespace; what the design says
  happens (no DHCP in a container, a way out's ND with pasta, what comes in
  unasked, the host's ARP, DHCP and mDNS with its link) is drawn as not
  seen. A zone's real routes are read in it: a way around its tunnel is
  shown as a leak.
- **`cellward scheme [--json]`**: the network as places and flows — each
  place a packet passes (the program, its container's network and gate, the
  zone's way in, tunnel and way out, the host's interface, its gateway — or
  none, the destination on its link —, what is past it, unknown, the VPN's
  server, the destination), each program's flows of one
  kind a row, hop by hop: what goes, in what, who can read it, where it ends
  (arrived, denied, answered on the way, cut). The zones' handshakes and
  servers' names, the host's own programs and the interfaces nothing uses are
  there too. What the window's scheme is to draw, from one source.
- **Where a zone's names go, said** (`LEAK-MODEL.md` §6): by its resolver's
  address — the VPN's side, encrypted to its server, or a public one asked in
  clear past it —, in `doctor` (`dns-side`) and on each zone's row in the
  cellward window.
- **`cellward add` says what the new zone is linked to**, before it is ever
  up: each server by a name (resolved once in the host's network, seen by
  the host's provider) or an address, and where its names go.
- **Open a file or a folder from the real home** (`LEAK-MODEL.md` §2): the
  portal's `OpenFile`/`OpenDirectory` of a program of the real home goes to
  the broker, which checks the file on the host — in the home, every link
  followed, never what runs — and opens it as a link: the program for its
  type, then the launch window. Before, it was refused.
- **The real home in another network is asked first** (`LEAK-MODEL.md` §4):
  the picker remembers the networks a program went out to from the real home
  (or a container of the real home); another one only after «в прежней сети
  / всё равно в новой / отмена», and nothing where it cannot ask.
- **`cellward tasks`**: each container's instance, its launches (by their
  cgroups) and their processes — memory, CPU, paused or not; `pause`,
  `resume` and `kill` a launch whole. In the cellward window, the tab
  «Задачи»: each container's launches with their memory, CPU and processes;
  chosen by a click or ↑/↓ (more with Ctrl), paused with Space, ended with
  Delete once confirmed.
- **A connection's program by its socket's cgroup** (`docs/FIREWALL.md` §3):
  the instance's keeper asks the kernel which launch's cgroup each socket was
  made in, so a program whose processes close their descriptors (Chromium,
  CEF) is named, not «Неизвестная программа».
- **A cgroup of each launch's** in a container's instance
  (`e<epoch>/l<pid>-<start>`, `docs/FIREWALL.md` §3): made before the launch
  enters the instance, moved whole by a live switch, swept when empty — the
  ground for per-program accounting and the task manager.
- **The frame's settings from the window menu** («Рамка — для всех окон»): a
  window of rows — shown or hidden, width, style, title, buttons, radius, the
  fullscreen button, the double click — and the container's own colour; a
  setting Nix declares is shown, not offered. The ≡'s row says «Сменить сеть
  контейнера…».
- **Paste from the clipboard history** (the frame menu's «Вставить из истории
  буфера обмена…», `cellward clip-window --pid <pid> [--entry <h> <id>]`): the
  entry chosen becomes both selections, and the launch's proxy presses
  Shift+Insert in that program's connection once it has them and the focus.
- **The clipboard history's window** (`vpn-zone-window clip`): a container's
  history as a messenger's feed — newest at the bottom, a date between days,
  older pages on scrolling up —; search by words, by a pattern built from
  blocks (said in words, tried live), by when it was copied or pasted and by
  kind; an entry pasted (Enter), moved to another history or deleted. PNGs as
  thumbnails, `clipboard.window.imageLines` high; texts cut at
  `clipboard.window.textLines`; every other entry shaded apart; opened from
  the frame's ≡ too.
- **The clipboard history is recorded** (`programs.cellward.clipboard.history
  = true`): `cellward-clip daemon` keeps every copy in its container's history
  — by the mark the launch put on it —, the host's in its own, a throwaway
  container's and a password manager's nowhere; it alone holds the key, and
  `cellward-clip histories|list` ask it. A user unit with no network.
- The clipboard history's store (`clip/`, `clipstore`): encrypted at rest
  (XChaCha20-Poly1305; the index's terms are keyed hashes), memory-mapped
  segments with an FST of trigrams and time indexes; on ten million entries
  the first page of a search comes in under a millisecond once cached. The
  daemon and the window that use it are next.
- **The network window's connections as a tree** (2026-10-15, the owner):
  by program and container, each group's sites by traffic, a site unfolded
  to its names; a destination blocked for its container from its row after
  a confirmation in place, and the blocked ones listed to take back.
- **Blocked destinations of a container** (2026-10-15, the owner): a name
  with every name below it, an address, a network — `cellward container net
  <c> block|unblock <target>`, `containers.<c>.firewall.block` in Nix, and
  the network window. A new flow to one is denied before any program's rule
  and without a question; a name is seen through the DNS answers the relay
  reads (a program's own DNS over HTTPS escapes a name, not an address).
- **The clipboard by container** (2026-10-15, the owner;
  `docs/CLIPBOARD.md`): a program reads its own container's copies freely,
  another container's or the host's only within two seconds of a paste of
  the person's (Ctrl+V, Ctrl+Shift+V, Shift+Insert by the keyboard's
  keymap, a middle click for the selection) or a drag. The Wayland proxy
  marks what its program copies with its instance's secret, never shown to
  a program. The proxy may now `pread` a descriptor it holds: the keymap.
- **The frame's ☰ in parts** (2026-10-15, the owner): «Программа «X»» —
  its network rule (always allow, always deny, ask again), its restart and
  close; «Контейнер «Y» — для всех его программ» — its permissions in a
  window of their own (guarded, the launch window's rows) and its network
  pin; «Сеть «Z» — для всех её программ» — cutting it off. What is changed
  for whom is said where it is chosen.
- **Permissions in the launch window** (2026-10-15, the owner): under the
  lists, what the chosen container may do as it is now — its own X server,
  the camera, the microphone, the screen, the network of a program with
  no rule, the focus — changed right there and kept in the container's
  record, as `cellward container set` keeps it; the window says whom a
  change is for. A new throwaway container has no record: its X server
  and camera are that launch's alone (new `run --with x11=on|off`,
  `--with camera=no|black|ask|yes`, refused for a container with a record
  and to a zone's program). What Nix set is shown and not changeable.
- **A throwaway container can be joined while it is open** (2026-10-15,
  the owner). Its home is no longer one launch's: it lives in its
  instance's own memory, made by the instance's keeper, and every program
  joined to it shares it until the last one ends. The launch window lists
  the open ones with their programs ("Открытый разовый контейнер — открыт:
  …"); `cellward run <net> --fs-sandbox --join <name>` does it from a
  terminal. A program open in one and launched again from the menu asks:
  to its window there, or into a new one. Only from the host: the broker
  refuses a zone's program a join.
- The launch window says which containers exist and what runs in them:
  the program's own container "создан" or "будет создан", every container
  "открыт: …".

### Changed
- **A permission panel waits on the program's window until it is
  answered** (2026-10-15, the owner): no more hand-over to the launch
  window after 15 seconds, which brought up a second question beside the
  first. The launch window asks only where no panel can be shown — no
  window of the program's, or its windows closed. Network and camera
  questions have no deadline any more (`question-timeout` is the broker's
  alone); the microphone keeps its 25 s, under libpulse's 30. Each program
  of a container has its own network question at once, instead of waiting
  for another program's to be answered.
- **The X server is the container's, in every network** (2026-10-15, the
  owner). An X server of its own (xwayland-satellite) is the container's
  word (`cellward container set <c> x11 on|off`, `containers.<c>.permissions.x11`,
  the main home's `main.permissions.x11`), else the template's
  (`cellward defaults set x11 on|off`, new `defaults.permissions.x11`;
  off built in) — no longer the network's. A program that needs X
  (TeamSpeak 6, CEF and Qt programs on X11) ran in one network and ended
  at once in another. **Migration**, once, never wider: a container bound
  to a network that had one (`zoneX11`, `cellward x11 <zone> on`) keeps it
  as its own word; the main home and the containers of no network take
  the narrowest of all networks' — none, unless every network had one
  (journal: `permissions-moved`). `cellward x11 <zone>` now refuses with
  the words that do it; `programs.cellward.zoneX11` no longer works and
  warns.

### Fixed
- A program started through cellward from a program under the Wayland
  proxy (a file manager opening a file in another program) got that
  program's restricted socket as its compositor: the proxy refused it, and
  nothing opened. A launch's program is now told the session's compositor
  (`VPN_ZONE_COMPOSITOR`), and a launch, its window and its proxy started
  from it use that.
- A program brought back from a tray by a click in the launcher is looked
  for for ten seconds, not three: a messenger under load was given up on.
- A connection whose launch was not found was asked about as
  «Неизвестная программа». The question now says what is known: the
  process holding the socket by its name, its container, "программа не
  определена" — the container's, never guessed to be some program's.
- **Firefox launched again into its container** opens a window of the copy
  already running there instead of "Firefox is already running, but is not
  responding". Mozilla's programs hand a second launch over the session bus
  under `MOZ_DBUS_APP_NAME`; every container instance now gets a name of its
  own (`org.mozilla.cw<key>.*`), which its hermetic bus filter lets it own and
  call — and no other, so a launch never reaches the host's Firefox or one in
  another network. Before, the filter let no Mozilla name through at all.
- **A program of the real home open in another network**: the launch asks
  "open it there?" instead of the stale "already running in another network"
  warning followed by a refusal. One profile cannot be open in two networks
  at once; "Open in «N»" launches it into the network it runs in, where the
  running copy opens the window.
- **A running messenger clicked in the menu comes to the front.** A
  program known to hand a launch over to its running copy (Telegram,
  AyuGram) is started into that copy's network with no question — and its
  window stayed behind: the copy raises it with a token of its own last
  input, which niri holds too old. The picker now watches that launch and,
  once it hands over, raises the copy's window through the compositor's IPC
  (niri, sway) — for the person's click, nothing the program asks for.
- **A panel the person is at is not taken away.** An unanswered panel on
  the program's window is handed to the separate guarded window after 15
  seconds; now that wait counts again each time the pointer comes onto the
  panel, so a question being answered there no longer jumps into a second
  window ("first one permission, then another"). The question's own
  deadline is unchanged, and the proxy's word can only postpone, never
  answer.
- **Permission panel buttons are locked, with a countdown, until they take
  a click** (the owner, 2026-10-15). From when the panel opens both buttons
  are dimmed with the seconds left on them («Запретить · 3»), then open; a
  key or a press of the program's, a popup of it, or a press on a locked
  button starts the count again. The pointer no longer has to rest on a
  button first. The same panel asks for the network, the microphone and the
  camera.
- **TeamSpeak has a preset of its own with an X server.** TeamSpeak 6 is
  CEF on X11 and ended at once in a container with no X server; a new
  container of it now gets one by itself (an existing one: `cellward
  container set <c> x11 on`).
- Permission panels accept an ordinary click on “Allow…” to open the guarded
  confirmation window. An unanswered panel hands off after 15 seconds on the
  launch's own Wayland display, including for network, microphone and camera
  requests. No permission is granted by the handoff.
- A network denial installed while a question is open takes precedence over
  its stale allowing answer, including the flows already waiting for it.
- A successful guarded network answer is no longer stolen by the instance
  keeper's generic child reaper and silently treated as denial.
- Noctalia's session and lock shell is no longer intercepted as an ordinary
  application. It stays on the host, where PAM can use its privileged helper;
  a dedicated shell container needs a trusted authentication broker.
- **The main-home guard** (2026-09-29, the owner, with zen): a copy of the
  program in a container with a home of its own no longer refuses a launch
  of the real home's — it runs its own profile; and two launches answered at
  once no longer both pass: each notes where it goes under one lock per
  program (`<state>/.main-home/`), before its zone and instance come up, and
  the next one sees the note.

### Security
- **bubblewrap 0.12.0 or newer is required** (CVE-2026-87766): before it,
  bwrap followed a link in a parent directory out of the sandbox while
  setting it up, and a container's own home — `$HOME` of its sandbox, where
  the mount points are made — is its program's to write. The module refuses
  an older one, `cellward doctor` fails on it, and the tests' nixpkgs pin
  (it had 0.11.2) moves to a nixos-26.05 commit with 0.12.0.
- A container that sees the real home could make `~/.config/mimeapps.list`
  when there was none, and write a desktop's own (`kde-mimeapps.list`,
  read before it) — the host's handler for links. Both are now made empty
  before a hermetic container comes up and are read-only in it.
- **A window a zone's program raised takes no tick during its guard.** The
  link rule's box and the preset's offers of the launch window ("Запрос из
  сети …") could be ticked by a click during «Секунду…», which the window
  promises to refuse: they are guarded as every other choice is.
- **The Wayland proxy in namespaces of its own** (2026-09-29, the owner:
  the proxy reads the program's messages and is to be isolated better): a
  user namespace whose one uid is the user's, and in it mount, network, IPC
  and UTS namespaces; its root an empty read-only tmpfs, its capabilities
  there dropped — on top of its seccomp allow-list. Where user namespaces
  are not given, it runs as before and says so.

### Deprecated
- **`cellward ask-again`, Nix `askAgainAfter`** (2026-09-29): no longer
  used. The owner's rule (docs/PERMISSIONS.md §11.15): after «Отказать» a
  program is not asked again until that is changed in the window's ☰ — a
  rule of the program's (`mic_deny`, as the network's `net_deny`); no
  answer, a window closed, an allow too soon: "no" until the sound filter
  starts again. No timer. The setting is still accepted and shown.

### Added
- **VPN-over-VPN chains**: `cellward add <inner> <config> --via <outer>` sends
  the inner WireGuard/AmneziaWG/OpenConnect transport through an allowed
  system zone. Either hop ending closes the inner zone; there is no host-route
  fallback. The panel draws the route and status JSON exposes `upstream`.
  Chained gateway addresses are literals for now, so setup cannot leak their
  DNS lookup through the host.
  A plain outer zone and an interactive OpenConnect gateway login are refused:
  either would contact the inner gateway before a protected outer hop exists.
- **`cellward-oc-auth`: the OpenConnect login as its gateway asks it**
  (2026-09-30, docs/PERMISSIONS.md §11.17, step 1 of the step-by-step
  network): the one binary linked with libopenconnect. It reads a request
  on stdin and says each of the gateway's forms as it comes — text,
  password, a choice (the group), a token's code — one JSON line each
  (`vpn_zone::oc_form`), reading the answer to each; out comes the
  session's cookie, the connect URL, the certificate and the address,
  never kept. A look (`probe`) sends nothing and ends at the first form,
  naming the certificate to pin. The name is resolved once and the login
  goes to that address only; with a pin, the certificate must be the
  pinned one whoever signed it. Not used by the connect path yet.
- **The autostart asks once per network** (2026-09-30, docs/PERMISSIONS.md
  §11.16): a refusal at an autostart question holds for the session's
  later autostart launches too, however far apart they start — kept with
  the graphical session (its display socket), so the next login, and a
  launch by hand, ask again. The picker's `--autostart` marks the launch
  (`VPN_ZONE_AUTOSTART`, not carried into the program). A refusal taken
  from another launch's question — this, or one it waited through — is
  said in a notification instead of a «Запуск остановлен» window of its
  own each.
- **The ⇄ says whose network changes along** (2026-09-30,
  docs/PERMISSIONS.md §11.16, step 5): switching a container's network
  names its other running programs («Сеть сменится и у: …») in both of the
  frame's questions and in the container manager; «Только «X» — в другой
  контейнер…» now restarts just that program through the launch window,
  which asks the container, instead of only saying how.
- **«Похоже, сеть … душат»** (2026-09-30, docs/PERMISSIONS.md §11.16,
  step 4): `cellward watch` tells the censor's cut from a dead tunnel —
  the tunnel received its first 10–24 KiB in all and not a byte more
  between two looks while its programs pushed more than keepalives into
  it. Passive: the tunnel's counters only, no traffic read, no packet of
  our own. Two looks in a row, one notification, and "works again" when it
  does. A new verdict, `throttled`, in `watch --json` and in the panel's
  network line; an OpenConnect network's status mirror now has its
  counters (`transfer:`, from `ip -s`), so its `rx_bytes`/`tx_bytes` in
  `status --json` are no longer 0.
- **«Сеть … подключена»** (2026-09-30, docs/PERMISSIONS.md §11.16, step
  3): a notification once a network the person was asked about — the
  question of `ask`/`manual`, the login form — is up; one per network,
  from the launch that asked, not from each that waited for its answer.
  None for a quiet `auto` start. Sent by a unit of its own
  (`systemd-run --user --no-block`): the launch goes on into the program
  at once.
- **The OpenConnect login asked in a window** (2026-09-30, ROADMAP M4,
  docs/PERMISSIONS.md §11.16): an `[OpenConnect]` network without a
  `PasswordFile` asks its login — no key to write for it, and no value a
  user name could be taken for; `AskLogin = no` for a gateway that asks
  nothing (such a zone was started without a password before, and is
  still with it). When the zone is to come up — a launch into it, a
  container moved there, `cellward up` — the connect window's form
  (`vpn-zone-window login`, its fields dead until it has been focused and
  still) asks for the user, the group, the password and a one-time code.
  The answers reach the zone's holder over
  `$XDG_RUNTIME_DIR/vpn-zones/login/<network>.sock`, served only to the
  unit `vpn-zone@<network>.service` (by its peer's cgroup), and the client
  on stdin: the code as the line after the password, `--non-inter` dropped
  with one. The user and the group are kept in the network's `login` file;
  the password, where «Запомнить пароль» is ticked, in the session's keyring
  through `secret-tool` (a new tool of the manifest, `libsecret`); the code
  never. A refused login shows the form again with what went wrong. Such a
  network asks before it connects by default.
- **A network's «Подключение»** (2026-09-29, docs/PERMISSIONS.md §11.16):
  `cellward connection <network> auto|ask|manual|default` (Nix
  `programs.cellward.connection.<network>`). `auto`, the default, is as
  before: a launch into a network that is down brings it up. `ask` asks
  first — a guarded question in the launch window, the program waiting
  with no network; `manual` only connects when the person says so, and a
  launch into it while it is down asks whether to connect it now. One
  question per network at a time: launches that want the same network
  meanwhile take its answer. Moving a container to such a network (⇄,
  `container set … network`) asks the same way, the container staying
  where it is until the network is up. «Не подключать» refuses the launch
  where the person sees it. `status --json`: each network's `connection`
  (`null` for no network).
- **Fullscreen in the frame** (2026-09-29, docs/WINDOW-FRAME.md §8
  «Полный экран»). A frame of its own for a fullscreen window: `cellward
  frame fullscreen width same|<0–32>` (same), `… title always|hover|off`
  (off: the border stays, no strip), `… notice on|off|<0–30>` (3 seconds:
  the zone's name over the top of the content on the way in, whatever the
  strip's mode — a program that takes the whole screen could draw another
  zone's frame). Fail-closed as the title strip: while the compositor says
  the window is not fullscreen, the border is never thinner than outside
  fullscreen, whatever the program acked. A □ button before × (`frame
  fullscreen-button one|two|menu|none`, default one): a left click is the
  compositor's fullscreen, on or off; fullscreen inside the window — the
  program told it is fullscreen, the window staying where it is — is the
  right click of □ (`one`), a second button ▣ (`two`) or a row of the ≡'s
  dropdown (`menu`); the program's own `unset_fullscreen` ends it. Two
  presses on the title within 400 ms maximize the window, or end that
  (`frame double-click maximize|none`). Nix: `frame.fullscreen.{width,title,
  notice}`, `frame.fullscreenButton`, `frame.doubleClick`. `status --json`,
  new keys only: `frame_fullscreen_width` (a number or `"same"`),
  `frame_fullscreen_title`, `frame_fullscreen_notice` (seconds),
  `frame_fullscreen_button`, `frame_double_click`. `wl-sandbox --frame`
  takes the five after the outer radius. The title strip over the content
  no longer needs a border (a width of 0 with `hover`).
- **A container's camera is a mode** (2026-09-29): `camera =
  no|black|ask|yes` (`cellward container set <c> camera …`, `cellward
  defaults set camera …`, Nix `permissions.camera` takes the words besides
  true/false, which stay `yes` and `no`). `black` gives the launch a black
  camera — `/dev/video0` that programs take for a V4L2 one, served by a
  server the launch's supervisor starts on the host; `profile-run` opens and
  mounts the FUSE connection in the launch's namespaces and sends it to the
  server, which then goes into namespaces of its own with an empty root.
  Black frames only while a program streams (in the VM: 50 frames over 10
  seconds cost the server no measurable CPU). `ask` asks when the program
  starts streaming (the program's window, then the launch window; the
  question's time is `question-timeout`), black frames meanwhile: allowed,
  the real camera's frames come into the same stream — written into the
  pages the program mapped —, closed again when it stops; «Отказать» is the
  program's rule (`cam_deny`), taken back by «Снова спрашивать о камере» in
  the window's ☰; «always» writes `camera = yes`. The built-in default is
  `ask` (the owner, 2026-09-29): a program with no word of its container's
  sees a black camera and is asked when it starts streaming — on a host with
  a camera; with none, no camera. `status --json`: `camera` is still whether
  the real cameras are given; the word is the new `camera_mode` (in
  `permissions` and in each container).
- **Round corners that follow niri, and outside the frame** (2026-09-29):
  `cellward frame radius niri` rounds the window's corners inside the frame
  concentrically with niri's `geometry-corner-radius` (read from niri's
  config: the last `window-rule` without `match`) — niri's radius less the
  border, at the top less the title strip where it takes room; the top and
  the bottom corners now have radii of their own. `cellward frame
  outer-radius <0–32>|niri` (Nix `programs.cellward.frame.outerRadius`)
  rounds the frame's own corners for compositors that do not clip windows:
  the border's strips and the title strip are laid short of four corner
  pieces that draw them round. niri's config is watched too: a new radius
  there reaches the open windows. `status --json`: `frame_radius` is a
  number or `"niri"`, new `frame_outer_radius` (the same) and
  `frame_niri_radius`. `wl-sandbox --frame` takes a seventh field, the
  outer radius; a radius there is a number or `niri<N>`.
- **The black camera, stage 0** (2026-09-29): `vpn-zone-core camera-serve`
  — a camera that programs take for a V4L2 one, served over FUSE (a user
  namespace may mount FUSE, not make device nodes): black frames in the
  pages the program maps, one every slowest listed interval while it
  streams, nothing while nobody does. Not yet given to containers: the
  device alone, checked in a VM with a V4L2 client of its own and ffmpeg.
- **The frame changes on the fly** (2026-09-29, step 6): the width, the
  colour (the zone's, the container's), the title strip's mode, the style,
  the buttons and the corners' radius reach the windows already open —
  their programs are told the size the new frame leaves them, and the new
  frame replaces the old one in their next commit (never none in between).
  `frame width 0` is a frame without a border (the title strip alone where
  it is on).
- **Which microphone** (2026-09-29): allowed, with more than one
  microphone on the host, the person is asked which one — «Как в системе»
  first; the real stream is made on the one chosen. The list is the host
  server's sources that are no monitor, asked for by the filter itself.
- **"Ask again" in the window's ☰**: «Снова спрашивать о сети / о
  микрофоне для «…»» takes the program's "no" out of its container's record.
- **The microphone is silent until it is allowed** (2026-09-29, the owner's
  decision, docs/PERMISSIONS.md §11.15): a record stream the person is asked
  about is answered at once by the sound filter itself — a stream of silence
  at its rate; the host's server has no stream of it, so nothing records and
  nothing shows the microphone in use. Allowed, the filter makes the real
  stream and links it to the channel the program knows; refused, it stays
  silent, and the connection's later ones are silent without a question —
  no error for the program to fail on.
- **The network question on the program's own window** (2026-09-29, the
  owner's decision): a panel under the window's title, drawn by the
  Wayland proxy, with «Запретить» and «Разрешить…». «Запретить» there is the
  answer; «Разрешить…» — and a program with no window to ask on — asks in
  the launch window, on the launch's compositor even when the instance's
  unit has no `WAYLAND_DISPLAY`. A "yes" never comes from the panel: the
  proxy reads the program's messages, so a proxy the program took over can
  only say "no" or open the launch window. A click on the panel counts only
  while the program has no popup and after the pointer has rested on it
  for the launch window's guard. The microphone is asked the same way:
  «Отказать» on the panel, the whole question — once, always — in the
  launch window.
- **The network is asked for** (2026-09-29, firewall stage 5, the owner's
  decision of 2026-09-28): a program with no rule of its container's gets
  a question at its first connection — «Запретить» (a rule: not asked
  again), «Разрешить, пока работает» (the instance's life), «Разрешить
  всегда» (a rule). Its connections wait, held by the relay, and the answer
  is theirs all; one question at a time for an instance. Closed, not
  answered in time or with no screen to ask on: "no" for the instance's
  life. The default is the permissions' template's `network` (`cellward
  defaults set network yes|no|ask`, `defaults.permissions.network`), `ask`
  built in; «без изоляции» always has the network. **Once, every program
  the connections' journal saw going out gets "allow" in its container**,
  so the update asks about new programs, not the usual ones.
- **A container's network by program** (2026-09-29, firewall stage 4):
  `cellward container net <c> [allow|deny|forget <program>]`, `cellward
  container net <c> default allow|deny|none`, `containers.<c>.firewall.
  {default,allow,deny}` in Nix. The instance's relay holds the first
  frames of every new flow of its programs until the keeper has decided it
  by the flow's program and the container's rules — a decision of the
  flow's own, never its port's —, then lets them go or drops them. With no
  program lines the decision is one for all and written before anything
  is looked up. DNS to the instance's forwarder is not held. Without a
  rule nothing changes: the default is "allow" until the question comes.
- **«Always focused», a container's choice** (2026-09-29, 3d): `cellward
  container set <c> always-focused on`, `containers.<c>.alwaysFocused`.
  Its windows are told `activated` in every configure (`suspended` taken
  out), and the keyboard's and the pointer's leave to another program are
  held back — keys and buttons down are let go of first, so nothing
  sticks; for the program the pointer stays where it was. Games and players
  do not pause, and the program does not learn when the person looked
  away. Messengers in it stop notifying. It holds in windows with
  cellward's frame. `containers[].always_focused` in `status --json`.
- **The frame's ≡ drops a menu down** (2026-09-29, step 3c): an
  `xdg_popup` of the proxy's own under the button — «Сменить сеть…»,
  «Перезапустить с выбором сети…», «Все действия окна…» (the window menu
  as before), «Закрыть окно». A row lights under the pointer; ↑ ↓ Enter,
  Esc; a click elsewhere closes it. The program neither sees it nor gets
  its keys. No compositor rule is needed for it to float.
- **Presets: what a program needs** (2026-09-29, step 3a of
  `docs/PERMISSIONS.md` §11.15). A catalog by launcher id — browsers, calls,
  messengers, OBS, Steam and Wine, players, viewers, password managers,
  editors, terminals, mixers, virtual machines —, `cellward presets [<id>]
  [--json]`.
  - A program's own container takes the safe part by itself when it is
    made, only where it has no word of its own: asking for the microphone
    and the screen, an X server of its own, gamepads, security keys.
  - The rest is only offered: the cameras, folders of the real home,
    devices with a network of their own, the host's session, the Nix
    daemon, the places the host runs, the raw PipeWire, a home that sees
    the real one.
  - `programs.cellward.programs.<id>` in Nix replaces the built-in preset
    whole.
  - The launch window shows what a preset offers as checkboxes, unticked
    (step 3b); what is ticked becomes the chosen container's own words.
    Only what the preset offers counts; a window a program in a network
    brought up offers nothing.
- **The host's own network, `host`** (2026-09-29, 2e of
  `docs/PERMISSIONS.md` §11.15): no VPN, and the program in its container
  all the same.
  - A zone like one through an interface of the host, bound to none: pasta
    goes by the host's routes, whichever they are now, and the host's
    resolver answers behind the zone's gateway.
  - It carries container instances like any network: a container's
    settings hold there as in any other, and so do the connections list and
    the firewall. `unconfined` gave the program all the host has.
  - It tolerates every way around it — there is nothing to go around — so
    the container's word decides. Its lock still holds.
  - Its zone is made when first wanted (`cellward run host …`, `cellward up
    host`, the launch window's «Сеть хоста — без VPN, программа в своём
    контейнере»). `status --json` lists it as kind `host-network` before
    that.
  - A zone of the person's called `host` from before is never written over:
    a launch into it is refused, and `doctor` names it. `cellward add host`
    is refused.
  - `unconfined` is said as what it is: «Без изоляции и без VPN».
- **«Без изоляции» in any network, a VPN's too** (2026-09-29, 2e):
  `cellward run <network> --no-isolation -- …`, the launch window's row «Без
  изоляции».
  - It is the built-in record `open`: a container of the real home with
    everything open — the host's session, the Nix daemon, the places the
    host runs writable, every device, the cameras, the microphone, the
    screen, the sound, an X server of its own — and the whole home given,
    so the person's protected list is lifted too.
  - The network still decides the ways around it: where it does not
    tolerate them, they stay closed. Every device is given, so a device
    with a network of its own is a way out (THREAT-MODEL N25).
  - Written anew before every launch into it and not to be changed
    (`container set|devices|grant open …` are refused): a container that
    needs less is a container of the real home of the person's own. A
    container of the person's called `open` is never written over; a
    launch into it is refused and `doctor` names it.
  - New device grant `all` (`container devices <c> add all`): the host's
    devtmpfs over the launch's `/dev`, devices plugged in later included;
    the launch keeps its own terminals. Not yet for a home of its own
    (`fs-sandbox`).

### Changed
- **«Основной» is «Настоящий дом»** (2026-09-29, 2d of
  `docs/PERMISSIONS.md` §11.15): what it is — the real home, every file of
  it. The launch window says what that opens: «Настоящий дом — все ваши
  файлы: ключи ssh, пароли браузера, токены». Frames, the tray, the window
  menu, questions and messages say the same.
- **No «зона» in the windows.** A zone is only a chosen network: the
  cellward window's tab is «Подключения» (a VPN connection to add, bring up,
  lock, cut off, remove), the launch window says «Запрос из сети …»,
  «Подключение заперто», the window menu «подключение опустится».
- **A network's lists say only what it tolerates** (2026-09-29, 2c of
  `docs/PERMISSIONS.md` §11.15).
  - The lists are `hermetic.exceptions` and `hermetic.default`,
    `nixDaemon` and `hostFilesWritable`, and `cellward
    hermetic|nix-daemon|host-files <network>`. Until now they also asked
    for the way around the network on behalf of the main home and of every
    container with no word of its own.
  - That request is now explicit, in one place: the template (`cellward
    defaults set hermetic|nix-daemon|host-files …`,
    `programs.cellward.defaults.permissions.hermetic|nixDaemon|
    hostFilesWritable`, `status defaults.permissions`), or a container's
    own word.
  - Once, the template takes over what the lists asked for. A request opens
    nothing where the network does not tolerate it, so nothing is wider than
    before.
  - A zone's own space comes up as its network tolerates, as before.
  - `explain` names the template as the asker; the network commands say who
    gets what they tolerate.
- **The network no longer decides whether its programs record the
  microphone or cast the screen** (2026-09-29, 2b of
  `docs/PERMISSIONS.md` §11.15).
  - What decides is the program's container's own word — or the main home's
    own record's.
  - Otherwise the template (`cellward defaults set microphone|screencast
    yes|no|ask`, `programs.cellward.defaults.permissions.*`), else `ask`.
  - The template is a default, not a ceiling: a container's word is taken
    over it both ways. "Always" is offered unless the container's own word
    is Nix's.
  - "Always" for a program of the real home writes the main home's record,
    in every network, not a network-wide yes.
  - `cellward microphone|screencast <network> …` say what to use instead.
    `programs.cellward.microphone` and `screencast` warn that they no longer
    hold.
  - Once, the networks' words of before become containers' own, never wider:
    - a container bound to a network takes its word where it differs from
      the template;
    - the main home and the unbound containers take the narrowest of all
      networks' words, where it is narrower than the template;
    - the journal says what moved.
  - `status --json`: `defaults.permissions`; `networks[].microphone` and
    `screencast` show the template.
  - The same for the cameras and the host's raw PipeWire (the audio
    manager): `cellward defaults set camera|audio-manager on|off`,
    `programs.cellward.defaults.permissions.camera|audioManager`; the
    network's `cellward camera|audio-manager <network>` and
    `programs.cellward.camera|audioManager` no longer hold. `container set
    <c> audio-manager on` says loudly what it gives.

### Added
- **The main home has a record of its own** (2026-09-29, 2a of
  `docs/PERMISSIONS.md` §11.15). Its permissions are set as a container's —
  `cellward container set main microphone no`, `container devices main
  add usb:…`, `container grant main <protected path>`, or
  `programs.cellward.main.*` — and hold in every network it runs in: a
  space of its own in each, one set of permissions. The microphone, the
  screen cast, the cameras, the devices, X, the focus and the requests for
  a way around the network read it; where it has no word, its network's
  holds, as before. `status --json` has it as `main`. No network, kind of
  home, removal or merge for it.

### Security
- **A container of the real home no longer writes what the host runs or
  trusts** (2026-09-29, `docs/LEAK-MODEL.md` §32). An independent review
  found more of it writable in a hermetic container that sees the real
  home:
  - `~/.gitconfig`;
  - `~/bin`, `~/.cargo/bin`, `~/.rustup`, Python's user site
    (`~/.local/lib`), `~/.npmrc`;
  - the credential helpers of `~/.kube/config` and `~/.aws/config`;
  - the session's shells and panels (noctalia, quickshell, waybar,
    mako…), terminals, and editors with their plugins.

  All of it is read-only there now, as autostart and the shells' rc files
  were.

  The Nix client's cache (`~/.cache/nix`), whose evaluations the host's
  next `nix build` of the same flake would take as its own, is the
  container's own.

  The person's list comes on top: `cellward protect add <path>` or
  `programs.cellward.protect`, first of all for the machine's
  configuration repository, whose next rebuild is root's. A path of it can
  be given to write to a container (`cellward container grant`), from its
  next start; the places the host runs never are.

  Grants to containers with a home of their own are refused by the same
  list, which was a separate one and lagging.
- The launch window says what «Без ограничений» is: the host's network
  without VPN and without isolation — the camera, the microphone and the
  devices open. A container's settings of those do not hold there, and a
  launch says so.

### Changed
- **What a program with a home of its own may see is asked in the cellward
  window** (2026-09-28), not in kdialog's checklist: the same boxes —
  Downloads, Documents, Pictures, an X server of its own, the whole home
  (marked as opening much) —, guarded as the launch window's questions are:
  nothing is taken, no tick and no button, until the person has been still
  with it focused, and every key or press starts that again. Esc or
  «Ничего» allows nothing, as before. kdialog still asks where the window
  cannot open, and in a zone.
- **«Программа уже запущена в другой сети» is asked in the cellward window**
  (2026-09-28), guarded as its other questions: «Не запускать» first (the
  safe answer, Enter's), «Запустить всё равно», and «Запускать и больше не
  спрашивать» for that program — kept where kdialog kept its own «не
  спрашивать больше» (`~/.config/vpn-zonesrc`), so an answer given in either
  holds for both. kdialog asks where the window cannot open.
- The cellward window shows the value that is chosen as a bright button,
  not as a pale one that looked unavailable.

### Added
- **The connections' journal and each program's use** (2026-09-28, stage 2
  of the network monitor). Every minute, with the containers' summaries,
  `cellward watch` writes a line for each connection that sent or received
  anything since — when, container, network, protocol, address and port,
  the name a DNS answer gave it, the program, bytes each way — into the
  day's raw journal (`~/.local/state/vpn-zones/netlog/raw/<date>`), and adds
  the bytes to the day's summary of the container's program
  (`netlog/programs/<date>`). `cellward traffic --programs [--days <N>]
  [--json]` says what each program used. The raw journal is kept 30 days
  and no more than 1 GiB by default, whichever comes first, the oldest day
  going first — `cellward netlog keep <days>|cap <size>`, or
  `programs.cellward.netlog.keepDays` / `maxSize`; the programs' summaries
  a year. The cellward window's «Сеть» tab shows today's programs, the
  most first.
- **`cellward traffic --connections [--json]`: whom each running container
  reached** (2026-09-28, stage 2 of the network monitor). The frame relay
  reads every frame's headers and keeps the instance's flows in a file of
  its own (`flows`, the user's alone): protocol, the instance's port, the
  other end's address and port, bytes and packets each way, first and last
  seen — up to 4096, the one seen longest ago giving way. A DNS answer that
  passes is read too, and each address it gives is shown with the name
  asked: `tcp 149.154.167.50:443 (api.telegram.org)`. Written through a
  shared mapping made before the relay seals itself, with no system call
  after it; a record, not a wall — a file that cannot be made or mapped,
  and the instance's way out is the same. Which program holds each flow is
  found from the host at its first packet: the relay says a word on a pipe
  for every new flow, and the instance's keeper looks up the instance's
  sockets (`/proc/<pid>/net/*` of its space), the process that holds each,
  and the container's launch it belongs to, while the socket is fresh — a
  short connection too — and keeps it in the instance's `owners` file —
  `tcp 149.154.167.50:443 (api.telegram.org) · Telegram`. A flow it found
  none for is looked up again as it is asked; none is guessed. The cellward window's «Сеть» tab lists the
  latest connections of every running container the same way: which
  program, to where, how much each way, how long ago.
- **The cellward window: the network monitor and the containers**
  (2026-09-28). `cellward-gui containers` (the «Контейнеры cellward»
  entry, and what stillconf opens) and the new `cellward-gui monitor` («Сеть
  cellward») open one window on the launch window's toolkit instead of a
  chain of kdialog menus. **Сеть:** what each running container sends and
  receives now, since it came up, today and over 30 days, each in its
  frame's colour. **Контейнеры:** the list; for the one chosen its home,
  network and state, its network to change (live, saying what that breaks,
  when its programs run in another), its granted directories to take back
  or grant (with a term), stop, merge (with the certificates' question),
  remove, and what `cellward explain` says of its permissions. It reads
  `cellward _panel` every second and acts through `cellward`'s own verbs,
  which refuse as they do in a terminal; ←/→ switch the tab, ↑/↓ choose a
  container, Esc closes. Where the window cannot open, the kdialog menus
  are still there. **Зоны:** each zone up or down, its tunnel as the watch
  last found it, locked or not — bring up, down, restart, check, lock,
  cut off, remove; a new zone from its config. **Настройки:** the network
  and the container a new program is offered, the launchers' mode, the
  screen and input guard, and the pinned programs to forget. Every entry
  of `cellward-gui` (add, remove, kill, create or remove a container,
  settings, forget) now opens its tab of the window.

### Added
- **What each container sends and receives: `cellward traffic`**
  (2026-09-28, stage 1 of the network monitor, `docs/FIREWALL.md` §9). The
  frame relay between an instance and its zone counts every frame, out and
  in, into a file of the instance's (`traffic`) through a shared mapping —
  no system call per frame, nothing its seccomp filter does not let;
  counting runs always, as the owner chose. `cellward traffic [--json]
  [--watch]` says it per running instance with its container and network,
  `status --json` has it as `instances[].traffic` (`null` for an instance
  of an earlier build). An instance whose counters cannot be made has its
  way out all the same, uncounted. **History by day:** `cellward watch`
  (the tunnel watch's timer, every minute) adds what each container did
  since its last look to the day's summary by container and network
  (`netlog/days/<YYYY-MM-DD>` of the state directory, the local calendar),
  summaries older than a year go, and `cellward traffic --days <N> [--json]`
  says the use over the last N days. The raw journal of connections (30
  days, as the owner chose) comes with per-program accounting.

### Security
- **kanshi's IPC is out of every zone's runtime directory** (2026-09-28,
  `docs/THREAT-MODEL.md` W7). kanshi's varlink socket,
  `$XDG_RUNTIME_DIR/fr.emersion.kanshi.<display>`, joins the shells' list
  (`zone::shell_private`): `kanshictl switch <profile>` makes kanshi apply a
  profile, and a profile's `exec` lines run on the host, outside every zone.
  An ordinary zone had it bound with the rest of the runtime directory; a
  hermetic one never did. `doctor` names it if it sees it.
### Fixed
- **Two containers' tray icons no longer take each other's place**
  (2026-09-28). A program owns its tray icon's name,
  `org.kde.StatusNotifierItem-<pid>-<n>`, with the pid it sees — and with a
  pid namespace for each instance and each sandbox, the programs of two
  containers see the same pids: the second one's name was taken, and it had
  no icon (Claude Desktop beside Discord, for one). The bus filter of a
  hermetic instance or a sandbox now owns such a name on the host with the
  connection's unique name after it (`…-13-1-c1_234`), tells the tray host
  that one when the program registers its icon, and shows the program the
  name it asked for in the bus's `NameAcquired`, `NameLost` and
  `NameOwnerChanged`. Ordinary zones have the host's bus unfiltered and keep
  the program's own name.

### Changed (read before updating)
- **A way around a network needs the container to ask and the network to
  tolerate it** (step 1 of the permission model the owner took on
  2026-09-28, `docs/PERMISSIONS.md` §11.14). No hermeticity (the host's
  `systemd --user` and session), the Nix daemon and the host's files
  writable are ways around a network, not permissions of a program. Until
  now a container's own word opened them in any network — offline, a strict
  zone, a locked one —, and the network could not say no. Now a network
  tolerates them by its own setting (`hermetic.exceptions`, `nixDaemon`,
  `hostFilesWritable`, `cellward hermetic|nix-daemon|host-files <zone>`),
  and a container's own `on` is in force only where it is tolerated; its
  own `off` always is. `offline` tolerates none, whatever is set for it
  (`cellward nix-daemon offline on` and the like are refused, the module
  warns); a zone locked by the person tolerates no host session. For
  compatibility the old lists also still ask on behalf of the main home and
  of a container without a word of its own, so what those get is unchanged;
  what narrows is a container's own asking in a network that does not
  tolerate it, and anything in `offline`. `cellward container set <c>
  hermetic off|nix-daemon on|host-files writable` says when the
  container's network does not tolerate it. The module no longer calls
  `hermetic.exceptions`, `nixDaemon` and `hostFilesWritable` deprecated:
  they are what a network tolerates. The audio manager stays a program's
  permission, as before.

### Added
- **`cellward explain <container|program|main> [<network>] [--json]`**:
  what the programs of a container (of a program's container, of the main
  home) get in a network — the ways around the network, the audio manager,
  X11, the cameras, the microphone and the screen cast —, and whose word
  decided each: the container's or the network's, from Nix or locally, and
  what the network tolerates. Made of the same functions a launch and an
  instance's start read, so it says what is done. A container bound to no
  network is explained in the one it runs in, or in the one named.
- **`status --json`: `networks[].tolerates`** — `{hermetic, nix_daemon,
  host_files_writable}`, each `{value, source}`: whether the network
  tolerates what the setting opens for its containers (for `hermetic`, no
  hermeticity).
- **A launch from a menu that does not start says so** (2026-09-28). The
  picker watches every launch it starts in a graphical session — before,
  only those that could hand over to a running copy — until the program's
  first window or the launch's end. A launch that ends before its program
  started, or with a failure before any window, is now a notification that
  stays until it is read («… не запущена»), with why where a step on the way
  knows it: the launch's own refusals, `wl-sandbox` that could not make the
  restricted socket, the steps in the container's instance (code 127). They
  say it on the picker's pipe (a new word, `x` and the text); before, the
  person saw nothing and the reason was in the session's log. The question
  «уже запущена в другой сети» that could not be put (no kdialog, killed)
  no longer counts as the person's cancel: the launch stops as not started,
  and says why. Launches without the Wayland proxy on the way are not
  watched past the picker, as before.
- **`cellward version`** (also `--version`): the version and the build — its
  path in /nix/store, which tells two builds apart; a configurator can ask
  it instead of guessing from an error.
- **The notice of zones an update left on the previous build has a button.**
  «Перезапустить…» asks once more, naming what a restart ends (the programs
  a previous build launched straight into the zone; containers only lose the
  network for a moment), then restarts each zone (`cellward restart`). The
  notice runs in a unit of its own (`cellward-previous-build`), since
  `watch`, which a timer runs, cannot wait for a button; where that cannot
  start, the plain notice as before.
- **`doctor` warns when the Nix daemon is given to a trusted user**
  (review 2026-09-28; `docs/PERMISSIONS.md` §11.2, `docs/THREAT-MODEL.md`
  H9). If the user, or a group of the user's (`@wheel` too), is in
  nix.conf's `trusted-users`, the daemon obeys them in all that makes a
  build — its sandbox off, a substituter or a `post-build-hook` of their
  own —, and a program with the Nix daemon can do what the host's root
  does, not only fetch around the tunnel. A new system check `nix-trusted`
  reads `/etc/nix/nix.conf` as Nix does (`include`, `!include`,
  `extra-trusted-users`, `root` when unset) and warns when a running
  instance, a container's own word or a network gives the daemon and the
  user is trusted, with the way out: the user and its groups out of
  `trusted-users` (`allowed-users` is enough to build), or the Nix daemon
  off (`cellward container set <c> nix-daemon off`, `cellward nix-daemon
  <zone> off`).
- **`cellward restart <zone>`**: down, then up — how a zone an update left on
  the previous build takes the new one, and the one word the update notice,
  the launch's refusal for such a zone and a configurator's button name. Its
  containers are cut for the moment and attached again as it comes back,
  their programs running on; what a previous build launched into the zone's
  own namespaces loses it. A zone that is down is just brought up.
- **A VM test of moving files between two machines, with zones and without**
  (2026-09-28, vm87, `tests/vm-promise-transfer.py`; README «Moving files
  between machines»; `docs/THREAT-MODEL.md` N3 and a new row N22). A random
  file of a few megabytes, its sha256 compared on both ends. Unconfined: up
  to the server and down from it by the LAN addresses, a push from the server
  to a program of the host that listens, and the host's LAN discovery
  (LocalSend's multicast, KDE Connect's broadcast) heard by the server. From
  an ordinary zone and from a hermetic one with a tunnel of its own: up and
  down through the tunnel only (the server sees the tunnel's address, eth1
  carries the tunnel's UDP alone), nothing connects in to a program that
  listens in the zone (from the LAN or through the tunnel: a zone has no
  inbound), and none of its discovery reaches the LAN. Offline: nothing
  moves. Two containers with homes of their own see neither each other's
  home nor `/tmp`, and a file passes between them through a directory
  granted to both.
- **A `vpn-zone-sys` command has a pid namespace of its own** (2026-09-28,
  stage 5 of the container-first model; `docs/THREAT-MODEL.md` X4,
  `docs/SYSTEM.md` §7). Made in the command's user namespace, with a
  `/proc` of its own: a console program in a system zone sees its own
  processes, not the host's or the session's command lines. The namespace's
  pid 1 reaps, ends with the command's code, and its end ends what the
  command left; the terminal's and the service's signals reach the command
  as before (pid 1 passes them on to one that left the process group). A
  host whose `/proc` is not fully visible (`mount_too_revealing`) refuses
  the command, and says why.
- **A container's own hermeticity, Nix daemon, host files and audio
  manager** (2026-09-28, stage 5 of the container-first model;
  `docs/PERMISSIONS.md` §11.2). Nix:
  `programs.cellward.containers.<name>.permissions.{hermetic, nixDaemon,
  hostFilesWritable, audioManager}` (`null`: its network's). Locally:
  `cellward container set <c> hermetic|nix-daemon|audio-manager
  default|on|off` and `host-files default|read-only|writable`. The order
  is the camera's: Nix's word for the container, then Nix's for its
  network, then the container's local word, then its network's; a word
  that is none, or a file that cannot be read, is the safe value. A
  container's instance comes up with them (the main home's and a
  throwaway's take the network's); `status --json` gains
  `containers[].hermetic`, `nix_daemon`, `host_files_writable` and
  `audio_manager` (`{value, source}`, `null` for none of its own), and
  `instances[].restart_needed` names what changed since the instance came
  up. **Deprecated, with a warning at build time:** the zone-level
  `programs.cellward.hermetic.exceptions`, `nixDaemon`, `hostFilesWritable`,
  `audioManager` and `zoneX11` — still read, as the default of a container
  without its own; `hermetic.default` stays the default of them all.
- **The frame's ⇄ switches the container's network live** (2026-09-28,
  stage 5 of the container-first model; `docs/WINDOW-FRAME.md`). For a
  program of a named container whose instance runs, the button asks for the
  network in the launch window's menu (`offline` and the zones, never the
  one it is in), then — after what a switch breaks and what it cannot — how:
  «Сменить сейчас», «Сменить и перезапустить программы» or «Другой
  контейнер…» (a guarded question); `cellward container set <c> network
  <net> --yes` does it, and the outcome comes as a notification. For the
  main home, a throwaway container or an instance of one network, the ⇄
  still closes the program and starts it again with the network chosen.
  The supervisor now asks `cellward window-menu --pid <pid> --network`;
  `--restart`, what a supervisor of a previous build sends, is still taken.
  The frame's own colour and title still show the network the program was
  launched into.
- **What a live switch shows** (2026-09-27, stage 4c of the container-first
  model). The GUI's containers menu (`cellward-gui containers`, «⇄ Сменить
  сеть контейнера…») asks, for a container whose programs run in another
  network, how: «Сменить сейчас», «Сменить и перезапустить программы» or
  «Другой контейнер…», after the text of what a switch breaks and what it
  cannot. A program reads the network its container is in now in
  `$XDG_RUNTIME_DIR/cellward/network` (read-only, rewritten in place by the
  switch); `VPN_ZONE_CURRENT` stays the network it was launched into. Not
  yet: the window frame's colour and title strip keep the network the
  program was launched into until the frame's work that follows
  (`docs/WINDOW-FRAME.md`); `cellward focused` and `status` say the current
  one.
- **A container's network switched live** (2026-09-27, stage 4b of the
  container-first model; `docs/LEAK-MODEL.md` §29, `docs/THREAT-MODEL.md`
  N19–N21). **`cellward container set <c> network <net>`** while the
  container's programs run switches its instance's way out without
  restarting them — after showing what it breaks and what it cannot
  (`--yes` without asking; `--restart` closes the programs and binds the
  container instead). Never two ways out at once: the old relay is killed
  and reaped first; loopback and the unreachable defaults alone in between;
  the programs are frozen and moved into the next epoch, every socket that
  may reach out destroyed (`SOCK_DESTROY`) and muted for good by the wall —
  the instance's rules let out only a socket born in the new epoch, from
  the new address; DNS follows through the constant forwarders. Any failure
  after the cut leaves the container cut, in the new network, never back in
  the old. Only the person, only from the host: the instance's control
  socket takes `SWITCH <net>` from a peer of the host's user namespace
  alone; the broker has no such verb. Refused, with the way out, for an
  instance of one network (`<c>:<net>`, throwaways), a program launched from
  a login session, a locked current zone, `unconfined`, zones whose search
  domains differ, a network declared in Nix, a host without `nft_socket` or
  `SOCK_DESTROY`. After the switch, the programs that still hold a UDP
  socket of the old network are named. A zone that comes back now attaches
  its instances as a new epoch (the fingerprint rule stays for an instance
  that cannot make one). An offline instance gets the constant
  `resolv.conf` and the unreachable defaults too. The switch binds the
  container to the new network and moves its launches' records there
  (`registry::retarget`): the launch checks, the picker, the focus and
  `status` see it where it is. Journal: `switch-cut`, `switch`,
  `switch-refused`, `switch-failed`, `reattach` (with its epoch). `status
  --json`: `instances[].switch` `{state, from, to}` and
  `containers[].running[].network_now`.
- **The epoch wall under a container's live network switch** (2026-09-27,
  stage 4a of the container-first model; `docs/LEAK-MODEL.md` «Смена сети
  на ходу»). A container's instance keeps its programs in a cgroup of the
  current *epoch* below its unit, `vpn-zone-container@<id>.service/e<N>`
  (the keeper is in `…/infra`): every launch puts its program there
  (`container-enter`), and a socket's cgroup is fixed at its birth — what
  the next stage's switch mutes every pre-switch socket by (`socket
  cgroupv2` in the instance's rules, loaded by its relay from the host's
  mount namespace; a relay whose walled rules do not load makes no tap).
  At its start the keeper probes, in the instance's namespaces, whether
  nft takes `socket cgroupv2` and the kernel destroys sockets
  (`frame-relay --probe`), and notes whether the instance can be switched
  live (`live-switch` in its directory). A program launched from a login
  session (tty, ssh) cannot be moved there by the kernel: it runs as
  before, and while it does the instance cannot be switched. A program in
  the epoch is out of reach of its launcher's scope: a stop of that scope
  (or service) reaches it through the launch's waiter and `profile-run`,
  which now passes a TERM to the launch's whole tree, not only to its
  children — a shell that dies of the TERM first no longer leaves its
  children running. `status
  --json`: `instances[].epoch` and `instances[].live_switch` `{available,
  reason}` (reason `kind`, `cgroup`, `nft-socket`, `sock-destroy`,
  `outside`, `previous-build`) are real now. `doctor`: a `live_switch`
  line per instance. The NixOS module loads `nft_socket`, `inet_diag`,
  `tcp_diag` and `udp_diag` at boot (`module/entry.nix`): an unprivileged
  user namespace does not always get a module loaded for it.
- **A container's instance has a pid namespace of its own** (2026-09-27,
  stage 3 of the container-first model; `docs/THREAT-MODEL.md` X4). A
  program of a container sees in `/proc` its own container's processes and
  no one else's: not the host's command lines (which zones and containers
  are in use, the URLs and paths programs were given), not another
  container's, and no host process's `/proc/<pid>/net` or `mountinfo`,
  which no ptrace check guarded. The instance's holder makes the namespace
  and forks its pid 1 into it (`vpn-zone-core container-holder`,
  `rust/src/init.rs`), which mounts the namespace's own `/proc`; every
  launch into the instance joins it (`container-enter`), and `profile-run`
  checks from inside that it did (`VPN_ZONE_EXPECT_PIDNS`). `status --json`:
  `instances[].pid_namespace` is `true` now, and an instance an earlier
  build started says `false` and names `pid_namespace` in `restart_needed`.
  `doctor` checks an instance's `/proc` from inside (`pid-namespace`: its
  own namespace, its pid 1 at `/proc/1`, no host process in sight). **After
  updating, restart the containers you keep running** (`cellward container
  stop <c>`): an instance an earlier build started is entered as before,
  with a notice, and its programs see the host's processes until then.
- **Every launch into a zone runs in its container's instance**
  (2026-09-27, stage 2c of the container-first model). The zone is the
  transport: the program gets a network namespace of its own with `lo` and
  a tap, out through a `passt` its zone runs for it (stages 2a, 2b), never
  the zone's own namespaces. Two containers in one zone no longer share
  loopback, abstract sockets or System V IPC. A launch starts the zone when
  it is down, then the instance, asking for the network by
  `~/.local/state/vpn-zones/.instances/<key>.network` when the instance's
  id does not name it; a container whose instance runs in another network
  is refused (one container, one network). `cellward down <zone>` cuts the
  instances it carries and names them; `cellward kill <zone>` ends them
  first. `status --json`: `networks[].bridge` (does the zone carry
  instances), `networks[].attached` on every zone (the instances going out
  through it), `containers[].running[].instance` for launches into zones
  too. `doctor` checks a zone's bridge (its socket and its refusal rule)
  and an instance's exit. **After updating, restart your zones**
  (`cellward down <zone>; cellward up <zone>`): a zone started by the
  previous build has no bridge, and launches into it keep running in the
  zone's own namespaces, with a notice, until it is restarted; a container
  whose programs still run there is not started in an instance beside them.
- **A container's instance can go out through a zone — its side**
  (2026-09-27, stage 2b). An instance whose network is a zone (its id's
  own, `<c>:<zone>`, or what the launch that started it asked, a file
  beside its directory) gets unreachable defaults and a `resolv.conf` that
  names the constant forwarders only; its keeper asks the zone's bridge for
  a way out and starts the relay into the instance's user and network
  namespaces as their root, and only then says the instance is ready. The
  zone's end cuts it (`exit` `none`, `why` `zone-down`): its programs live
  on with loopback alone. The zone back as it was — its fingerprint the
  same — attaches it again with new addresses; back as another one, it
  stays cut (`zone-changed`) until **`cellward container reattach <c>`**.
  `status --json` says each instance's `exit` and `why` from its keeper's
  note; the journal gets `attach`, `cut` and `reattach`. What the keeper
  starts (its space, its relay) is never counted among its programs.
  Launches do not use it yet. `vpn-zone-core container-enter --network`
  refuses an instance running in another network.
- **A zone can carry a container's instance — its side of the bridge**
  (2026-09-27, stage 2a of the container-first model). Every zone maps a
  third subordinate id, the bridge's (uid 2 inside, its group the
  subordinate id itself so that one ping range holds it and the user's),
  reloads its rules with a refusal of its own addresses to that uid —
  loopback, IPv6 link-local and every address of its app namespace: what
  the zone carries reaches nothing that listens in the zone itself —, and
  serves `bridge.sock` in its state directory, bound before `ready`: the
  user asks with one end of a stream socket (VZA1) and gets a `passt --fd`
  in the zone's app namespace, as uid 2, with no supplementary group, no
  new privileges and the death of the thread that holds it, answered once
  its pid file says it is up, with the zone's search domains, whether it
  carries IPv6, and the zone's fingerprint (its config, resolvers and
  search domains). The other end, `vpn-zone-core frame-relay --attach`,
  makes the instance's tap (not persistent), its addresses, routes and
  rules, drops every capability, loads a seccomp allow-list and pumps.
  Nothing launches through it yet. **A zone now takes the first three ids
  of the user's subordinate ranges** (it took one, two for OpenConnect):
  shorter ranges make zones fail to start, and say so. The unit gets
  `--passt`.
- **Containers' instances, and every offline launch in one** (2026-09-27,
  stage 1 of the container-first model). A running container is an
  instance now: `vpn-zone-container@<id>.service`, with a user, network,
  mount and IPC namespace of its own, the covers of a zone, a `/dev` of its
  own with the device guard, and helpers of its own (the filtered buses,
  the sound filter, a PipeWire context with its own key in the policy's
  metadata, `instance:<id>`). Every launch whose network is `offline` runs
  in its container's instance — the main home's is `main:offline`, a
  throwaway's `:tmp:<layer>` —, entered by `vpn-zone-core container-enter`;
  the `offline` zone is not started for a launch any more. Two containers
  offline no longer share `/tmp`, abstract sockets, System V IPC or
  loopback. Who a program is, the broker, the sound filter and the
  PipeWire context learn from its user namespace, which it cannot leave
  (nested sandboxes and daemons that left their launch included), not from
  the registry. The instance's root is the user's fourth subordinate id —
  never a zone's —, and its own processes are not dumpable. It ends with
  its last program (a throwaway's layer and records with it) and ends its
  programs when it is stopped: `cellward container stop <c>`; `cellward
  container kill <c>` and `cellward kill <c>` freeze and kill them at once,
  `cellward kill offline` every instance with no network. Zones, and
  launches into them, are as they were.
- **`status --json`**: a top-level `instances` array (`id`, `container`,
  `network`, `exit`, `why`, `up`, `pid`, `since`, `epoch`,
  `pid_namespace`, `build`, `restart_needed`, `programs`, `live_switch`),
  `containers[].instances`, `containers[].running[].instance`, and
  `attached` on the `offline` network. Additive: `schema_version` stays 1.
  **`doctor --json`**: an `instances` array with each one's checks — its
  probe runs inside through `container-enter`, and its root is checked to
  be the fourth subordinate id.
- **Groundwork for containers as the unit of isolation** (2026-09-27, stage
  0 of the owner's container-first model: a container gets network, mount
  and pid namespaces of its own, a zone is only its way out). Nothing
  launches differently yet. The pieces the later stages rest on, with their
  unit tests: the frame relay between an instance's tap and a `passt --fd`
  in its zone (qemu's stream framing, back-pressure both ways, any error
  ends it — `vpn-zone-core frame-relay`, used by nothing yet), the socket
  diagnostics a live network switch will destroy connections with, the
  bridge's request and answers, passt's command line with every door shut
  and the instance's addresses (a DNS forwarder at one address in every
  network), the names of instances and their units, and the rulesets of an
  instance and of a zone's refusal of its local addresses to the bridge
  (core `nf_tables` only). A VM probe proves on the test kernel and passt
  what the design assumes — see `docs/GOTCHAS.md` §14 for its verdicts.
- **The zone's mark on its programs' tray icons** (owner 2026-09-27: a dot,
  a bar or a number over the icons that says the container or the zone). A
  tray host asks a program for its icon over the session bus
  (`Properties.Get`/`GetAll` on the StatusNotifierItem); in a hermetic zone
  the question and the answer pass the zone's bus filter, which remembers the
  question and draws the frame's colour — the container's own, else the
  zone's — on every picture of the answer: a dot with a ring in the lower
  right corner, or a bar along the bottom (`cellward tray badge dot|bar|off`,
  default `dot`; `programs.cellward.tray.badge`; `status --json`
  `defaults.tray_badge`). An icon given by its name in the theme, which the
  filter never sees, gets the mark as its overlay (`OverlayIconPixmap`),
  which KDE draws and some trays do not. The tooltip gets "zone · container"
  as a line of its own. The answer is parsed bounds-checked like everything
  else of the program's; one the filter cannot mark — big-endian, or one that
  does not read — reaches the tray as an error, not as an icon without its
  mark. A number was left out: nothing numbers containers yet.
- **Looks of the zone's frame** (2026-09-28, `docs/WINDOW-FRAME.md` §8
  «Вид рамки»; the owner, 2026-09-27: the frame is always in view and must
  not strain the eyes; the buttons of the four desktops, all equal; a tag
  instead of a frame; windows round inside it).
  - `cellward frame style soft|full|tag|default` (`programs.cellward.frame.style`,
    `defaults.frame_style` in `status --json`). `soft`, **the new default**:
    the zone's hue, less saturated and a little darker (the title and the
    border's inner ring 62 % of its saturation and 94 % of its brightness,
    the outer ring 45 % and 80 %), the border two rings nested one in the
    other — a gradient across its width that meets at the corners on the
    diagonal, each ring still one stretched pixel, crisp at any scale.
    `full`: the frame of before, pixel for pixel. `tag`: no border; the
    title's row stays (the window is shorter by it, as with the strip), clear
    (ARGB8888), its input region the tag alone — a tab at the top left with
    `<zone> · <container>` and the buttons, its top corners round —, so a
    press beside it is not the frame's and moves nothing.
  - `cellward frame buttons cellward|gnome|kde|macos|windows|none|default`
    (`programs.cellward.frame.buttons`, `defaults.frame_buttons`):
    `cellward` (the default) the square cells of before; `gnome` round
    buttons on a faint disc; `kde` glyphs alone, a disc of the text's colour
    under the pointer; `macos` the traffic lights at the LEFT end — close
    red, then yellow, then green —, their glyphs shown while the pointer is
    on one; `windows` wide rectangles; `none` no buttons. The look decides
    the end, the order, the cells, the shape, the glyphs and the colours at
    rest, under the pointer and pressed; where the pointer finds a button
    follows it. Close is red under the pointer in every look; no hand cursor.
  - `cellward frame radius <0–16>|default` (`programs.cellward.frame.radius`,
    `defaults.frame_radius`), 0 by default: the window's corners round
    inside the frame — four small surfaces of the title's colour over the
    content's corners, clear inside a quarter circle, drawn at the
    compositor's scale, clear to input. None on a tag (no border to blend
    into).
  - All of them take effect for programs started after the change, and ride
    in the launch's `wl-sandbox --frame rrggbb:w:mode[:buttons:style:radius]`,
    said only when one is not the default. The proxy's filter is unchanged.
    A framed window is about twice the proxy's objects it was, so a
    connection may have 2048 framed windows at once (was 4096).
- **A container's focus policy** (2026-09-27, the owner: AyuGram in a zone,
  opening an image in a window of its own, took the focus several times
  over — Qt makes a new `xdg_activation_v1` token for every
  `requestActivate()`, each from the serial of the same click, and the
  compositor honours each). The Wayland proxy sees every request for the
  focus of the programs in zones and containers, so the policy holds on any
  compositor: `cellward container set <c> focus input|notify|ask|allow|default`,
  `programs.cellward.containers.<name>.focus` in Nix, `containers[].focus`
  (`{value, source}`) in `status --json`. `input`, the default: one input
  event of the person, one change of the focus — the first `activate` for
  the serial its token was made from goes up, the rest are dropped without an
  error; a token made without a serial, or not on the launch's connections
  (a launcher's), passes once. `notify`: none goes up; the supervisor is asked
  by a byte on its channel and starts `cellward window-focus --pid <pid>`
  through `systemd-run --user --wait`, one at a time: a notification
  "<program> просит внимания" with "Перейти", which focuses the launch's
  window through niri's or sway's IPC. `ask`: a guarded question in its
  place. `allow`: as before. The launch passes the policy to
  `wl-sandbox --focus`; a new setting applies to programs started after it.
  A new window focused as it opens stays the compositor's policy (niri:
  `open-focused false`). The proxy's seccomp filter is unchanged; the sway
  snippet of `desktop.sway.enable` imports `SWAYSOCK` into the user manager.
  `docs/THREAT-MODEL.md` W17.
- **`cellward window-focus --pid <pid> [--ask]`**: that notification or
  question, as the proxy's supervisor starts it.
- **Buttons, dragging and resizing on the zone's frame** (2026-09-27, stage 3
  of `docs/WINDOW-FRAME.md`). The title strip the Wayland proxy draws gets
  three buttons at its right end: ≡ opens the window menu of that launch, ⇄
  closes the program and starts it again with the network chosen (to become
  a network switch without the restart), × sends the program its own close,
  as a server-side decoration's. The button under the pointer lights up (a
  shade of the frame's colour, close red), pressed a stronger one. Dragging
  the strip moves the window (`xdg_toplevel.move`), the border resizes it by
  its edge, both edges within 16 px of a corner (`xdg_toplevel.resize`), with
  resize arrows for a cursor (`wp_cursor_shape_v1`, where the compositor
  offers it); the default cursor over the strip and the buttons. Only the
  compositor's pointer events on the proxy's own surfaces act — the program
  can name neither. The menu and the network are asked of the launch's
  supervisor by a byte on its channel; it starts `cellward window-menu --pid
  <pid> [--restart]` through `systemd-run --user`, one at a time. The proxy's
  seccomp filter is unchanged. The buttons' look — end, order, glyphs, shape,
  colours — is one value in the code, so that looks like GNOME's, KDE's,
  macOS's and Windows's can come later as a setting.
- **`cellward window-menu --pid <pid> [--restart]`**: the window menu of the
  launch of a pid (a window's pid as the compositor has it) instead of the
  focused window's, and straight to "restart with a network chosen".
- **IPv6 for a user zone through a system zone** (2026-09-27). Its pasta
  ran with `-4`, so such a zone never had IPv6 even when the system zone's
  tunnel carried it. A system zone now marks that its network carries IPv6
  (`/run/vpn-zones/system/<zone>/ipv6`: its tunnel has a v6 address, or a
  plain zone's interface has usable IPv6), and the user zones' pasta passes
  IPv6 on only then. pasta's sockets are in the system zone's network,
  whose only way out is its tunnel or its one interface, and the bridge's
  group is refused every local address there, both families. The bridge VM
  test's system zone carries IPv6 now: the user zone goes out over it as the
  system zone, and does not reach a service of the system zone's own.
- **IPv6 through an OpenConnect tunnel** (2026-09-27, the owner: IPv6 is
  needed, and it has to stay in the tunnel, not be switched off). The
  client ran with `--disable-ipv6`, so an OpenConnect zone never had IPv6.
  Now the address the gateway gives (`INTERNAL_IP6_ADDRESS`, or the
  `addr/prefix` of `INTERNAL_IP6_NETMASK`) goes on the tunnel as a `/128`,
  the family's default into it, and the gateway's IPv6 resolvers
  (`INTERNAL_IP6_DNS`) into the zone's `resolv.conf`, each checked to be an
  address. A gateway without IPv6, or with an "address" that is not one,
  leaves the family closed and IPv4 working. The plan file gains an
  `address6=` line. The smoke test's ocserv now hands out IPv6 and the zone
  reaches it over IPv6 through the tunnel.
- **A container has a name of its own with the portal**
  (`cellward.c.<id>`, `desktop::container_app_id`; the owner, 2026-09-26:
  permissions move from zones to containers). Sync writes an entry for the
  portal for every container (`~/.local/share/applications/
  cellward.c.<id>.desktop`, `X-VPNZone=portal`, as a zone's), and a
  hermetic zone's bus filter registers a container's connections with it
  where that entry is there — else with the zone's, as before. A
  container's `screencast yes` now keeps its choice, under its own name:
  what the portal remembers is the container's, not every container's of
  the zone.
- **The waits kept on purpose are settings** (the owner, 2026-09-27:
  adjustable in stillconf; `rust/src/timings.rs`). How long a question of
  the broker's waits for its answer — `cellward question-timeout
  <term>|never`, `programs.cellward.questionTimeout`, 2m unless set; never:
  as long as it takes, the next questions refused meanwhile — and how long
  the zone-adding dialog waits for the first handshake before it says
  whether the tunnel is alive — `cellward handshake-check <term>`,
  `programs.cellward.handshakeCheckAfter`, 6s unless set. Both in
  `status --json` (`settings.question_timeout`, `settings.handshake_check`,
  with their source). On the system side: the grace a `vpn-zone-sys`
  command gets after its client went, before SIGKILL
  (`services.cellward.system.stopGrace`, 5s unless set), and a system
  zone's start timeout (`services.cellward.system.startTimeout`, systemd's
  own unless set; `infinity`). The microphone question keeps its 25 s:
  libpulse gives up on a stream after 30, and a later "yes" would open the
  microphone for a request nobody waits on.
- **A container's windows have a frame colour of its own**
  (`programs.cellward.containers.<name>.frameColor`, `cellward container
  set <c> color default|<#rrggbb>`, `containers[].frame_color` in
  `status --json`; `docs/PERMISSIONS.md` §11.10 — the owner, 2026-09-26:
  the colour moves from zones to containers too). A container with none is
  framed in its network's colour, as before.
- **A container's microphone setting of its own** (`programs.cellward.
  containers.<name>.permissions.microphone`, `cellward container set <c>
  microphone default|yes|no|ask` — `default`, none of its own, is the
  zone's setting —, `containers[].microphone` in `status
  --json`; `docs/PERMISSIONS.md` §11.10). The sound filter now knows which
  container a program that connects is of — the same way the broker does,
  by the launch it descends from (`rust/src/origin.rs`) — and decides its
  record streams by that container's setting. Which word wins: Nix's for
  the container, Nix's for the zone, the container's local one, the zone's
  local one, `ask`; a local setting never overrides a declared one. The
  question names the container, and "always" writes `microphone = yes` into
  the container's settings, not the zone's; for a program with no container
  it is still the zone's. The restricted PipeWire of a hermetic zone decides
  by the container of each client too: its helper sees every client in the
  daemon's registry (the pid the daemon read from the kernel, and a serial
  no other client has), tells whose program it is the same way, and
  publishes a key per client (`vpn-zones.microphone.client.<serial>`,
  with `vpn-zones.microphone-by-client.<zone>` = the serial of the
  helper's own client); the WirePlumber policy decides by it while that
  client is there, holding a new client until its key comes — it asks
  (`vpn-zones.microphone.pending.<serial>` = the zone), and the helper
  answers every request of its zone, a client it cannot tell the
  container of by an unknown one's setting. No clock decides: the key lets
  a client go, and the helper's client gone lets the zone's key decide. The zone's key stays for a policy of before: the
  strictest of the zone and of every container launched into it since it
  came up. The
  nearest launch in a program's ancestry decides, a throwaway one too; a
  number two launches' records claim is nobody's.
- **A container of the main home takes a mount namespace of its own** in a
  zone, with nothing mounted in it (`launch::Entry::own_mounts`): the
  zone's own namespace is then only its programs with no container, and
  one that leaves a container's launch (a daemon that forked twice) is
  never taken for them — by the sound filter or the broker. Programs of a
  container of the main home started before this update still run in the
  zone's own namespace until they are started again.
- **What a zone binds into its runtime directory later reaches containers
  already running** (`zone::seal_runtime`, `launch::entry_argv`): the
  zone's `/run/user/<uid>` is a shared mount, and a container's launch takes
  a slave copy of the zone's mount namespace (`--propagation slave`, was
  `private`). A socket or directory the host creates after the zone came up
  — in an ordinary zone PipeWire and the session bus after the host
  restarts them — used to stay out of reach of programs of a container
  started before; nothing a container mounts goes back to the zone. (A
  mount the host makes later on such a directory, as the document portal's
  FUSE, still does not reach the zone at all.)

- **`networks[].restart_needed` in `status --json`**: for a zone that is
  up, the settings it takes when it comes up (`hermetic`, `nix_daemon`,
  `host_files_writable`, `audio_manager`) whose value changed
  since it came up — in force after a restart; `[]` when all are in force,
  `null` when down or not known. The holder notes what it came up with
  (`zone.settings`, `hermetic::APPLIED`) before the zone is up.

- **A container's screen cast setting of its own** (`programs.cellward.
  containers.<name>.permissions.screencast`, `cellward container set <c>
  screencast default|yes|no|ask`, `containers[].screencast` in `status
  --json`; `docs/PERMISSIONS.md` §11.10). The hermetic zone's bus filter
  knows the container of each connection — as the sound filter does, the
  zone's own mount namespace being its own, the registry and the settings
  read through descriptors held before the zone covers them — and judges
  every ScreenCast call by that container's switch, by the microphone's
  rule; a refusal names the container. A container's `yes` keeps no choice
  yet: the portal knows every connection of the zone by the zone's name,
  and a choice kept under it would be every container's. A process whose
  `/proc` is out of a helper's reach (a sandbox's own bus filter is not
  dumpable) is known by its launch alone (`origin::Peer::mnt` optional),
  never taken for one of the zone's own without its namespace read.

- **A container's camera setting of its own** (`programs.cellward.
  containers.<name>.permissions.camera`, `cellward container set <c> camera
  default|on|off`, `containers[].camera` in `status --json`;
  `docs/PERMISSIONS.md` §11.10). A zone now covers the host's cameras for
  all its programs, whatever its own setting; a launch the cameras are let —
  by its container's setting, the zone's for a launch with none — takes the
  covers off in its own mount namespace (`profile-run --camera`), and a
  sandbox binds the camera nodes into its own `/dev` (`fs-sandbox --camera
  on`). The zone's `/dev` is a shared mount, each launch a slave of it: a
  camera plugged in later is covered in every launch, a launch let the
  cameras included (restart the program for it): parting its `/dev` from
  the zone's would let a security key or a serial adapter plugged in later
  reach it uncovered. Not
  a wall between the programs of one zone: while such a launch runs,
  another program of the zone outside a sandbox reaches its `/dev` through
  `/proc/<pid>/root` (hidden processes per launch are to come). The
  zone's camera setting applies from the next launch on: no restart of the
  zone (and `camera` is no longer in `restart_needed`).

- **Links on behalf of a container** (`docs/PERMISSIONS.md` §11.13): a link a
  program of a hermetic zone (or of a sandbox) opens goes from the bus filter
  to the broker on the host, not to `xdg-open` in the zone. The program is
  the distribution's to offer: the portal backend's window of choice
  (`AppChooser`, called on the implementation, which starts nothing; the
  backend the portal configuration names for it, else GNOME, KDE, GTK, else a
  kdialog menu) with the programs that claim the scheme, the distribution's
  default first — no window where only one program does. The container and
  the network are CellWard's: the launch window, as for any launch a zone
  asks for; an entry CellWard does not take over (a symlink) runs in the
  asking zone at once, as before. "Always" is per container: a checkbox of
  its own in the launch window keeps a rule `link = <scheme> <id>`
  (Nix `containers.<name>.links`, `cellward container links <c> [set|rm]`,
  `containers[].links` in `status --json`) which skips the choice of the
  program only. The container is the zone's filter's word for the
  connection, believed from that filter alone (its parent is the zone's
  process); the host's default applications are never changed. The filter
  answers the portal call at once and hands the link over in a thread of
  its own: the program's bus goes on while the person chooses.
- **A `/dev` of the zone's own, and terminals of its own**
  (`docs/PERMISSIONS.md` §11.12, `docs/LEAK-MODEL.md` §19): the zone's
  `/dev` is a tmpfs with only the basics and the GPU bound in from the
  devtmpfs, which the zone keeps at `/dev/.cellward/devtmpfs` (a directory
  only its root enters). Covering nodes on the shared devtmpfs left a
  device plugged in later bare in a mount namespace a program made private
  (`unshare -Urm`); now it appears in none. `/dev/pts` is a devpts instance
  of the zone's: the host's showed every terminal of the host's to a
  program that is their owner — it could read what is typed into one or
  write a fake prompt. A program started into a zone from a host terminal
  keeps that terminal but has no name for it (`tty`: "not a tty"). A
  device given to a launch, and the cameras, are bound onto an empty
  stand-in in its own mount namespace; when the device goes the zone
  unlinks the stand-in, and the kernel takes every bind on it away.
- **A zone keeps only the basics and the GPU of `/dev`** — default-deny
  (`docs/PERMISSIONS.md` §11.12, `docs/LEAK-MODEL.md` §19): no other
  device node is in the zone's `/dev` (the entry above), by no list of
  names. A list of what to hide had missed what is open to everyone:
  `/dev/kvm`, `/dev/vhost-net`, `/dev/vhost-vsock`, `/dev/net/tun`,
  `/dev/vfio/vfio`, `/dev/kmsg`, `/dev/udmabuf`. Kept: `null`, `zero`,
  `full`, `random`, `urandom`, `tty`, `ptmx`, `fuse`, `ntsync`, `dri/*`
  and NVIDIA's `nvidia<N>`, `nvidiactl`, `nvidia-modeset`, `nvidia-uvm`,
  `nvidia-uvm-tools`. A program that needs another node is given it by a
  grant. The device set `vm` gives `kvm`, `vhost-net`, `vhost-vsock` and
  `net/tun` (Nix `permissions.devices`, `cellward container devices`).
- **Devices given to a container** (`docs/PERMISSIONS.md` §11.12):
  `programs.cellward.containers.<name>.permissions.devices`, `cellward
  container devices <c> [add|rm <device>]`, `containers[].devices` in
  `status --json`, and `cellward devices [--json]` — what is plugged in,
  each device once, with the name a grant gives it by and the sets it falls
  into. A grant is a set — `games` (gamepads, physical, and their raw HID
  nodes), `security-keys` (FIDO), `phone` (adb, MTP/PTP), `serial`
  (`ttyUSB*`, `ttyACM*`) — or one device, `usb:<vendor>:<product>[:<serial>]`.
  The zone now covers every node one by one, `/dev/input` and
  `/dev/bus/usb` included (was: those two under a tmpfs), a watcher those
  plugged in later. The launch lists the host's nodes by udev's word on
  them and hands the given ones to `profile-run --device`, which takes the
  zone's covers off them in the launch's own mount namespace — the device's
  own entry, never a bind — checking each once more by number, vendor,
  product and serial. A sandbox binds them into its own `/dev`; a bind
  outlives the device and would open whatever takes its number next, so the
  zone's holder, seeing a device go, takes the bind away and puts
  `/dev/null` in its place in every other mount namespace of the zone's
  programs; and when another device gets the number of one gone, it kills
  every program of the zone that still holds the old node — a descriptor
  (`O_PATH` too), a bind of its own — unless it is the same device back
  (the kernel's word in sysfs: a gamepad back after its battery died is
  not killed for). This runs in a thread of its own and no clock decides
  anything: a look into a namespace is started, not waited for (a thread
  that only reports waits for it, however long — a loaded machine, a FUSE
  mount a program put over its `/dev`), and only the next look for the
  same node ends one; the sweep decides by what is there when the number
  is given again. A launch with no container
  gets none; a device plugged in later is seen after the program restarts.
  `games` never gives a HID device that also types or points (a combo
  receiver), and takes Bluetooth gamepads through `uhid`. Dangerous: `serial`
  and `usb:` for a board a program can reflash.

### Changed
- **A network's start settings are said to take effect at its
  containers' next start, and `networks[].restart_needed` is its
  instances'** (review 2026-09-28; `docs/CONTAINERS.md` §9). `cellward
  hermetic|nix-daemon|host-files|audio-manager <zone> …` said the change
  "takes effect after restarting the zone" (and `hermetic --default` "when
  the zone next comes up"): since stage 5 no program runs in a zone's own
  space, and each container's instance takes the network's settings as it
  comes up. They say now «со следующего подъёма экземпляров контейнеров
  этой сети (работающий держит свои: cellward container stop <к>)», zone
  up or not, and so do the module's descriptions of `nixDaemon` and
  `audioManager`. `status --json` `networks[].restart_needed` changes its
  meaning: the start settings changed since the instances running in the
  network came up — the union of their `instances[].restart_needed`
  without `pid_namespace` —, `[]` when none changed or nothing runs,
  `null` only for `unconfined` (and an `offline` not used yet). It was the
  zone's own space's, in force after the zone's restart, `null` for a zone
  that was down. A configurator that offered "restart the zone" for it
  offers "restart the containers" (`cellward container stop <c>`) now.
- **One vocabulary for containers in every window and message**
  (2026-09-28, the container-first model; `docs/PERMISSIONS.md` §11). The
  launch window, the picker's kdialog menus, the containers, settings and
  delete dialogs, notifications and terminal messages say «контейнер» and
  name the kind of its home; «профиль» and «песочница» are gone from them.
  The commands `cellward profile|sandbox` and the flags `--profile`,
  `--sandbox`, `--fs-sandbox`, `--tmp-profile` stay, as the old words. The
  container column reads «Основной дом — общий с системой», «Свой
  контейнер — постоянный дом только этой программы», «Разовый контейнер —
  пустой дом, стирается при выходе», «Контейнер «<имя>» — свой дом» (or
  «— слой над домом», «— основной дом», the kind the container has),
  «Временный слой над домом — видит ваш дом, изменения сотрутся, когда
  выйдет последняя программа», «Новый контейнер со своим домом…» and «Новый
  контейнер — слой над домом…»: the two throwaway kinds are told apart by
  what the program sees. The kdialog menu says the same, and its "always"
  rows are those words with «— всегда». The short label — the frame's
  title, `cellward focused`, «сейчас: …» of the network menu, the broker's
  question — is «основной», «свой», «разовый», «временный» or «<имя> —
  <вид дома>». The launcher entry «Удалить профиль (контейнер)» is «Удалить
  контейнер (слой над домом)». A status bar's style or a script that
  matched the old words (`focused --bar`, the `VPN_ZONE_DRYRUN` line, now
  «зона …, контейнер …:») needs the new ones.
- **The launch window and the window menu fit what they show** (2026-09-28).
  The window had a fixed size; it now opens at the height of what it shows —
  its page laid out by iced before the window is made, with the fonts it
  draws in, every list whole, up to 640 logical pixels (a longer list
  scrolls): no empty band between the menu's status line and its entries,
  none under a short list, no scroll bar on a list that fits. The container
  column is wider than the network column; the name of a new container is
  typed beside the buttons that start it, and a question's «Секунду…» stands
  beside its close button, so nothing changes the height afterwards. Keys
  work as before.
- **Nothing is launched into a zone's own namespaces** (2026-09-28, stage
  5 of the container-first model; `docs/LEAK-MODEL.md` §30). A zone is
  transport: every launch into a network runs in its container's instance.
  **A launch into a zone a previous build started** (no bridge) **is now
  refused** with the way out, the zone's restart (`cellward down <zone>;
  cellward up <zone>`) — until now it went into the zone's own namespaces,
  with a notice. A failure to bring an instance up is now said in a window
  too, not only on stderr. `cellward doctor <zone>` has a new check,
  `programs`: the user's processes in the zone's app namespace that are not
  the zone's own — what a previous build launched there before the update —
  named, with the way out. Gone with the path: the last check before the
  `exec` that a zone's process is not in the host's network (nothing is
  entered by a zone's number any more), the list of containers launched
  into a zone (`launched-containers`, removed at the zone's next start) and
  the helpers' recognition of a zone's program by the launch it descends
  from: a zone's own helpers take a program in the zone's own mount
  namespace for the zone's own and anything else for unknown, and a zone's
  restricted PipeWire decides for the whole zone by the zone's own
  microphone setting. A zone still covers its own space and runs its
  helpers, for what a previous build left there.
- **An instance's end is its programs' end, through its pid namespace**
  (2026-09-27, stage 3). Stopping an instance (`systemctl --user stop`,
  logging out, `cellward container stop`) asks its programs to end (TERM)
  and waits, as before; what is left ends with the instance's pid 1 — the
  kernel's doing. A keeper that crashes no longer leaves programs running
  with no helpers and no network: systemd ends the unit, and the pid
  namespace with it. `cellward container kill` (and `cellward kill` of a
  zone's instances) kills the instance's pid 1 instead of freezing its
  programs pass after pass: nothing forks its way past it, and the journal
  says `instance-stop … why: kill`.
- **`profile-run` stays as its launch's subreaper in an instance**
  (2026-09-27, stage 3): a daemon the program leaves behind is its, not the
  instance's pid 1's — still below the launch's supervisor, whose close
  (the window menu, a TERM to the window's pid) reaches it and whose
  window it can still open. `cellward run` returns when the main program
  does, with its status (a pipe from `profile-run` to the launch's waiter);
  `profile-run` holds none of the launch's standard descriptors after that.
  One more process per launch in an instance (`vpn-zone-core profile-run`).
- **An application of the main home is not started in an instance while
  it runs elsewhere** (2026-09-27, stage 3). Pid lock files (Chromium's
  `SingletonLock`, Firefox's `lock`, wineserver's) name a pid, and a pid of
  another pid namespace is nobody there: the real home opened on the host
  and in an instance would have a second browser take a profile the first
  has open. A launch with an app's id (a launcher entry, the picker) of the
  main home into an instance is refused, saying why, while the same program
  (by its file, or by the name a wrapper called it by) runs as the user
  outside that instance. Commands from a terminal are not checked.
- **A launch into a zone is a container's instance** (2026-09-27, stage 2c).
  What scripts may notice: `cellward run <zone> -- …` starts
  `vpn-zone-container@<id>.service` (and the zone, when it is down); the
  program's network namespace is not the zone's (`nsenter` by `zone.pid`
  reaches the zone, not the program), its `awg0` is a tap on
  `10.254.0.0/16`, and its `resolv.conf` names `10.254.255.253` (and
  `fd63:656c:6c77::53`) instead of the tunnel's resolvers.
- **Offline is containers' instances, not a zone** (2026-09-27, stage 1 of
  the container design). What scripts may notice: a launch offline starts
  `vpn-zone-container@<id>.service` instead of `vpn-zone@offline.service`;
  `cellward down offline` no longer ends offline programs (`cellward
  container stop <c>` or `cellward kill offline` does); an instance ends
  when its last program does, and stopping it — a logout too — ends its
  programs; the offline network's settings (`hermetic`, `nix-daemon`,
  `host-files`, `audio-manager`) are frozen per instance as it comes up. A
  throwaway container launched offline is erased by its instance, not by
  `profile-run`. Offline programs stay in their desktop scopes: from a login
  session the kernel refuses to move a process into the user manager's
  tree, so an instance knows its programs by their user namespace. A user
  needs at least 4 subordinate ids in `/etc/subuid` and `/etc/subgid` (0 a
  zone's root, 1 an OpenConnect client, 2 a bridge, 3 an instance's root);
  `doctor` names the range. PipeWire's policy sees each instance under its
  own key, `vpn-zones.microphone.instance:<id>`.
- **The zone's frame is softer by default** (2026-09-28): the new `soft`
  style — the zone's hue, calmer, the border in two tones — for windows of
  programs started after the update. `cellward frame style full` (or
  `programs.cellward.frame.style = "full"`) brings back the frame of
  before, pixel for pixel. The buttons stay as they were unless another look
  is chosen.
- **A program seen for the first time is offered a home of its own, not the
  main home** (2026-09-27; the owner's model of 2026-09-17, every program a
  home of its own — `docs/CONTAINERS.md` §12). With `default-profile ask`
  (the default) the launch window preselected the main home for a program
  nobody had chosen a container for — the whole real home, with nothing
  between it and the program — and a launch without a window took it. Now
  both take the program's own home (its sandbox, `app-<key>`). What was
  chosen before stays chosen, the main home included (an empty
  `.lastprofile/<key>` file; "never" is no file), so nothing already in use
  moves.
- **The microphone for a program whose container is not known** (a
  throwaway sandbox, a temporary container, a daemon that left its
  launch's tree) is asked about even where the zone says `yes`, and is
  never offered "always": a program that left its container's launch must
  not get the zone's "yes" its container may have been refused. With no
  graphical session that is a refusal. The journal's `microphone` events
  carry a `container` field: the name, `""` for none, `"?"` for not known.
- **The CLI says what the default is** (the owner, 2026-09-26). Where the
  default is one of the values, the value is marked and `default` is no
  longer shown or completed (still taken): `camera|nix-daemon|audio-manager
  <zone> off (по умолчанию)|on`, `host-files <zone> read-only (по
  умолчанию)|writable`, `microphone|screencast <zone> ask (по
  умолчанию)|yes|no`, `frame title always (по умолчанию)|hover|off`,
  `frame width <1–32> (по умолчанию 4)`, `ask-again <term> (по умолчанию
  3m)`. Where `default` follows something, it stays a word and says what:
  `hermetic <zone> default (как у всех зон)|on|off`, `frame color <zone>
  default (из имени зоны)|<#rrggbb>`, `container set <c> color default
  (цвет сети)|<#rrggbb>`, `container set <c> microphone default (как у
  зоны)|yes|no|ask`. Completion offers the default first.
- **Container settings are written through a temporary file**, one writer
  at a time (a lock file in the directory), and a settings file that is there
  but cannot be read is no longer rewritten with its other keys lost.
  `container rm` and the sound filter's "always" share a lock: an answer
  does not bring back a container removed meanwhile.
- **The broker knows which container asks** (`broker::container_of`;
  `docs/PERMISSIONS.md` §11.9). It knew the zone only, and passed without a
  question just the zone's own programs (no container) asking for none. Now
  a program of a container asking for a launch in that same container, in
  the same zone, goes on without a question too — a browser of a container
  opening a window of itself. The container is known by the launch the
  program descends from: the launcher in the registry, taken only with its
  start time on record and the same, and the chain of parents read with
  each held — a program cannot make itself another's. "Always" and the
  journal name the origin as `zone/container`; the question says which
  container asks. A daemon that left its launch's tree, a throwaway
  sandbox, a record of a launch from before one container per launch are
  not known: `zone/?`, asked about, with no "always" — never taken for the
  zone's own programs. A launch that goes on without a question takes no
  app-id from the request, and what a program's name relaxes (no Wayland
  proxy, no compositor restriction, by `wayland-no-proxy` and
  `wayland-allow`) is not relaxed for it: the requester chose the command,
  and so the name. `?` is no longer allowed in a container's name. A
  container of the main home — run in the zone's own mount namespace — is
  told by its launch, not taken for the zone's own programs.

### Fixed
- **A program's LAN discovery no longer goes into the tunnel.** An IPv4
  multicast of a program in a container's instance (mDNS, LocalSend, KDE
  Connect, SSDP) went into the tunnel, where the VPN's provider read the
  announcements, a device's name among them (the file transfer test, vm87).
  The instance has an unreachable route for 224.0.0.0/4 now: a send fails at
  once. It never went around the tunnel.
- **A live switch no longer carries an instance's start settings into a
  network that would give its container less** (review 2026-09-28;
  `docs/LEAK-MODEL.md` §29, `docs/THREAT-MODEL.md` N23). An instance's
  hermeticity, Nix daemon, host files and audio manager are frozen as it
  comes up — its covers and helpers are made by them once — and a switch
  kept them: a container with the Nix daemon of network A had it in B,
  where containers have none. The switch is refused now (`settings`, each
  setting named) when any of them is open where the new network would give
  the container the safe value (`hermetic::wider_than`); `--restart` still
  closes the programs, and the instance comes up in the new network with its
  settings. A switch into a locked zone is refused for an instance that came
  up not hermetic (`locked-target`). `status --json` gains
  `instances[].settings` — the settings the instance came up with —, so a
  configurator can say before a switch whether it will be refused.
- **Two launches of one container at once both start.** Both found the
  container's storage directory missing in the zone's cover and made it; the
  second got "File exists" and was not started (seen in a VM check,
  2026-09-28 — two programs of one container autostarted at login could hit
  it). Made by the other launch is as good, as long as it is a directory.
- **A single-instance program started again in its container raises its
  first copy instead of starting a second one on the same profile** (owner
  2026-09-27: two Claude Desktops ran in one own sandbox). Every sandbox
  launch had a `/tmp` of its own, and Electron and Chromium find their first
  copy by a socket there: the second found nothing, took the profile's lock
  for a stale one and ran on the profile the first had open. In its
  container's instance a sandbox now takes the container's `/tmp`, shared by
  the container's launches and no one else's — where that `/tmp` is the
  instance's own, a hermetic one's, which its keeper marks in a place the
  programs cannot write; its X server's sockets stay its own (a tmpfs on
  `/tmp/.X11-unix`), and a display is chosen whose lock is not in the shared
  `/tmp`. An ordinary zone's instance and an unconfined launch have the
  host's `/tmp`, and there a sandbox keeps a tmpfs of its own, as before.
- **The host's `resolv.conf` replaced by rename no longer shows through a
  zone or an instance** (2026-09-28, `docs/THREAT-MODEL.md` D2,
  `rust/src/rebind.rs`). NetworkManager, openresolv and resolvconf rename
  a new file over `/etc/resolv.conf`, and the kernel detaches every mount
  on the old name: a zone then read the host's file until it restarted —
  the tunnel's DNS no longer asked, names sent through the tunnel to the
  host's resolvers (a fingerprint of the host's network), `127.0.0.1` the
  zone's own loopback. A space's own `resolv.conf` and `nsswitch.conf` are
  now attached to the name itself (`move_mount` without following the
  link), not where its chain of links ends, so a rename further down the
  chain (resolvconf's `/run/resolvconf`, NixOS's `/etc/static`) does not
  reach them; a replacement of the name itself is caught by the space's
  process (inotify on `/etc`, no timer), which lays its file there again.
  The space's `/etc` is a shared mount of its own and every launch a slave
  copy, so a program launched before the rename, and a sandbox's `/etc`,
  get the file laid again too. What is left: the moment between the host's
  rename and the re-lay, in which a lookup asks the host's resolvers
  through the tunnel, never around it. Inside a space `/etc/resolv.conf` is
  now a plain file, not a link. **`cellward doctor`**: the `resolv` check
  of a zone with a tunnel and of every instance holds the nameservers the
  space sees to the ones it was given (the doctor passes them to the probe
  as `--nameservers=a,b`); others are `fail`, with the way out — the
  zone's or the container's restart. VM tests vm48 (proving the fix now),
  vm85, vm86.
- **An ordinary zone no longer gets a desktop shell's IPC, nor
  `WAYFIRE_SOCKET`** (2026-09-28, `docs/THREAT-MODEL.md` W7). Shells'
  directories and sockets in the runtime directory — `quickshell/`
  (noctalia, DankMaterialShell, caelestia), `astal/` (Astal, AGS),
  `ironbar-ipc.sock`, `eww-server_*` — stay out of every zone's and
  instance's runtime directory, as the compositors' IPC does, created
  before it came up or later; `doctor` names them where it sees them
  (`compositor-ipc`, and `fail` in the socket inventory).
  `WAYFIRE_SOCKET` and `_WAYFIRE_SOCKET` are dropped from a launch into a
  zone with `NIRI_SOCKET` and the rest. Still open in an ordinary zone, by
  its design: Wayfire's socket by its path in the `/tmp` it shares with the
  host, and the whole session bus (KWin's scripting) — a hermetic zone
  closes both. vm51 checks the closed doors and still shows the open ones.
- **A container's commands act on that container only** (review
  2026-09-28). `cellward container stop|kill|reattach <c>`, `container set
  <c> network <n> --restart` and the frame's «Сменить и перезапустить
  программы» matched instances by their network too: a container named as
  a zone (`work`, even `offline`) stopped, killed or re-attached every other
  container's instance in that zone, the main home's included. They match
  the container's own instances now (`kill::container_instances`);
  `cellward kill <name>` still ends a network's.
- **`cellward kill` and an instance's stop no longer hang on a launch
  stopped by its terminal** (review 2026-09-28). An instance's pid 1 ends
  only once every process of its pid namespace is reaped, and a launch's
  `profile-run` is the child of its waiter, a host process; after `^Z` the
  killed program stayed a zombie under a stopped parent, `cellward kill
  <zone>` waited for it before the zone itself was frozen, killed or
  stopped, and the keeper's stop waited until systemd's timeout (and spun
  meanwhile). Such a stopped parent is now continued (SIGCONT) to reap it
  (`sys::continue_reaper`); an ended program is not waited for again.
- **A zone that comes back as another one never re-attaches a container**
  (review 2026-09-28; `docs/THREAT-MODEL.md` N9, N21). Since stage 4 an
  instance that could make a new epoch was attached to whatever zone came
  back: `cellward rm nl; cellward add nl other.conf; cellward up nl` (or
  an edited config) took every container nl carried out through the new
  provider without a word of the person's. The zone's fingerprint decides
  again, as a new epoch: the same zone attaches it, another leaves it cut
  until `cellward container reattach`.
- **After a live switch the microphone and the screen cast go by the new
  network** (review 2026-09-28; `docs/LEAK-MODEL.md` §29). An instance's
  sound filter, PipeWire context and bus filter kept reading the network
  the instance came up in — a container with no word of its own recorded
  in the new network by the old one's `yes`, even over the new one's Nix
  `no`, and `restart_needed` did not say so. They are told the instance's
  `network` file (`--network-file`) and read the network it is in now for
  every decision; a record stream the new network does not allow ends at
  once, and a new connection goes to the portal as the new network's zone.
- **An unconfined launch of the main home is refused while the application
  runs in an instance of the real home** (review 2026-09-28;
  `docs/LEAK-MODEL.md` §28). Since stage 3 the copy in the instance keeps a
  pid lock (`SingletonLock`) naming a pid of its own namespace, which a
  host Chromium took for a stale one — it deleted the lock and opened the
  profile the other copy had open. The guard ran only for a launch into an
  instance; now the other way round too (`launch::main_home_in_instance`).
  A program started on the host past cellward is still not checked.
- **A throwaway container is erased when its last program exits, on a
  Wayland desktop too** (2026-09-27). `profile-run` left its own pid out of
  "is anybody else still in here?", but the registry holds the launcher's
  pid, and the launcher becomes `wl-sandbox`, which forks: that record was
  alive at the moment of the question, so with a compositor a throwaway
  container's layer stayed on disk until `cellward gc` swept it. The launch
  now names its own record to `profile-run` (`--registered <pid>:<start>`),
  and exactly that record — by its pid and its start time — is not counted;
  a pid that came round to another launch still is.
- **`wl-sandbox` says what a zone's program gets under a compositor without
  the security context** (found by the W4 test, vm49). It wrote "running …
  unrestricted" for every launch, while a program in a zone gets no Wayland
  at all there: the zone shows it no compositor socket but the restricted
  one. Now the line says so; "unrestricted" is said of unconfined launches
  only.
- **Tray icons of today's Electron in zones and containers** (owner
  2026-09-27: Claude Desktop in its own sandbox, closed to the tray, gone).
  Electron now names its icon `org.freedesktop.StatusNotifierItem-<pid>-<n>`
  (Claude Desktop 2.110's log: "Failed to get the ownership of
  org.freedesktop.StatusNotifierItem-13-1"), and the session bus filter let
  a program own only the KDE spelling, `org.kde.StatusNotifierItem-…`. Both
  are owned now, by the same rule of our patched proxy: that name and
  nothing more — not the portals' or the notification daemon's names under
  `org.freedesktop.*`. Checked in the VM test next to the KDE spelling.
- **What sits in `declared/` is Nix's word only as home-manager's link
  into the store** (2026-09-27, `docs/THREAT-MODEL.md` H6,
  `docs/LEAK-MODEL.md` §27). Every file in `~/.config/vpn-zones/declared/`
  was taken for a declaration: it beat the local value, and the CLI
  refused to change it ("задано в Nix"). The directory is in the home, and
  whatever writes the home — a program of the host, a file chooser a zone's
  program suggests a path to — could switch hermeticity off for every zone
  or bind a container to the host's network in Nix's name. Now a
  declaration counts only when the file, every link followed, is in
  `/nix/store`, as home-manager puts it; a plain file or a link elsewhere
  is ignored with a warning on stderr, and the local value or the default
  applies. One helper reads for every place (`rust/src/declared.rs`): the
  path is held `O_PATH` and the kernel says where the file is, so a FIFO
  there is not waited on and a directory the filters hold is read as held.
  The store is a constant, not something an environment variable can move.
  `status --json` keeps its shape; where a plain file was read as `"nix"`,
  it now says `"local"` or `"default"`. The crate's tests put what they
  declare into the real store (`nix-store --add`), as home-manager does.
- **The sandbox's seccomp refuses `pidfd_getfd`** (2026-09-27,
  `docs/LEAK-MODEL.md` §26): it copied a descriptor out of another process
  of the sandbox. It answers `ENOSYS`, as a kernel before 5.6 does; the
  OpenConnect client's filter carries the same list. `modify_ldt`,
  `process_vm_readv`/`process_vm_writev` and `kcmp` stay allowed, on
  purpose and written down (`docs/THREAT-MODEL.md` K1): Wine sets LDT
  entries and reads and writes other Windows processes' memory with them,
  Mesa compares GPU descriptors with `kcmp`, and the sandbox's own pid
  namespace and the kernel's ptrace-mode checks already hold them to the
  sandbox's own processes.
- **A sandbox whose seccomp filter cannot be built is not started**
  (2026-09-27, `docs/THREAT-MODEL.md` K1). `fs-sandbox` warned on stderr
  and started the program without a filter when libseccomp failed to build
  or export it, or exported an empty program: a sandbox without TIOCSTI,
  ptrace, keyring or io_uring refusals that looked exactly like one with
  them. Now the launch stops with "фильтр seccomp … — запуск остановлен"
  and the not-started code (127). A rule the installed libseccomp does not
  know by name is still skipped and named on stderr. The filter is built
  first, before the permission question and the bus proxy, and its memfd
  is close-on-exec, so that the proxy and the bus filter no longer inherit
  it; bwrap gets its copy on descriptor 34 as before.
- **A zone's program cannot open a vsock — or any socket its network
  namespace does not hold** (2026-09-27, `docs/LEAK-MODEL.md` §25). A VM
  test showed a program in a zone reaching a vsock listener of the host's:
  `AF_VSOCK` belongs to no network namespace, so the host's and VMs' vsock
  services (a guest's sshd, since systemd 256) were a way out around the
  tunnel. `profile-run` now loads a seccomp filter into every launch into a
  zone that lets `socket(2)` open only `AF_UNIX`, `AF_INET`, `AF_INET6`,
  `AF_NETLINK` and `AF_PACKET` and answers `EAFNOSUPPORT` to every other
  family, the ones a later kernel adds included; the OpenConnect client
  gets it as a second filter. A launch whose filter cannot be loaded does
  not start. x86's 32-bit programs, which open sockets through
  `socketcall(2)` too, are not filtered by family.
- **The compositor's full protocols by origin, not by name** (2026-09-27,
  `docs/LEAK-MODEL.md` §8). An unconfined launch whose program was called
  `obs`, `copyq`, `grim` or anything on `wayland-allow` got the raw
  compositor socket — screen capture, input emulation, the background
  clipboard — whatever the program really was: a script in `~/.local/bin`
  or something downloaded under that name got it too, a sandboxed one
  included. A name now counts only when the launch's program is the one the
  system's and the user's profiles give under it (`/run/current-system/sw/
  bin`, `/etc/profiles/per-user/<user>/bin`, `/usr/bin` and the like; not
  `~/.nix-profile`); a `wayland-allow` line may be an absolute path, which
  lets that file. Launches into a zone were and are restricted whatever
  their program.
- **A zone's program cannot signal the host's processes of the user**
  (2026-09-27, Linux 6.12+; `docs/THREAT-MODEL.md` X5). `kill(2)` checks the
  user and not the namespace, so a program in a zone could kill the
  compositor or anything else of the session. `profile-run` now puts every
  launch into a zone in a Landlock domain of its own with
  `LANDLOCK_SCOPE_SIGNAL`, while it still holds the zone's capabilities
  (they stand in for `no_new_privs`): the program signals itself and what
  it starts. A program of another launch of the same zone is outside that
  domain too — `pkill` in a zone's terminal does not reach a browser
  started separately. On an older kernel the launch goes on and says so.
- **An OpenConnect zone's client runs without capabilities** (review
  2026-09-27; `docs/LEAK-MODEL.md`, OpenConnect item 15). It ran as the
  zone's uid 0, which owns every namespace of the zone: a client the
  gateway subverted could unload the uplink's filter and talk to anything
  pasta reaches, enter the app namespace and route the zone's traffic
  around the tunnel, or lift the covers. It now runs as an id of its own —
  an OpenConnect zone's user namespace maps a third id, `1` inside and the
  second subordinate uid/gid outside — with no capabilities, no
  supplementary groups, `no_new_privs`, and the sandbox's seccomp blocklist
  with nested user namespaces refused (a client that cannot have its filter
  does not start). What needed the rights is the
  uplink's now: it makes `awg0` in advance, persistent and owned by the
  client's id, for the client's `TUNSETIFF` to attach to; gives the client
  one directory, `/tmp/openconnect` in the uplink's own `/tmp` (which only
  uid 0 may write now); reads the plan the script writes there as
  something the client wrote (no links, a regular file, bounded, parsed);
  and moves the interface into the app namespace itself. The script no
  longer gets `VPN_ZONE_OC_NETNS_PID` or `VPN_ZONE_OC_IP`, and the client's
  `HOME` is its directory. A subordinate range of a single id is no longer
  enough for an OpenConnect zone, and a holder whose binary other users
  cannot reach (run by hand from a home directory) is refused with a
  message. `openconnect` now says `SIOCSIFMTU: Operation not permitted`
  once: the MTU is the app namespace's to set.
- **The OpenConnect client has a root of its own with only what it needs**
  (second opinion, 2026-09-27). Instead of the uplink's copy of the host
  with known-dangerous places covered, the client now `pivot_root`s into a
  tmpfs of its own mount namespace holding only `/nix/store`, the system's
  `/usr`, `/bin`, `/lib*`, the CA stores (`/etc/ssl`, `/etc/pki`,
  `/etc/static`), a few devices with `/dev/net/tun`, and its own
  directory — no `/home`, `/run`, `/var`, `/proc` or `/sys`, so no daemon's
  socket a host may add is in its reach. Its program and CA files are named
  by their real paths. The smoke test lists the client's root and checks
  that the Nix daemon is not in it.
- **The uplink hides from the OpenConnect client what a zone hides from its
  programs** (second opinion, 2026-09-27). It covered only the resolvers,
  the system bus, the session's runtime directory and `/tmp`; a subverted
  client could still reach the Nix daemon — whose fixed-output builds fetch
  any address in the host's network, around the tunnel and the uplink's
  filter — the system tier's service and systemd's varlink services. The
  uplink now hides the Nix daemon always (whatever the zone's setting for
  its programs), the system tier and `/run/systemd` by the zone's
  allow-list, and has an IPC namespace, `/dev/shm` and `/dev/mqueue` of its
  own. The smoke test checks each.
- **A host-interface zone refuses the host's IPv6 addresses too** (second
  opinion, 2026-09-27). Only the host's IPv4 addresses were refused, and a
  zone whose interface has usable IPv6 gets IPv6 through its pasta: a
  connection to the host's global or ULA IPv6 address was delivered to the
  host's own services, as over IPv4 before. Link-local addresses are left
  alone — a zone cannot name the host's link with a scope, and pasta
  answers the zone's neighbour discovery from such addresses.
- **A host-interface zone does not go out through the host's own
  services** (audit 2026-09-27). Its pasta runs in the host's network and
  gives the zone an address of its own, so a connection from the zone to
  one of the host's addresses was delivered locally — to a DNS forwarder,
  a proxy, Tor, sshd listening there — and what that service sent went out
  by the host's routes, not by the interface chosen. The zone's filter now
  refuses the host's IPv4 addresses, as they are when the zone comes up.
- **Smaller holes of the same night** (bug hunt 2026-09-27):
  - the window menu's "cut the network" is not offered for a system
    zone's window (`kill` knows user zones only, and would cut one of the
    same name, or nothing, without a word), and says so when it fails;
  - a grant's path with a line break is refused;
  - a hermetic zone with the host's files read-only has `~/.config/mimeapps.list`
    read-only too (made empty where there is none): it decides which
    program the host opens links and files with;
  - `cellward gc` takes away only the user's own throwaway directories in
    `/tmp`, never through a link, and without the fallback walk by paths;
  - a launch whose pid came round again takes the dead launch's records
    under that number out of the registry: its start note brought them
    back to life, and the picker could start a click into a dead run's
    network and container, even one a zone had asked for;
  - a launcher's `Exec` with the link as an interpreter's code (`perl -e`,
    `python -c`, `node -e`…), after a shell option's value (`bash -o
    pipefail -c %u`), or inside a word with quotes or brackets around it,
    takes no link; `%%` in a script is a percent sign;
  - the broker refuses a request whose command it could not pin, instead
    of running it unpinned, and closes a timed-out chooser on the side;
  - a layer container finds the mounts below the home by its real path
    (`/home` → `/var/home` lost the zone's covers under the layer), and a
    home or a mount table that cannot be read stops the launch;
  - `wl-sandbox --frame` without a settings directory never reads one
    from the working directory;
  - the Wayland proxy ends a half-closed client instead of spinning;
  - a DNS message over TCP is bounded as a whole, not per read;
  - a hermetic zone's bus filter closes a connection whose first message
    is not a Hello that wants its answer.
- **A program is never given the unrestricted compositor once the
  restricted one could be made** (bug hunt 2026-09-27). After the
  compositor had said it speaks the security context, a step of
  `wl-sandbox` that failed — the socket's directory, the pipe, the
  registration, the fork (which a program of the same user can make fail
  on purpose) — fell back to running the program on the compositor's own
  socket: screen copy, a virtual keyboard. It is not started instead — but
  for a launch from a connection that is confined already (the
  compositor's `nested` error), which runs on that socket as before.
- **A zone's app id, and a revoke, see through a pinned path and a
  process that hides** (review): the broker's pinned `/nix/store/…/env`
  was taken for the program's id; a process that made itself not dumpable
  shows as root's in `/proc` and was skipped by a grant's revoke.
- **A hermetic zone's media players own their names, and talk to no host
  player** (bug hunt 2026-09-27). `--own=org.mpris.MediaPlayer2.*` gave
  the zone OWN on the whole subtree, and OWN on a name another connection
  holds is talk to that connection: host Firefox has its MPRIS name on the
  connection that answers `OpenURL`, so a program in a hermetic zone could
  open any link in the host's Firefox, on the host's network. Our patched
  xdg-dbus-proxy now reads `--own=NAME.*` as it reads `--own=NAME-*`: the
  right to own such names, and nothing more.
- **The notification daemon, the tray's watcher, the screensaver and
  fcitx5's portal are reached by their own interfaces only** (bug hunt
  2026-09-27). The session bus filter let a zone or a sandbox *talk* to
  their names, and talk to a name is talk to the whole connection that owns
  it: mako's `fr.emersion.Mako.ListHistory` read every notification of the
  host and of the other zones and `InvokeAction` set off a host program's
  action, dunst has the same, on KDE and GNOME the owner is the shell; and
  fcitx5 owns its portal's name itself, so its controller (`Configure`
  starts a program on the host) was in reach. Now `--call` and
  `--broadcast` rules name the interfaces: notifications, the watcher's
  registration and properties, `Inhibit`/`UnInhibit`, the input method
  portal's input contexts.
- **A sandbox reaches no abstract socket of the outside** (bug hunt
  2026-09-27). Abstract Unix sockets go by name in the network namespace,
  not by path: a sandbox in the host's network reached the host's X server
  by `@/tmp/.X11-unix/X0`, whatever its `/tmp` held — and the refusal of
  host X11 is a sandbox's invariant. bwrap now starts under a Landlock
  scope (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`): the sandbox connects to
  the abstract sockets made inside it, and to none of the outside. Linux
  6.12 or later; before, fs-sandbox says it cannot.
- **A launch's own X server is its own** (bug hunt 2026-09-27). An X
  server takes no password from its clients: whoever reaches it sees
  everything its clients show and type. The satellite `x11-run` starts for
  a container with the `x11` permission (or in a zone with `x11 on`) put
  its socket in the zone's `/tmp/.X11-unix`, and one in the abstract
  namespace, which the zone's network namespace shows every program of
  the zone: any other container's program could connect. And x11-run
  waited for a socket of the display's name to appear — one a program of
  the zone could have made first. Now x11-run binds the display's socket
  itself, in a `/tmp/.X11-unix` of the launch's own (`profile-run
  --own-x11`), and hands it to the satellite (`-listenfd`), which then
  opens no socket of its own; the program starts once the server answers
  a connection of x11-run's, with no clock, as before. X clients try the
  abstract name `@/tmp/.X11-unix/X<n>` first: x11-run chooses a display
  whose name nobody holds, and the launch runs under a Landlock scope, so
  a name taken afterwards by a program of the zone is a display that does
  not open, never a server in between (review). The satellite gets a
  runtime directory of its own for the socket Xwayland connects to. A
  sandbox's satellite gets its socket the same way.
- **A grant taken away is taken from programs that left their launch**
  (bug hunt 2026-09-27). Revoking a container's grant detached it in the
  mount namespaces of its launches' processes and their descendants: a
  program that had left its launch by a double fork kept the launch's
  namespace, and the grant with it. The user's other processes are looked
  at too, and a mount namespace whose home is the container's (its
  sandbox home, its layer's upper directory) loses the grant as well.
- **A microphone taken away ends the recording going on** (bug hunt
  2026-09-27). The sound filter read the microphone's setting when a
  record stream was asked for, and only then: set to `no` while a program
  recorded, it went on recording. The filter now watches the files the
  setting is read from (inotify: the zone's marker, Nix's words, the
  containers' own settings), and a record stream's next packet of sound
  after a change reads the setting again — `no` ends the connection.
- **A layer container's grant is bound from where it was checked**
  (bug hunt 2026-09-27). A granted directory was checked as it resolved,
  then bound by its path: a program of the container with a grant above
  it could swap a link in along the way meanwhile, and have a place never
  granted — the project's state among them — bound in writable. What is
  given back over the layer is now opened once below the real home
  through no link (`openat2`, `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`),
  and bound from that descriptor. A mount below the home that cannot be
  given back over the layer — gone meanwhile — stops the launch: the
  layer would have shown what lies under it (under a zone's cover, the
  project's state), and made itself read-only there.
- **A zone's record stream is not moved onto what the host plays** (bug
  hunt 2026-09-27). The sound filter took a record stream's move as the
  server named it, and refused a monitor by its `.monitor` name — which
  pipewire-pulse gives in a move only for a plain sink: a stream moved onto
  another program's playback came with that stream's bare name and went
  on. A record stream may now be moved back to the source it had, or to a
  capture device of the host's (`alsa_input.…`, `bluez_input.…`,
  `bluez_source.…`); a move anywhere else ends the connection.
- **What the broker asks about is what it starts** (bug hunt
  2026-09-27). A zone's request named its program by a bare name, the
  question showed that name, and the launch looked it up in `PATH` again
  when it started — by when a program of the zone could have put one of
  the same name earlier in `PATH` (`~/.local/bin`, in a home it writes).
  A request that is asked about now has its program found once, on the
  host: the question shows that path, and that path is what starts. A
  name found nowhere is refused. Nor does a launch take the app id a zone
  named unless it is the command's own — its program's name, or a
  launcher of that id that starts that program: the policies kept by an
  id (its Wayland grants, its files, its proxy) went with any id a zone
  named, and the question showed only the command.
- **A zone's link is never filled in where it would be code** (bug hunt
  2026-09-27). The broker opens a zone's link with the program chosen for
  it, filling the link into its launcher's `Exec` — and a launcher with
  `Exec=sh -c "xdg-open %u"` (the specification leaves a code in quotes
  undefined) ran whatever the link said. A field code in a shell's script
  (`sh -c …`) or inside a word in quotes (an interpreter's `-c "…"`) is no
  longer filled in: such a launcher does not take links, as one without a
  code. A code as an argument of its own is filled in as before.
- **The broker's questions all end** (bug hunt 2026-09-27). The window
  that chooses a program for a zone's link (the portal's, or kdialog's)
  had no deadline, and the broker asks one question at a time: a window
  left open kept every other zone's question out for good. It now goes at
  `question-timeout`, as the other questions do, with nothing chosen. And
  the launch window's answer — the zone's command comes back in it — is
  read as it comes: a long command filled the pipe before the window could
  end, and the broker waited on it until its deadline, or for ever.
- **An entry is ours by its key, not by its text** (bug hunt 2026-09-27):
  sync took any file with `X-VPNZone=` anywhere in it — a comment, another
  key's value — for one of its own, to overwrite, remove or launch as
  intercepted. The mark is now the `X-VPNZone` key of the `[Desktop
  Entry]` group (for our D-Bus service files, their first line).
- **"Always" is not offered for more programs that start anything**
  (bug hunt 2026-09-27): launchers (`gio`, `kioclient`, `gtk-launch`,
  `dex`…; plain openers such as `xdg-open` stay), unit and session starters (`systemctl`, `run0`,
  `dbus-run-session`…), terminals, multiplexers, debuggers, other
  sandboxes and containers (`flatpak`, `bwrap`, `docker`…), `ssh`,
  `socat` and more interpreters — an "always" for one of them was an
  "always" for whatever it is told to run.
- **A user zone's way out through a system zone made anew is checked as
  the first time** (bug hunt 2026-09-27). When the system zone came up
  again, the way out was given back after its users and its kind were
  checked, but not the rule that keeps user zones out of the system zone
  (the bridge group's): a zone made anew without it was a way in. It is
  checked again too.
- **Each system pasta has a pid file of its own** (bug hunt 2026-09-27).
  A system zone named `x-uplink` shared `x`'s uplink's pid file
  (`/run/vpn-zones/pasta/x-uplink.pid`), so one pasta's word that it was
  done could be taken for the other's. The files are now named by kind:
  `zone-<name>.pid`, `uplink-<name>.pid`, `sysrun-<pid>.pid`.
- **The doctor's probe cannot be made to say "ok"** (audit 2026-09-27): a
  zone program could lower the probe's open-file limit with `prlimit(2)` —
  the kernel allows it between processes of the same uid and gids — and
  every check that found nothing to open said "ok". The probe now keeps a
  saved gid of its zone's root, which no program of the zone has.
- **A zone's POSIX message queues are its own** (review 2026-09-27): the
  zone kept the host's `/dev/mqueue`, an mqueue mount of the host's IPC
  namespace, and with it the host's queues — around the IPC namespace the
  zone got the same night. The zone mounts one of its own instead.
- **A too-soon "yes" to the broker holds the zone off as a "no" does**
  (review): an answer faster than the question can be read is refused, and
  now starts the pause after a refusal — the zone cannot bring the question
  up again at once to take the focus again.
- **A zone and a system zone's command have System V IPC of their own**
  (bug hunt 2026-09-27). Shared memory segments and message queues go by
  number, and a zone's programs are the user's uid: an X client's MIT-SHM
  segment on the host — the pixels of its windows — was one `shmat` away.
  A zone now has an IPC namespace of its own, which every launch into it
  enters (`nsenter -i`), and so has every `vpn-zone-sys` command. A
  sandbox had one already.
- **A hermetic zone cannot move the covers away by renaming what is above
  them** (bug hunt 2026-09-27). A cover holds the directory it is on, not
  its name: a program in a hermetic zone could `mv ~/.config
  ~/.config.old`, taking the read-only covers along, and make a new
  `~/.config/autostart/` — run by the host at its next login — or a
  `~/.local/state/vpn-zones` of its own where the host looks for its
  state. The directories between the home and every covered place
  (`~/.config`, `~/.local`, `~/.local/share`, `~/.local/state`,
  `~/.cache`) are now mount points of themselves in the zone, which the
  kernel does not let a program rename or remove. The price, in hermetic
  zones with the host's files read-only only: a rename across one of them
  fails as between two disks (EXDEV) — moving a file from the home into
  `~/.local/share/Trash` among them; programs copy then, or say they
  cannot. A layer container does not take these for mounts to give back.
- **IBus's places are covered in a zone even where IBus had never run**
  (bug hunt 2026-09-27). A zone hid IBus's addresses and private bus only
  where their directories were when it came up: on a host where IBus
  started for the first time afterwards, the zone's programs found its
  bus. The directories are made, empty, before the zone covers them.
- **A container's NSS database is written where nothing else can be**
  (bug hunt 2026-09-27). A sandboxed program cannot reach the host's
  `~/.pki`, but it could make its own `cert9.db` (or the stamp beside it)
  a link there — and the trust layer, which runs where the real home is in
  sight, would have added the container's roots to the host's database.
  The database's directory is now reached a name at a time, none of them
  a link, and checked to be the container's once open; certutil works in a
  bwrap box of its own that holds just the database's two files, bound in
  by their descriptors — not the container's `pkcs11.txt`, whose modules
  NSS would load — with no environment and no other descriptor; the stamp
  is read and written through the directory, never through a link.
  `profile-run` takes `--bwrap`.
- **A system zone's command sees neither the user zones' state nor the
  containers' data** (bug hunt 2026-09-27). `vpn-zone-sys` covers the
  project's state and makes its settings read-only, as a user zone does —
  but it looked at the home as a service with no capability to pass a
  home of 0700 (NixOS's default), found nothing, and covered nothing: the
  command, once the user's, read every zone's key and could rewrite the
  settings. The paths are now looked up as the user's, and a path that
  cannot be looked at stops the command instead of passing for absent.
  The containers' storage is covered too.
- **A zone's words stay words** (a night's hunt, 2026-09-27). A request
  for another network names it by a zone's name only: a network name with
  a line break could have written a rule of its own into `broker-always`
  (a forged "always allow"), and a rule line with a line break or tab in
  any field is not written at all. The journal's human form shows the
  zone's words with control and bidi characters as `·` — an escape
  sequence a zone wrote into a line of its own no longer reaches the
  terminal. The CLI's zone verbs (`up`, `down`, `status`, `lock`,
  `unlock`, `hermetic`, `check`, `rm`) take a zone's name only — `rm .`
  or `status ../x` named directories that are no zone's — and `forget`
  takes a program's name as the picker keeps it, never a path.
- **A throwaway container is its launch's alone** (bug hunt 2026-09-27):
  every zone had every zone's throwaway containers (`--tmp-profile`)
  bound back writable — a program of one zone could read another zone's
  throwaway browser profile, or plant files in it. A zone now keeps them as
  it keeps the other container storage (`.storage/throwaway`, the zone's
  root's, 0700) under a cover, and a launch gets back only its own
  (`profile-run --storage`), which goes from the host behind it. A zone
  brought up before this update refuses throwaway launches until it is
  restarted. A throwaway container is joined (`--tmp-profile --join`) only
  while its programs run, and in their network: a zone read every
  throwaway's name in `.running` and could ask to join another zone's —
  its session carried into another network. The broker asks about a join
  as one (`tmpjoin:<name>`), not as a new throwaway container, and
  "always" said for new ones does not cover it.
- **A hand-over is told by the program's windows, not by five seconds**
  (the owner, 2026-09-26/27: no fixed waits a slow or busy machine
  breaks). A launch into the network a running program is in used to count
  as handed over to the running copy if it ended with success within 5 s;
  on a loaded machine a browser's hand-over took longer and was never
  learned. Now the picker hands the launch a pipe; `wl-sandbox` takes it
  (the program never inherits it) and the Wayland proxy says when the
  program opens its first window, framed or not. Ended with success
  without a window, however long that took: a hand-over, remembered. A
  window: the picker leaves. Nothing on the way to say it (the proxy off
  or dead before it spoke, a launch outside `wl-sandbox`, a launch
  cancelled or only shown): said so, and nothing is learned — programs
  launched without the Wayland proxy are asked on every click, as a program
  not seen handing over is.
- **A question counts from when it can be seen, not from when it was
  started** (the owner, 2026-09-26/27: no fixed waits a slow or busy
  machine breaks). The broker's questions (a launch from a zone), the
  microphone's and the window menu's "close now" were kdialog dialogs,
  whose answer sooner than 1.5 s after kdialog STARTED was taken for a
  stray key — on a loaded machine the dialog shows later, and a stray Enter
  a moment after it appeared counted. They are now the launch window's
  guarded menu (`window::question`): nothing is taken until the person has
  been still for 1.5 s with the question in view — counted from the
  window's focus, not its start —, and every key but Enter and Esc, every
  press and every return of the focus starts that again; digits choose
  nothing, and moving the highlight restarts the guard. The safe answer is
  first — Enter refuses. A command is shown apart, word by word, in a block
  that scrolls; nothing of a question is cut off out of sight. kdialog,
  with the old check, only where there is no window (or it cannot be
  shown). The sound filter gets the window with `--window` from the zone's
  unit. The launch window's own guard (a zone's launch) now also arms only
  from its focus, and its timer no longer sleeps on the thread pool that
  delivers the input — keys typed during the guard could arrive after it
  and count.
- **The network of a zone is waited for until pasta says it is done**
  (the owner, 2026-09-26: no fixed waits a slow or busy machine breaks).
  Every pasta that configures a namespace — a zone through a host
  interface, a zone's uplink, a system zone and its uplink, a user zone
  through a system zone (`vpn-zone-sys`) — now writes a pid file (`-P`),
  which pasta does once its initialisation is done; that is waited for, as
  long as it takes, and what pasta did is then looked at once: no route or
  no interface is a failure at once, with the reason, not a wait for ever
  (was five seconds of looking, then the zone did not come up; 300 ms for
  the attach, and a slow pasta was taken for one that had attached).
  pasta ending first ends the wait; `vpn-zone-sys` also stops waiting (and
  pasta) when the zone that asked goes. An OpenConnect client is waited for
  until its plan is written or it exits (was two minutes). pasta that
  cannot be started for a zone's uplink now takes the zone down at once. A
  system zone's start is still bounded by its unit's start timeout,
  systemd's; none is added. The broker and the system-zone service read a
  request as long as it takes (was five seconds): a peer that says nothing
  holds a slot of its own origin (four per zone) or of its own user (16 of
  the service's 64 connections), which bounds it instead.
- **A zone comes up however long its setup takes, and its helpers too**
  (the owner, 2026-09-26: no fixed waits that a slow or busy machine
  breaks). The user zone's unit is now `Type=notify` with no start timeout:
  the holder says `READY=1` once the zone has written `ready`, so `cellward
  up` and a launch into a zone that is down return exactly when the zone is
  ready, or failed (was ten seconds of polling, then "не поднялась" of a
  zone that came up a moment later). The zone's helpers (the bus proxies,
  the sound filter, the PipeWire context, a hermetic zone's session bus
  filter), `x11-run`'s satellite and a file sandbox's bus proxy, bus filter
  and X server are waited for until their socket is there — an inotify
  watch on its directory — or until they end without it (their pidfd, or
  asked every 100 ms where none can be had; an error is never taken for
  their end); was five seconds, and one second for the sandbox's X server,
  then no bus, no sound or no X. `cellward up` and a launch into a zone that
  is down say that the zone is starting and how to stop it — the launch on
  the desktop too, once it takes a while —, and a start that hangs is ended
  by `cellward down`.
- **A loaded machine no longer changes what happens: seven fixed waits
  are gone** (the owner, 2026-09-26: "a slower or busy computer and it all
  breaks"). Each one decided an outcome when it ran out; now the thing
  itself says when it is done, or the person does:
  - the Wayland proxy is waited for until it says it is ready or its
    channel closes (was 5 s, then the launch failed);
  - the session bus filter holds a program's calls the portal may see
    (to the portal, or to a unique name) — and what the program sends after
    them — until the portal answers the zone's `Register`, or the bus
    answers for it: an error when the portal cannot be started, `NoReply`
    when it goes without answering (was 2 s for every message, then the
    connection went on without the zone's id: a portal started cold on a
    busy machine made the zone's remembered screen cast ask again). What
    the program sends the bus and other names before that goes on at once,
    so a portal that is stuck — or stopped by a program of some zone —
    holds nothing it would not hold anyway; a message with the serial of
    the zone's `Register` waits too, so that no answer to it can pass for
    the portal's; a program that goes while its call waits is let go, what
    it sent still delivered. The filter's own notices go one at a time, in
    a thread of their own;
  - the doctor's walk of the reachable sockets is bounded by what it reads,
    not by 2 s a place (which reported "not seen whole" on a slow disk), and
    the doctor waits for its probe to the end (was 30 s, then a failed
    check). It never says "fine" for a probe that did not answer: a stop of
    the probe is seen as it happens (`waitid(WSTOPPED)` on its pidfd) and
    fails the check; for a probe frozen or starved through the user's
    cgroups the doctor says after a few seconds what it waits for, and
    Ctrl-C gives up on the probe — the check failed, the report printed; a
    second Ctrl-C ends the doctor. The probe is a process group of its own,
    so the terminal's Ctrl-C and Ctrl-Z are the doctor's, and it dies with
    the doctor (`PR_SET_PDEATHSIG`); a pipe someone else holds open no
    longer keeps the doctor reading once the probe is gone;
  - `vpn-zone-sys` relays a command's output to the end (was 2 s after its
    exit, and the tail was cut); what the command left behind in its unit is
    killed by the service as soon as the command is over, so nothing holds
    the terminal after it (a `systemctl stop` still gives a running command
    its `SIGTERM`);
  - the window menu's "restart" waits for the program to close however
    long it takes — a program asking whether to save is closing too (was
    10 s, then the restart was cancelled). Past 2 s it asks: cancel the
    restart (Enter, the default — always safe), close now (killed; too
    quick a press is taken for a stray key and asked again) or wait (Esc);
    the program closing meanwhile answers it;
  - the TTY console no longer sleeps 300 ms for a terminal's late answers
    after a shell. Keys are read straight from the terminal a piece at a
    time: a piece with an ESC in it is a sequence — an answer to a query
    (`ESC [ 0 n` holds the admin tool's `n`), an arrow or F-key, a mouse
    report — and chooses nothing, however late it lands; ESC alone is the
    Esc key. Mouse reports a program turned on are turned off before the
    menu.
- **A zone no longer reaches the devices the session's ACL opens** (audit
  2026-09-26, from inside a zone; LEAK-MODEL §19): `/dev/uinput` — a
  program of a zone made a virtual keyboard and typed into any window of
  the host —, `/dev/rfkill` (the host's radios off), `/dev/i2c-*`, the
  consoles `/dev/tty<N>`, `/dev/hidraw*`, `/dev/ttyUSB*`, `/dev/ttyACM*`,
  optical drives (`/dev/sr*`, `/dev/sg*`), FireWire (`/dev/fw*`), video
  capture's other nodes (`v4l-subdev*`, `v4l-touch*`, `radio*`, `vbi*`,
  `swradio*` — given with the camera setting), TV tuners (`/dev/dvb`),
  `/dev/input`, `/dev/bus/usb` are out of every zone's reach — those
  plugged in later too (the zone's own `/dev`, above). Security keys
  (FIDO), gamepads, phones and serial adapters work in a zone only given
  to a container on purpose (device sets, above).
- **The bus filter records a portal's refusal of the zone's id before the
  held calls go on** (`bus_filter::Conn::answered`): it was set after the
  wake-up, a race the test `a_refused_registration_leaves_the_connection_as_it_was`
  lost now and then under load.

### Changed (read before updating)
- **The lock binds the containers: a locked zone takes a hermetic
  instance only** (review 2026-09-28; `docs/PERMISSIONS.md` §11.9,
  `docs/LEAK-MODEL.md` §29, `docs/THREAT-MODEL.md` L6). `cellward lock
  <zone>` is kept by the broker, the one door out of a hermetic space, and
  since stage 5 the spaces are the containers' instances: one that is not
  hermetic has `systemd --user` in reach and starts anything anywhere
  around the lock, and nothing checked it. Now a launch into a locked zone
  (a dry run too), a live switch into it (`locked-target`) and an
  instance's attach to it — its first, a zone's return, `cellward container
  reattach` — are refused for an instance that came up, or would come up
  there, not hermetic, with the way out (`cellward container set <c>
  hermetic on`, and `cellward container stop <c>` for one that runs).
  `cellward lock` names the containers running in the zone not hermetic and
  those bound to it that are not; `status --json` gains
  `networks[].lock_not_held_by` (names; `[]` all held, `null` unlocked);
  `doctor` has a zone check `lock` (one running there not hermetic fails,
  one bound to it warns) — what PERMISSIONS §11.9 promised. **What
  narrows:** with a locked zone, a container that is not hermetic there
  (its own `hermetic = false`, or none of its own under `hermetic.default =
  false` or `cellward hermetic <zone> off`) no longer starts in it; one
  attached before the lock stays until it is cut, and is named.
- **A container can refuse its zone's X server: `x11` is on, off or its
  network's** (2026-09-28; `docs/HERMETICITY.md` §7 A,
  `docs/THREAT-MODEL.md` W18). A launch's X server was its container's
  `x11` OR its zone's (`zoneX11`, `cellward x11 <zone> on`), so a
  container could not say no to what its zone gave all its programs. Now
  the container's own word decides both ways, and only a container without
  one takes its zone's. Nix:
  `programs.cellward.containers.<name>.permissions.x11` is `nullOr bool`,
  default `null` (its network's); locally `cellward container set <c> x11
  default|on|off` (`off` is written now, `default` takes the word back).
  `status --json`: `containers[].x11` is `{value, source}` with `value`
  `null` for a container with no word of its own (it was `false` with
  source `default`) — a reader takes `null` as "the network's". The
  `zoneX11` warning now says so. **What narrows:** a container declared
  with an explicit `permissions.x11 = false` — the option's value when not
  set until now, which meant "none of my own" — refuses its zone's X server
  from this update; one that needs its zone's X server drops the line
  (`null`, the new default) or says `true`. One that never set it is
  `null` and keeps its zone's. A local
  setting written by `cellward container set <c> x11 off` before this
  update was no line at all, and stays "the network's".
- **A throwaway container comes up with the safe settings, whatever its
  network says** (review 2026-09-28; `docs/PERMISSIONS.md` §11.2,
  `docs/THREAT-MODEL.md` H8). The instance of a one-off launch
  (`--fs-sandbox`, «Разовый контейнер») or of a temporary layer over the
  home (`--tmp-profile`, «Временный слой над домом») — `:fs:` and `:tmp:` —
  took its network's hermeticity, Nix daemon, host files and audio manager:
  a one-off launch into a network whose containers had the Nix daemon had
  it too, and one into a network that is not hermetic had `systemd --user`.
  It is hermetic now, without the Nix daemon, the host's files or the audio
  manager, as the microphone's rule already made the unknown program's `yes`
  an `ask`. **What narrows:** a throwaway launch into a network that is not
  hermetic (`hermetic.default = false`, `cellward hermetic <zone> off`) is
  hermetic now — no `systemd --user`, a filtered session bus, its own
  `/tmp`; one that needs the host's Nix daemon or files needs a container.
  The main home's instance still takes the network's settings.
- **A container's local word that closes now wins over its network's word
  declared in Nix** (review 2026-09-28; `docs/PERMISSIONS.md` §11.2,
  §11.10, `docs/THREAT-MODEL.md` H7). The network's value declared in Nix
  beat the container's local one both ways: `cellward container set <c>
  nix-daemon off` was silently ignored while the network was in
  `programs.cellward.nixDaemon`, and so were a local `camera off` under
  `programs.cellward.camera`, a local `microphone no` under the zone's
  declared `yes`, and a local `hermetic on` under `hermetic.default =
  false`. Now a local word that is stricter — hermetic on; the Nix daemon,
  the host's files, the audio manager and the camera off; the microphone and
  the screen cast `no` rather than `ask` rather than `yes` — wins; a looser
  one still loses to Nix, and the container's own word declared in Nix
  still wins both ways. **What narrows:** a container whose local settings
  say less than its network's declaration now gets less — look at
  `cellward container show <c> --json` (`hermetic`, `nix_daemon`,
  `host_files_writable`, `audio_manager`, `camera`, `microphone`,
  `screencast`) before updating. The start settings take effect at the
  instance's next start, the camera at the next launch, the microphone and
  the screen cast at once.
- **The network is the container's, not the program's** (`rust/src/picker.rs`,
  `container::migrate_pins`, `focus::Pin`; `docs/PERMISSIONS.md` §11.8).
  A program pinned to a network (`.pinned/<program>`) while its container
  had another or none was one identity in two networks, or two containers'
  programs arguing over one. Now:
  - A container bound to a network starts there without a question; one with
    no network yet has it asked, and "always" binds it — without "always"
    nothing is bound (a binding is an action of its own, I1). The global
    default container is never bound from one program's launch: every new
    program would go into that network unasked. The launch window does not
    offer a container with a network other than its own. Removing a zone
    unbinds the containers bound to it here.
  - "Always" for the main home moves the program to the container of the
    main home bound to that network, `main-<network>`; the main home itself
    still asks at every launch.
  - **Moved once, at the first look:** a program's network pin becomes its
    container's network (the container it is pinned to, or its own), when
    the container has none, every program of it agrees and it does not run
    in another network now (else it stays asked, and is said); a program of
    the main home goes to `main-<network>`; a program whose container is
    asked every time, or is the global default, keeps the network as the
    last choice, where the question starts; a pin to a zone that is gone is
    dropped.
  - A program nobody pinned that reaches the global default container has
    its network asked even when that container is bound, at a click and at
    login (offline): its network is nobody's choice for it. Where the
    network asked is not the container's own, the launch is refused (I1) —
    pin the program to the container, or choose its network.
  - The window menu (`window-menu`) pins or unpins the container's network;
    "↺ Спрашивать снова" drops the program's container pin; `cellward pins`
    lists the programs' containers and their networks; `status --json` gives
    `apps[].network` as the container's.

- **One name is one container; the kind of its home is a property of it**
  (`rust/src/container.rs`, `launch::resolve_selection`; the owner's decision
  of 2026-09-26, `docs/PERMISSIONS.md` §11.7). A layer over the home
  ("profile", `work`) and a home of its own ("sandbox", `sb:work`) were two
  containers, with their own directories, settings and commands, and the
  main home was none at all. Now:
  - `home = private | layer | main` in Nix and in the container's settings
    (`overlay` is read as `layer`; `status --json` still says `overlay` —
    schema 1). `main` is the real home under a container's name: no data of
    its own, but a network, programs and — next — permissions of its own; one
    network at a time is not checked for it (one identity everywhere), and it
    holds no certificates. Changing the kind sets the old kind's data aside
    (`home.<kind>`) and brings them back when it is changed back —
    `cellward container set <c> home <kind>`.
  - One data directory for every container, `~/.local/state/vpn-profiles/<name>/`
    (a historical name: every zone covers it, the ones started before this
    version too), one policy directory, `~/.config/vpn-zones/containers/<name>/`,
    and a declared one in `declared/containers/<name>.conf`, with its `home`.
  - **Moved once, on the host, at the first look**: the named sandboxes' data
    from `vpn-sandboxes/` (a rename on one disk — running programs keep what
    they have), the policy of both earlier layouts; `sb:<name>` in the
    picker's memory and the default becomes the name. A sandbox with a
    layer's name becomes `<name>-sb` (said, and a stale `sb:<name>` still
    finds it); a name that cannot be one (a leading `-`) stays where it is,
    and is said.
  - `cellward container create <name> [--home private|layer|main]`,
    `container rm`; `sandbox` and `profile` are the same command with their
    kind as the default. `run --container <name>`; `--profile` names the same
    container, whatever its kind. `--sandbox` (and `sb:<name>` anywhere —
    a pin, Nix `defaults.container`, a record) asks for a home of its own
    and gets nothing else: a layer or the main home by that name is refused,
    a missing one is made, as before.
  - The move plans first and under a lock (the first pickers at a login
    start together), writes the renames before anything moves, and takes
    the kind of home from its plan, not from the files next to the data that
    programs could write; a name Nix declares keeps it. A container whose
    data could not be moved (another disk, a link among its old files) is
    not launched until they are — never with an empty home next to them.
  - Nothing is made or moved for a launch before its network is checked:
    a new sandbox is made, and the data of a changed kind set aside, only for
    a launch that goes — and not while programs of the container run.
  - The broker asks, and keeps "always", for the container a request will
    really be in, with its kind (`work@private`): `--sandbox work` and
    `--container work` are no longer one question. "Always" given before
    is asked once more.
  - `default-profile = main` is the main home even when the last choice was
    a sandbox (the default used to be laid over it: one launch of two
    containers). A pin to a container that is gone is dropped, and the launch
    goes on as with no pin; a pinned sandbox (`sb:`) is made again, as
    before.
  - **One launch, one container**: a layer and a sandbox at once (`--profile
    X --sandbox Y`, or with `--fs-sandbox`/`--tmp-profile`) is refused — the
    picker built it from a default container laid over the sandbox of the
    last choice; it now takes a default container whole, and a last choice
    that is gone is the program's own container, never the main home. Every
    container has its registry directory, `.running/<name>/`; records of
    sandboxes started before (`sb:<name>` under `__main__`) are read while
    they live.
  - `cellward isolate` and `cellward reset-profile` are gone: zones have had
    no layer of their own since the whole-home layer of a container; they did
    nothing.

### Security
- **A program of a container no longer crosses into another identity of its
  zone without a question** (`rust/src/broker.rs`; review 2026-09-26). The
  broker let any program of a zone launch into that same zone unasked — in
  the main home (out of a layer or a sandbox, into the real home) or in
  another container (its data). It now tells a program of the zone's own
  from one of a container by the mount namespace (a container's launch has
  its own, which a program there cannot leave): only a program with no
  container, asking for none, in the same zone, goes on without a question —
  a link opened by the zone's bus filter, a launch from a terminal of the
  zone. Everything else is asked, a locked zone included.
- **A zone no longer sees the containers' data** (`zone::hide_container_storage`,
  `profile-run --storage`; review 2026-09-26). Every program of a zone read
  and wrote every container's storage — a browser profile, a sandbox's home,
  code they run included. A zone now covers both storage directories, keeping
  the real ones inside its own hidden state, in a directory only the zone's
  root enters; a container launched into it gets its own directory back from
  there, in the launch's own mount namespace only, while `profile-run` still
  has the capabilities of its setup.
- **A layer container covers the whole home** (`rust/src/home_layer.rs`,
  `profile::mount_profile`; the owner, 2026-09-26, `docs/PERMISSIONS.md`
  §11.3). A data container ("profile") layered only `.config`,
  `.local/share`, `.cache`, `.mozilla` and `.pki`: everything else — a line
  in `~/.bashrc`, an autostart entry, a git hook, a project — its programs
  wrote into the real home, where the host runs it later. Now the whole home
  is under the container's layer (`vpn-profiles/<name>/home/upper`; the old
  slots move into it at the first launch, the data stays). Given back over
  it: what was mounted below the home (the zone's covers keep their flags;
  another disk, or a bind of `~/.ssh` from elsewhere, is read-only unless
  granted), and the paths granted to the container — `container grant` now
  works for a layer too (below the home: a path it writes through, into the
  real one), checked again at every launch as written and as resolved, with
  the places the host runs things from never grantable. The other
  containers' storage is covered: one container's layer is no window into
  another's data. A layer that cannot be set up does not start the program —
  it never falls back to the real home.
- **A container's policy is apart from its data** (review 2026-09-25, P1):
  `container.conf`, `paths`, `perms` and `trust/` moved from
  `~/.local/state/vpn-{profiles,sandboxes}/<name>/` to
  `~/.config/vpn-zones/containers/{profiles,sandboxes}/<name>/`. Container
  storage is the containers' data, which their programs write, and a program
  in a zone could bind a container to the host's network (`network =
  unconfined`) or grant it a directory, and the next launch from the menu
  obeyed; the config dir is read-only in zones. The files move once, on the host, at the first
  look after the update (`.migrated` marks it): a file put next to a
  container's data after that is nobody's. Removing a container removes its
  policy too. The move takes plain files only — a link, to anything, stays
  where it is — copies across filesystems, and is not marked done while
  anything failed; a container is its data, its policy or its declaration,
  so removing the data directory does not unbind its network.

### Fixed
- **The launch window opens faster, most of all under load**
  (`window/package.nix`, the owner, 2026-09-26: Firefox took long to open
  while the machine was busy). iced reads every font of the system at each
  start — over a thousand on a desktop, up to a second even when idle — and
  the window needs one: Fira Sans is built in. It now gets a list of its own
  (`FONTCONFIG_FILE`: DejaVu for signs, Noto Color Emoji for the icons),
  set by the window itself from a path built into it — no wrapper, which
  would have renamed the process.
- **A link opened from a program in a zone offered no zones** (the owner,
  2026-09-25): the picker it starts runs in the zone, which no longer sees
  the project's state, so the launch window listed only "Без ограничений"
  and "Без сети" — not even the zone itself. The picker in a zone now asks
  the broker (`VZP1`), and the broker shows the launch window on the host
  (`vpn-zone-pick --from-zone`, `rust/src/broker.rs` `handle_pick`): every
  zone, the asking one chosen, "Запрос из зоны «…»" in the title and the
  command in a block of its own, word by word, with the program as the host
  finds it (flagged when it is not from the store); a locked zone is offered
  only itself. The window is the question — no second one from the broker —
  and it is built not to be answered by accident (a review of it found three
  ways and they are closed): it takes nothing — no key, no click, no choice —
  until the person has been still for 1.5 s with it focused, and every key,
  press, returning focus or changed choice starts that again; Enter starts
  only in the asking zone, another network takes a click on the button that
  names it, digits choose nothing, the host's network is listed last; no
  "always", no new container, nothing decided without the window, pins
  included. A container directory named like a menu command (`pinmain`,
  `pin:x`…) is offered in no menu any more. The broker starts only the
  request's own command, word for word. A container of the host's network,
  and a zone without a broker, keep their own picker.

- **`ping` works in a zone** (`rust/src/zone.rs` `allow_ping`, the owner,
  2026-09-25: "missing cap_net_raw+p capability"). A new network namespace
  lets nobody open the kernel's ICMP echo sockets (`net.ipv4.ping_group_range`
  is `1 0`), so `ping` wanted raw sockets, which a program in a zone does not
  have and must not get. The holder now opens echo sockets to the user's own
  groups in the zone (the one line of the zone's `gid_map` mapped to
  itself: a range over the zone's root as well is empty to the kernel).
  Nothing new leaves by it: the kernel builds the echo requests, and they
  take the zone's routes — the tunnel, or nowhere in an offline zone. Applies to a zone started after the update.
- **A running terminal no longer takes every next one into its network**
  (`rust/src/picker.rs`, the owner, 2026-09-25). A click on a running
  program started it where it ran, with no question — right for a browser or
  a messenger, which hand the launch over to the copy that is up, and wrong
  for a terminal, whose every window is a process of its own: one Alacritty
  opened in a zone left each next one there. Now a running program is asked,
  with the network and container it runs in chosen (Enter keeps them) and a
  note of where it is open. A launch into that same network is watched for
  five seconds: a program that exits in them with success handed the launch
  over, and is remembered (`.handover/<id>` in the state) — from then on a
  click on it while it runs raises it with no question, as before. So a
  browser or a messenger is asked once more after this update, and never
  again; two copies of one program alive at once drop the mark.
- **A program with OpenAL sound hung in a hermetic zone without the WirePlumber
  policy** (`rust/src/pw_context.rs`, found on the owner's machine 2026-09-25:
  AyuGram never showed a window, and every new launch queued behind the hung
  one). The zone's `pipewire-0` took a connection and closed it at once while
  there was no policy; OpenAL Soft (Telegram Desktop and its forks, games)
  connects, then waits for its first reply forever when the connection closes
  under it. The socket now does not listen until it is first handed to the
  daemon: a program's `connect` is refused, and it takes the pulse path at
  once. Once the policy has been there, a connection that comes while it is
  gone (WirePlumber restarting) is still taken and closed — a socket cannot
  stop listening. Applies to a zone started after the update.
- **Nothing could be launched into a zone that an update left running**
  (`rust/src/cli.rs` `zone_pid`, found on the owner's machine 2026-09-25). An
  update keeps running zones (`X-SwitchMethod=keep-old`, below), but a holder
  from before `zone.start` has no note of its start time, and a zone without
  the note read as down — the frame stayed, and every launch into it failed
  until the zone was restarted. Such a holder is now taken when its process
  sits in the zone's own unit, `vpn-zone@<name>.service` (read from
  `/proc/<pid>/cgroup`, with the start time read before and after, so the
  look was at that very process), and the note is written for it. A number
  outside the unit is still not a zone.

### Security
- **The broker's listening socket reached the programs it started** (found
  in the review above): systemd passes it as fd 3, and it was not closed on
  `exec` — a program a zone started into itself (no question for that) could
  take other zones' requests, their commands and links, and answer them. It
  is close-on-exec now, and `LISTEN_*` leave the broker's environment.
- **The broker is harder to flood**: a zone is asked at most four times a
  minute and not for 15 s after a "no"; a question not answered in two
  minutes is closed (one left open kept every other zone's out); a request
  past 64 KiB or with an app-id past 255 bytes is refused whole (it was cut
  and read) and must arrive whole within 5 s; one zone holds at most four
  requests at once (64 in all), and writes at most 30 journal lines a minute —
  a stream of cheap requests no longer rotates the record of crossings away.
- **What the zone's window shows is what runs**: the broker finds the
  program once, before the window, and starts that absolute path; `run`
  looked it up again by PATH, where a link in the home could be repointed
  while the window was open. A shell or interpreter is flagged as running any
  command; an empty argument is shown as one.

### Changed
- **The single entry is `programs.cellward.enable`** (NixOS), the same name as
  in home-manager (the owner's call of 2026-09-25): in NixOS, `programs.*` is
  where a tool that also sets up the system lives (`programs.firejail`,
  `programs.wireshark`); `services.*` is for daemons — the system tier
  (`services.cellward.system.*`) and the PipeWire policy
  (`services.cellward.pipewirePolicy.enable`) stay there. The first name,
  `services.cellward.enable`, still works, with a warning (checked in
  `tests/harness.nix` `singleEntry`: the same machine, and the warning).

### Changed
- **An update no longer cuts running zones off the network**
  (`module/default.nix`, `module/nixos.nix`, `tests/harness.nix`
  `keepOnSwitch`). home-manager's sd-switch restarted a zone whose unit had
  changed — every cellward update did — and a restarted holder left the
  zone's programs in a namespace without its tunnel until they were started
  again. `vpn-zone@` and the broker's socket now say `X-SwitchMethod=keep-old`
  (the socket is carried into zones when they come up: a new one would not
  reach the running ones); a system zone's tunnel (`vpn-zone-system@`) is not
  restarted by `nixos-rebuild` either, like its namespace already was. sd-switch
  reads this from the NEW unit, so the first update to this version already
  leaves running zones alone. A zone takes the new build when it is restarted;
  the holder's own fixes apply from then.

### Changed (read before updating)
- **The project is cellward now** (formerly vpn-zones; the owner's decision
  of 2026-09-25). The flake is `github:TimSalguz/cellward`; the old URL
  redirects. Nothing has to change at once — every old name below keeps
  working — but the old ones warn, and they will go.
- **Commands.** The command is `cellward`, with the short name `cw`;
  `vpn-zone` stays as an alias for the transition — all three are one
  wrapper in the profile (`cellward` with `cw` and `vpn-zone` linked to it).
  The GUI command is `cellward-gui`, with `vpn-zone-gui` as its alias. Tab
  completion (zsh, bash) answers to all three names. The help text and every
  message that tells you to run something say `cellward …`; notifications
  come from the app "cellward"; the launcher entries "Настройки VPN-зон" and
  "Контейнеры VPN-зон" are "Настройки cellward" and "Контейнеры cellward".
  The launcher entries `sync` writes and the picker's launches go through
  `…/bin/cellward` (the manifest's `runner`) and are rewritten at the next
  sync, which activation runs. The broker never offers "always" for
  `cellward` or `cw`, as it never did for `vpn-zone` (they run any command),
  and a PATH shim never takes any of the three names.
- **Options.** Home-manager `programs.vpn-zones.*` is
  `programs.cellward.*`; NixOS `services.vpn-zones.system.*` is
  `services.cellward.system.*` and `services.vpn-zones.pipewirePolicy.enable`
  is `services.cellward.pipewirePolicy.enable`. Every old option still works
  through `lib.mkRenamedOptionModule`, one rename per option, with a warning
  on use; `tests/harness.nix` (`oldNames`, in the eval job) checks that the
  old names name every new option and give the same home and the same
  system. Messages that say where a value was set name the new options.
- **A single entry** (`module/entry.nix`): one import of
  `nixosModules.default` and `programs.cellward.enable = true;`. It loads at
  boot the kernel modules a zone cannot load from its unprivileged user
  namespace (`amneziawg` unless `services.cellward.system.amneziawg = false`,
  `wireguard`, `tun`, `nf_tables`); turns the PipeWire policy on by default
  when WirePlumber is on; with the home-manager NixOS module imported, adds
  the home-manager module for every home-manager user
  (`home-manager.sharedModules`) with `programs.cellward.enable` true by
  default; and with `system.enable` and `system.egress.enable`, unless
  `system.host.nix`/`host.time` are set, declares a plain zone `direct0` (a
  default) and sends the Nix daemon and systemd-timesyncd through it. It
  turns on neither the system tier nor the egress policy: those, their mode,
  `host.dns`, the console, the switch and the emergency key stay explicit.
  Checked by evaluation (`singleEntry`) and in the `vm-audio` VM test, which
  now runs on it. The package's `pname` is `cellward`.
- **What stays as it was**: the state and config directories
  (`~/.local/state/vpn-zones`, `~/.config/vpn-zones` and its `declared/`,
  `/etc/vpn-zones`, `/var/lib/vpn-zones`, `/run/vpn-zones`), the nftables
  tables `vpnzones_*` and the kernel log prefix `vpn-zones-egress:`, the
  systemd units (`vpn-zone@`, `vpn-zone-broker.socket`, `vpn-zone-system@`,
  `vpn-zones-on`/`-off`, `vpn-zones-egress` …) and the commands named after
  them (`vpn-zones-on`, `vpn-zones-off`, `vpn-zone-sys`, `vpn-zone-console`),
  the internal binaries (`vpn-zone-core`, `vpn-zone-pick`, `vpn-zone-seccomp`,
  `vpn-zone-window`, `vpn-zone-sync` …) and the crate's names, the
  `VPN_ZONE_*` variables, the groups, the PipeWire and WirePlumber names,
  the compositor snippets `vpn-zones.kdl`/`vpn-zones.conf`, the kernel
  command line `vpnzones=off`, the `status --json` schema and fields, and the
  section numbers of `docs/LEAK-MODEL.md`.

### Added
- **Which build a running zone is on** (`rust/src/build.rs`). An update leaves
  running zones alone, so a zone can run a previous build for a while — and
  the holder's newer fixes do not apply to it until it is restarted. The
  holder notes its build (`zone.build`, the store directory of the program,
  next to `zone.pid`); `status --json` has `"build": "current" | "previous"`
  for every running network (`null` when down), `cellward doctor` warns about
  a zone on a previous build, and the tunnel watch says it once per installed
  build, with the zones and how to restart them. A holder from before the
  note reads as the previous build.
- **A screen cast switch per zone** (`rust/src/screencast.rs`,
  `rust/src/bus_filter.rs` `screencast_verdict`, LEAK-MODEL §21,
  PERMISSIONS §3д): `cellward screencast <zone> yes|no|ask|default` (with
  completion), Nix `programs.cellward.screencast.<zone> = "yes"|"no"|"ask"`
  (renamed from `programs.vpn-zones.screencast` like every option, written
  to `declared/screencast`), and `"screencast":{"value","source"}` for every
  zone in `cellward status --json` (`null` for `unconfined`). The
  microphone's rules: the zone's marker, Nix over it, `ask` without either;
  a value that is none of the three, or a file that cannot be read, is `no`.
  A hermetic zone's session bus filter reads it for every call, so it
  applies at once, to running programs too — through descriptors of the
  zone's, config and state directories it opens before its socket appears,
  since the zone covers the project's state right after (the filter's new
  `--zone`, `--zone-dir`, `--config`). `ask`, the default, is what every
  zone had: the portal's dialog every time, `SelectSources` without
  `persist_mode` and `restore_token`. `no` refuses every call of
  `org.freedesktop.portal.ScreenCast` with the portal's own
  `org.freedesktop.portal.Error.NotAllowed` and "трансляция экрана выключена
  для зоны «…»", a line in the zone's unit journal each time and a
  `screencast` event in `cellward journal` at most once per 10 s. `yes`
  passes `persist_mode` and `restore_token` as well, so a remembered choice
  works — only on a connection the portal knows as the zone (the entry
  above), and only while the call goes to the portal that took the id: by
  its unique name, or by the well-known one while that portal still owns it
  (asked on a short connection of the filter's own). Anywhere else `yes` is
  `ask`: a choice is never kept for the nameless host application every
  zone shares, nor by a portal restarted since. Not in force where no zone
  filter reads it: a zone that is not hermetic talks to the portal
  directly, and in a file sandbox `yes` is `ask` (its own filter does not
  see the zone's state; a hermetic zone's filter behind it holds `no`) —
  `cellward screencast` says so.
- **The portal knows the zone** (`rust/src/bus_filter.rs` `register`,
  `rust/src/desktop.rs` `zone_app_id`, LEAK-MODEL §23). Each zone has an
  application id of its own, `cellward.zone.<id>` — the zone's name with
  every character but `[A-Za-z0-9_]` turned into `_` and a `_` before a
  leading digit, plus an FNV-1a hash when the name changed on the way, so
  that `work-vpn` and `work_vpn` never share one. The bus filter registers
  each program connection under it with the portal's host registry
  (`org.freedesktop.host.portal.Registry.Register`, xdg-desktop-portal
  1.19+): the program's Hello goes up as it is; once the bus has answered
  it, the filter sends its own `Register` on that connection, under a
  reserved serial below xdg-dbus-proxy's `MAX_CLIENT_SERIAL`, and holds
  everything the program sent after the Hello — in order, with its
  descriptors — until the portal answers, for 2 s at most. The answer never
  reaches the program, and the program's own `Register` stays refused. The
  portal's dialogs then name the zone ("cellward · <zone>") and what the
  portal remembers is kept under the zone, not under the nameless host
  application every zone shared. It only helps: nothing is let because of
  it. No answer or an error (an older portal, no entry) leaves the
  connection as it was, said once in the zone's unit journal. The zone's
  holder writes the entry the portal needs,
  `~/.local/share/applications/cellward.zone.<id>.desktop` (`NoDisplay`, a
  harmless `Exec` of `cellward status <zone>` by the profile's path — GLib
  takes an entry only when it finds its program — marked
  `X-VPNZone=portal`), as the zone comes up; sync keeps it while the zone
  exists, whatever the launcher mode, and `cellward rm` takes it. The
  holder has a new flag, `--runner`, which the unit passes. A hermetic
  zone's session bus filter registers every connection of the zone,
  sandboxed ones included; the filter of a file sandbox (`--fs-sandbox`)
  in a zone that is not hermetic registers its own — `fs-sandbox` is told
  the zone (`--zone`) by the launch, and `bus-filter` takes the id as
  `--portal-app`.
- **How long a refused zone is not asked again is a setting** (the owner's
  request of 2026-09-25): `vpn-zone ask-again <term>|default`, Nix
  `programs.vpn-zones.askAgainAfter`, `ask_again` in the defaults of
  `status --json`. A term from `30s` to `1d`, `3m` unless set; read when the
  person refuses, so it applies without restarting a zone. The shortest is
  longer than a question waits for its answer: a shorter pause would let a
  program that reconnects after every "no" keep a dialog up for a stray
  Enter. A file with a term out of bounds is passed over, never read as no
  pause. The microphone's question uses it now; the other permissions will
  (`docs/PERMISSIONS.md` §3е).
- **Audio managers**: a hermetic zone that runs a mixer or a patchbay
  (pavucontrol, qpwgraph, EasyEffects) can be given the host's raw
  `pipewire-0` instead of the restricted one — `vpn-zone audio-manager
  <zone> on|off|default`, `programs.vpn-zones.audioManager` (a list of zone
  names, written to `declared/audio-manager`), and
  `"audio_manager":{"value","source"}` for every zone in `vpn-zone status
  --json` (`null` for `unconfined`); from the zone's next start. Said
  loudly: by the CLI, in the unit's journal and as a `warn` of the doctor's
  `pipewire` check — the zone hears everything the host plays, records the
  microphone around its switch and moves other programs' streams.
- **The microphone by permission** (`rust/src/microphone.rs`,
  `rust/src/pulse_filter.rs`, LEAK-MODEL §17; the owner's decision of
  2026-09-25). A program in a zone records the microphone only as the zone's
  switch says, like an app on a phone: `yes`, `no`, or `ask` — the default.
  With `ask`, the first time a program of the zone records, the person on the
  host is asked (kdialog): allow once (that one stream), always — to the
  whole zone, and the button and the text say so (`Всегда — всей зоне «…»`),
  since the program's name there is only its own word; it writes `yes` into
  the zone's setting and is not offered when Nix set the zone's value — or
  deny, which stands for that connection, so the program's retries on it are
  not asked about again, and quiets the zone for 3 minutes: no program of it
  is asked meanwhile, so one that reconnects after every "no" cannot keep a
  dialog up for a stray Enter. The sound filter holds
  that one `CREATE_RECORD_STREAM` while it asks — the connection's other
  commands go on, the server answers the held one by its tag when it gets
  it — and then forwards it or answers it `ERROR`/`ACCESS`. One question at
  a time per zone: a request while one is open is refused, not queued, and
  the connection's deny is in place before the question closes. No
  graphical session (neither `WAYLAND_DISPLAY` nor `DISPLAY` in the filter's
  environment, i.e. the zone unit's) or no answer within 25 s — under
  libpulse's own 30 s wait for a reply, so a late "yes" never opens the
  microphone for a stream the program has given up on — is a refusal,
  said in the unit's journal and in `vpn-zone journal` (a new event,
  `microphone`; refusals nobody was asked about at most one line per 10 s).
  The question names the filter's own zone, never anything the program
  says, and the program by its own `application.name`, cleaned of control
  characters, markup and reordering marks. The filter reads the setting for
  every record stream, so a change applies at once, without restarting the
  zone; it lives outside the zone's own file system — the marker in the
  zone's state directory and `~/.config/vpn-zones/declared/microphone` —
  Nix over the marker, an unknown value or an unreadable file meaning `no`;
  the filter and its kdialog run in the host's user namespace (Security,
  below), out of the zone's reach through `/proc`. Monitors stay
  unrecordable whatever the switch says. Settings: `vpn-zone microphone
  <zone> yes|no|ask|default`, `programs.vpn-zones.microphone.<zone> =
  "yes"|"no"|"ask"`, and `"microphone":{"value","source"}` for every zone in
  `vpn-zone status --json` (`null` for `unconfined`). `pulse-filter` takes
  `--zone`, `--zone-dir`, `--config` and `--kdialog`, all required; the
  zone holder `--kdialog`. Tests: the setting's precedence, the verdict
  (no display, "always" only where the marker decides), the buttons,
  once/always/deny with a stand-in kdialog, the deadline (the dialog
  killed), one question at a time, the program's name cleaned, and the
  filter between a client and a stand-in server — the held stream reaching
  the server only after "once" while a later command got there first, a
  denied one answered `ERROR` and the connection not asked again. VM:
  `ask` with no display and `no` refuse a record stream on the default
  source, `yes` lets the microphone's sound through, all on a running zone;
  the monitor refusal still holds; a value declared in Nix wins over the
  zone's own, in the status and in the running filter (a record stream of
  the hermetic test zone refused with Nix's `no` over its own `yes`); from
  a zone, neither the marker by its path nor through `/proc/<pid>/root` of
  the filter, the proxies or the question's kdialog (held open on an X
  server that never answers) can be reached. The PulseAudio path, and the
  restricted PipeWire of a hermetic zone (below, Security: `yes` or not —
  `ask` refuses there): raw `pipewire-0` records around it in an ordinary
  zone and an audio manager, and in a zone that is not hermetic so does the
  host's `systemd --user` — which can also rewrite the setting; `vpn-zone
  microphone` says what goes around it when it sets `no` or `ask`.
- **The title strip: the zone's name on the window** (`rust/src/wl_title.rs`,
  `rust/src/wl_frame.rs`, `docs/WINDOW-FRAME.md` §8 «Этап 2, заголовок»;
  stage 2 of the window frame, its second part — no buttons yet). Under the
  border's top band the proxy draws a strip of the zone's colour, 20 logical
  pixels high, with `<zone> · <container>` on it — the container as the
  launch knows it (`основной`, a profile, `песочница <name>`, `разовая
  песочница`, `временный`), cleaned of control and bidi characters and
  bounded (40 characters a part, 480 logical pixels a line). It is a
  subsurface of the program's root like the border's strips, with the text a
  subsurface of it: no id in the program's table, input on it dropped, a new
  subsurface of the program put below it. Modes (§0а): `always` (the
  default) — inside the window, the program is told a size less the strip
  and every translation of the border takes it too; `hover` — no room taken,
  over the top of the content, out while the pointer is at the window's top
  edge or on the strip (seen on the program's own `wl_pointer`), in when it
  goes below; `off` — the border alone. In fullscreen the strip goes and so
  does its room: which state a commit is of is the configure the program
  acked last, kept by serial. Whether it shows is not the program's alone:
  it is hidden only while the compositor's latest configure says fullscreen
  too, so a program that acks the fullscreen configure and never the one
  ending it gets the strip back, over the top of its content, the moment
  the compositor takes it out of fullscreen. The text is rasterized at the scale the
  compositor prefers for it — `wp_fractional_scale_v1` where it is offered
  to the restricted client (bound on the proxy's own registry, never shown
  to the program), else `preferred_buffer_scale` — into a buffer of exactly
  `round(logical × scale)` pixels given its size by `wp_viewport`; a resize
  never redraws it, a narrow window shows its left part. A new scale and the
  hover strip show at once (`set_desync`, the strip's commit, `set_sync`).
  The font is DejaVu Sans from the Nix package by store path
  (`VPN_ZONE_FRAME_FONT`, built in by `package.nix`; no fontconfig), read by
  the supervisor before the proxy is forked; the rasterizer is `ab_glyph`,
  pinned `=0.2.32`, no default features. The pixels live in one memfd per
  launch, made and sealed before the proxy's filter, in four regions of one
  scale each, a region redrawn only when no buffer of it is held by the
  compositor; the filter gains `pwrite64` only, and only to the title's
  writer descriptor (not the border's colour memfd, not a file stdout or
  stderr goes to). A connection with more than 4096 framed windows is
  refused with `no_memory`: each makes ~20 objects of the proxy's own
  upstream, which the cap on the program's objects does not count. Without a font the strip goes
  without text. Settings: `programs.vpn-zones.frame.title =
  "always"|"hover"|"off"`, `vpn-zone frame title always|hover|off|default`;
  `vpn-zone status --json` shows `frame_title` in `defaults` with its
  source. `wl-sandbox` takes `--frame <rrggbb>:<width>:<mode>` and
  `--frame-title <text>`. Tests: the layout (the frame with and without the
  strip tiling the band, a configured window exactly the compositor's
  size), the text cut to a narrow strip, hover, fullscreen from a
  configure's states, the text's cleaning, the mode's sources, the
  rasterizer (ink on the colour at 1–2×, clean edge rows, an ellipsis, a
  readable contrast on every default colour), the memfd's regions; the
  proxy between a client and a fake compositor — room for the strip,
  strip and text laid before the program's commit, a new buffer at 1.5
  shown at once, fullscreen and back, out at once when fullscreen ends
  un-acked, input on the title and its text dropped, the title raised above
  a new subsurface of the program, too many windows refused, `pwrite64` to
  any other descriptor refused, hover out at the top edge and in
  below. VM (`tests/vm-window.nix`): the strip and its text on the
  screenshot above foot's content, gone in fullscreen, crisp at 1.5 (a fifth
  of its pixels or more at least three quarters ink: 41% drawn at 1.5, 6%
  if stretched from 1), and a hover window without it.
- **The zone's border around its programs' windows** (`rust/src/wl_frame.rs`,
  `docs/WINDOW-FRAME.md` §8 «Этап 2, обводка»; stage 2 of the window frame,
  its first part — no title bar or buttons yet). The Wayland proxy draws a
  band of the zone's colour around every toplevel of a program in a zone:
  four subsurfaces of the program's own root surface, each the middle pixel
  of a 3×3 buffer stretched by `wp_viewport` — crisp at any scale, fractional
  included, nothing redrawn on a resize. The band lies INSIDE the window
  geometry: the proxy grows `set_window_geometry` and the size limits by it
  and takes it off `configure`, `configure_bounds`, popups' positions and
  the window menu's, so sway (which clips every tiled window) and niri with
  `clip-to-geometry` show it, and the compositor gets exactly the size it
  asked for; a program with no geometry of its own is framed around its
  surface's size. Geometry and limits go up just before the program's own
  commit, together with the strips' new place — synchronized subsurfaces,
  applied by that one commit. Maximized, tiled and fullscreen windows keep
  it. The program cannot name the strips (they have no id in its table), a
  subsurface of its own is put back below them, and input on them —
  pointer, touch, tablet tool, gestures, a drag — is dropped, not passed to
  it. What the proxy draws with it binds on a registry of its own: the
  program is shown no new global. Without `wl_subcompositor`, `wl_shm` or
  `wp_viewporter`, windows go without the border and the proxy says so once
  — never worse than without it. The colour is one pixel in a sealed memfd
  made before the proxy's filter is loaded (the filter is unchanged: no
  `memfd_create`, no mapping of a descriptor). Settings: the colour per zone
  (`programs.vpn-zones.frame.colors.<zone> = "#rrggbb"`, `vpn-zone frame
  color <zone> #rrggbb|default`; otherwise one derived from the zone's name,
  the same on every machine), the width (`frame.width`, `vpn-zone frame width
  <1–32>|default`, 4 logical pixels by default), and a switch that hides
  every border for sharing the screen (`vpn-zone frame hide|show`, local
  only), which the supervisor reads for each new connection. `vpn-zone
  status --json` shows `frames` and `frame_width` in `defaults` and
  `frame_color` per zone, each with its source. `wl-sandbox` takes `--frame
  <rrggbb>:<width>` and `--frame-switch <dir>`. Tests: the arithmetic
  (configure in and out, geometry, limits, the strips tiling the band), the
  settings, and the proxy between a client and a fake compositor — the
  geometry grown, four strips laid and committed before the program's
  commit, a configure less the border, a pointer over a strip unseen by the
  program, a new subsurface put below the strips, the strips gone with the
  toplevel, nothing of it on a connection that is hidden nor with a
  compositor that has no `wl_subcompositor`. VM
  (`tests/vm-window.nix`, sway): foot in a zone, screenshots read pixel by
  pixel — the border in the declared colour and width at every edge of the
  window, foot's own pixels exactly inside it, in fullscreen too, at scale
  1.5 after the resize it brings, and a window opened after `vpn-zone frame
  hide` without it while the older one keeps it.
- **`vpn-zone doctor` names every unix socket a zone can reach**
  (`docs/LEAK-MODEL.md` §18, the invariant the third review round asked for).
  A socket by path is a helper outside that acts for whoever connects — an ssh
  master, a root daemon in `/run`, the Nix daemon, an editor's server — and the
  zone's own network namespace cuts none of them. The probe walks, from inside
  the zone, the runtime directory, `~/.ssh`, `/run`, `/var/lib`, `/nix/var`,
  the home, `/tmp`, `/var/tmp` and `/dev/shm` with a program's rights (the
  session's groups shed, no capabilities; the doctor now enters with
  `nsenter --keep-caps`, as a launch does), never through a link a program
  may have made, never opening a file, never into FUSE, network filesystems
  or automount points (told by the device before a directory is opened,
  whatever it is called, and named), bounded in depth, and each place and
  each directory on a budget of its own, so that a program filling `/tmp`
  costs `/tmp` and nothing else — what it did not see it says. The zone's own
  sockets (its bus and pulse filters, `pipewire-0`, the broker, its own
  Wayland directory, its sandboxes', anything on a filesystem only the zone
  has) and the journal's are counted in a `sockets` summary; every other one
  is a `socket` line with its path at `warn` (at most 200, the rest counted),
  and what the project promises closed — the compositor, another zone's
  Wayland sockets, the system tier, the Nix daemon of a zone not let, the
  host's session bus (or the bus proxy without its filter) in a hermetic
  zone, the unfiltered sound server, the host's X server, a resolver — at
  `fail`, by its path and, told by the doctor, by its identity: a hard link
  under another name is the same socket. A new system check, `hardlinks`,
  warns when `fs.protected_hardlinks` is off.
  `tmp-sockets` is now the part of it in the temporary directories. What it
  found at once: systemd's varlink services in `/run/systemd` (`hostnamed`,
  `networkd`) answer every zone past the system bus filter, and so does
  dhcpcd's unprivileged socket; sshd on `/run/ssh-unix-local/socket`. Both named, not closed yet. VM test: the evil
  host's sockets in the home and in `/run` are named, one only the session's
  group may open is not, a clean hermetic zone names nothing but systemd's
  and dhcpcd's services; in an ordinary zone a socket in a bound runtime
  entry is named, and the Nix daemon taken away without a restart fails.
- **`vpn-zone status --json`** says in `defaults` whether the Wayland proxy is
  on (`wayland_proxy`), with its source, as `compositor_restriction`.
- **The Wayland proxy can be switched off**, for every program (`vpn-zone
  wayland-proxy off`, `programs.vpn-zones.waylandProxy.enable = false`) or for
  one it breaks (`~/.config/vpn-zones/wayland-no-proxy`,
  `waylandProxy.exceptions`): the compositor then listens for the program
  itself, as before — still the restricted socket.
- **A Wayland proxy between a program and the compositor** (`wl-sandbox`,
  `rust/src/wl_proxy.rs`; `docs/WINDOW-FRAME.md` §8, stage 1 of the window
  frame — nothing is drawn yet). The compositor's sandbox socket
  (`wp_security_context_v1`) now lives in `$XDG_RUNTIME_DIR/vpn-zones/wl-up/`
  (0700, never bound into a zone), and a proxy process listens on the zone's
  socket, the same path as before: each connection of the program gets a
  connection of its own to the restricted socket, through the pinned crate
  `wl-proxy` (`=0.1.4`), which keeps the two id spaces apart. The program sees
  the same globals minus the hidden ones and nothing added: only the protocols
  compiled in pass (the list in `rust/Cargo.toml` is the policy) — not
  `wp_drm_lease_device_v1`, not what security-context exists to hide, not
  NVIDIA's EGLStream or anything else unknown — and a bind to a name the
  connection was never shown is refused. The proxy is confined: not dumpable,
  an allow-list seccomp filter (no open, socket, connect, exec, fork,
  executable memory; killed on anything else), `RLIMIT_NOFILE`/`RLIMIT_DATA`,
  caps on connections, objects and globals, and a client that does not read
  its events is not read either. It never connects anywhere itself: the
  supervisor connects to the restricted listener and hands the descriptor
  over — and only for a process of its own launch: the proxy hands it the
  client's socket, the supervisor asks the kernel who connected
  (`SO_PEERPIDFD`) and passes the connection on only when that process is
  below it, every step of its ancestry read while held by a pidfd. It lives
  while a connection is open (a terminal's child keeps its window), never
  longer than its supervisor (`PR_SET_PDEATHSIG`); after the program exits
  nothing new is accepted, as before; out of descriptors, it rests and accepts
  again. The fallback: a proxy that cannot start leaves the compositor
  listening on the zone's socket itself, as before, with a warning
  (`--no-proxy` asks for that), and if that cannot be registered the program
  is not started — never unrestricted once the compositor has shown it speaks
  the protocol; a proxy that dies takes the program's display, never the
  unrestricted socket. The supervisor makes every connection upstream, so the
  compositor gives every window of the launch the supervisor's pid — the pid
  of the launch's record; it goes by `vz-wl-sandbox` meanwhile, adopts the
  program's orphans, passes SIGTERM, SIGINT and SIGHUP on to the program and
  them (the window menu's "close" and "restart" signal that pid), and
  `vpn-zone focused` and `window-menu` take the network of such a window from
  the supervisor's children, as the kernel says — for a process that runs our
  own `vpn-zone-core` and is a launch on record, not for one that merely took
  the name. Tests: the proxy between a real client library and a fake
  compositor under its own filter; the supervised start in a process of its
  own, with a client of another process beside it refused; a SIGTERM to the
  supervisor ending the program and the orphan it left; a process's ancestry
  through pidfds; VM: through the proxy and straight on sway's restricted
  socket the same globals minus the policy's, the proxy confined and its
  listener out of the zone, a zone process that is not of the launch not
  passed on while a child of it is, a foot window whose pid is the
  supervisor's still named by its zone and program, and the window menu's
  "close" ending foot, then the supervisor, the proxy and the socket.
- **The window menu's key and our windows' rule, written by the module**
  (`programs.vpn-zones.desktop`): `windowMenu.key` in niri's notation,
  `floatWindows` (the launch window and the menu float, by the app id
  `vpn-zone-window`), `niri.enable` writes `~/.config/niri/vpn-zones.kdl` and
  `niri.includeInConfig` appends its `include` to a config.kdl home-manager
  writes as text; `sway.enable` writes `~/.config/sway/vpn-zones.conf`, which
  home-manager's sway module includes by itself. The key's type admits only
  modifier names, `+` and a keysym. CI validates both snippets with niri and
  sway themselves; the VM test presses the key on sway and gets the menu,
  floating.
- **Which zone is the focused window in** (`docs/WINDOW-FRAME.md` §7б, §7в, the
  frame's first step). `vpn-zone focused [--json|--bar|--watch]` asks the
  compositor (niri, sway) for the focused window and its pid, and finds its
  launch up the pid's parents in the registry — or, for a program that
  detached from its launch, its network by its network namespace. `--watch`
  prints a status bar line (waybar's JSON, a class per zone) every time the
  focus moves. `vpn-zone window-menu` is the menu of that window for a key
  binding: pin the program to its network or ask again, close it and start it
  again through the picker, close it, cut its zone off — the last three
  confirmed. It is the launch window in a menu mode (kdialog where the window
  is missing). Nothing is taken from the window's title. VM test: a program in
  a zone opens a window on sway, `focused` names its zone and program, the
  menu comes up and closes having done nothing.
  The window has an app id, `vpn-zone-window`, for a compositor's window rule
  (README: floating in niri).
- **The launch window** (`vpn-zone-window`, the crate `window/`): the picker
  asks about the network and the container in ONE window, side by side,
  instead of two kdialog menus in a row with every entry twice ("… —
  всегда"). "Always" is a checkbox per column. Keyboard: ←/→ or Tab switch the
  column, ↑/↓ or a digit choose, Space ticks "always", Enter starts, Esc
  closes. A container open in another network cannot be chosen with a
  different one; a new sandbox or profile is named in the window. Drawn in
  software (iced with tiny-skia, no GPU context to wait for), light or dark as
  the system is. The picker keeps every decision and takes only what it
  offered back (`rust/src/window.rs` is the contract); where the window is
  missing it asks with kdialog as before. Tests: the picker with a fake window,
  the window's own, and `tests/vm-window.nix` — on a real compositor, with
  screenshots.

### Changed
- **Autostart asks about a program nothing was chosen for**
  (`autostart.unassigned = "ask"`, the new default, the owner's word of
  2026-09-24): the same picker a click shows, with its "always", at the login
  the program first starts at — instead of starting it offline in an empty home
  of its own, where a password manager had no database and a messenger no
  login. What was chosen still starts without a question. `offline` keeps the
  closed variant, and so does a login with no screen to ask on.

### Security
- **A zone's program cannot name itself to the portal**
  (`rust/src/bus_filter.rs` `refused`, LEAK-MODEL §23). xdg-desktop-portal
  1.19+ has `org.freedesktop.host.portal.Registry`: an unsandboxed caller
  registers any application id, once, before its first portal call. The
  portal takes a zone's (and a sandbox's) program for such a caller, and the
  filter refused only the `org.freedesktop.portal.` tree, so the program
  could register as a host application: the portal's dialogs (file chooser,
  screen cast) and notifications would name that application, and the
  permissions the portal keeps for its id would apply. With a registered id
  the Background portal also writes an autostart entry with the caller's
  command on the host — closed already, the filter answers
  `RequestBackground` itself. The whole `org.freedesktop.host.` tree is now
  refused, by interface, so a unique name does not get round it either.
- **A "yes" sooner than a question can be read is a stray key**
  (`rust/src/dialog.rs` `TOO_FAST`, LEAK-MODEL §22). The questions a zone's
  program brings up — the microphone, a launch in another network through
  the broker — are kdialog boxes whose default button is the first, "allow",
  and the new dialog takes the focus: an Enter meant for a chat, at the
  moment the program chose, said yes. An allowing answer within 1.5 s of
  starting kdialog is now a refusal, said in the journal. Questions the
  person opens themselves are unchanged. Next: a dialog of our own with
  "deny" as its default (`docs/PERMISSIONS.md` §9).
- **A screen cast from a zone asks every time** (`rust/src/dbus_wire.rs`
  `sanitized_screencast_sources`, LEAK-MODEL §21). The screen cast portal
  lets a program ask for its choice to be remembered (`persist_mode`); the
  next cast with the token it got back starts WITHOUT the portal's dialog,
  and niri shows nothing while a cast runs. The portal took a zone's program
  for a host application, so the remembered choice was not even tied to the
  zone. The session bus filter now passes `SelectSources` on with the options
  of an allow-list only (`handle_token`, `types`, `multiple`, `cursor_mode`):
  no `persist_mode`, no `restore_token`, nothing a later portal adds. A
  selection it cannot read is refused. Like Android, which asks before every
  screen capture.
- **A hermetic zone's PipeWire is its own, restricted socket**
  (`rust/src/pw_context.rs`, `module/wireplumber/`, LEAK-MODEL §20; the
  owner's decision of 2026-09-25). Every zone got the host's raw
  `pipewire-0`, where `module-access` in its legacy mode makes a client that
  is not a Flatpak unrestricted: it recorded the monitor of any output,
  moved and killed other programs' streams, linked any port to any port —
  around the sound filter and the microphone's switch. A hermetic zone now
  gets only a security context (`PipeWire:Interface:SecurityContext`, v3):
  a helper on the host, as the user, started by the zone's unit beside the
  sound filter (`vpn-zone-core pipewire-context`, the native protocol spoken
  from Rust, no libpipewire), makes the zone's listening socket (0600) and
  hands it to PipeWire with `create(listen_fd, close_fd, props)` — every
  client of it carries `pipewire.sec.engine = "vpn-zone"`, the zone as
  `pipewire.sec.app-id`, the holder's pid as `pipewire.sec.instance-id` and
  `pipewire.access = "restricted"` (never a word of our own: a stock
  WirePlumber grants everything to an access it does not know), properties
  a client cannot change; a pipe's write end is the `close_fd`, so PipeWire
  stops listening when the zone goes. `seal_runtime` binds that socket as
  the zone's `pipewire-0`, and the runtime watcher never binds the host's
  over it, not when PipeWire restarts either — the helper keeps the socket
  and hands the same descriptor to the new daemon. The permissions are a
  WirePlumber policy (`module/wireplumber/policy.lua` and
  `90-vpn-zones.conf`), for WirePlumber 0.5.14 and 0.5.15+ alike: no default
  permission (an `access.rules` entry, and on 0.5.15+ a `select-access` step
  before the config's rules); the core last; its own stream nodes `rwx` and
  their ports `r`, the streams of the zone's other programs `r`, any other
  node of its own (a virtual sink, a filter, a link group) destroyed at once; the host's sinks `r`; capture sources `r`
  only while the zone's microphone is `yes` (the helper publishes the switch
  in the `vpn-zones` metadata every second; revoked, the script breaks the
  links); the `default` metadata `r`; the `client-node` factory `r` — no
  link factory, no adapter or device factory. Links: only WirePlumber's,
  only a zone's stream to a host's sink and a host's source to a zone's
  capture stream on `yes` — never a sink's monitor, never a zone's node with
  anybody else's — a guard in WirePlumber's linking chain and a watchdog on
  every link; a zone's node is never a default device. The script writes
  `vpn-zones.policy = "1"` into that metadata, and only when its access rule
  is in force; without the key the helper does not hand the socket out —
  what connects is closed at once, and the zone has the pulse path only.
  Ordinary zones keep the raw socket (they have `systemd --user`). `ask` is
  a refusal on this path for now: the question is asked on the pulse path.
  The policy: `services.vpn-zones.pipewirePolicy.enable` (NixOS, through
  `services.pipewire.wireplumber.extraScripts`, the fragment as a config
  package — `extraConfig` would quote the feature names, which WirePlumber
  0.5.14 reads with their quotes, and it would not start at all) or
  `programs.vpn-zones.pipewirePolicy` (home-manager without NixOS, the same
  files in `~/.config/wireplumber` and `~/.local/share/wireplumber`; both on
  do not duplicate). `doctor`: a `pipewire` check per hermetic zone (the
  policy in force, or why not), the restricted socket counted as the zone's
  own, the host's raw one a failure in a hermetic zone and a warning in an
  ordinary one or an audio manager — by path and by identity. Tests: the
  messages byte by byte, broken ones an error, the decision, the helper
  against a stand-in daemon (nothing handed out before the marker; the
  listening socket and the pipe after; the pipe broken when the metadata
  goes); VM (`tests/vm-audio.nix`, a new CI job): a real PipeWire and
  WirePlumber with the NixOS module's policy — from the offline zone its
  `pipewire-0` is the context's (after a PipeWire restart too), `pw-dump`
  shows its own streams and the sink but no host stream, no sink port, no
  link, no link factory; it plays; a sink's monitor records zero bytes; the
  microphone is absent on `no`, records on `yes`, and its link breaks on
  `no` mid-recording; a virtual sink it makes is destroyed and never the
  default.
- **The zones' PipeWire policy out of the zones' reach, and tighter**
  (review of the restricted socket, LEAK-MODEL §20). WirePlumber looks for
  scripts in `~/.local/share/wireplumber` before the system's and for
  fragments in `~/.config/wireplumber` first, and the policy the restricted
  socket depends on is such a script: a program in a hermetic zone could
  put its own `vpn-zones/policy.lua` there, marker and all, and at
  WirePlumber's next start every hermetic zone's socket would be handed out
  with everything granted (a `pw-module` component would load native code
  into the host's daemon). `~/.config/pipewire`, `~/.config/wireplumber`,
  `~/.local/share/wireplumber` and `~/.local/state/wireplumber` are now
  entry points of the session: made before a hermetic zone comes up when
  missing, and read-only in it; never granted to a sandbox either. The
  zone's microphone is published before the socket is handed out, on the
  same connection, so WirePlumber has this run's value before any client of
  the zone (the key outlives a helper: a zone brought up on `no` after a
  `yes` recorded until the next tick), right after the metadata is bound,
  and again whenever the metadata says otherwise. `Audio/Duplex` is no
  capture source (WirePlumber gives a duplex node monitor ports: recording
  it was recording the host's playback); the watchdog, deciding by the
  nodes' classes like the guard, refuses it too. A zone's stream that
  claims the graph
  (`node.exclusive`, a forced or locked quantum or rate, `node.driver`) is
  destroyed, when it appears and when its properties change; an exclusive
  or passthrough link of a zone's stream is refused. A zone has at most 128
  clients and 256 nodes. A link whose ends the watchdog does not know yet is
  looked at again when they come, never let through. Documented what
  closing the context does: PipeWire disconnects every client that came
  through it. Tests: the helper against the stand-in daemon (the value at
  once, a stale one put right, published before the context's bind); VM —
  a duplex device records nothing with the microphone on, an earlier run's
  `yes` records nothing in a zone brought up on `no`, and from a hermetic
  zone the four directories cannot be written, missing before or not.
- **The zone's helpers run in the host's user namespace, out of the zone's
  reach through `/proc`** (`rust/src/zone.rs` `Helpers`, LEAK-MODEL §16;
  review 2026-09-25). The holder started the system bus proxy, a hermetic
  zone's session bus proxy and the sound filter as the user — inside the
  zone's user namespace, with the zone programs' very uid and no
  capabilities, and dumpable again after `exec`. The kernel lets such a
  process be read by its peers (`PTRACE_MODE_READ`, which Yama does not
  limit), so a program of any zone (outside a sandbox) could open
  `/proc/<pid>/root` of a helper: the host's file system as the host sees
  it, none of the zone's covers — the unfiltered session bus (then
  `StartTransientUnit`: code on the host, in its network) even from a
  hermetic zone, `pulse/native` around the filter, the compositor's socket,
  the project's state. The unit's own process now starts them before the
  holder goes on, in the host's user namespace, where a zone's programs
  have no `CAP_SYS_PTRACE`; the holder
  no longer supervises them (the unit's process logs a helper's death and
  stops them with the zone). The sound filter also makes itself not dumpable
  first thing, as the bus filter does, and whatever it starts — the
  microphone question's kdialog — is in the host's namespace as well. They
  keep the unit's supplementary groups now (the zone's namespace dropped
  them), which the sound server and the buses do not judge a client by.
  VM: from a zone, `/proc/<pid>/root` of the sound filter, of both proxies
  and of an open question's kdialog is refused, from the host the proxy's
  and the kdialog's read; each is in the host's user namespace.
- **The sound filter passes an allow-list, and a zone no longer records what
  the host plays** (`rust/src/pulse_filter.rs`, LEAK-MODEL §17). It refused
  four commands and passed the rest: a zone could set the default output,
  move another program's stream, change a device's volume, a card's profile
  or port, suspend a device, reach the extensions — and record the monitor of
  any output. Now only what an ordinary program needs passes: the handshake
  (once, protocol 13 or newer, before anything else), playing and recording,
  the control of its own streams, reading about devices, events, the sample
  cache; the volume, mute and info of a stream by its index only for a
  stream the connection made (the filter pairs replies with requests by tag,
  so every tag has to be above the last, as libpulse counts them); anything
  else — a command added to the
  protocol later included — is answered `ERROR`/`ACCESS` and never reaches
  the server. Property lists keep only PulseAudio's descriptive keys
  (`application.*`, `window.*`, `event.*`, `media.name` and its kin):
  pipewire-pulse copies them into the node, where `target.object`,
  `stream.capture.sink` or `media.class` chose what a stream records.
  Recording a monitor — by its name, by an index or a name that reads as
  one (`"0x10"`), by `direct_on_input` — is refused before the server sees
  it; after that the server's own word decides: the reply to a new record
  stream and every move name the source it is linked to, and a monitor there
  (a default source that is one, a fallback, a restored target) ends the
  connection before the reply or any sound reaches the program. A microphone
  and the default source stay allowed. The filter reads a packet only for a
  command it may pass and only after the handshake, and gives up a packet of
  more than 4096 values (its own and its property lists' entries) as
  unreadable: a 16 MiB frame of one-byte values would otherwise have cost the
  host some 800 MiB per connection. VM test: a module load and a
  monitor's recording are answered by the filter and never reach the server,
  a playback stream reaches it without its target, a record stream the
  server links to a monitor loses the connection with nothing heard. Raw
  `pipewire-0` still records a monitor (ROADMAP §17).
- **`vpn-zone doctor`'s probe is no longer open to the zone it checks.**
  Without capabilities it was an ordinary, dumpable process of the zone: a
  program there could read its `/proc/<pid>/environ` — the environment of the
  terminal the doctor was run from — and open its `/proc/<pid>/fd/1`, the pipe
  to the doctor, to write lines of its own ahead of the probe's, or stop it
  and hang the doctor. The probe is now not dumpable before it drops its
  rights, gets no environment but `HOME`, and is waited for 30 s at most and
  read up to 4 MB; an answer that names a check twice is not taken. The text
  report writes out every control character (and bidirectional overrides):
  a file named with an escape sequence in the zone's runtime directory no
  longer reaches the owner's terminal — erasing the `✗` lines, or setting the
  clipboard with OSC 52. `--json` escapes DEL and C1 too.
- **The zone's Wayland directory is read-only in the zone**
  (`vpn-zones/wayland/<zone>`, `rust/src/zone.rs`). It holds the socket of
  every launch of the zone, and it was bound writable: a program of one launch
  could unlink another launch's `wl-sandbox-<pid>` and listen there itself,
  and that launch's next connection — a new window, a dialog — came to it,
  keys and clipboard with it. connect(2) still works; unlink and bind get
  EROFS. `wl-sandbox` makes its sockets through the host's path. VM: from the
  zone a launch's socket cannot be removed nor a file put beside it.
- **The broker holds a peer that has exited by nothing.** `SO_PEERPIDFD`
  answering ESRCH (the peer has gone) used to fall back to a pidfd opened by
  the peer's number — whoever had it by then. Only a kernel without the option
  (`ENOPROTOOPT`) falls back now; the helper is shared with the Wayland proxy
  (`sys::peer_pidfd`).
- **Third review round: a zone loses sight of the project's own state.** A
  program in a zone without a sandbox has the home, and the project's state
  lay in it: the raw xdg-dbus-proxy socket behind the zone's bus filter (a
  connection past the portal allow-list), `zone.pid`/`zone.start` (the broker
  took a namespace for whatever zone those files named — a launch in another
  zone, or on the host, without a question), the locks, the pins, and every
  zone's private key. The zone's mount namespace now covers
  `~/.local/state/vpn-zones` with a tmpfs and binds back only the throwaway
  containers' layers (writable) and the launch registry (read-only);
  `~/.config/vpn-zones` and `~/.local/share/vpn-zones` are read-only there.
  System-zone commands get the same cover. **Zones up before the update have
  to be restarted.**
- **The Nix daemon is out of a zone's reach, unless the zone is let**
  (`vpn-zone nix-daemon <zone> on`, or `programs.vpn-zones.nixDaemon`): it
  builds and fetches in the host's network, and a fixed-output derivation
  fetches any address a program names — from any zone, an offline one too.
  **A zone where `nix-shell` or `nix build` is used has to be let before it
  is restarted.**
- **`vpn-zone status --json`** names, for each zone, `nix_daemon` and
  `host_files_writable` with their source, as `hermetic` and `x11`.
- **In a hermetic zone, what the host runs from the home is read-only**
  (owner, 2026-09-25): autostart, user units, launcher entries, D-Bus
  services, the shells' and compositors' configs, `~/.ssh`, browsers'
  native-messaging hosts. The session's entry points are created when missing,
  so that there is something to cover. A zone that has to write there is let
  (`vpn-zone host-files <zone> writable`, `programs.vpn-zones.hostFilesWritable`).
  home-manager's links in the home itself cannot be covered by a mount — the
  sandbox is what protects those.
- **`vpn-zones-off` and turning the emergency key take a password at the
  machine too** (owner, 2026-09-25): a line a zone's program slips into the
  shell's startup would otherwise switch the protection off at the next login
  on the seat. Turning it back on, and the key back, need none there.
- **The bus filter reads the end of the authentication as the proxy does.**
  It took only an exact `BEGIN\r\n`; xdg-dbus-proxy (like dbus-daemon) also
  takes `BEGIN` followed by a blank and anything. After such a line the proxy
  applied its rules to messages the filter still passed on unread — OpenURI to
  the host's portal among them. Now the filter follows the proxy's own rules,
  refuses the lines the proxy would refuse and passes the end on as the plain
  `BEGIN`. VM test with a raw client.
- **Programs in a zone keep the user's own group only.** They kept the
  session's supplementary groups: `libvirtd` and `docker` start things in the
  host's network for their members, `input` reads every key pressed.
  `profile-run` sheds them in the zone's user namespace (`nsenter
  --keep-caps` for every zone launch now); the system tier's commands keep the
  account's own group too — an allow-list instead of a list of groups to drop.
- **Egress:** the system tunnel's mark lets out only UDP from a socket with no
  owner or root's (a program able to mark its own socket went anywhere);
  IGMP, MLD and router solicitations go to multicast only, neighbour
  discovery with hop limit 255; in `strict` a `forward` chain keeps routed
  guests (docker's and libvirt's bridges) to the local network.
- **A plain system zone does not reach the host itself**: a host table refuses
  its pasta the host's own addresses, which the kernel delivers over `lo`
  past every firewall.
- **An OpenConnect zone needs its uplink filter**: for a userspace client it
  is the only thing keeping it to its gateway, so the zone does not come up
  without it.
- **The broker**: never "the same zone" for the host's network by name;
  "always" is not offered for a command with options; the question shows every
  word on its own line, without text-reordering characters, and a command too
  long to show whole is refused rather than cut.
- **Sound and camera devices out of every zone's reach.** logind gives the
  session's user an ACL on `/dev/snd/*` and `/dev/video*`, and a program in a
  zone is that user: it opened the microphone's capture device directly, past
  PipeWire and any permission. `/dev/snd` is covered in every zone (sound goes
  through the pulse filter and PipeWire); cameras (`/dev/video*`,
  `/dev/media*`, `/dev/v4l`) are `/dev/null` there, including one plugged in
  later, unless the zone is let (`vpn-zone camera <zone> on`,
  `programs.vpn-zones.camera`; `camera` in `status --json`).
- **`/run/systemd` by an allow-list in every zone** (and for the system
  tier's commands): systemd's services answer over varlink there, open to
  everyone — `io.systemd.Hostname` the machine's name, model and id,
  `io.systemd.Network` its interfaces and addresses — past the system bus
  filter. A tmpfs over it, with the journal's sockets, `system/` and logind's
  state bound back. dhcpcd's unprivileged socket and sshd's unix socket
  (`/run/ssh-unix-local`, a login on the host for a key in `~/.ssh`) are
  hidden. Found by the doctor's socket inventory; a clean hermetic zone now
  names none.
- **Input methods by their portals only.** A zone's bus let programs talk
  to `org.fcitx.Fcitx5`, fcitx5's whole controller: `Configure` starts a
  program on the host, `OpenX11Connection("host:0")` has the host's fcitx5
  open a TCP connection anywhere, and `SetConfig` switches on cloud pinyin,
  which fetches from the host's network. IBus runs nothing for a client, but
  its private bus is a socket by path in `~/.cache/ibus`, past the bus rules.
  Now only `org.freedesktop.portal.IBus` and `org.freedesktop.portal.Fcitx`
  (sandboxes get them too), `~/.cache/ibus` and `~/.config/ibus` are hidden in
  a zone, and its programs get `IBUS_USE_PORTAL=1` — typing goes as in
  Flatpak.
- **Notifications from a zone reach the host's daemon without what points
  anywhere.** The daemon runs on the host: a link in the text is opened there,
  an icon or an image by URL may be fetched there, `desktop-entry` activates
  that application on a click — past the door OpenURI is. The bus filter
  rewrites `Notify`: only `b`, `i`, `u` stay in the text, an icon by URL is
  dropped, the hints keep an allow-list (urgency, category, image data, a
  local image path, sound name …); the portal's `AddNotification` loses
  `markup-body`. VM test with a daemon that records what it gets.
- **`vpn-zones-on` fails when the egress policy does not load** — zones come
  back all the same, but "on" without the policy is not said to be on.
- The passt edit checks where it lands (the flow's `connect()` right after,
  its reset close by, a `cancel:`), so a reshuffled release fails the build
  instead of resetting another branch.
- **The sound filter closes a connection whose server offers a shared ring
  buffer** (`ENABLE_SRBCHANNEL`): after it, commands would travel past the
  filter. pipewire-pulse never offers one; a PulseAudio server would, and then
  a zone gets no sound rather than an unfiltered one.
- **Smaller**: PipeWire's unrestricted `pipewire-0-manager` is never bound
  into a zone; io_uring and userfaultfd answer ENOSYS in the sandbox; the TTY
  console's `x` and `k` take the key twice; `vpn-zone gc` signals through a
  pidfd; the runtime watcher does not follow a link a program put in its way;
  a sandbox cannot be granted a shell's init file or direnv's, docker's or
  containers' configuration.
- **The TTY console drops keys pressed before its menu is up.** Keys typed
  while it waited for the tunnel, left over from the shell that just ended, or
  a terminal's answer to something a program printed were read as the menu's
  choice — `x` switches vpn-zones off, `k` turns the emergency key. The menu
  flushes the terminal's input before it shows itself. It also waits for the
  tunnel once per console: back from a shell, it says how things are at once.
- **pasta resets what it cannot bind to the zone's interface** (review of
  2026-09-25). Between an interface going away and the watcher killing pasta,
  pasta connected TCP unbound — by the host's routes, with the host's address
  (an ISP ending a PPPoE session, a VPN server dropping a system client is
  enough). The pasta both modules install is built with a small edit that
  resets such a flow instead; it is applied by meaning, not as a diff, so it
  fits passt releases that differ, and fails the build loudly where it does
  not.
- **Second review round, launcher entries and the picker:** an autostart entry
  with `X-GNOME-Autostart-enabled=false` is taken over (systemd's generator,
  which starts autostart under niri and sway, does not know the key and ran
  it around the picker), the key kept for GNOME; a menu editor's "deleted"
  stub under a system entry's name is taken over with its flags and given
  back as it was (xdg-open and GLib went past it to the system entry); a
  localised `Exec[ru]` is dropped from autostart entries too; the launch
  window starts on the pinned network when "always" is ticked for it; a new
  profile that cannot be made starts the program in its own sandbox; the
  window menu cuts more invisible characters from a window's own name and
  shows no markup through kdialog.
- **Second review round, the module and the uplink:** a certificate file with
  a private key in it is refused by the option's type, before it is copied to
  the store; container names the runtime reserves (`__…`, `main`, `own`,
  `ask`, `pinmain`) and bad `defaults.container` values are refused; custom
  `xdg.dataHome`/`configHome` are refused with a message (the interception
  lives in the default ones); `niri.includeInConfig` needs a config.kdl
  home-manager writes as text; the broker starts its own binary from the store,
  not the profile's `vpn-zone` (a link a program with the home could
  repoint); a sandbox is never granted browsers' native-messaging hosts,
  user tmpfiles, more compositors' and shells' configs, pipewire and
  wireplumber configs, git's, KDE service menus or file managers' scripts;
  the uplink namespace (where OpenConnect runs) sees neither the system bus,
  nor the session's runtime directory, nor the host's `/tmp`.
- **The sound server through a filter** (review of 2026-09-25). Every zone,
  the hermetic and `offline` ones too, got the host's `pulse/native` — where
  a client may `LOAD_MODULE` `module-tunnel-sink`, `module-rtp-send` or
  `module-native-protocol-tcp` and make the HOST's sound server connect out,
  or listen, in the host's network. The holder now starts `pulse-filter` on
  the host and binds its socket as the zone's `pulse/native`: the protocol's
  frames pass whole, with their descriptors, except `LOAD_MODULE`,
  `UNLOAD_MODULE` and `KILL_CLIENT`, answered `ERROR`/`ACCESS`. VM test with a
  stand-in server that sees what reaches it.
- **The zone's sockets are bound only as what they are.** The filters' and
  the system bus proxy's sockets live in the zone's directory, which is the
  user's: a symlink put there in time gave the zone the host's own system or
  session bus. They are bound through a descriptor opened without following
  links and checked to be the user's socket.
- **A container's roots stay the container's.** The trust layer compared the
  NSS databases' paths as written: a sandboxed program that made `.pki` or
  `.mozilla` a link to the host's own had the host's browsers trust the
  container's roots. Paths are compared resolved now.
- **Second review round, D-Bus:** the portal's network monitor and proxy
  resolver are answered by the filter (the zone's network up and direct):
  `CanReach` had the host look up and try any name in its own network; the
  trash is no longer among what passes; the link opener drops
  `NIXOS_XDG_OPEN_USE_PORTAL`, with which xdg-open handed a link to the
  portal over the session bus — the host's, in an ordinary zone.
- **Second review round, the system tier and configs:** a config's keys and
  section names are read the way wg reads them, whitespace dropped — `Listen
  Port` and `[Inter face]` passed our filters as something else and wg took
  them for `ListenPort` and `[Interface]`; polkit's "no password" also
  requires the asking process to be in a login session's own scope (a unit the
  user's manager starts was taken for the display session); an uplink is given
  only when the rule keeping user zones out of the system zone is in, for the
  bridge group; an empty `uplink` stops the zone and the option is typed; a
  declared user can take over a config somebody else added on the spot; a
  command that ignores SIGTERM after its client left is killed after 5 s; the
  service's descriptors are closed on kernels before 5.11 too; groups that open
  host daemons (docker, libvirtd, podman, lxd, incus-admin) are dropped from a
  system zone's command; a parse error shows a key only when it is a plain word.
- **Second review round (2026-09-25), the launch path:** the zone entered is
  checked from inside — `profile-run` compares its own network namespace with
  the one `vpn-zone run` checked, since `nsenter` finds the zone again by a
  number, later; a zone without the holder's start note is not up (zones up
  since before the update are restarted once); the start notes of finished
  launches stay while a record names them; the broker refuses a request that
  looks like the host's (the host never needs it), shows the chosen container
  in its question and keeps it in "always"; `vpn-zone rm` also drops the
  broker's "always" answers for the zone; the window menu names a program
  only from the user's own launches.
- **The portals are asked only for what they would ask the user about**
  (review of 2026-09-25). xdg-desktop-portal knows its caller by the process
  on the other end of its connection — our proxy, outside the sandbox and the
  zone's mounts — and finds no `/.flatpak-info` there: every program of a
  hermetic zone or a sandbox was a HOST application to it. A host application
  gets without a dialog what a Flatpak is asked about: the dynamic launcher
  installs a launcher of the caller's making and starts it on the host, in the
  host's network; location, camera, a non-interactive screenshot, the Secret
  portal's key come the same way. The bus filter now lets through only named
  portal interfaces (file chooser, file transfer, settings, notifications,
  inhibit, network and memory monitors, proxy resolver, print, trash,
  screencast, account — and OpenURI, Email, Background, which it answers
  itself) and answers the rest, a portal added later included, with
  AccessDenied; a call that names no interface is refused too. The sandbox's
  `vpnzone.app.<id>` never reached the portal for the same reason; giving
  sandboxes their identity with the portals (the proxy inside the sandbox, as
  Flatpak runs it) is the next step. VM test: the dynamic launcher refused
  from a hermetic zone.
- **Only a throwaway container of ours can be joined.** `--tmp-profile
  --join <dir>` took any existing directory for a throwaway layer — which is
  erased behind its last tenant; a directory named by a request through the
  broker, or by a slip, would have gone with it.
- **What says "alive" means it** (review of 2026-09-24): `check`,
  `status --json` and `doctor` took any handshake line for a live tunnel — an
  hours-old one of a dead tunnel too; now a tunnel `vpn-zone watch` found dead
  in this run of the zone is not alive. A zone through a system zone whose
  tunnel says nothing is "disconnected", not its own link's "connected"; the
  previous run's status is removed when a zone starts.
- **The uplink namespace does not see the host's resolvers**: OpenConnect runs
  there, and a name it looked up (a redirect, a gateway list) went to the
  host's resolved over its socket, in the host's network.
- **`DNS =` takes addresses only**: wg-quick's search domains became
  `nameserver` lines, and a list of domains only left no resolver at all.
- **Declared settings are applied whatever `xdg.configHome` is.** They were
  written below `xdg.configHome` and read from `~/.config`: with a custom one,
  the declared network bindings of containers silently did not apply.
  `containers.<n>.network` and `defaults.network` are typed to a network name.
- **A zone through an interface of the host goes down when the interface goes
  away** (review of 2026-09-24). pasta binds every socket to the interface —
  and when that fails because the interface is gone, it only notes it in its
  debug log and connects the TCP socket unbound: by the host's routes, with
  the host's address (passt's `tcp_bind_outbound`). The holder of such a zone,
  and a system zone's uplink, now watch the interface over rtnetlink and kill
  pasta the moment it is deleted or renamed; a zone whose interface cannot be
  watched does not come up. VM test: the interface deleted under a running
  zone, the zone down within seconds.
- **The system tier, from the review of 2026-09-24.** Nothing there let a user
  do more than their own, but:
  - **every `vpn-zone-sys` command was hung up after 5 s** — the request
    timeout stayed on the connection, and the watcher took it for the client
    leaving (the TTY console's shell included). Cleared once the request is
    in; only the end of the stream or a reset ends the command;
  - a command in a system zone **reached this service's socket** and could
    ask for another zone: `/run/vpn-zones` is covered and the `vpn-zones`
    group dropped from its groups;
  - it **saw the host's `/tmp`** (X11, tmux, singleton sockets that trust the
    user's uid) **and the Nix daemon** (fetches in the host's network): it gets
    its own `/tmp`, `/var/tmp`, `/dev/shm`, and no daemon socket;
  - the switch-off and emergency-key polkit rules asked nobody from anywhere:
    no password from the local active session, a password from elsewhere (ssh,
    cron, a zone's command with the system bus);
  - fail closed: an `uplink` that names no interface stops the zone instead of
    going out by the host's routes; no `vpn-zones-bridge` group — no uplink,
    rather than one into the system zone; a declared zone does not use a
    config added on the spot under its name by somebody not among its users;
  - a config added on the spot loses `ListenPort` (the socket is the host's —
    port 53 was possible); parse errors show a line's key, never its value, in
    root's journal; the command gets no descriptor of the service but 0–2.
- **What a zone asks for is a file name, and not the user's launch.** The app
  id the broker passes on from a zone was a path in the registry
  (`/run/user/…`, `../..` — a file rewritten on the host); it is a file name
  now. A launch asked for from inside a zone is marked, and the picker's
  "already running — start it there" follows only the user's own launches: a
  program in a zone could start something under the id `firefox` and have the
  next click on Firefox go to its network without a question.
- **The picker never falls back to the least safe row.** A remembered network
  that is no longer offered (a zone removed after `vpn-zone default` named it)
  used to leave the first row marked — the host's network; a remembered
  container that is gone left the main profile marked. They start on
  `offline` and on the program's own sandbox now; `vpn-zone default` refuses
  a zone that does not exist, `vpn-zone rm` clears a default that named it. A
  new sandbox that cannot be made starts the program in its own sandbox, not
  in the main profile, and says so. Container names the menus use as tags
  (`pinmain`, `__fs__`, anything with `:`) are refused.
- **Launcher entries: deleted ones, localised commands, deep folders.** A
  user entry "deleted" by a menu editor (`Hidden=true`) is still what
  xdg-open runs when `mimeapps.list` names it — it is taken over now; a
  localised `Exec[ru]=` was copied into our entries past the picker and is
  dropped like `Exec`; Wine's entries are found at any depth, not three
  folders down.
- **Small ones from the same review:** a window's own name is shown in quotes
  and without bidi characters; notify-send gets `--`; a zone name cannot
  start with a dash.
- **A link with no handler opens nothing, instead of a browser around the
  picker.** Links of sandboxes and hermetic zones are opened with xdg-open in
  the zone; for a scheme with no handler it ran `$BROWSER` or the first of
  its own list (firefox, chromium, …) by itself — past the picker, with the
  main profile, in the network the link came from. The opener now runs it
  with `BROWSER=false`.
- **The portals by name, the sandbox's app id in a namespace of our own, no
  background requests** (found by a review on 2026-09-24). The bus of a
  sandbox and of a hermetic zone let through `org.freedesktop.portal.*` — a
  subtree with `org.freedesktop.portal.Flatpak` in it, the portal that starts
  processes outside the caller's sandbox. Only the desktop and the document
  portals are let through now, by name. The portals know a program by the
  `name=` of its `/.flatpak-info` and keep what the user allowed under it; the
  name was the program's own id, which a program started into a zone can
  choose — `org.mozilla.firefox` would have inherited an installed Flatpak's
  camera, location, screencast or Secret grants. It is `vpnzone.app.<id>` now
  (grants given to sandboxed programs before are asked again once).
  `Background.RequestBackground`, with which the portal writes an autostart
  entry on the host, is refused by the filter.
- **The broker refuses what it cannot place** (found by a review on
  2026-09-24). The one door out of a hermetic zone learnt the asking zone from
  `/proc/<peer pid>/ns/net` after reading the request — and a peer it could not
  place was taken for the host and started without a question, `unconfined`
  included. A program that asked and exited before the broker looked (or asked
  from a namespace of its own) had its command run on the host, in the host's
  network. The peer is now pinned when the connection is taken — the kernel's
  pidfd of the very process that connected (`SO_PEERPIDFD`), a pidfd opened at
  once on older kernels —, its namespace read only while that process lives,
  and anything that is not the host, a zone or a system zone is refused. A
  system zone asking is a person's question, never "the same zone" as a user
  zone of its name.
- **The broker asks one question at a time, and never "always" for a shell.**
  "Always" was remembered per program, and any program of the store counted:
  one "always" for `sh`, `env` or `python3` let every command behind it
  through. Shells, interpreters and wrappers are never remembered now. A
  request that needs a question while one is open is refused, not queued —
  a stream of dialogs is how a "yes" is got by accident. The command in the
  question is shown on one line, without markup.
- **A zone is entered only when it is ready.** `zone.pid` appears as soon as
  the namespaces exist, before the host's resolvers are hidden, the system bus
  filtered, the runtime sealed and the zone's resolv.conf bound; a launch
  that came then (a second autostart, a double click) copied that half-built
  mount tree into its container or sandbox and kept the host's resolv.conf for
  good. `vpn-zone run` now waits for `ready` too.
- **A sandbox is never granted what the host runs by itself**: launcher
  entries, autostart, user units, D-Bus services, `~/.local/bin`, the PATH
  shims, the environment, the compositors' and shells' configs, `~/.ssh`,
  `~/.gnupg`, home-manager's and nix's state — nor anything above them. A
  file written there by a sandboxed program was code the session started for
  it, outside the sandbox and the zone.
- **`vpn-zone lock` says where it holds.** The lock is kept by the broker, the
  one door of a hermetic zone; a zone that is not hermetic has
  `systemd --user` in reach, and the lock there promised what it could not
  keep. Locking such a zone now warns and says how to make it hermetic.
- **Process marks carry the boot.** The start time counts from boot, and
  `zone.start` and the registry's marks outlive a reboot: a mark is now the
  start time with the boot's id, and one from before a reboot matches nothing.
- **A pid is not a process: the registry and the zones keep start times.** The
  launch registry is on disk, outlives a reboot and is swept lazily, so after
  a reboot (or once numbers come round in a long session) a record's pid
  belonged to somebody else — and the picker, taking the program for running,
  started a click into its old network WITHOUT asking, `unconfined` included.
  `vpn-zone run` now notes the start time of each launch
  (`.running/.started/<pid>`); what a record makes happen without a question
  (the picker's "already running — start it there", the zone of a window)
  needs it to match. `zone.pid` gets `zone.start` the same way: a stopped
  zone whose number went to another process is not "up" — `vpn-zone run`
  would have entered that process's namespaces, the host's network among
  them. And right before the `exec`, a zone whose process is in the host's own
  network namespace is refused. Records and zones from before the update
  count by their pid as before; a zone restarted after it gets the check.
- **The zone of a window is the kernel's word** (`vpn-zone focused`,
  `window-menu`, found in review on the day they were added). The network is
  the network namespace of the window's own process against the host's and the
  zones'; the registry only adds the container and the program, and only for
  a launch that is certainly still that process and in that network. A window
  in the host's namespace shows as the host's whatever a file says. The menu
  signals the program through a pidfd opened before it shows, not by a number
  that can change hands while it is open; the bar line escapes Pango markup,
  and a program's app id is shown cut clean of control characters.
- **A sandboxed program's links open in its zone, not through the host's
  portal** (`docs/LEAK-MODEL.md` §2). A program in a sandbox sees
  `/.flatpak-info`, so GTK, Qt, Firefox and `xdg-open` open a link with the
  portal's `OpenURI` — and the portal, on the host, handed it to the default
  browser in the host's network or wherever that browser already ran, with
  nobody asked. The sandbox's session bus now goes through `vpn-zone-core
  bus-filter` in front of `xdg-dbus-proxy`: it answers `OpenURI` itself, the
  way the portal would, and opens the link with `xdg-open` in the zone,
  outside the sandbox — from where it takes the door every link from a zone
  takes, the picker and, for another network, the broker's question. The call
  is recognised by method and interface, not by destination. `file:` links,
  `OpenFile`, `OpenDirectory` and `ComposeEmail` are answered as cancelled for
  now. The tools manifest gains `opener` (`xdg-utils`' `xdg-open`).
  A hermetic zone's own session bus gets the same filter, for programs that
  call the portal without a sandbox (libportal, GTK4 with portals): the zone's
  app namespace starts it as the user, the zone gets ITS socket as `bus` (no
  filter, no bus), and a link goes to the broker as "open it in this very
  zone", which the broker starts without a question. The zone holder takes
  `--opener`. Zones up before the update need a restart.
  A refusal is not silent: a file (`OpenFile`, a `file:` link) or a mail the
  filter did not open shows a notification saying why — at most one in 30
  seconds, so a program cannot flood the desktop with them.
- **A hermetic zone has `/tmp`, `/var/tmp` and `/dev/shm` of its own**
  (`docs/LEAK-MODEL.md` §15). The host's `/tmp` held listening sockets nobody
  meant for a zone — a tmux server, whose `run-shell` runs a command on the
  host in the host's network, a VPN client's IPC to a root service,
  single-instance sockets — and `/dev/shm` other programs' shared memory and
  JACK's sockets. Now each is an empty tmpfs in the zone, as Flatpak gives an
  app; a file the host puts into `/tmp` is not seen in there, and the zone's
  `/tmp` is memory, emptied when the zone goes down. Ordinary zones share the
  host's `/tmp` as before, like the rest of the session (§1).
- **A sandbox's bus filter is no longer in `/tmp`.** Its socket lived in the
  `/tmp` every zone without a sandbox shares with the host: a program there
  could connect to the filter of a sandbox in another network and talk on the
  bus as that program. It is now in `$XDG_RUNTIME_DIR/vpn-zones/sandbox/` — in
  a zone the zone's own runtime directory, which no other zone sees. Without
  such a directory the sandbox runs without a session bus rather than with a
  filter in `/tmp`. **Zones up before the update need a restart** (`vpn-zone
  down` / `up`): the directory is made when the zone starts, and until then
  their sandboxes run without a session bus.
- **Throwaway containers moved to `~/.local/state/vpn-zones/.throwaway/`** — on
  a disk, as before, but out of `/tmp`, which a hermetic zone no longer shares.
  `gc` and the picker still find the ones started before the update in `/tmp`.
- **`doctor`: `tmp-sockets`** — the sockets a zone sees in `/tmp`, `/var/tmp`
  and `/dev/shm`. VM test: the evil host's tmux server, a listening socket, an
  abstract one and shared memory, none of them reachable from a hermetic zone.
- **A console program in a system zone (`vpn-zone-sys`) could reach the
  session through `/proc`.** Its own tmpfs hid the session's sockets where they
  lie, but the command ran in the host's user namespace, and the kernel lets
  the same user walk into another process's file system view:
  `/proc/<pid>/root` of any process of the session led to the compositor's IPC
  (whose `spawn` runs on the host, around the tunnel) and the session bus. The
  command now gets a user namespace of its own, the user mapped onto itself —
  the wall user zones already stand behind (`docs/LEAK-MODEL.md` §16); files of
  other users, root included, are seen as `nobody` inside. VM tests for both
  tiers: a socket in the session's runtime directory is reached through
  `/proc` from the host and from neither kind of zone.

### Fixed
- **A flaky proxy test**: `when_the_compositor_goes_the_client_loses_its_display`
  wrote its request after the proxy may already have closed the client
  (EPIPE on a loaded runner). It only checks now that nothing comes back.
- **`vpn-zone watch` does not carry a verdict over a restart**: a zone
  restarted between two looks inherited "dead" and read so while idle.
- **A plain system zone with an uplink needs its own `dns`**: the default
  resolvers are the primary network's, and names meant for one network went
  out through the other.
- **`vpn-zone run offline -- …` works without the picker.** The zone with no
  network was created only by the picker, on demand; typed by hand before the
  picker had ever made it, the launch found no zone. `run` creates it the same
  way now.
- **A sandbox in a hermetic zone has a session bus again.** Its own
  `xdg-dbus-proxy` sat on top of the zone's, and xdg-dbus-proxy cannot be
  stacked: the inner one's own calls carry serials the outer one refuses
  ("Invalid client serial: Exceeds maximum value"), so every connection was
  dropped during authentication — no portals, notifications or tray icon for
  a sandboxed program in a hermetic zone. Found by the new VM test. In a
  hermetic zone the sandbox's bus filter now goes straight onto the zone's
  filtered bus (recognised from the mount table), and the zone's rules — a
  sandbox's plus input methods, media keys and the screensaver inhibitor —
  are the ones in force.
- **Entries in subdirectories are intercepted** (owner, 2026-09-24: Wine's
  programs started with no network dialog). Wine puts the entry of every
  program it installs at `~/.local/share/applications/wine/Programs/…`, and
  the interception read only the top of each directory: such a program ran in
  the host's network, around the picker (`docs/LEAK-MODEL.md` §11). Directories
  are now walked four levels deep, entries named by their desktop-file ID as
  the menu specification says (`wine/Programs/X.desktop` is
  `wine-Programs-X.desktop`): the user's are taken over where they lie and
  given back there, a system one is shadowed by that name from the top of the
  user's directory. Symlinked and hidden directories are not entered. The
  path unit also watches `wine/Programs`.
- **`vpn-zone-gui` is in `PATH`.** The windows were reachable only from their
  menu entries, by a store path; a configurator opening "VPN zone containers"
  by name (`vpn-zone-gui containers`) or a person in a terminal got
  `No such file or directory`. It now comes as a two-line wrapper, like
  `vpn-zone` and `vpn-zone-pick`.
- **A home of its own looks like the desktop.** A program in a private home —
  its own container, or started at login before anything was chosen for it —
  got the toolkit's light defaults: the colours, GTK's settings and the icon
  themes live in the real home (owner, 2026-09-24: KeePassXC started at login
  and Claude Desktop in its container were white while the desktop is dark).
  The sandbox now binds them read-only, as Flathub's KDE and GTK builds get
  `xdg-config/kdeglobals:ro`: `kdeglobals`, KDE's defaults, qt5ct/qt6ct,
  Kvantum, fontconfig, GTK's settings and style sheets (not its bookmarks),
  icon and cursor themes, fonts. A path that resolves into the state of this
  project is left out. A theme changed while the program runs reaches it at
  its next start: a file replaced on disk stays the old one under a bind.
- **Tray icons in hermetic zones and containers.** Electron (Claude Desktop,
  Discord) and Qt (Telegram and its forks) register their icon as
  `org.kde.StatusNotifierItem-<pid>-<n>` and show none when they may not own
  that name — and the filter did not let them: xdg-dbus-proxy has only
  `org.kde.*`-style wildcards, and owning all of `org.kde.*` would own
  KWallet's name too. The proxy now carries a small patch
  (`module/patches/xdg-dbus-proxy-own-prefix.patch`): `--own=NAME-*` lets a
  program take `NAME-<letters, digits, _ and ->` and nothing more — no seeing
  or talking to other programs' tray items. Checked in the VM test and by hand
  against a private bus: the icon's name taken, `org.kde.kwalletd6` refused,
  the tray host's calls reach the program.

### Changed (behaviour — read before updating)
- **Zones are hermetic by default** (`docs/HERMETICITY.md` §7 C): with no
  setting of its own a zone has no `systemd --user`, its session bus goes
  through the filter, and a launch in another network goes through the
  broker, which asks. The ordinary mode let any program in a zone have the
  host's session start a process outside it, around its tunnel; the kernel
  never let the zone's own processes out, but a helper outside did.
  The way back is explicit: `programs.vpn-zones.hermetic.default = false`,
  a zone in `hermetic.exceptions`, `vpn-zone hermetic --default off` or
  `vpn-zone hermetic <zone> off`. What a hermetic zone does not have yet:
  bus permissions from Flathub manifests and a Secret Service of its own —
  programs that keep their login in the keyring (Electron ones among them)
  do not reach it; give such a zone an exception until then.

### Fixed
- The broker is socket-activated (`vpn-zone-broker.socket`), and every zone
  wants its socket. It used to be a service wanted by `default.target`: when
  home-manager put its unit in place after the user manager had reached that
  target (a switch, or a first boot), it was not started until the next login
  — and a hermetic zone's one door out was missing (red in CI).

### Added
- The broker's question has a third answer, **always**: remembered as zone →
  network → program (`~/.config/vpn-zones/broker-always`), offered only for a
  program of the store — what a zone cannot replace. `docs/HERMETICITY.md`
  §3.

### Security (a review of the system tier, 2026-09-23)
- A program in any user zone, hermetic ones included, reached the system
  tier's service socket (`/run/vpn-zones/sysrun.sock`): it could add a plain
  zone and run itself there, or attach a system zone's way out to namespaces
  of its own — out around its zone's tunnel. `/run/vpn-zones` is now hidden in
  every user zone; a way out through a system zone is taken from a zone's
  uid 0 only; adding zones is for `services.vpn-zones.system.users` only
  (as documented), and a zone the host's own services go through never has
  its config replaced by a request. `docs/LEAK-MODEL.md` §14.
- A user zone through a system zone could reach services listening in the
  system zone: its pasta now runs with the group `vpn-zones-bridge`, whose
  packets to the system zone's own addresses are refused.
- The system-zone service: 16 connections per user, 5 s to send a request;
  the follow loop re-checks the user and the zone's kind before re-attaching;
  namespaces are checked for their kind (`NS_GET_NSTYPE`).
- `strict`: DHCP ports are let out for the system's users only.
- The egress table is replaced with `add` + `delete table` instead of
  `destroy` (nft 1.0.8 / Linux 6.3 only): a policy that did not load left the
  host open.
- `host.dns`: resolved's LLMNR and mDNS off by default; the DNS forwarder has
  an overall deadline per query and per TCP connection and does not panic
  when no thread can be had. Remaining channels are listed in
  `docs/SYSTEM.md` §9, §9c.

### Added (system tier)
- A system zone through one interface of the host:
  `zones.<zone>.uplink = "<interface>"`. A tunnel zone gets an uplink
  namespace of its own, `vzu-<zone>`, behind pasta bound to the interface,
  and its tunnel is born there; a plain zone's pasta is bound to it. Out by
  that interface or not at all. `system_networks[].uplink` in
  `status --json`. `docs/SYSTEM.md` §4a, `tests/vm-uplink.nix`.

### Fixed
- `tests/vm-bridge.nix` listed the system zone's processes with `ps` per pid
  under errexit, and one ending in between failed the test (red once on
  main).

### Changed (system tier)
- A user zone through a system zone follows the system zone being made anew
  (its namespace unit restarted, vpn-zones off and on): the service starts
  its pasta in the new namespace once the way out there is up, with no
  restart of the user zone; in between the zone has no way out at all.

### Added
- A user zone through a system zone (`docs/SYSTEM.md` §7b): `[SystemZone]
  Name = <zone>`, or `vpn-zone add <zone> --system <system zone>`. No tunnel
  of its own: the system-zone service starts pasta in the system zone's
  network, as the user, attached to the user zone — one VPN, one tunnel, for
  services and programs, graphical ones included, with everything a user
  zone has. `vpn-zone add` with a config whose key is a system zone's makes
  such a zone by itself instead of a second tunnel. `status --json`: kind
  `system-zone` and a new key `system_zone` on every network; the picker
  names the system zone. `tests/vm-bridge.nix`.

### Security
- `host.dns` with NetworkManager and resolved: NetworkManager's
  `systemd-resolved` key (true by default) still sent every connection's
  resolvers to resolved under `dns = "none"`, so part of the host's names
  could go to the router around the zone. Now `dns = "default"`,
  `rc-manager = "unmanaged"`, `systemd-resolved = false`; with networkd, a
  network that would hand resolved its resolvers does not build. dhcpcd's
  `nohook resolv.conf` landed inside an `interface` block and held for one
  interface only: the hook is now skipped from `/etc/dhcpcd.enter-hook`. A
  NetworkManager host in `tests/vm-host.nix` checks it, and no link of any
  test host may have a resolver of its own.

### Changed (system tier)
- A plain zone's resolvers are the router's, as the host knows them
  (NetworkManager's copy, resolved's upstreams, /etc/resolv.conf), followed
  as the network changes; the public ones only when the host knows none.
  The host's DNS forwarder does the same when vpn-zones are off.

### Added (system tier)
- The host's names through a zone: `host.dns = "<zone>"`. A forwarder
  (`vpn-zone-core dns-forward`) gets UDP and TCP sockets on 127.0.0.60:53
  from systemd in the host's network and asks from the zone's; resolved (or
  /etc/resolv.conf) points there alone, DHCP's resolvers are ignored. Off, it
  asks the same addresses from the host. `zones.<z>.dns`: a zone's own
  resolvers. `docs/SYSTEM.md` §9c.

### Added (system tier)
- `egress.mode = "strict"`: the host itself loses the internet too — root
  and the system's users keep the local network (`egress.localNetworks`,
  checked when the system is built) and DHCP. `host.nix` and `host.time` put
  the Nix daemon and systemd-timesyncd into a zone (a plain one is
  "directly", a VPN one hides them); the daemon does not wait for the tunnel.
  NetworkManager's connectivity check is turned off under `strict`; `nixbld`
  is no longer allowed by default there. Build warnings name what `strict`
  would cut off. `docs/SYSTEM.md` §9b, `tests/vm-host.nix`.

### Changed
- The namespace unit of a system zone (`vpn-zone-system-ns@`) has no default
  dependencies (after the local file systems and tmpfiles only), so early-boot services can be
  attached to a zone.

### Added (system tier)
- The off switch: `vpn-zones-off` turns vpn-zones off entirely with no
  rebuild and no network — the policy's table goes, attached services restart
  on the host's network, zones stop, and a flag in `/var/lib/vpn-zones` keeps
  it so across reboots; `vpn-zones-on` turns it back. Plain systemd units, no
  binary of ours; `services.vpn-zones.system.switchGroup` (`wheel`) may use
  them without a password; `[x]` in the TTY console; `vpnzones=off` on the
  kernel command line for one boot. `docs/SYSTEM.md` §9a.

### Changed
- Services are attached to system zones by a systemd generator (a drop-in in
  `/run`), not in their unit definitions, so the switch can detach them.

### Fixed
- The user-tier VM test waits for the broker instead of racing it.

### Security
- The host egress policy fails closed when this project's binary fails: its
  restriction is printed when the system is built and loaded by `nft` alone;
  `vpn-zone-core egress allow` only adds allowances afterwards, and its failure
  leaves the host more closed, never open. The emergency key closes the host
  again from the same file. New verbs `egress print` and `egress allow`.

### Added (system tier)
- One VPN, added once: `vpn-zone-sys --add <zone> <config.conf>` (or
  `--plain`) makes a system zone on the spot — no rebuild, no root for the
  user — and the same private key again answers which zone it already is
  instead of a second tunnel. `vpn-zone-sys --up <zone>`.
  `services.vpn-zones.system.users`: who may add zones.
- Rescue paths: the emergency key deletes the policy's table with `nft` alone;
  `vpnzones.egress=off` on the kernel command line keeps the policy from
  loading. `docs/SYSTEM.md` §9a.

### Changed
- System zones are instances of templates: `vpn-zone-system-ns@<zone>` and
  `vpn-zone-system@<zone>`; the holder reads a zone's settings itself.
- The TTY console brings a zone up through the system-zone service, not polkit.

### Added (system tier)
- The TTY console: `services.vpn-zones.system.console`. Logging in on a text
  console lands in a small menu with a network already — a terminal in the
  console's system zone with one key, the plain fallback zone when the VPN
  does not come up, an admin tool, the emergency key, the plain console. Shown
  in interactive login shells on a virtual terminal only, for the zone's users;
  every failure ends in the ordinary shell. The zones' users may start their
  zones (polkit). `rust/src/console.rs`, `docs/SYSTEM.md` §7a.

### Added (system tier)
- Plain system zones: `services.vpn-zones.system.zones.<name>.kind = "plain"` —
  a namespace of its own that goes out through the host's network by pasta
  (as the system user `vpn-zones-plain`), not encrypted, with the host's
  loopback and port forwarding shut. The way a program goes out directly once
  the host egress policy is enforced, and the TTY console's fallback when the
  VPN cannot come up. `system_networks[].kind` is `plain` for them.

### Added (system tier, ROADMAP M10 stage 5)
- The host without a network of its own: `services.vpn-zones.system.egress`
  (`audit` by default, `enforce`). An nftables table of its own lets out root,
  system and dynamic users, the uplinks of user zones (the first ids of
  `/etc/subuid`/`/etc/subgid`), system zones' tunnels (by a mark: their kernel
  socket has no owner) and the named users and groups; a user's program
  outside every zone is logged as `vpn-zones-egress: … UID=`, and refused under
  `enforce`. Survives a firewall that flushes every table. An emergency key,
  `vpn-zones-egress-open.service`, lifts it for 15 minutes; `wheel` may turn it
  (polkit, which the module turns on). `rust/src/egress.rs`, `docs/SYSTEM.md` §9.

### Changed
- A system zone's tunnel marks its encrypted packets with `FwMark = 0x767a`,
  replacing any `FwMark` of the config.

### Added (system tier, ROADMAP M10 stage 4)
- `vpn-zone-sys <zone> [--] <command>`: a user's console program in a system
  zone, for the users in `services.vpn-zones.system.zones.<zone>.users`. A
  socket-activated service (`vpn-zone-sysrun@`, one unit per launch) learns who
  asks from the kernel, enters the zone, hides the host's resolvers, the system
  bus and the session's sockets, drops to the user with `NO_NEW_PRIVS` and runs
  the command; the pty is the client's own. `rust/src/sysrun.rs`,
  `docs/SYSTEM.md` §7.

### Security (system tier)
- Services in a system zone get the zone's `nsswitch.conf` (`hosts: files dns`,
  written by `ns-up`) and no `/run/avahi-daemon`, as user zones have had: a
  `.local` name went to the host's LAN through nss-mdns.

### Added (system tier, ROADMAP M10 — not built or run yet)
- `nixosModules.default` (`module/nixos.nix`): system zones held by systemd
  from boot — `services.vpn-zones.system.zones.<name>` — and services and NixOS
  containers attached to them (`…system.services.<unit>.zone`,
  `…system.containers.<name>.zone`). Optional; without it everything stays
  rootless. Design: `docs/SYSTEM.md`; the target picture:
  `docs/ARCHITECTURE.md`.
- `vpn-zone-core system-zone ns-up|ns-down|up|down <name>` (`rust/src/system.rs`):
  the namespace `/run/netns/vz-<name>` with `lo` and the second echelon; the
  tunnel created in the host's namespace and moved in as `awg0`; the zone's
  resolv.conf written in place; `READY=1` to systemd; the status mirror in
  `/run/vpn-zones/system/<name>/` for the group `vpn-zones`.
- `vpn-zone status --json`: a top-level `system_networks` array (additive,
  schema 1).
- A service in a system zone gets `/run/nscd`, resolved's varlink socket and by
  default the system bus hidden; a NixOS container gets its own user namespace
  and no access to the host's Nix daemon socket, which nixpkgs binds into every
  container and through which the host downloads whatever it is asked to.
- `tests/vm-system.nix` and a `vm-system` CI job.

### Changed
- The crate's derivation moved to `package.nix`, shared by both modules. Same
  text, same store path.

### Security (compositor sockets, LEAK-MODEL §13)
- No zone gets the compositor's own `wayland-*` socket or the IPC of niri,
  sway, Hyprland or i3 any more — through them a program in a zone could have
  the compositor spawn a process on the host, or type into a host terminal
  with a virtual keyboard. Every zone's runtime directory is a tmpfs with
  entries bound back: a hermetic zone keeps pipewire, pulse and doc; an
  ordinary zone everything else, the session bus and `systemd --user`
  included. Entries the host creates later (a restarted pipewire or dbus) are
  bound in by a watcher; refused names stay refused.
- `wl-sandbox` wraps the whole launch and runs on the host; the restricted
  socket lives in `$XDG_RUNTIME_DIR/vpn-zones/wayland/<zone>/` and
  `WAYLAND_DISPLAY` points there. `fs-sandbox` now gets that socket instead of
  the compositor's own one.
- `vpn-zone doctor`: `wayland-raw` and `compositor-ipc` checks; `session-bus`
  is reported filtered only when the bound bus is the zone's proxy.

### Changed (compositor restriction in zones)
- In a zone the Wayland restriction always applies: the built-in allowlist,
  `~/.config/vpn-zones/wayland-allow` and `vpn-zone wayland-sandbox off` apply
  to `unconfined` launches only. A screenshot tool or a clipboard manager that
  needs the full protocols has to run unconfined. With a compositor without
  `wp_security_context_v1` a program in a zone gets no Wayland at all.
- `NIRI_SOCKET`, `SWAYSOCK`, `I3SOCK`, `HYPRLAND_INSTANCE_SIGNATURE` are
  dropped from launches into a zone. `wl-sandbox` takes `--zone <zone>`.

### Changed (kill exit codes)
- `vpn-zone kill` exit codes are a contract now: 0 cut off, 1 programs killed
  but the zone not down, 2 the zone is not up, 3 refused (nothing touched).
  "Not up" and "refused" were both 1.

### Added (grants with a term)
- `vpn-zone container grant sb:<name> <dir> --for 30m|2h|7d` and a term
  choice in the GUI. A grant past its term is absent from every launch; for
  programs already running a user timer runs `vpn-zone container expire`,
  which detaches the directory in their mount namespaces. `revoke` now does
  that at once too, instead of "from the next launch".
- Journal events `grant`, `revoke`, `grant-expired`; `status --json` and
  `container show --json`: `permissions.paths[]` gains `expires` (additive).

### Added (cut a zone off)
- `vpn-zone kill <zone>` and the «Оборвать VPN-зону» launcher entry
  (`vpn-zone-gui kill`): every program in the zone's network namespace is
  frozen, the zone goes down, the frozen programs are killed — for a
  remote-access session that has to end now. The zone's own processes are
  left to `systemctl stop`; signals go through pidfds; a "zone" whose
  namespace is the host's is refused. Recorded in the journal as `kill`.

### Added (unconfined in sight)
- A journal of what was let out of containment: every launch into
  `unconfined` (`launch-unconfined`: app, container, program, pid) and every
  decision of the broker (`broker`: origin zone, target, app, started or
  refused and why). JSON lines in `~/.local/state/vpn-zones/.journal` (0600,
  rotated at 1 MiB into `.journal.1`); `vpn-zone journal [--json] [<N>]`
  reads it (`{"schema_version": 1, "events": [...]}`).
- `status --bar`: programs running unconfined right now are marked in the text
  (`⚠N`) and named in the tooltip; the object gains `"unconfined": N`
  (additive; `class` is unchanged).

### Changed (breaking, with the old name kept)
- The built-in network `direct` is now `unconfined`: the name says that nothing
  of a zone is around the program — no VPN, the host's resolver, session bus,
  `systemd --user` and X server. `direct` stays an alias everywhere a network
  name is read — `vpn-zone run`, `vpn-zone default`, `container set … network`,
  `defaults.network` and `containers.<n>.network` in Nix, pins, `.last`,
  settings and registry records written before — and is never written again.
  The picker and the GUI call it «Без ограничений — сеть хоста, без VPN и без
  изоляции зоны».
- `status --json` (schema_version 1): the built-in entry of `networks[]` is
  `{"name": "unconfined", "kind": "unconfined", "aliases": ["direct"], …}`,
  every entry has `aliases` (additive), and `defaults.network.value`,
  `containers[].network.value`, `apps[].network.value` and the live launches'
  `network` say `unconfined` where they said `direct`. A consumer matching
  `direct` must accept `unconfined` (or read `aliases`).
- Migration: a zone the user had named `unconfined` is no longer entered — a
  launch into it is refused instead of silently using the host's network, the
  picker does not offer it and `vpn-zone doctor` fails on it. Rename its
  directory in `~/.local/state/vpn-zones/`. `vpn-zone add` refuses the name.

### Added (hermetic switches)
- `programs.vpn-zones.hermetic.default` and `hermetic.exceptions` (zones set
  opposite to the default; the default is required with them), and locally
  `vpn-zone hermetic --default on|off` and
  `vpn-zone hermetic <zone> on|off|default`. The default is still off.
- `status --json`: `defaults.hermetic` (additive); `networks[].hermetic` now
  names `nix` when the value comes from the module.

### Changed
- `vpn-zone hermetic <zone> off` writes `off` into the zone's marker instead of
  removing it, so that it holds against a default that is on; `default`
  removes it. A marker left by the prototype (empty) still means on.

### Added (egress marker)
- `status --json` carries `uplink_owner`: the host uid and gid every zone's way
  out runs under (the zone's uid 0, the start of the user's subordinate
  ranges), for a host egress policy matching `meta skuid` (additive).

### Added (hermetic zones — prototype, off by default)
- `vpn-zone hermetic <zone> on|off` (takes effect at the zone's next start):
  the zone's runtime directory is a tmpfs of its own with only the Wayland,
  PipeWire and PulseAudio sockets and the document portal bound back; the
  session bus is a filter (portals, notifications, tray, MPRIS, IBus/fcitx,
  the screensaver inhibitor — not `systemd1`, not the Secret Service);
  `systemd --user` is out of reach. A launch out of such a zone goes through
  the broker (`vpn-zone-broker` user service): into the same zone at once,
  into another network only after a person says yes, never from a locked
  zone. `status --json` networks carry `hermetic` as `{value, source}`;
  `doctor` reports the session bus as filtered. The owner's decision C, as the
  prototype that is proven before it becomes the default.

### Added (X11 per zone)
- `vpn-zone x11 <zone> on|off` and `programs.vpn-zones.zoneX11 = [ names ]`:
  every program launched into such a zone gets an X server of its own
  (`x11-run`), without any container — Steam in a zone for someone who runs
  zones only. The host's X server stays out of reach. `status --json`
  networks carry `x11` as `{value, source}` (`null` for `direct` and
  `offline`'s built-in entry; additive).

### Security (X11 closed in zones)
- A zone hides `/tmp/.X11-unix` behind a tmpfs of its own, and a launch into a
  zone carries no `DISPLAY` or `XAUTHORITY`: the host's X server — every
  client of which sees the windows, the keyboard and the clipboard of all the
  others — and the X servers of other zones are out of reach (the owner's
  decision A). A container with `x11` — `vpn-zone container set <c> x11 on` or
  `programs.vpn-zones.containers.<name>.permissions.x11` — gets an
  `xwayland-satellite` of its own in zones (`vpn-zone-core x11-run`, started
  inside `wl-sandbox` and taken down with the program); a sandbox is told the
  same and starts its own. `container show --json` carries `x11` as
  `{value, source}` (additive). **Behaviour change:** X11-only programs in a
  zone (Steam, some Electron builds) need a container with `x11`.

### Security (the system bus in zones is filtered)
- Every zone gets its own `xdg-dbus-proxy` in front of the system bus, bound
  over `/run/dbus/system_bus_socket` in the zone's mount namespace: UPower
  whole, login1 only `Inhibit` and reading properties; NetworkManager,
  hostname1, resolve1, machined and timedate1 are filtered out (the owner's
  decision B2). A zone whose proxy cannot start has no system bus at all
  (tmpfs over `/run/dbus`); a proxy that dies leaves the zone without one.
  `zone-holder` takes `--dbus-proxy`. `doctor` reports the system bus as
  filtered or closed. **Behaviour change:** NetworkManager applets and
  anything asking hostname1 inside a zone stop getting answers.

### Added (JSON)
- `status --json` networks carry `interface`: the host interface of a
  `host-interface` network, `null` for every other kind (additive, schema
  version 1). `docs/CONTAINERS.md` §9 now states the keys to join on:
  containers by `selector`, networks by `name`, programs by launcher key.

### Added (PATH shims, opt-in)
- `programs.vpn-zones.pathShims.enable` (off by default): for every program
  assigned to a container, `sync` writes `~/.local/share/vpn-zones/bin/<program>`,
  which goes through the picker like a click on the entry, and the directory is
  put on the session's PATH. The shim calls the real program found outside its
  own directory, never itself; a file of that name that is not a shim is left
  alone. A convenience, not a boundary.

### Changed (a machine-id of the sandbox's own)
- A sandbox no longer shows the host's `/etc/machine-id`, one identifier shared
  by every zone and sandbox of the machine: a named sandbox gets one of its own,
  kept in its directory, and a throwaway sandbox a new one at every launch.
  **Behaviour change:** programs that register a device by machine-id (some
  launchers and sync clients) see a new device once per named sandbox.

### Added (containers in the GUI)
- A «Контейнеры VPN-зон» launcher entry (`vpn-zone-gui containers`): pick a
  container, then change its network, merge it into another container of the
  same kind (asking again before foreign root certificates are accepted), or
  grant a home of its own a directory from a chooser and take one back. Every
  change goes through `vpn-zone container`, whose refusals are shown as they
  are.

### Added (tunnel watch)
- `vpn-zone watch [--json]`, run every minute by a user timer
  (`programs.vpn-zones.tunnelWatch.enable`, on by default): a tunnel that sends
  into silence — the transmitted counter grows, the received one does not, and
  the last handshake is older than 180 s or never happened — is dead after two
  looks in a row, and a notification says so once; another one says when it
  answers again. OpenConnect and host-interface zones are judged by their
  mirror's `connected`/`disconnected`.
- `status --json` networks carry `handshake_age_s`, `rx_bytes` and `tx_bytes`
  (additive, schema version 1).
- `vpn-zone status --bar`: one JSON line for a status bar (waybar's
  `return-type: json`): the zones that are up, a dead tunnel marked, and a
  class of `none`, `up` or `dead`. Reads only the mirrors and the watcher's
  memory, so a bar can poll it often.
- The picker's network menu says "— туннель не отвечает" next to a zone the
  watcher found dead, and names a host-interface network "Через интерфейс: …
  (без шифрования)" instead of calling it a VPN.

### Fixed (a granted directory that does not exist)
- A sandbox granted `~/Downloads`, `~/Documents` or `~/Pictures` that does not
  exist no longer fails to start: the directory is bound with `--bind-try`, and
  the launch says which one is missing. Nothing is created in the real home.

### Added (networks through an interface of the host)
- A zone whose config has a `[HostInterface]` section (`Interface =`, optional
  literal `DNS =`) goes out through that interface of the host and nothing
  else: no uplink, pasta attached to the app namespace with every socket bound
  to the interface (`--outbound-if4/-if6`), its interface named `awg0` so the
  zone's filter, `doctor` and `check` apply unchanged, no port forwarding, an
  address of its own (`10.255.255.253/30`). A missing interface is a zone that
  refuses to come up. Not encrypted by the zone: `status --json` reports the
  kind `host-interface` (the owner's decision of 2026-09-17).

### Security (pasta's port forwarding shut)
- The uplink's pasta is started with `-t none -u none -T none -U none
  --no-map-gw`. Its defaults bound every port of the uplink — the tunnel's own
  UDP socket — on every address of the host and forwarded it in, offered every
  port of the host's loopback on the uplink's loopback (which the uplink's
  filter accepts), and mapped the gateway address to the host's loopback. The
  tunnel's own flows need none of it.

### Changed (lossless launcher keys, with migration)
- **The memory key of a launcher entry no longer loses characters.** Two
  entries whose names differed only in characters outside `[A-Za-z0-9._-]`
  (`Игра` and `Мама`, `a b` and `a_b`) shared one key — one network pin, one
  container, one sandbox home — and the second program silently went where the
  first had been sent. Such a key now carries the FNV-1a hash of the name
  (`Zen_Browser-a5ffb3fa`); plain ASCII ids do not change. **State migration:**
  the first `sync` moves pins, last choices, labels, file permissions and the
  own sandbox of a key that belonged to one entry to its new key; memory of a
  key that several entries shared is dropped, and those programs ask again.
  Declared `containers.<name>.apps`, `container assign` and `launch` use the
  same keys (`docs/LAUNCHERS.md` §3.4).

### Changed (web apps are children of their browser)
- An entry that opens a web app of a Chromium-family browser (`--app-id=`,
  `--app=`) is launched under the id of that browser's entry, like a Steam game
  under Steam's: the running browser opens the window in its own network and
  profile, so a pin of the web app's own promised a choice nobody could honour.
  No clones and no label of its own; without a browser entry it stays a
  program of its own.

### Added (doctor)
- `vpn-zone doctor [<zone>…] [--json]`: system readiness (user namespaces,
  `newuidmap`, subordinate ids, `/dev/net/tun`, the tools of the manifest), the
  context it runs in (a zone, a sandbox), and a probe run INSIDE every zone that
  is up — only `lo` and `awg0`, default routes into the tunnel only, `hosts:
  files dns`, no host resolver socket in reach — plus the tunnel's liveness.
  The channels `docs/LEAK-MODEL.md` lists as open (session bus, `systemd
  --user`, system bus, X11) are reported as warnings every time. Exit code 1
  when a promised property does not hold; `--json` carries `schema_version`
  and a level per check.

### Changed (D-Bus activation goes through the picker)
- A `DBusActivatable=true` program intercepted by the picker now also gets a
  shadow session service in `~/.local/share/dbus-1/services/` with the same bus
  name, starting it through the picker: activation by name (`gapplication
  launch`, notification actions, "open with", other programs) started it in the
  host's network, uncontained. Only intercepted entries with well-formed names;
  a user's own service file is never overwritten; `mode off` removes ours.
  `vpn-zone-core sync` takes an optional fifth argument, `systemctl`, to reload
  the session bus when a shadow changed (`docs/CONTAINERS.md` §5.3).

### Added (launch by id)
- `vpn-zone launch <id> [-- <arguments>]`: a launcher entry started through the
  picker by its id, the way a click starts it — for compositor key bindings
  (`spawn "vpn-zone" "launch" "firefox"`) and scripts. The program's own entry
  is used (a taken-over one from its backup, our picker entries skipped), field
  codes are filled like a launcher fills them, `VPN_ZONE_DRYRUN=1` prints the
  command, and the shells complete the ids (`docs/CONTAINERS.md` §5.1).

### Changed (XDG autostart goes through the picker)
- **The user's `~/.config/autostart` entries are taken over in place**, like
  the user's launcher entries: a program that switched its own autostart on
  started at login in the host's network, uncontained. Now it starts where it
  was put — its pinned or assigned container, that container's network or its
  network pin — and what nobody chose is the closed variant: `offline`, a home
  of its own, no dialog of any kind, and a notification saying so. The last
  choice and the global network default are not used unasked. Originals are
  kept in `~/.local/state/vpn-zones/.adopted-autostart/`; `vpn-zone mode off`
  or the new option `programs.vpn-zones.autostart.unassigned = "as-is"` (local
  file `~/.config/vpn-zones/autostart`) gives them back byte for byte.
  Symlinks, disabled entries and `/etc/xdg/autostart` are not touched
  (`docs/CONTAINERS.md` §5.2, the owner's decision of 2026-09-17).

### Added (path grants and merging containers)
- `vpn-zone container grant|revoke sb:<sandbox> <dir>` and
  `programs.vpn-zones.containers.<name>.permissions.paths`: a directory of the
  real home or of a data disk (`/mnt`, `/media`, `/run/media`, `/srv`) seen
  read-write by the programs of a home of their own — a Wine prefix, a Steam
  library. An allow-list: sockets (`/run`, `/tmp`), `/etc`, the home itself and
  the state of vpn-zones (zone keys) are never granted, checked as written and
  as resolved, in the CLI and again by `fs-sandbox` at every launch.
  `container show --json` lists them under `permissions.paths` (additive,
  schema version 1).
- `vpn-zone container merge <from> <into> [--yes]`: containers of one kind are
  merged — what `<into>` has is kept, conflicting versions from `<from>` go to a
  fresh `.merged-from-<from>/`, programs are reassigned, certificates new to
  `<into>` need `--yes`, permissions are not copied, `<from>` is kept. Refused
  while either runs and for containers declared in Nix.

### Changed (invariant: foreign entries in the user's applications directory)
- **Entries programs write into `~/.local/share/applications` are now taken
  over in place** — Steam games, browser web apps, Wine entries and, above
  all, the `userapp-*` entries a browser or a messenger writes when it makes
  itself the default handler. `mimeapps.list` sends links to exactly those
  files, so until now every link opened from a host program started the
  browser uncontained, in the direct network, although the browser's own
  system entry was intercepted. The original bytes are kept in
  `~/.local/state/vpn-zones/.adopted/` before anything is written, the entry is
  rewritten like a picker shadow (`X-VPNZone=adopted`), a program that rewrites
  its entry has it taken over again, and `vpn-zone mode off` or
  `interception.userEntries = "leave"` gives every original back byte for
  byte. Symlinks (home-manager, Nix) are never touched. This changes the
  written invariant "foreign files there are never rewritten"
  (`docs/LAUNCHERS.md` §3.2, the owner's decision of 2026-09-17).
- Desktop sync passes run one at a time (a lock in the state directory) and
  write entries, backups and restored originals through a rename: the path
  unit starts a pass on the very write of another pass, and a pass that read a
  half-written entry kept the fragment as the original.

### Security (a zone's own nsswitch.conf)
- A zone binds its own `/etc/nsswitch.conf`, the host's with `hosts:` reduced
  to `files dns`. Hiding the host's resolver sockets was a list (nscd,
  systemd-resolved, avahi) that the next NSS module talking to a host daemon
  would not be on — `mymachines` already asks machined over the system bus.
  Now no module but the plain resolver is loaded for a name inside a zone, and
  it reads the zone's resolv.conf. Other databases stay as the host has them. A
  failure is a loud warning, like the nftables echelon: the sockets are still
  hidden. Checked in the smoke and VM tests.

### Added (containers as identities: network binding, Nix options, JSON state)
- **A container can be bound to one network**: `vpn-zone container set
  <container> network <network|ask>`. `vpn-zone run` then refuses a bound
  container in any other network (and names the way out), and refuses ANY
  container — bound or not — in a second network while its programs run in a
  first: one identity, one network at a time (`docs/CONTAINERS.md` I1, I2).
  The picker takes a bound container's network as the answer, above a network
  pin. **Behaviour change:** starting a program of a data container in network
  B while another program of the same container runs in A is now refused;
  before, only the same program warned.
- `vpn-zone container list|show|set|assign|unassign`: containers with their
  network, programs and trusted certificates, and where each value comes from.
- `vpn-zone status --json`: the whole state for configuration tools —
  `schema_version` and `{value, source: nix|local|default}` for every
  settable value, plus runtime facts (networks up and alive, running
  programs). `container list|show --json` print parts of it.
- **home-manager options** — `programs.vpn-zones.defaults.{network,container}`,
  `launcher.mode`, `compositorRestriction.enable` and
  `containers.<name>.{home, network, apps, trust.{certificates,
  acknowledgeRisk}}`. The module writes `~/.config/vpn-zones/declared/`; the
  runtime reads it first, and the CLI and the GUI refuse to change a value
  declared there instead of writing a file that would change nothing.
  Declared certificates are checked at BUILD time (exactly one certificate per
  file, `CA:TRUE`); assertions catch a certificate without `acknowledgeRisk`, a
  program assigned to two containers and an unusable container name. The
  activation creates the directories of declared containers.

### Added (extra root certificates per container)
- `vpn-zone trust add|list|rm|reset`: a root certificate — a national CA, a
  corporate inspection root, a test CA — trusted by the programs of ONE data
  container or named sandbox, and by nothing else: not the host, not the
  container next door (`docs/CERTIFICATES.md`). `add` takes exactly one
  certificate with `basicConstraints CA:TRUE`, shows subject, issuer, validity
  and fingerprint with a loud warning and asks for the container's name.
- At launch `profile-run` binds the host's bundle plus the container's roots
  over the file every bundle path resolves to (on NixOS one store file, which
  NSS also reads through p11-kit), points `SSL_CERT_FILE` and its relatives at
  the SYSTEM path so a leaked variable is harmless, and installs the roots into
  the container's own NSS databases with `certutil` — never into one it cannot
  prove to be the container's. A bundle that cannot be laid down stops the
  launch. The manifest gains `openssl` and `certutil`.
- Covered by the smoke test (Ubuntu layout) and the VM test (NixOS store
  layout, p11-kit, and an environment pushed into the user manager).

### Fixed
- `vpn-zone run <zone>` with no command started nothing after the working
  directory fix put `profile-run` between `nsenter` and the program; it starts
  a shell again.

### Deprecated
- **Per-zone launcher clones** (`vpn-zone mode per-zone` and `both`). A clone
  is "this program, in that network" on every click — exactly how one identity
  ends up in two networks — and clones grow as programs × zones. `vpn-zone
  mode`, `vpn-zone sync` in those modes and the GUI settings now say so;
  nothing is removed yet. The replacement is the single intercepted entry and,
  later, per-container entries (`docs/LAUNCHERS.md` §4).

### Changed (design)
- `docs/CONTAINERS.md` and `docs/LAUNCHERS.md` carry the owner's decisions of
  2026-09-17: a container's network changes explicitly and can be a host
  interface as well as a zone, every program gets a home of its own with a way
  to merge two containers, entries in the user's applications directory are
  taken over in place, unassigned autostart starts offline with a
  notification, and the JSON state carries `schema_version` and the origin of
  every value.

### Added (design proposals, not implemented)
- `docs/CONTAINERS.md` (+ `.ru.md`): "everything in containers by default" —
  a container as one identity with exactly one network, interception of
  launches outside the launcher, the limits of what is possible without root,
  module options and a `--json` state schema for configuration tools.
- `docs/LAUNCHERS.md` (+ `.ru.md`): how launcher entries are generated and
  launched, the problems found (including handlers hidden with `NoDisplay` and
  foreign entries in the user directory that bypass the picker), and a
  proposal for retiring per-zone clones.
- `docs/CERTIFICATES.md` (+ `.ru.md`): extra root certificates trusted by the
  chosen containers only — never by the host or another container.
- `docs/LEAK-MODEL.md`: launches around the picker and trusted roots as
  channels, with the invariants the implementation must hold.

### Fixed (launches around the picker through hidden handlers; Steam games)
- **Links and files opened through a hidden handler started the program
  around the picker.** Entries with `NoDisplay=true` were skipped as a whole,
  and those are exactly the ones URL and file associations go through
  (`okularApplication_pdf`, `codium-url-handler`, …): the program started
  without its container, in the host's network. Such entries are now
  intercepted — kept hidden, never cloned — under the id of the visible entry
  of the same program. A hidden system helper with no program of its own in
  the menu is left alone.
- **Steam game entries are no longer treated as programs.** An entry whose
  command hands a URL to a program that another visible entry starts and
  claims the scheme of (`Exec=steam steam://rungameid/…` next to
  `steam.desktop`) is a child: no per-zone clones (the menu no longer grows as
  games × zones), and in picker mode it launches under the client's id, so the
  click is routed by the running client and the conflict check sees one
  program. Stale clones of such entries are swept by the next sync.

### Fixed (`direct` dropped the container, the sandbox and the compositor restriction)
- **Choosing "Прямой интернет" in the picker silently threw away every layer
  but the network.** The picker became the command itself for `direct`, so
  what `vpn-zone run` adds on the way never happened: the container or
  filesystem sandbox that had just been chosen, pinned or set as the default
  (`default-profile own` included) was not applied — the program got the whole
  `$HOME` — the Wayland restriction was not applied although it is on by
  default, and no record reached the launch registry, so "already running in
  another network" never knew about programs in the direct network. From
  inside a LOCKED zone the picker's own `systemd-run` also went straight past
  the lock. `direct` now goes through `vpn-zone run direct` like every other
  network; only the namespace step differs. A container there gets a user and
  mount namespace of its own from `unshare --map-current-user --keep-caps
  --mount` (no network namespace — direct is the host's network), so a data
  container works with `direct` for the first time instead of being ignored.
  Covered by unit tests of the new `entry_argv`, the picker scenarios and a
  smoke step that checks the layer, the host netns and the private userns.
- A program opened through delegation (a link clicked in a zone) carried
  `VPN_ZONE_DELEGATED=1` for the rest of its life, so the NEXT link clicked in
  it skipped the delegation and died in `nsenter` with "reassociate to
  namespaces failed". The guard is now removed from the environment once it has
  been checked.
- `vpn-zone add` refuses the names `direct` and `offline`: they are the
  picker's built-in choices, and a zone called `direct` could never be entered.
- **A program started into a zone opened in `/` instead of where it was
  started from** — a terminal showed `/` in its prompt. `nsenter` does
  `chdir("/")` when it joins a mount namespace. Every launch that enters a
  namespace now ends in `vpn-zone-core profile-run --cwd <dir>` (with an empty
  layer directory for the main profile), which changes into the caller's
  directory AFTER stacking the container's layers — `nsenter --wd` would have
  pinned the program to the directory under the overlay — and falls back to
  `$HOME` and `/` when that directory does not exist in the zone's mount tree.
  `profile-run` accepts the new optional leading `--cwd`; older command lines
  parse as before.
- **Two launcher entries for one single-instance binary did not see each
  other** in the "already running in another network" check: a Steam game's
  shortcut and Steam, firefox and its private-window entry, two Telegram
  variants. The registry key is the launcher id, so the second launch handed
  its work to the process already up — in that process's network — without a
  word. Every record is now also filed under the binary name
  (`.running/<container>/.by-binary/<binary>`, swept by `gc`), and the warning
  checks both. Routing a click on a running program still goes by the id only.
  When what is handed over is a link (`steam://…`, `https://…`) the warning
  says so, instead of promising that "the window will open".

### Added (a second kind of zone: OpenConnect)
- **A zone can now be carried by the `openconnect` client instead of a kernel
  tunnel** — Cisco AnyConnect and ocserv by default, and through `Protocol =`
  also GlobalProtect, Pulse, F5, Fortinet and Array (ROADMAP M4). A config with
  an `[OpenConnect]` section makes such a zone; everything else about a zone is
  unchanged, which is the whole point: the corporate VPN lives inside it, an RDP
  client runs in it, and the host never sees the tunnel
  (`rust/src/openconnect.rs`, `rust/src/zone.rs`).
- **The wall stands where it stood.** The client runs in the uplink namespace,
  creates its tun there through `/dev/net/tun` and runs `vpn-zone-core
  oc-script` as its `--script`; the script moves that tun into the app
  namespace and writes down what the gateway said, and the app namespace
  configures it with the same code a WireGuard zone uses. The TLS session, the
  gateway's address and every packet still wrapped in it stay one namespace up.
  A tun device and the descriptor attached to it are separate things, so the
  client goes on working after the interface has left its namespace — the same
  property WireGuard's UDP socket has, reached from the other side.
- No root and no kernel module: `TUNSETIFF` asks for `CAP_NET_ADMIN` in the
  user namespace that OWNS the network namespace, and inside the zone's own
  user namespace we are uid 0. All the device node needs to be is `crw-rw-rw-`.
- **What such a zone deliberately does not do**, all of it for one reason — a
  zone routes everything into the tunnel and has no second interface to route
  anything else through: split tunnelling (`CISCO_SPLIT_INC_*` is ignored and
  counted in the journal), split DNS, IPv6 (not even requested:
  `--disable-ipv6`), and interactive 2FA/OTP (a zone has no terminal to ask on,
  so the client runs `--non-inter`). Each is written down in
  `docs/LEAK-MODEL.md` with the reasoning rather than left to be discovered.
- **There is no way to spell "trust anything".** `ServerCert =` is a fingerprint
  pin (`pin-sha256:`/`sha256:`/`sha1:`, checked for being one) and without it
  the system CA store decides — that is the whole set of options. `Args =` is
  an allowlist of flags in `--flag=value` shape only, and it contains neither
  `--no-system-trust` nor `--allow-insecure-crypto`; nor `--script`,
  `--csd-wrapper` or `--external-browser`, which would replace the thing that
  puts the tunnel behind the wall or run a program of the server's choosing.
- Two more things a config cannot spell. `ServerCert` takes `pin-sha256:` or
  `sha256:` but **not** `sha1:`, which `openconnect` itself accepts: a pin is the
  whole trust decision for a zone that has one, and SHA-1 has not been
  collision-resistant for years. And the client is started with an environment
  built from scratch rather than inherited — `openconnect` honours
  `https_proxy` and its relatives, and a zone should not be one stray session
  variable away from talking to a proxy instead of its gateway. Four variables
  survive, each for a written reason: `PATH`, `HOME` and
  `SSL_CERT_FILE`/`NIX_SSL_CERT_FILE`, which is where the system CA store is.
- `PasswordFile =` must be absolute, non-empty and readable by nobody else
  (0600, checked at `vpn-zone add` and again at start). It is read once, in the
  uplink, and handed to the client on stdin — never on a command line
  (`/proc/<pid>/cmdline` is world readable) and never in the environment.
- Fail-closed, point by point: the gateway is resolved in the host's network
  before any namespace exists and handed over with `--resolve`, so nothing looks
  a name up from a namespace that has no resolver; the uplink's nftables rule is
  `ip daddr <gateway> accept` and nothing else; the client is spawned with
  `PR_SET_PDEATHSIG` so it cannot outlive the namespace it holds; the uplink
  waits on the client instead of parking, so the client's exit takes the whole
  zone down; and `disconnect` tears nothing down because the device dies with
  the client's descriptor and takes the app namespace's only route with it.
- The CI smoke test now runs a real ocserv on the runner with a certificate and
  a password generated on the fly, puts an OpenConnect zone in front of it and
  asserts the same invariants as for a WireGuard zone — exactly two links in the
  app namespace, both routes into the tunnel, the gateway's resolvers and search
  domain, no tunnel left in the uplink — plus a TCP connection through the
  tunnel and "kill the client, the zone is gone".

### Fixed (DNS leak: the host's resolvers were reachable from inside a zone)
- **Every name looked up inside a zone could be resolved by the HOST's
  systemd-resolved, around the tunnel.** nss-resolve talks varlink over
  `/run/systemd/resolve/io.systemd.Resolve`, a unix socket that no route and
  no packet filter can stop, and NixOS puts `resolve` ahead of `dns` in
  `nsswitch.conf` — so with resolved enabled this was the path of every
  lookup, while the traffic itself correctly went through the tunnel. Measured
  on a live zone: a browser leak test named the user's real ISP as the
  resolver while `curl ifconfig.me` in the same zone showed the VPN's address.
  The zone now hides every directory holding a host resolver's socket behind
  an empty tmpfs of its own — nscd/nsncd (as before), systemd-resolved and
  avahi (nss-mdns) — and a failure to do so takes the zone down instead of
  bringing it up leaking (`rust/src/zone.rs`, `hide_host_resolvers`).
- The hiding now happens **before** the offline branch: an offline zone used
  to keep the host's resolver sockets, which is a way out of a zone whose
  entire point is that there is none — a name is a channel, and data can be
  spelled into one.
- The zone's `resolv.conf` bind mount follows the symlink chain by hand and
  creates the file it lands on when it is missing. On NixOS the target is
  `/run/systemd/resolve/stub-resolv.conf`, i.e. inside the tmpfs that has just
  hidden resolved: without this the mount would fail with a bare ENOENT and
  take the zone with it (`sys::link_target`).
- The filesystem sandbox passes in the resolv.conf **file** and no longer its
  directory: `--ro-bind-try /run/systemd/resolve` handed every sandboxed
  program the host resolver's socket. Names still resolve inside; the socket
  does not come with them (`rust/src/fs_sandbox.rs`).
- Regression coverage in the VM test: the machine now runs systemd-resolved
  with a resolver of its own answering `leaktest.internal` with an address the
  tunnel's resolver never returns, so one `getent` inside the zone says whose
  resolver answered. Asserted for a live tunnel and for an offline zone, plus
  "the host's own resolution is untouched".

### Added
- A NixOS VM test (`tests/vm.nix`): a qemu machine with a real systemd user
  session and the home-manager module, plus a second VM acting as a live
  WireGuard peer. Covers what the CI smoke cannot — `vpn-zone up/down` through
  the `vpn-zone@` unit, the unit autostart inside `vpn-zone run`, the picker's
  offline branch, a real handshake/`vpn-zone check`, DNS through the tunnel,
  and a tcpdump leak watch on the uplink. Pins are shared with the harness via
  `tests/pins.nix`.
- AmneziaWG coverage in the VM test: both VMs now load the out-of-tree
  `amneziawg` kernel module, so the zone holder takes its ordinary `ip link
  add … type amneziawg` branch instead of the wireguard fallback (which stays
  covered by the CI smoke, whose runner has no such module). Asserted on a
  plain config against a stock WireGuard peer (wire compatibility), and on a
  new zone with real obfuscation — Jc/Jmin/Jmax, S1/S2, H1–H4 — against a
  second server interface carrying the same parameters: handshake seen by
  `vpn-zone check`, TCP through the tunnel, and an empty leak capture.

### Added (shell completion)
- Tab completion for zsh and bash, installed by the module. Context-aware:
  zone names where a zone is expected, profile/sandbox names after
  `--profile`/`--sandbox`, subcommands, pinned programs for `forget`, file
  completion where a path belongs. The rules live in the crate as the hidden
  `vpn-zone _complete` verb (a pure, tested function); the shell scripts only
  ask and insert.

### Changed (dialogs name the program)
- The file-access dialog of the sandbox and the "already running in another
  network" warning now name the program with the human-readable label the
  picker remembered (`.labels/<key>`), falling back to the raw id — and the
  access dialog says the name in the question body, not only the window
  title: with two programs starting at once, two anonymous dialogs are how
  permissions get granted to the wrong one. New `--label` flag on
  `vpn-zone-core fs-sandbox`; old invocations without it behave as before.

### Fixed (zone readiness)
- `vpn-zone up` right after a `down` could report «поднята» before the tunnel
  existed, and the unit autostart inside `vpn-zone run` (and the picker) could
  fail instantly with «зона не поднимается»: readiness was judged by the bare
  `ready` file, which survives a stop until the NEXT holder start cleans it
  up. Readiness now requires the marker AND a live zone process. Found by the
  VM test on its first pass over the systemd path.

### Fixed (launch-flow audit of the picker and `run`)
- Pinned sandboxes ("… — always" with a named or per-app sandbox) were erased
  by pin validation on the very next launch.
- Choosing a throwaway container via "Change container…" was silently lost on
  the re-exec: the program opened in the previous persistent container.
- After "Ask for the network again", a separately pinned container was ignored
  for that launch.
- A locked (no-escape) zone dropped `--profile` but not the sandbox flags, so
  opening a link from inside such a zone failed silently.
- Launching through the picker with no graphical session silently did nothing;
  it now falls back to the remembered/default choice with a note on stderr.
- The conflict warning named the wrapper (`wl-sandbox`) instead of the program,
  shared one "don't ask again" key across all sandboxed apps, and the
  delegated launch from inside a zone lost `VPN_ZONE_APPID` (separate
  permission sets and registry entries for the same app).
- A failed `systemctl --user start` or a failed profile/sandbox creation
  killed the whole launch under `set -e` after all dialogs had been answered;
  both now degrade with a message instead.
- Cosmetics: "Change container (now: …)" showed the last choice instead of the
  pinned one; the reset dialog's notification showed the entry key instead of
  the program's name.

### Changed
- **The picker and the GUI are Rust now — THE END OF BASH.** The last two
  pieces of shell logic in the project are gone: the four-hundred-line
  `vpn-zone-pick` and the six `writeShellScriptBin` wrappers behind the launcher
  entries. What replaces them is two more binaries in the crate,
  `vpn-zone-pick` (`rust/src/picker.rs`) and `vpn-zone-gui`
  (`rust/src/gui.rs`), plus the `kdialog`/`notify-send` shapes they share
  (`rust/src/dialog.rs`). Parity is the point, again: the same three levels of
  memory in the same files under `~/.local/state/vpn-zones`, the same menu
  entries in the same order with the same Russian texts, the same
  `VPN_ZONE_ASK` / `VPN_ZONE_PROFILE` hand-over across the re-exec of "⚙
  Сменить контейнер", the same `.desktop` argument shapes (`--id`, `--label`,
  and the legacy leading label), and the same `vpn-zone run` command line at the
  end of it. `module/default.nix` went from 1279 lines to 520 and holds no logic
  at all any more — three two-line wrappers that point `VPN_ZONE_TOOLS` at the
  manifest and `exec` a binary.
  What changed underneath:
  - **the decision is a pure function now.** "Which network, which container"
    is computed from a snapshot of the memory (`Memory` → `net_step`,
    `container_without_dialog`, `Container::from_selector`), so every branch of
    the machine — including all ten fixed in the launch-flow audit above — is a
    test case instead of a click. The menus are pure functions too, asserted
    entry by entry, because their ORDER is what a person navigates by;
  - **end-to-end scenarios run in CI.** `rust/tests/picker_cli.rs` drives the
    real binary against a fake manifest, a `kdialog` that answers from a queue
    and a `vpn-zone` that records its arguments: a fresh program, a pinned
    network, "change container" through the re-exec, unpinning, a cancel, no
    graphical session, and a program that is already running. The invariant
    asserted every time is the one the audit was about — each scenario ends
    either in a recorded `exec` or in an explicit cancel, never in silence.
    `rust/tests/vpn_zone_gui_cli.rs` does the same for the six shortcuts;
  - **the six shortcuts are one binary with six verbs**, and their `.desktop`
    entries call it directly: `Exec=env VPN_ZONE_TOOLS=… …/vpn-zone-gui add`.
    Those entries are written by home-manager and rewritten on every switch, so
    a store path in them cannot go stale — unlike the entries our own `sync`
    generates, which keep the profile paths of `vpn-zone` and `vpn-zone-pick`
    for exactly that reason;
  - **`notify-send` joined the manifest** (`notify-send` key) — it is the one
    tool only the GUI runs.

  Three deliberate behaviour differences, all small:
  - the "занят сетью …" note in the container menu now actually appears. It was
    read out of a container's `inuse` file, which nothing has written for a long
    time; the launch registry — the same source `vpn-zone profile list` uses —
    answers it as well now, and the `inuse` file is still read first;
  - `vpn-zone-gui add` calls the CLI through the profile path like every other
    dialog, where the shell version of that one wrapper used the store path;
  - a memory file that cannot be written (a full disk, a permission) is a line
    on stderr instead of the end of the launch. Under `set -e` the shell died
    there, silently, after every dialog had been answered.
- **The `vpn-zone` command line is Rust now.** The seven-hundred-line
  `writeShellScriptBin vpn-zone` of `module/default.nix` is gone; the crate
  grew a third binary of the same name (`rust/src/cli.rs` for the verbs,
  `rust/src/launch.rs` for `run`, `rust/src/registry.rs` for the launch
  registry). Parity is the point: the same verbs and flags, the same Russian
  messages word for word, the same exit codes (`check` still answers 0 alive /
  1 no handshake / 2 zone down / 3 state unknown, and it is meant to be
  scripted against), the same files under `~/.local/state/vpn-zones`, and the
  same registry format `pid zone selector` written under the same `flock` on
  the same `.lock` file — so the picker and the GUI wrappers, which are still
  shell, keep working through the same profile path without a change.
  What changed underneath:
  - **tool paths arrive in a manifest instead of being interpolated.** String
    interpolation by Nix is the one thing a compiled binary cannot do, and
    absolute paths are mandatory (part of what is started runs inside a
    namespace where `PATH` can be anything). Nix now writes them into a small
    flat JSON in the store and a two-line `writeShellScriptBin` wrapper points
    `VPN_ZONE_TOOLS` at it and execs the binary. The parser is written out by
    hand — the format is ours and flat, and it is read on the startup path of
    every program launched into a zone — and a missing key is a loud error
    naming it, never a silent default;
  - **the CLI no longer depends on `PATH` at all.** The wrapper carries no
    `PATH` of its own, and `du`, `mktemp`, `pgrep`, `flock`, `sed`, `grep`,
    `awk` and `basename` are gone from the runtime: sizes, temporary
    directories, the process scan, the locking and the parsing are code now,
    with unit tests for the parts that used to be one-liners (the `run`
    argument grammar, the app-id extraction with all its traps, the registry
    rewrite and gc criteria, the manifest parser, the `check` handshake
    scan);
  - **packaging:** the crate's `bin/vpn-zone` would collide with the wrapper of
    the same name in `home.packages`, so the crate no longer goes into the
    profile whole — a small symlink farm (`vpn-zone-helpers`) puts
    `vpn-zone-core` and `vpn-zone-seccomp` there, and the CLI comes through the
    wrapper.

  Four deliberate behaviour differences, all small:
  - `vpn-zone add` validates the config with the crate's parser instead of
    grepping for `[Interface]`. A file that cannot be parsed (or is not UTF-8)
    is refused right there, with the reason, instead of producing a zone that
    fails to start later. Everything that parsed before still parses;
  - `vpn-zone status` exits 0 for a zone whose `status` mirror does not exist
    yet. The shell version exited 1 there by accident — a trailing
    `[ -f … ] && { … }` was the last command of the branch;
  - directory sizes in `profile list` and `sandbox list` come from our own
    tree walk rather than `du -sh`. Same accounting (512-byte blocks, hard
    links counted once, symlinks not followed) and the same round-up
    formatting, but the last digit may differ from `du` in odd cases;
  - a missing or broken manifest is a new failure mode of its own: exit code 2
    with a message naming the file. `vpn-zone --help` deliberately works
    without one.
- The filesystem sandbox is Rust now. The two-hundred-line `vpn-fs-sandbox`
  shell script of `module/default.nix` is gone; `vpn-zone run --fs-sandbox` (and
  `--sandbox <name>`) calls `vpn-zone-core fs-sandbox` instead, with the tool
  paths substituted by Nix (`--bwrap/--dbus-proxy/--kdialog/--xwayland`) exactly
  as the zone holder takes `--ip/--pasta`. Behaviour is deliberately unchanged:
  the same permission files in `~/.config/vpn-zones/fs-perms/<app-id>` (old
  space-separated ones included) and the same shared `perms` of a named sandbox,
  the same `kdialog` checklist with the same wording, the same bwrap operations
  in the same order, the same `/.flatpak-info`, the same filtered session bus,
  the same GPU nodes, the same `mimeapps.list` read-only bind, the same
  `xwayland-satellite` on a random `:100`–`:499`, and the same exit code
  (128 + N for a signalled program). What changed underneath: the bwrap argument
  list is now a pure function with unit tests asserting the ORDER of the
  operations (a tmpfs listed after the bind it should hide would silently undo
  it, and nothing about a launched program shows that); the permission files are
  parsed and written by tested code; and the sandbox's own X server is started
  by an internal `vpn-zone-core fs-sandbox-x11` subcommand instead of an inline
  `bash -c`, so there is no shell inside the sandbox any more. One cosmetic
  difference: an empty permission set is written as an empty file rather than a
  lone newline, which is what `vpn-zone perms list` renders as "nothing".
- A zone is now **two** network namespaces instead of one, the gateway layout of
  `docs/LEAK-MODEL.md`. Connectivity lives in the uplink namespace — pasta
  attaches there, and the tunnel's UDP socket stays there — while programs run in
  an app namespace that has loopback and the tunnel and nothing else. The
  interface is created in the uplink (a WireGuard socket stays in the namespace
  the interface was *born* in, whatever namespace it is later moved to), handed
  down with `ip link set awg0 netns <pid>` and configured there, because netlink
  works on the current namespace. The contract towards the outside is unchanged:
  `zone.pid` still names the app namespace, which is what `vpn-zone run`/`status`
  `nsenter` into, and `ready`, `status`, `resolv.conf`, `config.conf` and the
  offline marker keep their meaning. New file in the zone directory:
  `uplink.pid`. `vpn-zone gc` needs no change — it recognises a stray pasta by
  the `/proc/<pid>/ns/net` in its command line, and that pid is now the uplink's.
  An offline zone is unaffected: still one namespace with loopback and no pasta.
- Endpoints are resolved before either namespace exists, and the text handed to
  `setconf` carries literal addresses. `wg setconf` resolves `Endpoint` itself
  and retries DNS for about ninety seconds before failing — in a namespace that
  has no network until the tunnel it is configuring is up, a hostname would hang
  the zone and then fail anyway. A name that cannot be resolved is now a loud
  error instead of a zone that comes up without a route. `WgConfig` grew
  `resolve_endpoints` for this (v6 gets brackets only when a port follows), with
  unit tests; the rest of the parser API is untouched.
- The life cycle of a zone is Rust now. The two shell scripts of
  `module/default.nix` — `zoneHolder` (the user namespace with its double id
  mapping, and pasta) and `zoneInit` (tunnel, routes, IPv6, DNS, the state
  mirror) — are gone; the unit starts `vpn-zone-core zone-holder <name>`
  instead, with the tool paths substituted by Nix
  (`--ip/--awg/--wg/--pasta`). Parity is deliberate and the architecture is
  unchanged: the same one-namespace model, the same pasta arguments, the same
  files in the zone directory (`zone.pid`, `ready`, `status`, `resolv.conf`),
  the same `KillMode=control-group` kill switch. What changed underneath is
  that the config is now read by the tested parser of `rust/src/config.rs`
  instead of a `sed`/`grep` pipeline, that `ip`/`awg`/`wg`/`pasta` are exec'd
  directly instead of being interpolated into a shell, that the id mapping is
  done with an explicit fork plus `newuidmap`/`newgidmap` instead of
  `unshare(1)`, and that the holder passes TERM/INT on to the zone so a zone
  cannot outlive its holder even without systemd. Two small deliberate
  differences: an empty `wg show latest-handshakes` is now reported as "no
  handshake" (the old `awk` pipeline reported success on empty input), and the
  stripped config handed to `setconf` is written with mode 0600 because it
  carries the private key. The bash `vpn-zone` CLI, the picker and the GUI
  wrappers are untouched.
- C is gone: `wl-sandbox` is now a subcommand of `vpn-zone-core`
  (`vpn-zone-core wl-sandbox <app-id> -- cmd...`) instead of a C program built
  from `module/wl-sandbox.c` with `wayland-scanner`. The behaviour it
  implements is unchanged — a socket of its own registered with the compositor
  through `wp_security_context_v1`, the close-fd switch held open for the
  lifetime of the program, `WAYLAND_SOCKET` unset so the inherited descriptor
  cannot override `WAYLAND_DISPLAY`, and a loud fallback to an unrestricted
  launch whenever any of that fails. Two deliberate differences: the command
  must now be separated by `--` (the C version took it without a separator,
  and `vpn-zone run` was updated accordingly), and a program killed by a
  signal is reported as `128 + signal` instead of a flat `1`, matching
  `profile-run`. No libwayland is linked in: the wire protocol is spoken from
  Rust, so the derivation needs no Wayland `buildInputs`.
- Python is gone: both helper scripts are now subcommands of the Rust
  `vpn-zone-core` binary — `profile-run` (the overlayfs layers of a data
  container, the ambient-capability drop and the life cycle of a throwaway
  one) and `sync` (the `.desktop` generator). Behaviour is unchanged, every
  quirk of `docs/GOTCHAS.md` §5 and §10 is now covered by unit tests, and the
  bash side keeps calling them with the same arguments. The project no longer
  depends on `python3` at all.

### Security
- **A second echelon: nftables in both namespaces of a zone** (ROADMAP M3,
  `docs/LEAK-MODEL.md`). The topology stays the load-bearing wall — a leak is
  impossible because the path does not exist — and the filter is what insures it
  against a mistake of ours:
  - in the app namespace, an `output` chain with `policy drop` and two accepts,
    `oifname "lo"` and `oifname "awg0"`. Today it has nothing to stop; the day a
    change puts a third interface there, the packets stop instead of leaving
    through it quietly. `oifname` and not `oif` on purpose: names are matched at
    run time, so the ruleset goes in before the tunnel has even arrived and
    keeps meaning what it says afterwards;
  - in the uplink, the same `policy drop` with loopback and *one rule per
    endpoint*: `ip daddr <server> udp dport <port> accept` (`ip6 daddr` for a v6
    endpoint). The uplink exists to carry the tunnel and nothing else, so that
    is all it may send — no DNS, no ICMP, no "quick check against the network".
    The addresses are the literals the holder resolved in the host's network
    before either namespace existed, so there is nothing to look up here. A v6
    endpoint additionally accepts ICMPv6 neighbour discovery, without which the
    kernel could not resolve pasta's `fe80::1` and the tunnel would never send
    its first packet; IPv4 needs no counterpart, because ARP is not in the
    `inet` family at all;
  - an offline zone gets no rules and needs none — loopback is the only
    interface it will ever have.
  Nothing about this is load-bearing, and it says so out loud: no `nft`, an old
  kernel or a kernel whose `nf_tables` module is not loaded (it cannot be
  autoloaded from inside an unprivileged user namespace) is a loud
  `second echelon is OFF` in the journal and a zone that comes up anyway. The
  path to `nft` arrives by flag, like `ip`/`awg`/`wg`/`pasta`
  (`--nft`, substituted into the unit's `ExecStart`), and the ruleset is
  generated by a pure function with unit tests. Programs inside a zone cannot
  read the rules, let alone flush them: nfnetlink wants CAP_NET_ADMIN even to
  list, and they enter under the ordinary uid with no capabilities at all.
- The seccomp filter of the filesystem sandbox is built **in process** instead
  of by a subprocess. The sandbox used to run `vpn-zone-seccomp export`, redirect
  its stdout into a file and open that file as descriptor 34 from the shell;
  now `crate::seccomp` is called as a library and the compiled program is handed
  to bwrap on an inherited descriptor (`dup2` in `pre_exec`, which clears
  `FD_CLOEXEC` as a side effect). One fork and one temporary file are gone from
  the startup path of every sandboxed program, and so is the window in which a
  half-written file could have been handed to `--seccomp`. The filter itself is
  unchanged, and a filter that cannot be built is still a warning on stderr and
  a sandbox without it.
- The bus proxy is now killed when the sandbox is **signalled**, not only when
  the program exits normally. In the shell version the `trap` lived in a
  subshell that a TERM could take out on its own, leaving `xdg-dbus-proxy`
  running with nobody to collect it. bwrap's `--die-with-parent` never covered
  it: the proxy is our process, not bwrap's.
- A leak out of a zone is now impossible by construction rather than forbidden
  by a rule. The namespace programs run in has exactly two interfaces, loopback
  and the tunnel, so:
  - the host's LAN is not reachable from a zone at all — there is no interface
    to reach it through, and no rule to get wrong;
  - any protocol family is fail-closed for the same reason, including families
    nobody has invented yet. The IPv6 patch of M0 is gone with the hole it
    plugged: the family is no longer switched off through a sysctl, v6 either
    goes into the tunnel or is left without a default route;
  - the /32 (or /128) route to the VPN server has disappeared from the zone
    together with the interface it pointed through. The encrypted packets are
    born in the uplink namespace and leave by *its* default route, so the
    programs never see the endpoint, and the smoke test now asserts the opposite
    of what it used to: inside the zone, the route to the endpoint must go
    through the tunnel;
  - the kill switch is topology now. Programs keep the app namespace alive after
    the holder is gone, but nothing keeps the *uplink* namespace alive; the
    kernel destroys it, and WireGuard reacts to its creating namespace going
    away by turning the carrier off and closing the sockets. The interface stays
    and drops every packet.
  Unchanged, and worth repeating: this closes the network. Unix sockets of the
  compositor, the bus and X11 are not affected by topology and stay the business
  of the wl-sandbox / fs-sandbox / dbus-proxy layers, and the nsncd leak is still
  closed by hiding its socket under a tmpfs — a socket has no route to remove.
- IPv6 no longer bypasses the tunnel. Previously only the IPv4 default route
  went into the tunnel while pasta still provided the zone with full IPv6
  connectivity to the host — all IPv6 traffic of zone apps went around the
  VPN whenever the host had IPv6. Now: if the config has an IPv6 `Address`,
  the v6 default route goes through the tunnel too; if the endpoint itself is
  IPv6-only, the v6 default is replaced with `unreachable` (only the /128 to
  the server stays); otherwise IPv6 is disabled inside the zone entirely
  (per-netns sysctl, the host is untouched). Fail-closed in every branch.
- Configs without `DNS=` no longer silently keep the host resolv.conf, whose
  local resolver is unreachable through the tunnel (names just stopped
  resolving). The zone now gets public resolvers (1.1.1.1, 9.9.9.9) reached
  via the tunnel, with a note in the zone log.

### Removed
- The last `writeShellScriptBin`s that held any logic: `vpn-zone-pick` and the
  six GUI wrappers (`vpn-zone-add-gui`, `vpn-zone-remove-gui`,
  `vpn-zone-profile-add-gui`, `vpn-zone-profile-rm-gui`,
  `vpn-zone-settings-gui`, `vpn-zone-forget-gui`). What is left in
  `module/default.nix` is three wrappers of two lines each — `vpn-zone`,
  `vpn-zone-pick` (both of which must own their name in the profile, because
  the generated shortcuts point at those paths) and `vpn-zone-sync` — plus the
  packaging. With them went the last runtime uses of `grep`, `sed`, `basename`,
  `cat`, `ls`, `du` and `sleep`: the module no longer references coreutils,
  gnused or gnugrep for anything but the `env` in a `.desktop` line.

### Added
- Seccomp filter in the filesystem sandbox. It now compiles a BPF
  program with libseccomp and hands it to `bwrap --seccomp`: terminal injection
  (`ioctl` `TIOCSTI`/`TIOCLINUX`), `ptrace`, the keyring calls, `syslog`,
  `perf_event_open`, `acct`, `quotactl`, `uselib`, the NUMA calls and any
  `personality` other than `PER_LINUX` are refused with `EPERM`, while the new
  mount API and `clone3` answer `ENOSYS` so that libc takes its older path.
  Nested user namespaces are deliberately *not* blocked: without zypak or a
  setuid `chrome-sandbox`, Chromium and Electron applications build their own
  and refuse to start otherwise (`vpn-zone-seccomp export --deny-userns` for
  programs that do not need theirs). If the filter cannot be built the sandbox
  starts without it and says so on stderr.
- A Rust crate in `rust/` — the first piece of the Rust core (ROADMAP M1/M2):
  the filter generator `vpn-zone-seccomp` (`export`, `selftest`) and a
  WireGuard/AmneziaWG config parser with unit tests for every quirk in
  `docs/GOTCHAS.md` §4 (CRLF, empty `I1`–`I5`, the three endpoint shapes,
  address families, `setconf` stripping) — the parser the zones now run on
  (see the zone life cycle above).
- Fallback to the in-tree `wireguard` kernel module and `wg(8)` when
  `amneziawg` is unavailable and the config has no obfuscation parameters
  (Jc/Jmin/Jmax/S1/S2/H1–H4/I1–I5). Configs *with* obfuscation fail loudly
  instead of silently degrading.
- IPv6 endpoints: `[addr]:port` literals and v6-only hostnames now work — the
  route to the server is added via the host's v6 default route. Previously the
  bracket form was mis-parsed on the last colon and hostname resolution was
  IPv4-only.
- All `Address` entries are now applied, both families — previously only the
  first one; a v6-only `Address` used to kill the zone on `ip -4 addr add`.

### Fixed
- A D-Bus proxy that did not come up took the whole program down with it. The
  filesystem sandbox bound the proxy socket unconditionally, so when
  `xdg-dbus-proxy` failed to start or exited before creating it — no session bus
  at all, a tty login, a CI runner — bwrap failed with "Can't find source path"
  and nothing started. The intent was always soft degradation: no bus is a
  degradation, no program is a bug. The bind is now skipped and the missing bus
  reported on stderr, while `DBUS_SESSION_BUS_ADDRESS` keeps pointing inside the
  runtime tmpfs, where there is nothing — the program must not find the *real*
  bus in any outcome. The five-second wait for the socket now also ends as soon
  as the proxy is seen to have exited, instead of being paid on every launch.
- `/run/current-system` is bound with `--ro-bind-try`. It exists only on NixOS,
  and a missing source is a hard bwrap failure, so the sandbox could not run on
  a machine that has a nix store but no NixOS system profile — which is what the
  CI runner is, and what a nix-on-Debian install is.
- The IPv6 fallback route was a syntax error and had never worked:
  `ip -6 route replace default unreachable` puts the route type after the
  prefix, which iproute2 rejects with "Command line is not complete" (exit 255).
  The type goes first — `replace unreachable default`. It went unnoticed because
  the `disable_ipv6` sysctl branch above it usually won; the sysctl is gone now
  and this is the branch that runs.
- Launch-registry updates are serialized with `flock`: two concurrent launches
  of the same app could lose each other's records (read → rewrite → rename
  without locking), and `gc` could erase a record of an app that had just
  started.
- Registry entries carrying a container/sandbox selector no longer confuse the
  "already running in another network" check, the profile list, and the
  pinned-list dialog: `read -r pid z` was gluing the selector onto the zone
  name, so "same zone + sandbox" looked like a different network.
- `gc` removes abandoned throwaway containers in `/tmp` by checking for live
  PIDs in the registry instead of the registry directory's existence — after a
  hard kill the directory stayed forever and so did the garbage.
- `vpn-zone-pick`: the `fsflag` array was used before initialization on the
  "join a running temporary container" path (it only worked thanks to
  bash ≥ 4.4 treating an empty `"${arr[@]}"` as non-fatal under `set -u`).
