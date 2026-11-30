//! `cellward` — the user-facing command line. The profile has it as `cellward`,
//! `cw` and the old `vpn-zone`: one wrapper execing this crate's `vpn-zone`
//! binary.
//!
//! This was the last big shell script of the project (`module/default.nix`,
//! part 3). What it does has not changed and is not supposed to: the same verbs,
//! the same words in the same messages, the same exit codes — `check` in
//! particular answers with 0/1/2/3 and is meant to be scripted against — and the
//! same files under `~/.local/state/vpn-zones`. The picker and the GUI wrappers
//! are still shell and still call this binary by its profile path, so the two
//! sides have to keep agreeing about all of it.
//!
//! The messages stay in Russian on purpose. They are what the user reads in a
//! terminal, and translating them is a step of its own (ROADMAP M6, gettext with
//! English as the base language); doing it here would have meant a rewrite plus
//! a translation in one commit, with nothing left to compare against.
//!
//! Tool paths come from the manifest ([`crate::tools`]) rather than from `PATH`:
//! part of what is started here runs inside a namespace where `PATH` can be
//! anything at all. The two heavy verbs live next door — `run` in
//! [`crate::launch`], the launch registry in [`crate::registry`].

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use crate::config::WgConfig;
use crate::launch;
use crate::openconnect::{self, OcConfig};
use crate::profile::{exec_command, proc_is_alive, EXIT_NOT_STARTED};
use crate::registry;
use crate::tools::Tools;

/// The manifest is missing or does not match this binary. Not the same thing as
/// a command that failed, hence its own code — and the same "bad invocation"
/// number `vpn-zone-core` uses.
pub const EXIT_TOOLS: u8 = 2;
const CHAIN_USAGE: &str = "\nЦепочки VPN:\n  cellward add <имя> <файл.conf> --via <системная зона>\n      транспорт нового туннеля идёт через внешнюю системную зону\n  cellward node add <узел> <файл.conf>\n      сохранить VPN-конфиг один раз в скрытом пуле\n  cellward route add <зона> <узел> [--via <системная зона>|--via-user <маршрут>]\n      создать маршрут без копии ключа (нужна строгая политика)\n  cellward routes enable            включить строгий белый список (сначала пустой)\n  cellward routes [list|allow <зона>|deny <зона>]\n      публиковать только разрешённые маршруты; конфиг сам по себе их не разрешает\n  cellward transport list [--json]   встроенные и внешние транспортные адаптеры\n  cellward transport check <файл.conf> проверить manifest плагина, не запуская его\n  cellward transport selftest <имя>  запустить адаптер в bwrap без сети и проверить\n      handshake и возврат кадра, не публикуя маршрут\n  cellward mtu [<зона>…] [--json]    ожидаемый и фактический MTU каждого звена,\n      только чтение конфигурации и ip link, без смены MTU и активных зондов\n";

const USAGE: &str = "cellward — сетевые зоны с VPN, без root\n(коротко — cw; прежнее имя vpn-zone тоже работает)\n\n  cellward add <имя> <файл.conf>   создать зону из конфига AmneziaWG/WireGuard,\n                                   OpenConnect или SOCKS5/HTTP proxy\n                                   (секции [OpenConnect] и [Proxy])\n  cellward add <имя> --system <з.> зона через туннель системной зоны <з.>:\n                                   своего туннеля нет, один VPN — одно\n                                   подключение (конфиг с ключом системной\n                                   зоны становится такой зоной сам)\n  cellward up <имя>                поднять\n  cellward zone-proxy set <зона> <порт> <zone|deny|host> [правила…]\n                                   локальные SOCKS5/HTTP CONNECT через зону;\n                                   правила: домен, .суффикс или IP[/prefix];\n                                   host — несовпавшие напрямую (ослабляет изоляцию)\n  cellward zone-proxy show <зона> | off <зона>\n  cellward down <имя>              опустить\n  cellward restart <имя>           опустить и поднять снова: так поднятая зона\n                                   берёт новую сборку после обновления (её\n                                   контейнеры на миг без сети и подключаются\n                                   снова; программы, запущенные прошлой\n                                   сборкой в самой зоне, её теряют)\n  cellward list                    список зон и их состояние\n  cellward connection [<сеть> [auto|ask|manual|default]]\n                                   как подключается сеть: auto — сразу,\n                                   когда в неё запускают программу (по\n                                   умолчанию); ask — сначала спросить;\n                                   manual — только вручную (cellward up)\n  cellward version                 версия и сборка (путь в /nix/store)\n  cellward status <имя>            подробности (адрес, handshake)\n  cellward status --json           всё состояние машиночитаемо: зоны, контейнеры,\n                                   программы, откуда взято каждое значение\n  cellward status --bar            одна строка JSON для статус-бара (waybar):\n                                   поднятые зоны и живы ли их туннели\n  cellward traffic [--json] [--watch]\n                                   сколько отдал (↑) и принял (↓) каждый\n                                   работающий контейнер с его подъёма;\n                                   --watch — раз в секунду\n  cellward traffic --days <N> [--json]\n                                   расход по контейнерам и сетям за N\n                                   дней (итоги пишет cellward watch)\n  cellward traffic --connections [--json]\n                                   с кем соединялся каждый работающий\n                                   контейнер: адрес, порт, имя из ответа\n                                   DNS, программа, сколько туда и оттуда\n  cellward traffic --programs [--days <N>] [--json]\n                                   расход по программам контейнеров за N\n                                   дней (по умолчанию сегодня)\n  cellward netlog [keep <дни>|cap <размер>]\n                                   сколько хранить журнал соединений (по\n                                   умолчанию 30 дней и не больше 1G)\n  cellward protect [add|rm <путь>] что из настоящего дома не пишет ни один\n                                   контейнер: репозиторий конфигурации и\n                                   т. п. (то, что исполняет хост, — всегда);\n                                   запись выдаёт container grant\n  cellward presets [<программа>] [--json]\n                                   что программе нужно по заготовке: что её\n                                   свой контейнер получает сам, что — только\n                                   по выбору (programs.cellward.programs)\n  cellward explain <контейнер|программа|main> [<сеть>] [--json]\n                                   что получают программы контейнера в сети и\n                                   чьё слово это решило: обходы сети (сессия\n                                   хоста, Nix-демон, запись файлов хоста) —\n                                   только если контейнер просит и сеть\n                                   допускает; X11, камеры, микрофон, экран\n  cellward run <имя> -- <кмд>      запустить программу внутри зоны\n  cellward launch <id> [-- <арг.>] запустить ярлык по id через пикер, как\n                                   щелчок по нему, — для биндов композитора\n  cellward open <URI>             выбрать программу по MIME-записям и открыть\n                                   ссылку через пикер сети и контейнера;\n                                   без портала и без смены mimeapps.list\n  cellward rm <имя>                удалить зону вместе с ярлыками\n  cellward sync                    пересобрать .desktop-ярлыки\n  cellward mode <режим>            как ярлыки работают:\n                                     picker   — один ярлык, спрашивает сеть\n                                                при запуске (по умолчанию)\n                                     per-zone — отдельный ярлык на каждую зону\n                                                (устарел, будет убран)\n                                     both     — и то, и другое (устарел)\n                                     off      — не трогать ярлыки вовсе\n  cellward default <вариант>       что предлагать в пикере для незнакомой\n                                   программы: offline (по умолчанию),\n                                   host (сеть хоста без VPN), unconfined\n                                   (без изоляции и без VPN; прежнее имя —\n                                   direct) или имя сети с VPN\n  cellward gc                      убрать зависшие держатели зон, осиротевшую\n                                   обвязку и мёртвые записи\n  cellward perms list|reset <прог.|--all>\n                                   какие доступы к файлам выданы программам\n                                   со своим домом; reset — спросить заново\n  cellward container create <имя> [--home private|layer|main]\n                                   контейнер: свой дом (private, по умолчанию),\n                                   слой над настоящим домом (layer) или сам\n                                   настоящий дом (main) — со своими сетью,\n                                   программами и разрешениями\n  cellward container rm <имя>      удалить контейнер с его данными\n  cellward container stop <имя>    остановить экземпляр контейнера: его\n                                   программы закрываются (TERM), как при\n                                   выходе из сессии\n  cellward container kill <имя>    то же сразу: заморозить и убить все\n                                   программы контейнера, остановить его\n  cellward container reattach <имя> снова присоединить экземпляр к его зоне,\n                                   какой она стала (после смены её конфига)\n  cellward sandbox create|list|rm <имя>\n  cellward profile create|list|rm <имя>\n                                   прежние слова: контейнер со своим домом\n                                   (sandbox) или слоем (profile)\n  cellward run <имя> --container <к> -- <кмд>\n                                   запустить в контейнере (--sandbox и\n                                   --profile — прежние слова для того же)\n  cellward run <имя> --fs-sandbox -- <кмд>\n                                   запустить в разовом контейнере: вместо\n                                   $HOME — пустой каталог, наружу\n                                   видно только разрешённое, остальное — через\n                                   диалог выбора файла (порталы)\n  cellward run <имя> --fs-sandbox --join <н> -- <кмд>\n                                   в открытый разовый контейнер (его имя —\n                                   в реестре: __fs__:<н>), к его дому\n  cellward run <имя> --fs-sandbox --with x11=on|off --with camera=<как> -- <кмд>\n                                   разрешения одного запуска — только у\n                                   разового контейнера (camera: no, black,\n                                   ask, yes)\n  cellward run <имя> --tmp-profile -- <кмд>\n                                   запустить во временном слое над домом:\n                                   дом виден, слой создаётся в /tmp и\n                                   стирается, когда выйдет последняя программа\n  cellward run <сеть> --no-isolation -- <кмд>\n                                   без изоляции: всё, что у хоста, в этой\n                                   сети (обходы туннеля решает сеть)\n  cellward run host -- <кмд>       сеть хоста без VPN, программа в своём\n                                   контейнере\n  cellward default-profile <v>     контейнер по умолчанию для всех запусков:\n                                   ask (спрашивать), main (основной),\n                                   own (свой контейнер у каждой программы)\n                                   или имя контейнера\n  cellward pins                    какие программы закреплены за сетями\n  cellward forget <прог.|--all>    снять закрепление (снова будет спрашивать)\n  cellward wayland-proxy on|off    посредник между программами и\n                                   композитором (по умолчанию on; исключения —\n                                   ~/.config/vpn-zones/wayland-no-proxy)\n  cellward wayland-sandbox on|off  отбирать ли у программ захват экрана,\n                                   чтение буфера в фоне и эмуляцию ввода\n                                   (по умолчанию on; исключения —\n                                   ~/.config/vpn-zones/wayland-allow)\n  cellward frame show|hide         рамка цвета зоны вокруг окон её программ;\n                                   hide — спрятать у окон, открытых после\n                                   этого (для показа экрана)\n  cellward frame width <0–32> (по умолчанию 4)\n                                   толщина рамки, логические пиксели; 0 —\n                                   без рамки по краям; открытые окна\n                                   перестраиваются сразу\n  cellward frame color <зона> default (из имени зоны)|<#rrggbb>\n                                   цвет рамки зоны\n  cellward frame title always (по умолчанию)|hover|off\n                                   полоса заголовка «зона · контейнер» сверху:\n                                   всегда, при наведении (поверх окна, у\n                                   верхнего края) или нет\n  cellward frame style soft (по умолчанию)|full|tag\n                                   вид рамки: мягкие тона цвета зоны, сам цвет\n                                   зоны (как раньше) или бирка сверху слева\n                                   вместо рамки\n  cellward frame buttons cellward (по умолчанию)|gnome|kde|macos|windows|none\n                                   кнопки заголовка: свои, как в GNOME, KDE,\n                                   macOS (светофор слева), Windows или без них\n  cellward frame radius <0–16> (по умолчанию 0)\n                                   скругление углов окна внутри рамки\n  cellward frame fullscreen width|title|notice <значение>\n                                   рамка окна во весь экран: толщина (same —\n                                   как обычно), строка (off по умолчанию),\n                                   имя зоны при входе (3 с; off — нет)\n  cellward frame fullscreen-button one (по умолчанию)|two|menu|none\n                                   кнопка □ полного экрана; правый клик или\n                                   ▣ — во весь экран внутри окна\n  cellward frame double-click maximize (по умолчанию)|none\n                                   двойной клик по заголовку — развернуть\n  cellward tray badge dot (по умолчанию)|bar|off\n                                   метка цвета зоны на значках программ зоны в\n                                   трее: точка в углу, полоска снизу или нет\n                                   (герметичные зоны: значок идёт через их\n                                   фильтр шины)\n  cellward check <имя>             прошло ли рукопожатие (жив ли конфиг)\n  cellward watch [--json]          живы ли туннели поднятых зон; при смерти и\n                                   возвращении — уведомление (зовёт таймер)\n  cellward kill <зона>             оборвать зону сейчас: заморозить все её\n                                   программы, опустить зону, убить программы\n                                   (для удалённого доступа, который надо\n                                   прекратить немедленно); имя контейнера —\n                                   то же для его экземпляра, offline — для\n                                   всех контейнеров без сети\n  cellward journal [--json] [<N>]  последние события: запуски без изоляции\n                                   (unconfined) и решения брокера\n  cellward focused [--json|--bar|--watch]\n                                   в какой сети и контейнере программа окна в\n                                   фокусе (niri, sway); --bar — строка для\n                                   статус-бара, --watch — такая строка при\n                                   каждой смене фокуса\n  cellward window-menu             меню программы окна в фокусе — для бинда\n                                   композитора: закрепить сеть, перезапустить\n                                   с выбором сети, закрыть, оборвать зону\n  cellward window-menu --pid <pid> [--restart|--network|--permissions|--pin|--kill-zone|--frame]\n                                   то же меню для запуска процесса <pid> (pid\n                                   окна у композитора) — его открывают кнопки\n                                   рамки окна; --restart — сразу «перезапустить\n                                   с выбором сети»; --network — сменить сеть\n                                   контейнера на ходу (кнопка ⇄), а где его\n                                   экземпляр так не может — перезапуск;\n                                   --permissions — разрешения; --pin — закрепление;\n                                   --frame — вид рамки; --kill-zone — оборвать сеть\n  cellward tasks [--json] [--watch <мс>]\n                                   контейнеры, их запуски и процессы: память,\n                                   ЦП, на паузе ли\n  cellward tasks pause|resume|kill <экземпляр> <запуск>\n                                   приостановить, продолжить, завершить запуск\n  cellward scheme [--json]         схема сети: каждое место на пути пакета\n                                   и каждый поток — что идёт, в чём, кто видит,\n                                   где кончается\n                                   целиком\n  cellward endpoint <зона> [refresh]\n                                   адрес сервера VPN, запомненный после одного\n                                   резолва в сети хоста; refresh — забыть\n  cellward clip-window --pid <pid> [--entry <история> <номер>]\n                                   история буфера обмена контейнера запуска\n                                   <pid>: выбранная запись (или --entry)\n                                   вставляется в его окно\n  cellward window-record --pid <pid> [--stop]\n                                   включить источник PipeWire активного окна; --stop — только остановить\n  cellward window-focus --pid <pid> [--ask]\n                                   программа запуска <pid> просит фокус, а её\n                                   контейнер — notify (уведомление с\n                                   «Перейти») или ask (--ask, вопрос); его\n                                   запускает посредник Wayland\n  cellward doctor [<зона>…] [--json]\n                                   что на деле закрыто: готовность системы и\n                                   проверки изнутри каждой поднятой зоны\n                                   (выходы, маршруты, резолверы, открытые\n                                   каналы); код 1 — есть нарушения\n  cellward hermetic <зона> default (как у всех зон)|on|off\n                                   герметичная зона: без systemd --user,\n                                   сессионная шина через фильтр, запуск\n                                   наружу через брокер; off — допускает\n                                   негерметичные контейнеры (offline — никогда)\n  cellward hermetic --default on (по умолчанию)|off\n                                   герметичны ли зоны без своей настройки\n                                   (on — с 2026-09)\n  cellward nix-daemon <зона> off (по умолчанию)|on\n                                   допускает ли сеть Nix-демон хоста у своих\n                                   контейнеров (off: он качает в сети хоста;\n                                   offline — никогда)\n  cellward defaults [set microphone|screencast yes|no|ask|default]\n  cellward defaults [set camera|audio-manager on|off|default]\n                                   разрешения программ контейнера без своего\n                                   слова (микрофон, трансляция экрана, камеры,\n                                   PipeWire хоста без ограничений): сеть их\n                                   больше не решает, своё слово — container\n                                   set <к>|main <настройка> …\n  cellward ask-again <срок>        не действует с 2026-09-29: после «Отказать»\n                                   программу не спрашивают, пока это не\n                                   изменят в меню окна (☰)\n  cellward question-timeout <срок>|never (по умолчанию 2m)\n                                   сколько вопрос брокера (окно запуска из\n                                   зоны) ждёт ответа, потом закрывается\n                                   отказом: 30s…1d; never — без срока (пока\n                                   он открыт, другие вопросы — отказ)\n  cellward handshake-check <срок> (по умолчанию 6s)\n                                   сколько окно добавления зоны ждёт\n                                   рукопожатия, прежде чем сказать, жив ли\n                                   туннель: 1s…10m\n  cellward host-files <зона> read-only (по умолчанию)|writable\n                                   допускает ли сеть, чтобы её герметичные\n                                   контейнеры писали то, что хост исполняет\n                                   из дома (offline — никогда)\n  cellward lock|unlock <имя>       запретить/разрешить программам этой зоны\n                                   запускать что-либо в ДРУГИХ сетях\n                                   (по умолчанию разрешено; держится только\n                                   в герметичных контейнерах: запуск\n                                   негерметичного в запертую зону —\n                                   отказ; lock называет такие)\n  cellward trust add <контейнер> <сертификат> [--yes]\n                                   дополнительный корневой сертификат ТОЛЬКО\n                                   для программ этого контейнера: хост и\n                                   другие контейнеры\n                                   ему не доверяют. Его владелец сможет читать\n                                   TLS-трафик программ контейнера\n  cellward trust list [<контейнер>] [--json]\n  cellward trust rm <контейнер> <начало sha256>\n  cellward trust reset <контейнер> убрать все дополнительные сертификаты\n  cellward container list|show [<контейнер>] [--json]\n                                   контейнеры: их дом, сеть, программы,\n                                   сертификаты\n  cellward container set <контейнер> network <сеть|ask> [--yes] [--restart]\n                                   привязать контейнер к сети: запуск в\n                                   другой сети будет отказом. Работает —\n                                   сеть меняется на ходу: программы\n                                   остаются, соединения рвутся, прежняя\n                                   сеть в новой не заговорит (--yes — без\n                                   вопроса; --restart — закрыть программы\n                                   и открыть их в новой сети)\n  cellward container set <контейнер> automation default (выключено)|on|off\n                                   запуски как automation: их копии остаются\n                                   локальными и не становятся кандидатом на\n                                   межконтейнерную вставку\n  cellward container set <контейнер> x11 default (как у всех)|on|off\n                                   свой X-сервер (xwayland-satellite) в\n                                   любой сети; X хоста в зонах недоступен\n                                   всегда; как у всех — cellward defaults\n  cellward container set <контейнер> color default (цвет сети)|<#rrggbb>\n                                   цвет рамки окон контейнера\n  cellward container set <контейнер> microphone default (как у зоны)|yes|no|ask\n                                   может ли программа контейнера записывать\n                                   микрофон (Nix зоны важнее местной\n                                   настройки, если та шире)\n  cellward container set <контейнер> screencast default (как у зоны)|yes|no|ask\n                                   может ли программа контейнера транслировать\n                                   экран через портал (yes — выбор можно\n                                   запомнить: портал знает контейнер по\n                                   имени cellward.c.<контейнер>, ярлык\n                                   кладёт sync)\n  cellward container set <контейнер> camera default (как у зоны)|on|off\n                                   видны ли программам контейнера камеры хоста\n                                   (запущенным после этого)\n  cellward container set <контейнер> timezone default (UTC)|system|<IANA-зона>\n                                   часовой пояс программ контейнера: UTC по умолчанию,\n                                   system — как у хоста, или явная зона вроде Europe/Kaliningrad\n  cellward container set <контейнер> hostname default (хоста)|<имя>\n                                   свой hostname в UTS namespace контейнера\n  cellward container set <контейнер> mask-host-config|hide-cellward on|off\n                                   скрыть приватные конфиги хоста или маркеры Cellward\n  cellward container set <контейнер> focus default (input)|input|notify|ask|allow\n                                   может ли программа контейнера забрать фокус:\n                                   input — один раз на щелчок или клавишу,\n                                   notify — уведомление «просит внимания»,\n                                   ask — вопрос, allow — всегда (запущенным\n                                   после этого)\n  cellward container set <контейнер> hermetic|nix-daemon|audio-manager default (как у сети)|on|off\n                                   свои у контейнера: герметичность, Nix-демон\n                                   хоста, PipeWire хоста без ограничений\n                                   (со следующего подъёма его экземпляра);\n                                   без герметичности и Nix-демон — только\n                                   в сетях, которые их допускают\n  cellward container set <контейнер> host-files default (как у сети)|read-only|writable\n                                   может ли герметичный контейнер писать то,\n                                   что хост исполняет из дома (в сетях,\n                                   которые это допускают)\n  cellward container set <контейнер> home private|layer|main\n                                   сменить вид дома; данные прежнего вида\n                                   откладываются рядом, ничего не стирается\n  cellward devices [--json]        что подключено из того, что можно выдать\n                                   контейнеру: имя для выдачи и наборы\n  cellward container devices <контейнер> [add|rm <устройство>]\n                                   выдать контейнеру устройства, закрытые в\n                                   зонах: наборы games, security-keys, phone,\n                                   serial, vm, одно\n                                   usb:<произв.>:<модель>[:<сер.>] или all\n                                   (все устройства хоста)\n  cellward container net <контейнер> [allow|deny|forget <программа>]\n  cellward container net <контейнер> default allow|deny|none\n                                   есть ли сеть у программы контейнера (по\n                                   id ярлыка) и у остальных; решается при\n                                   каждом её новом соединении\n  cellward container links <контейнер> [set <схема> <id> | rm <схема>]\n                                   в какой программе открывать ссылки схемы\n                                   (https, tg…) из этого контейнера без выбора\n                                   программы; окно сети и контейнера остаётся\n  cellward container assign <программа> <контейнер>\n  cellward container unassign <программа>\n  cellward container grant <контейнер> <каталог> [--for 2h]\n  cellward container revoke <контейнер> <каталог>\n                                   выдать контейнеру каталог настоящего дома\n                                   или диска (/mnt, /media, /run/media, /srv):\n                                   префикс Wine, библиотеку Steam; --for —\n                                   на срок (30s, 15m, 2h, 7d), по истечении\n                                   и при revoke каталог отмонтируется и у\n                                   уже запущенных программ\n  cellward container merge <из> <в> [--yes]\n                                   объединить два контейнера одного вида:\n                                   совпавшее остаётся у <в>, версии из <из>\n                                   кладутся рядом; --yes — согласие принять\n                                   чужие корневые сертификаты\n";

/// Entry point of the `vpn-zone` binary.
pub fn main() -> ExitCode {
    // From a program of another launch: the session's compositor
    // (`wl_sandbox::session_compositor`).
    crate::wl_sandbox::session_compositor();
    // `args_os`: a launcher can hand a file name through a `%U` field code, and
    // file names are bytes. Refusing to start a program because its argument is
    // not valid Unicode would be a regression against every other launcher.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let verb = args.first().cloned().unwrap_or_default();
    let rest: &[OsString] = args.get(1..).unwrap_or(&[]);

    // Help does not need the manifest: somebody who ran the binary without the
    // wrapper needs to be told what this is, not what is missing.
    if matches!(verb.as_bytes(), b"" | b"-h" | b"--help" | b"help") {
        print!("{USAGE}{CHAIN_USAGE}");
        return ExitCode::SUCCESS;
    }

    let tools = match Tools::from_env() {
        Ok(tools) => tools,
        Err(e) => {
            eprintln!("cellward: {e}");
            return ExitCode::from(EXIT_TOOLS);
        }
    };

    // The two directories everything else assumes exist.
    for dir in [&tools.state, &tools.profiles] {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("не создать {}: {e}", dir.display());
            return ExitCode::from(1);
        }
    }

    let code = match verb.as_bytes() {
        b"add" => add(&tools, rest),
        b"up" => up(&tools, rest),
        b"down" => down(&tools, rest),
        b"zone-proxy" => crate::zone_proxy::cli(&tools, rest),
        b"restart" => restart(&tools, rest),
        b"list" => list(&tools),
        b"connection" => connection(&tools, rest),
        b"status" => status(&tools, rest),
        b"explain" => crate::explain::run(&tools, rest),
        b"traffic" => crate::traffic::run(&tools, rest),
        b"transport" => crate::transport::run(&tools, rest),
        b"mtu" => crate::mtu::run(&tools, rest),
        b"netlog" => crate::connlog::run(&tools, rest),
        b"protect" => crate::protect::run(&tools, rest),
        b"presets" => crate::presets::run(&tools, rest),
        b"defaults" => crate::permissions::run(&tools, rest),
        // The cellward window's panel reads this (`crate::panel`).
        b"_panel" => crate::panel::run(&tools),
        b"lock" => set_lock(&tools, rest, true),
        b"x11" => gone_network_permission("x11", rest),
        b"hermetic" => zone_hermetic(&tools, rest),
        b"nix-daemon" => zone_allowance(&tools, rest, &NIX_DAEMON_SWITCH),
        b"host-files" => zone_allowance(&tools, rest, &HOST_FILES_SWITCH),
        b"camera" => gone_network_permission("camera", rest),
        b"microphone" => zone_microphone(&tools, rest),
        b"screencast" => zone_screencast(&tools, rest),
        b"ask-again" => ask_again(&tools, rest),
        b"question-timeout" => term_setting(&tools, rest, &crate::timings::QUESTION, |t| {
            match t.duration() {
                Some(_) => format!(
                    "вопрос брокера ждёт ответа {}, потом закрывается отказом",
                    t.text()
                ),
                None => "вопрос брокера ждёт ответа без срока".to_owned(),
            }
        }),
        b"handshake-check" => term_setting(&tools, rest, &crate::timings::HANDSHAKE_CHECK, |t| {
            format!(
                "добавив зону, окно ждёт рукопожатия {} перед тем, как сказать, жив ли туннель",
                t.text()
            )
        }),
        b"audio-manager" => gone_network_permission("audio-manager", rest),
        // Hidden: the broker's user service runs it (rust/src/broker.rs).
        b"_broker" => crate::broker::serve(&tools),
        b"unlock" => set_lock(&tools, rest, false),
        b"endpoint" => endpoint(&tools, rest),
        b"check" => check(&tools, rest),
        b"run" => launch::run(&tools, rest),
        b"routes" => routes(&tools, rest),
        b"node" => node_command(&tools, rest),
        b"route" => route_command(&tools, rest),
        b"launch" => launch_entry(&tools, rest),
        b"open" => crate::links::open(&tools, rest),
        b"gc" => gc(&tools),
        b"doctor" => crate::doctor::run(&tools, rest),
        b"watch" => crate::watch::run(&tools, rest),
        b"journal" => crate::journal::run(&tools, rest),
        b"focused" => crate::focus::run(&tools, rest),
        b"window-menu" => crate::focus::menu(&tools, rest),
        b"window-focus" => crate::focus::attention(&tools, rest),
        b"clip-window" => crate::focus::clip_window(&tools, rest),
        b"smart-paste" => crate::focus::paste::run(&tools, rest),
        b"window-record" => crate::focus::record::run(&tools, rest),
        b"window-screenshot" => crate::focus::shot::run(&tools, rest),
        b"tasks" => crate::tasks::run(&tools, rest),
        b"scheme" => crate::scheme::run(&tools, rest),
        b"kill" => crate::kill::run(&tools, rest),
        b"perms" => perms(&tools, rest),
        b"trust" => trust(&tools, rest),
        b"container" => container(&tools, rest),
        b"devices" => devices_list(rest),
        b"sandbox" => sandbox(&tools, rest),
        b"profile" => profile(&tools, rest),
        b"wayland-sandbox" => wayland_sandbox(&tools, rest),
        b"wayland-proxy" => wayland_proxy(&tools, rest),
        b"frame" => frame(&tools, rest),
        b"tray" => tray(&tools, rest),
        // Zones have had no layer of their own since the whole-home layer of
        // a container (`docs/PERMISSIONS.md` §11.7): the two did nothing.
        b"isolate" | b"reset-profile" => {
            eprintln!(
                "cellward {}: команды больше нет — слоёв у зон нет, слой есть у контейнера \
                 (cellward container create <имя> --home layer; очистить — cellward container rm)",
                verb.to_string_lossy()
            );
            1
        }
        b"rm" => remove(&tools, rest),
        b"sync" => exec_sync(&tools),
        b"mode" => mode(&tools, rest),
        b"default-profile" => default_profile(&tools, rest),
        b"default" => default_network(&tools, rest),
        b"setting-reset" => setting_reset(&tools, rest),
        b"pins" => pins(&tools),
        b"forget" => forget(&tools, rest),
        // Hidden: the tab-completion scripts call it (rust/src/completion.rs).
        // Not in USAGE — a protocol verb, not a command for humans.
        b"_complete" => crate::completion::run(&tools, rest),
        // Hidden: the notice an update's zones of a previous build get, with
        // its button, in a unit of its own (`crate::build::notice_argv`).
        b"_previous-build-notice" => previous_build_notice(&tools, rest),
        b"version" | b"--version" => {
            println!(
                "cellward {} ({})",
                env!("CARGO_PKG_VERSION"),
                crate::build::installed(&tools).display()
            );
            0
        }
        _ => {
            eprintln!("неизвестная команда: {}", verb.to_string_lossy());
            print!("{USAGE}{CHAIN_USAGE}");
            1
        }
    };
    ExitCode::from(code)
}

// --- SHARED PIECES -----------------------------------------------------------

/// The shell's `${1:?message}`: an argument that has to be there and non-empty.
fn required<'a>(args: &'a [OsString], idx: usize, message: &str) -> Option<&'a OsString> {
    match args.get(idx) {
        Some(value) if !value.is_empty() => Some(value),
        _ => {
            eprintln!("{message}");
            None
        }
    }
}

/// A zone's name, as `required` takes an argument — and only a name: one
/// that could name another directory (`.`, `..`, a path, a leading dash) is
/// no zone's, and never reaches a path.
fn required_zone<'a>(args: &'a [OsString], idx: usize, message: &str) -> Option<&'a OsString> {
    let name = required(args, idx, message)?;
    if !safe_zone_name(name) {
        eprintln!(
            "«{}» — не имя зоны: буквы, цифры, «_» и «-», не с «-»",
            name.to_string_lossy()
        );
        return None;
    }
    Some(name)
}

/// Pid of a zone's APP namespace, if it is up.
///
/// `zone.pid` names the namespace programs run in — the one `nsenter` targets.
/// A stale file (the holder was killed, or stopped and its number reused) is
/// not "up": the process has to exist, and be the one that wrote it.
pub fn zone_pid(state: &Path, name: &OsStr) -> Option<i32> {
    let dir = state.join(name);
    let text = fs::read_to_string(dir.join("zone.pid")).ok()?;
    let pid: i32 = text.trim().parse().ok()?;
    // The holder notes when it started: a stopped zone leaves its number
    // behind, and once that number is reused a live process is not the zone.
    // Entering it would put a program into somebody else's namespaces. No
    // note, no zone — unless the number is a holder from before the note,
    // still in its zone's unit; a bare number that may have outlived its zone
    // is not trusted (review 2026-09-25).
    let stamp = match read_setting(&dir.join("zone.start")) {
        Some(stamp) => stamp,
        None => adopt_old_holder(&dir, name, pid)?,
    };
    (crate::sys::process_stamp(pid).as_deref() == Some(stamp.trim())).then_some(pid)
}

/// A holder of a build from before `zone.start`, which an update left
/// running (`X-SwitchMethod=keep-old`, `module/default.nix`): without this it
/// read as down, and nothing could be launched into the zone until it was
/// restarted. Its number is taken only while the process sits in the zone's
/// own unit, `vpn-zone@<name>.service` — a unit's control group goes when
/// the unit stops, and only systemd, or the user from the host (who could
/// write the note as well), puts a process in it — and the start time is
/// read before and after that look, so the look was at this very process
/// and not at one that took the number meanwhile. Then the note is written
/// for it, as a holder of this build writes it itself.
fn adopt_old_holder(dir: &Path, name: &OsStr, pid: i32) -> Option<String> {
    let before = crate::sys::process_stamp(pid)?;
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    if !in_zone_unit(&cgroup, name.to_str()?) {
        return None;
    }
    let after = crate::sys::process_stamp(pid)?;
    if after != before {
        return None;
    }
    // Where it can be written: from inside a zone the state is out of reach,
    // and the next look from the host writes it.
    let tmp = dir.join("zone.start.tmp");
    let _ = fs::write(&tmp, format!("{before}\n"))
        .and_then(|()| fs::rename(&tmp, dir.join("zone.start")));
    Some(before)
}

/// Whether `/proc/<pid>/cgroup` puts the process in the unit of zone `name`
/// (its own control group, or one below it).
pub fn in_zone_unit(cgroup: &str, name: &str) -> bool {
    let unit = format!("/vpn-zone@{name}.service");
    cgroup
        .lines()
        .filter_map(|l| l.strip_prefix("0::"))
        .any(|path| path.ends_with(&unit) || path.contains(&format!("{unit}/")))
}

/// Whether a zone `systemctl start` has just returned for is up: the `ready`
/// marker AND a live zone process. No waiting here, and no clock: the unit is
/// `Type=notify`, so `systemctl start` returns when the holder says the zone
/// is ready (`READY=1` once `ready` is written, `zone::hold`), or when it
/// failed — however long its setup takes on a loaded machine (this was ten
/// seconds of polling, and a slow start said "не поднялась" of a zone that
/// came up a moment later).
///
/// The bare file is not enough. Stale state (`ready`, `zone.pid`) survives a
/// stop: the holder removes leftovers, but only when the NEXT one starts, and
/// between `systemctl start` and that cleanup the old `ready` is still on
/// disk. Trusting it made `up` after a `down` report "поднята" before the
/// tunnel existed, and made the autostart inside `run` (and the picker) fail
/// instantly — stale `ready`, dead `zone.pid`, «зона не поднимается». Caught
/// by tests/vm.nix on the first run of the systemd path; the smoke test
/// cannot see it (no `systemctl --user` on the CI runner).
pub fn started_up(state: &Path, name: &OsStr) -> bool {
    zone_up(state, name).is_some()
}

/// `systemctl start` of a zone, which returns when it is ready or its start
/// failed — however long that takes (`started_up`). A zone that is not up
/// yet is said to be starting, with the way to stop it, first on standard
/// error and — `notify`, for a launch nobody watches in a terminal — on the
/// desktop once it is taking a while: the wait has no clock of its own, and
/// a stuck start is the person's to end.
pub fn start_zone(tools: &Tools, name: &OsStr, notify: bool) -> u8 {
    let already_up = zone_up(&tools.state, name).is_some();
    if name != launch::HOST {
        let label = name.to_string_lossy();
        if !already_up {
            if let Err(e) = crate::pool::prepare_start(tools, &label) {
                eprintln!("маршрут {label}: {e}");
                return 1;
            }
        }
        match crate::chain::published_zone(&tools.state, &label) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("маршрут {label} не разрешён в .routes — cellward routes allow {label}");
                return 1;
            }
            Err(e) => {
                eprintln!("маршрут {label}: {e}");
                return 1;
            }
        }
    }
    // The host's own network is made when it is first wanted.
    if name == launch::HOST {
        if let Err(why) = launch::ensure_host_zone(&tools.state) {
            eprintln!("cellward: {why}");
            return 1;
        }
    }
    if already_up {
        let code = systemctl(tools, "start", name);
        if code == 0 && name != launch::HOST {
            if let Err(e) = crate::zone_proxy::ensure_started(tools, &name.to_string_lossy()) {
                eprintln!("{e}");
                return 1;
            }
        }
        return code;
    }
    let text = name.to_string_lossy().into_owned();
    eprintln!("поднимаю зону {text}… (прервать: cellward down {text})");
    let (done_w, done_r) = std::sync::mpsc::channel::<()>();
    let notice = notify.then(|| {
        let notify_send = tools.notify_send.clone();
        let text = text.clone();
        std::thread::spawn(move || {
            if done_r.recv_timeout(SAY_STARTING_AFTER)
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                crate::dialog::notify(
                    &notify_send,
                    None,
                    "10000",
                    crate::dialog::APP,
                    &format!(
                        "Зона {text} ещё поднимается — программа запустится, когда она \
                         будет готова. Прервать: cellward down {text}"
                    ),
                );
            }
        })
    });
    let code = systemctl(tools, "start", name);
    drop(done_w);
    if let Some(notice) = notice {
        let _ = notice.join();
    }
    if code == 0 && name != launch::HOST && zone_up(&tools.state, name).is_some() {
        let label = name.to_string_lossy();
        if let Err(e) = crate::pool::maintain(tools, &label) {
            eprintln!("маршрут {label}: {e}");
            return 1;
        }
        if let Err(e) = crate::zone_proxy::ensure_started(tools, &label) {
            eprintln!("{e}");
            return 1;
        }
    }
    code
}

/// When a launch into a zone that is starting says so on the desktop. Only
/// that: it waits for the zone either way.
const SAY_STARTING_AFTER: std::time::Duration = std::time::Duration::from_secs(3);

/// The pid of a zone that is up AND ready: its namespaces exist and its setup
/// is over. `zone.pid` appears as soon as the namespaces do — before the host's
/// resolvers are hidden, the system bus filtered, the runtime directory sealed,
/// the zone's resolv.conf bound. A launch that entered then took a copy of that
/// half-built mount tree into its own mount namespace (a container, a sandbox)
/// and kept the host's resolv.conf for its whole life.
pub fn zone_up(state: &Path, name: &OsStr) -> Option<i32> {
    state
        .join(name)
        .join("ready")
        .is_file()
        .then(|| zone_pid(state, name))
        .flatten()
}

/// `systemctl --user <verb> vpn-zone@<name>.service`, waited for.
///
/// Returns the exit code, or 127 if systemctl itself could not be started —
/// the number a shell reports for that.
pub fn systemctl(tools: &Tools, verb: &str, name: &OsStr) -> u8 {
    let mut unit = OsString::from("vpn-zone@");
    unit.push(name);
    unit.push(".service");
    systemctl_unit(tools, verb, &unit)
}

/// `systemctl --user <verb> <unit>`, waited for — a unit named in full: a
/// container's instance's (`instance::unit_name`).
pub fn systemctl_unit(tools: &Tools, verb: &str, unit: &OsStr) -> u8 {
    match Command::new(&tools.systemctl)
        .arg("--user")
        .arg(verb)
        .arg(unit)
        .status()
    {
        Ok(status) => status.code().map_or(1, |c| c as u8),
        Err(e) => {
            eprintln!("не запустить {}: {e}", tools.systemctl.display());
            EXIT_NOT_STARTED
        }
    }
}

/// Read a one-line setting file, the way `$(cat file)` did: trailing newlines
/// dropped, everything else kept. `None` when there is no file.
pub fn read_setting(path: &Path) -> Option<String> {
    let mut text = fs::read_to_string(path).ok()?;
    while text.ends_with('\n') || text.ends_with('\r') {
        text.pop();
    }
    Some(text)
}

/// Where the home-manager module puts what is declared in Nix, below the
/// config directory: one file per setting, and `containers/`. Read only
/// through [`crate::declared`], which believes a file there only as a link
/// into the Nix store.
pub const DECLARED_DIR: &str = "declared";

/// A setting of `~/.config/vpn-zones` and where it comes from: the value
/// declared in Nix wins over the local one. `None` when neither is set.
pub fn setting(tools: &Tools, name: &str) -> Option<(String, crate::container::Source)> {
    if let Some(value) = crate::declared::setting(&tools.config.join(DECLARED_DIR).join(name)) {
        return Some((value, crate::container::Source::Nix));
    }
    read_setting(&tools.config.join(name)).map(|value| (value, crate::container::Source::Local))
}

/// Write a setting file with no trailing newline (`printf '%s'`), creating
/// `~/.config/vpn-zones` on the way.
///
/// A setting declared in Nix is refused rather than written: the local file
/// would change nothing (the declared one wins) and the command would look
/// like it worked.
pub(crate) fn write_setting(tools: &Tools, name: &str, value: &OsStr) -> Result<(), String> {
    if crate::declared::declares(&tools.config, name) {
        return Err(format!(
            "«{name}» задано в Nix (programs.cellward) и меняется там"
        ));
    }
    fs::create_dir_all(&tools.config).map_err(|e| format!("{}: {e}", tools.config.display()))?;
    let path = tools.config.join(name);
    fs::write(&path, value.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

/// A setting back to its default: its local file gone. One declared in Nix
/// is refused, as [`write_setting`] refuses it.
pub(crate) fn reset_setting(tools: &Tools, name: &str) -> Result<(), String> {
    if crate::declared::declares(&tools.config, name) {
        return Err(format!(
            "«{name}» задано в Nix (programs.cellward) и меняется там"
        ));
    }
    match fs::remove_file(tools.config.join(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// Reset only the launch settings exposed in the panel. A caller cannot use
/// this verb to remove arbitrary files in the configuration directory.
fn setting_reset(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = args.first().and_then(|a| a.to_str()) else {
        eprintln!("cellward setting-reset <default|default-profile|mode|wayland-sandbox>");
        return 1;
    };
    if args.len() != 1
        || !matches!(
            name,
            "default" | "default-profile" | "mode" | "wayland-sandbox"
        )
    {
        eprintln!("cellward setting-reset: неизвестная настройка");
        return 1;
    }
    if let Err(e) = reset_setting(tools, name) {
        eprintln!("{e}");
        return 1;
    }
    println!("{name}: локальное значение сброшено");
    if name == "mode" {
        return run_sync(tools);
    }
    0
}

/// A frame preview may temporarily win over Nix without editing its
/// declaration. Only the explicitly supported visual settings use this;
/// ordinary security/policy settings keep Nix precedence.
fn write_frame_preview(tools: &Tools, name: &str, value: &OsStr) -> Result<(), String> {
    let path = crate::frame::override_path(&tools.config, name);
    if crate::declared::declares(&tools.config, name) || path.exists() {
        fs::create_dir_all(&tools.config).map_err(|e| e.to_string())?;
        fs::write(&path, value.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
    } else {
        write_setting(tools, name, value)
    }
}

pub(crate) fn reset_frame_preview(tools: &Tools, name: &str) -> Result<(), String> {
    for path in [
        crate::frame::override_path(&tools.config, name),
        tools.config.join(name),
    ] {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// A zone name, which is stricter still: it ends up in unit names and in
/// generated `.desktop` files.
pub(crate) fn safe_zone_name(name: &OsStr) -> bool {
    // Not from a dash: a zone name is an argument to kdialog and systemctl.
    !name.as_bytes().is_empty()
        && !name.as_bytes().starts_with(b"-")
        && name
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Entries of a directory whose names do not start with a dot, sorted — the set
/// and the order of a shell glob.
///
/// Public because the picker and the GUI walk the same directories and have to
/// see them in the same order: a menu that lists the zones differently from
/// `vpn-zone list` would be a bug report waiting to happen.
pub fn visible_entries(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        out.push(entry.path());
    }
    out.sort();
    out
}

/// Disk usage of a directory tree, in bytes, the way `du` counts it: allocated
/// blocks rather than apparent size, directories included, hard links counted
/// once, symlinks not followed.
///
/// Public for the container removal dialog, which shows the same sizes as
/// `vpn-zone profile list`.
pub fn tree_size(path: &Path) -> u64 {
    fn walk(path: &Path, seen: &mut Vec<(u64, u64)>, total: &mut u64) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.nlink() > 1 && !meta.is_dir() {
            let key = (meta.dev(), meta.ino());
            if seen.contains(&key) {
                return;
            }
            seen.push(key);
        }
        *total += meta.blocks() * 512;
        if !meta.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            walk(&entry.path(), seen, total);
        }
    }
    let mut seen = Vec::new();
    let mut total = 0;
    walk(path, &mut seen, &mut total);
    total
}

/// `du -h`: powers of 1024, one decimal below ten, rounded UP, no unit letter
/// below a kilobyte.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["", "K", "M", "G", "T", "P", "E"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes}");
    }
    // Ceiling, like du: a byte over 1.0K has to read as 1.1K, never as 1.0K.
    let tenths = (value * 10.0).ceil();
    if tenths < 100.0 {
        format!("{:.1}{}", tenths / 10.0, UNITS[unit])
    } else {
        format!("{}{}", value.ceil(), UNITS[unit])
    }
}

/// Normalise line endings the way `sed 's/\r$//'` did: ONE carriage return at
/// the end of a line, no more.
///
/// Amnezia hands out `.conf` files in the Windows format — verified on a real
/// one, 21 lines with a `\r`. The `\r` ends up at the END OF THE VALUE and the
/// zone dies on its first command: `ip addr add 10.8.1.10/32<CR>` → "inet prefix
/// is expected rather than …". The error looks nonsensical, because a carriage
/// return is invisible in it. (`docs/GOTCHAS.md` §4)
pub fn strip_cr(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (idx, line) in input.split(|b| *b == b'\n').enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        out.extend_from_slice(line);
    }
    out
}

// --- ZONES -------------------------------------------------------------------

fn add(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required(args, 0, "нужно имя зоны") else {
        return 1;
    };
    let Some(conf) = required(args, 1, "нужен путь к .conf") else {
        return 1;
    };
    // `vpn-zone add <имя> --system <зона>`: a zone through a system zone, with
    // no file to read — the config is two lines and holds no key.
    let system = if conf == "--system" {
        let Some(zone) = required(args, 2, "нужно имя системной зоны") else {
            return 1;
        };
        Some(zone.to_string_lossy().into_owned())
    } else {
        None
    };
    let via = if system.is_none() && args.get(2).is_some_and(|a| a == "--via") {
        let Some(zone) = required(args, 3, "после --via нужно имя системной зоны")
        else {
            return 1;
        };
        Some(zone.to_string_lossy().into_owned())
    } else {
        None
    };
    let expected = if system.is_some() {
        3
    } else if via.is_some() {
        4
    } else {
        2
    };
    if args.len() != expected {
        eprintln!("cellward add <имя> <файл.conf> [--via <системная зона>]");
        return 1;
    }
    if !safe_zone_name(name) {
        eprintln!("имя только из букв, цифр, - и _");
        return 1;
    }
    // The picker's built-in choices, not zones: a zone called "unconfined" (or
    // "direct", its old name) would never be entered — `vpn-zone run
    // unconfined` is the host's network — and
    // "offline" is the directory the picker creates by itself for the empty
    // zone. (`docs/GOTCHAS.md` §2)
    if launch::is_unconfined_name(&name.to_string_lossy())
        || name == launch::OFFLINE
        || name == launch::HOST
    {
        eprintln!(
            "«{}» — встроенный вариант пикера, так зону назвать нельзя",
            name.to_string_lossy()
        );
        return 1;
    }
    let conf = Path::new(conf);
    let mut text = if let Some(zone) = &system {
        crate::sysuplink::SysUplinkConfig { zone: zone.clone() }
            .text()
            .into_bytes()
    } else {
        if !conf.is_file() {
            eprintln!("нет файла {}", conf.display());
            return 1;
        }
        match fs::read(conf) {
            Ok(raw) => strip_cr(&raw),
            Err(e) => {
                eprintln!("не читается {}: {e}", conf.display());
                return 1;
            }
        }
    };
    // The parser the zone itself will run on, rather than a `grep` for
    // `[Interface]`: a file that cannot be parsed cannot bring a zone up, and
    // being told so now beats a zone that refuses to start later. Which of the
    // backend too: explicit `[OpenConnect]` and `[Proxy]` sections come before
    // the WireGuard-compatible shapes.
    let ini = match WgConfig::parse(&text) {
        Ok(ini) => ini,
        Err(e) => {
            eprintln!(
                "{} не похож на конфиг WireGuard/AmneziaWG, OpenConnect или [Proxy]: {e}",
                conf.display()
            );
            return 1;
        }
    };
    if let Some(outer) = via.as_deref() {
        if let Err(e) = crate::system::check_name(outer) {
            eprintln!("--via: {e}");
            return 1;
        }
        if ini.section(crate::chain::SECTION).is_some() {
            eprintln!("в конфиге уже есть [Chain]; не задавай её второй раз через --via");
            return 1;
        }
    }
    if via.is_some() || ini.section(crate::chain::SECTION).is_some() {
        if let Err(e) = crate::chain::ChainConfig::from_ini(&ini) {
            eprintln!("{}: {e}", conf.display());
            return 1;
        }
        if let Err(e) = crate::chain::ChainConfig::validate_transport(&ini) {
            eprintln!("{}: {e}", conf.display());
            return 1;
        }
        if let Err(e) = crate::chain::ChainConfig::refuse_system_duplicate(
            &ini,
            crate::sysrun::request_key_owner,
        ) {
            eprintln!("{}: {e}", conf.display());
            return 1;
        }
    }
    if crate::proxy::is_proxy(&ini) {
        let checked =
            crate::proxy::Config::from_ini(&ini, crate::zone::TUN_IFACE).and_then(|config| {
                crate::proxy::attached_adapter(&tools.config, &config).map(|_| config)
            });
        if let Err(e) = checked {
            eprintln!("{}: {e}", conf.display());
            return 1;
        }
    } else if openconnect::is_openconnect(&ini) {
        // Checked in full right here, the password file included: a zone that
        // is created now and refuses to come up in a week, with the reason in
        // the journal, is the worst way to learn about a typo.
        match OcConfig::from_ini(&ini).and_then(|cfg| cfg.check_password_file().map(|()| cfg)) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("{}: {e}", conf.display());
                return 1;
            }
        }
    } else if crate::hostif::is_host_interface(&ini) {
        if via.is_some() {
            eprintln!("--via нужен зоне с собственным VPN-туннелем, не [HostInterface]");
            return 1;
        }
        match crate::hostif::HostIfConfig::from_ini(&ini) {
            Ok(host) => {
                // Only a warning: a VPN the system brings up later, a modem
                // plugged in tomorrow. The zone itself refuses to come up
                // without it.
                if !Path::new("/sys/class/net").join(&host.interface).exists() {
                    eprintln!(
                        "интерфейса {} сейчас нет: зона не поднимется, пока он не появится",
                        host.interface
                    );
                }
                println!(
                    "зона пойдёт наружу через интерфейс хоста {} — сама она трафик не шифрует",
                    host.interface
                );
            }
            Err(e) => {
                eprintln!("{}: {e}", conf.display());
                return 1;
            }
        }
    } else if crate::sysuplink::is_system_zone(&ini) {
        if via.is_some() {
            eprintln!("[SystemZone] уже выбирает внешний туннель; --via здесь лишний");
            return 1;
        }
        match crate::sysuplink::SysUplinkConfig::from_ini(&ini) {
            Ok(sys) => println!(
                "зона пойдёт наружу через туннель системной зоны {} — своего туннеля у неё нет",
                sys.zone
            ),
            Err(e) => {
                eprintln!("{}: {e}", conf.display());
                return 1;
            }
        }
    } else if ini.interface().is_none() {
        eprintln!(
            "{} не похож на конфиг WireGuard/AmneziaWG, OpenConnect, [Proxy], [HostInterface] или \
             [SystemZone]",
            conf.display()
        );
        return 1;
    } else if via.is_none() {
        if let Some(key) = ini.interface().and_then(|i| i.get("PrivateKey")) {
            // One VPN, one tunnel: the same key in a user zone next to a system
            // zone makes the server see two devices with one key, and they knock
            // each other off. When the system tier has this VPN already, the user
            // zone goes out through it instead of dialling it a second time.
            if Path::new(crate::sysrun::SOCKET).exists() {
                match crate::sysrun::request_key_owner(key.trim()) {
                    Ok(Some(zone)) => {
                        println!(
                            "этот VPN уже поднят системой как зона {zone}: второе подключение \
                         выбивало бы первое, поэтому зона пойдёт наружу через её туннель"
                        );
                        text = crate::sysuplink::SysUplinkConfig { zone }
                            .text()
                            .into_bytes();
                    }
                    Ok(None) => {}
                    // A zone of the system's this user may not use: refused, not
                    // dialled a second time behind its back.
                    Err(e) if e.contains("already the system zone") => {
                        eprintln!("{e}");
                        return 1;
                    }
                    Err(e) => eprintln!(
                        "не удалось спросить системный уровень, не поднят ли этот VPN уже там \
                     ({e}) — зона создаётся со своим туннелем"
                    ),
                }
            }
        }
    }

    if let Some(via) = via {
        let chain = crate::chain::ChainConfig { via, user: false };
        if !text.ends_with(b"\n") {
            text.push(b'\n');
        }
        text.extend_from_slice(chain.text().as_bytes());
        println!(
            "цепочка: транспорт этого VPN идёт через системную зону {} — без отката на сеть хоста",
            chain.via
        );
    }

    // The final config (including --via or the system-zone conversion) is
    // what will be published. A previously installed direct user zone must
    // not be a shortcut to the same inner VPN, and the reverse order of
    // creation must be refused too.
    let final_ini = match WgConfig::parse(&text) {
        Ok(ini) => ini,
        Err(e) => {
            eprintln!("не разобрать итоговый конфиг: {e}");
            return 1;
        }
    };
    if let Err(e) =
        crate::chain::refuse_user_shortcut(&tools.state, &name.to_string_lossy(), &final_ini)
    {
        eprintln!("{}: {e}", conf.display());
        return 1;
    }

    let dir = tools.state.join(name);
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("не создать {}: {e}", dir.display());
        return 1;
    }
    // A copy, not a link: a config with a private key has to survive the
    // original being moved or deleted. Mode 0600 from the start — never a
    // moment where the key is world-readable. (`docs/GOTCHAS.md` §4)
    let target = dir.join("config.conf");
    let _ = fs::remove_file(&target);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .and_then(|mut file| file.write_all(&text));
    if let Err(e) = written {
        eprintln!("не записать {}: {e}", target.display());
        return 1;
    }
    println!("зона {} создана", name.to_string_lossy());
    // What it is linked to, before it is ever up (§5, §6 of the leak model).
    for line in crate::dnspath::links_of(&text) {
        println!("  {line}");
    }
    0
}

fn up(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя") else {
        return 1;
    };
    let name_text = name.to_string_lossy();
    // A network whose login is asked takes it in the connect window first
    // (`crate::connect`, no `PasswordFile`); any other is started as it was.
    if crate::connect::asks_login(&tools.state, &name_text).is_some() {
        return match crate::connect::bring_up(tools, &name_text, crate::connect::Wants::Person) {
            Ok(()) => {
                if let Err(e) = crate::zone_proxy::ensure_started(tools, &name_text) {
                    eprintln!("{e}");
                    return 1;
                }
                println!("зона {name_text} поднята");
                0
            }
            Err(why) => {
                eprintln!("{why}");
                1
            }
        };
    }
    // Returns when the zone is ready or its start failed (`started_up`).
    let code = start_zone(tools, name, false);
    if code == 0 && started_up(&tools.state, name) {
        println!("зона {name_text} поднята");
        0
    } else {
        eprintln!("зона {name_text} не поднялась — journalctl --user -u vpn-zone@{name_text}");
        if code == 0 {
            1
        } else {
            code
        }
    }
}

fn routes(tools: &Tools, args: &[OsString]) -> u8 {
    let action = args.first().and_then(|a| a.to_str()).unwrap_or("list");
    let current = match crate::chain::routes(&tools.state) {
        Ok(routes) => routes,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    match action {
        "list" if args.len() <= 1 => {
            match current {
                None => println!(
                    "политика маршрутов не включена: существующие зоны доступны как прежде"
                ),
                Some(routes) => {
                    println!("разрешённые маршруты:");
                    for route in routes {
                        println!("  {}", route.text());
                    }
                }
            }
            0
        }
        "enable" if args.len() == 1 => {
            if current.is_some() {
                println!("политика маршрутов уже включена");
                return 0;
            }
            let up: Vec<_> = visible_entries(&tools.state)
                .into_iter()
                .filter_map(|d| d.file_name().map(|n| n.to_os_string()))
                .filter(|n| zone_up(&tools.state, n).is_some())
                .collect();
            if !up.is_empty() {
                eprintln!("сначала опусти пользовательские зоны: включение списка не останавливает уже работающие маршруты");
                return 1;
            }
            if let Err(e) = crate::chain::write_routes(&tools.state, &Default::default()) {
                eprintln!("{e}");
                return 1;
            }
            println!("строгая политика включена: пока ни один VPN-маршрут не разрешён; cellward routes allow <зона>");
            0
        }
        "allow" | "deny" if args.len() == 2 => {
            let Some(name) = required_zone(args, 1, "нужно имя зоны") else {
                return 1;
            };
            let Some(mut allowed) = current else {
                eprintln!("сначала включи строгую политику: cellward routes enable");
                return 1;
            };
            let name = name.to_string_lossy();
            if zone_up(&tools.state, OsStr::new(name.as_ref())).is_some() {
                eprintln!("зона {name} ещё работает — сначала cellward down {name}");
                return 1;
            }
            if action == "deny" {
                allowed.retain(|r| r.zone != name);
            } else {
                let path = tools.state.join(name.as_ref()).join("config.conf");
                let raw = match crate::chain::read_zone_config(&tools.state, &name) {
                    Ok(raw) => raw,
                    Err(e) => {
                        eprintln!("не прочитать {}: {e}", path.display());
                        return 1;
                    }
                };
                let ini = match WgConfig::parse(&raw) {
                    Ok(ini) => ini,
                    Err(e) => {
                        eprintln!("не разобрать {}: {e}", path.display());
                        return 1;
                    }
                };
                if let Err(e) = crate::chain::user_upstreams(&tools.state, &name, &ini) {
                    eprintln!("маршрут {name} не опубликован: {e}");
                    return 1;
                }
                let route = match crate::chain::Route::from_ini_in(&tools.state, &name, &ini) {
                    Ok(route) => route,
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                };
                allowed.retain(|r| r.zone != name);
                allowed.insert(route);
                if let Err(e) = crate::chain::refuse_user_shortcut_with(
                    &tools.state,
                    &name,
                    &ini,
                    Some(&allowed),
                ) {
                    eprintln!("маршрут {name} не опубликован: {e}");
                    return 1;
                }
            }
            if let Err(e) = crate::chain::write_routes(&tools.state, &allowed) {
                eprintln!("{e}");
                return 1;
            }
            println!("маршруты обновлены");
            0
        }
        _ => {
            eprintln!("cellward routes [list|enable|allow <зона>|deny <зона>]");
            1
        }
    }
}

/// Store a tunnel config once, outside the set of selectable zones. The
/// directory is hidden from every zone/picker walk and the secret is 0600.
fn node_command(tools: &Tools, args: &[OsString]) -> u8 {
    if args.len() != 3 || args[0] != "add" {
        eprintln!("cellward node add <имя> <файл.conf>");
        return 1;
    }
    let Some(name) = required_zone(args, 1, "нужно имя узла") else {
        return 1;
    };
    let source = Path::new(&args[2]);
    let raw = match fs::read(source) {
        Ok(raw) => strip_cr(&raw),
        Err(e) => {
            eprintln!("не прочитать {}: {e}", source.display());
            return 1;
        }
    };
    let ini = match WgConfig::parse(&raw) {
        Ok(ini) => ini,
        Err(e) => {
            eprintln!("{}: {e}", source.display());
            return 1;
        }
    };
    if let Err(e) = crate::chain::validate_node(&ini) {
        eprintln!("{}: {e}", source.display());
        return 1;
    }
    if openconnect::is_openconnect(&ini) {
        if let Err(e) = OcConfig::from_ini(&ini).and_then(|cfg| cfg.check_password_file()) {
            eprintln!("{}: {e}", source.display());
            return 1;
        }
    }
    let pool = tools.state.join(crate::chain::NODES_DIR);
    if let Err(e) = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&pool)
    {
        eprintln!("не создать пул узлов: {e}");
        return 1;
    }
    let dir = pool.join(name);
    if dir.exists() {
        eprintln!(
            "узел {} уже есть — его конфиг не заменён",
            name.to_string_lossy()
        );
        return 1;
    }
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir) {
        eprintln!("не создать узел {}: {e}", name.to_string_lossy());
        return 1;
    }
    let target = dir.join("config.conf");
    let result = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .and_then(|mut f| f.write_all(&raw));
    if let Err(e) = result {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
        eprintln!("не записать узел {}: {e}", name.to_string_lossy());
        return 1;
    }
    println!(
        "узел {} добавлен в пул; маршруты к нему не опубликованы",
        name.to_string_lossy()
    );
    0
}

/// Publish a route *configuration* referencing a node, never a second copy
/// of its key. In strict mode it still needs `routes allow` to be launchable.
fn route_command(tools: &Tools, args: &[OsString]) -> u8 {
    if !(args.len() == 3 || args.len() == 5)
        || args[0] != "add"
        || (args.len() == 5 && args[3] != "--via" && args[3] != "--via-user")
    {
        eprintln!("cellward route add <зона> <узел> [--via <системная зона>|--via-user <маршрут>]");
        return 1;
    }
    match crate::chain::routes(&tools.state) {
        Ok(Some(_)) => {}
        Ok(None) => {
            eprintln!("сначала включи строгую публикацию: cellward routes enable");
            return 1;
        }
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    }
    let Some(name) = required_zone(args, 1, "нужно имя зоны") else {
        return 1;
    };
    let Some(node) = required_zone(args, 2, "нужно имя узла") else {
        return 1;
    };
    if name == launch::HOST
        || name == launch::OFFLINE
        || launch::is_unconfined_name(&name.to_string_lossy())
    {
        eprintln!("это встроенная сеть, не имя маршрута");
        return 1;
    }
    let via_user = args.len() == 5 && args[3] == "--via-user";
    let via = if args.len() == 5 {
        let Some(via) = args[4].to_str() else {
            eprintln!("неверное имя внешней зоны");
            return 1;
        };
        if via_user {
            if !safe_zone_name(OsStr::new(via)) {
                eprintln!("--via-user: неверное имя пользовательского маршрута");
                return 1;
            }
        } else if let Err(e) = crate::system::check_name(via) {
            eprintln!("--via: {e}");
            return 1;
        }
        Some(via)
    } else {
        None
    };
    let mut stub = format!("[Node]\nName = {}\n", node.to_string_lossy());
    if let Some(via) = via {
        stub.push_str(&format!(
            "[Chain]\n{} = {via}\n",
            if via_user { "ViaUser" } else { "Via" }
        ));
    }
    let raw = match crate::chain::resolve_route_config(&tools.state, stub.as_bytes()) {
        Ok(raw) => raw,
        Err(e) => {
            eprintln!("маршрут {}: {e}", name.to_string_lossy());
            return 1;
        }
    };
    let ini = match WgConfig::parse(&raw) {
        Ok(ini) => ini,
        Err(e) => {
            eprintln!("маршрут {}: {e}", name.to_string_lossy());
            return 1;
        }
    };
    if via.is_some() {
        if via_user {
            if let Err(e) =
                crate::chain::Route::from_ini_in(&tools.state, &name.to_string_lossy(), &ini)
            {
                eprintln!("маршрут {}: {e}", name.to_string_lossy());
                return 1;
            }
        }
        if let Err(e) = crate::chain::ChainConfig::validate_transport(&ini).and_then(|()| {
            crate::chain::ChainConfig::refuse_system_duplicate(
                &ini,
                crate::sysrun::request_key_owner,
            )
        }) {
            eprintln!("маршрут {}: {e}", name.to_string_lossy());
            return 1;
        }
    }
    if let Err(e) = crate::chain::refuse_user_shortcut(&tools.state, &name.to_string_lossy(), &ini)
    {
        eprintln!("маршрут {}: {e}", name.to_string_lossy());
        return 1;
    }
    let dir = tools.state.join(name);
    if dir.exists() {
        eprintln!(
            "зона {} уже есть — её конфиг не заменён",
            name.to_string_lossy()
        );
        return 1;
    }
    if let Err(e) = fs::create_dir_all(&tools.state) {
        eprintln!("не создать каталог зон: {e}");
        return 1;
    }
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir) {
        eprintln!("не создать маршрут {}: {e}", name.to_string_lossy());
        return 1;
    }
    let target = dir.join("config.conf");
    let result = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .and_then(|mut f| f.write_all(stub.as_bytes()));
    if let Err(e) = result {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
        eprintln!("не записать маршрут {}: {e}", name.to_string_lossy());
        return 1;
    }
    println!(
        "маршрут {} к узлу {} создан без копирования ключа",
        name.to_string_lossy(),
        node.to_string_lossy()
    );
    0
}

fn down(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя") else {
        return 1;
    };
    crate::zone_proxy::stop(tools, &name.to_string_lossy());
    let code = systemctl(tools, "stop", name);
    if code != 0 {
        return code;
    }
    let text = name.to_string_lossy();
    println!("зона {text} опущена");
    // The containers' instances it carried (stage 2): cut, not ended — their
    // programs go on with no way out, and are attached again when the zone
    // comes back as it was.
    let cut: Vec<String> = crate::instance::running(&tools.state)
        .into_iter()
        .filter(|i| i.network == *text)
        .map(|i| i.id)
        .collect();
    if !cut.is_empty() {
        println!(
            "без выхода в сеть остались контейнеры: {} — их программы работают дальше; \
             поднимешь зону — снова будут в сети (обрывает всё: cellward kill {text})",
            cut.join(", ")
        );
    }
    0
}

/// `cellward restart <zone>`: down, then up — how a zone that runs on a
/// previous build takes the new one. An update does not restart a running
/// zone (`X-SwitchMethod=keep-old`: its programs are the person's to end),
/// and says so; this is the way out it names, and what a button of the
/// configurator's calls. Its containers' instances are cut for the moment
/// and attached again as it comes back, their programs running on (stage 2
/// of the container design); what a previous build launched into the zone's
/// own namespaces loses it. A zone that is down is just brought up.
fn restart(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя") else {
        return 1;
    };
    let one = [name.clone()];
    if zone_up(&tools.state, name).is_some() {
        let code = down(tools, &one);
        if code != 0 {
            return code;
        }
    }
    up(tools, &one)
}

/// The notice of zones an update left on the previous build, with a button
/// to restart them (`crate::build::notice_argv` starts this in a unit of its
/// own: `notify-send` waits for the button, which a timer's run of `watch`
/// cannot). The button asks once more, naming what a restart ends, and only
/// then restarts each zone ([`restart`]). No button pressed, nothing done.
fn previous_build_notice(tools: &Tools, args: &[OsString]) -> u8 {
    let zones: Vec<String> = args
        .iter()
        .filter(|z| safe_zone_name(z))
        .map(|z| z.to_string_lossy().into_owned())
        .collect();
    if zones.is_empty() {
        return 1;
    }
    let (title, body) = crate::build::notice(&zones);
    let chosen = Command::new(&tools.notify_send)
        .args([
            "-a",
            crate::dialog::APP,
            "-A",
            "restart=Перезапустить…",
            "--",
        ])
        .arg(&title)
        .arg(&body)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    if chosen != "restart" {
        return 0;
    }
    let list = zones
        .iter()
        .map(|z| format!("«{z}»"))
        .collect::<Vec<_>>()
        .join(", ");
    let sure = Command::new(&tools.kdialog)
        .args(["--title", "cellward", "--continue-label", "Перезапустить"])
        .arg("--warningcontinuecancel")
        .arg(format!(
            "Перезапустить {list}?\n\nКонтейнеры этих зон на миг потеряют сеть и подключатся \
             снова — их программы продолжат работать. Программы, которые прошлая сборка \
             запустила прямо в зону (до контейнеров), закроются — и всё, что из них запущено."
        ))
        .status()
        .is_ok_and(|s| s.success());
    if !sure {
        return 0;
    }
    let mut code = 0;
    for zone in &zones {
        let one = [OsString::from(zone)];
        let done = restart(tools, &one);
        if done != 0 {
            code = done;
        }
    }
    let (title, text) = if code == 0 {
        (
            "Зоны перезапущены",
            format!("{list}: на новой сборке cellward"),
        )
    } else {
        (
            "Зону не перезапустить",
            format!("{list}: не все поднялись — journalctl --user -u 'vpn-zone@*'"),
        )
    };
    crate::dialog::notify(&tools.notify_send, None, "0", title, &text);
    code
}

fn list(tools: &Tools) -> u8 {
    for dir in visible_entries(&tools.state) {
        if !dir.is_dir() {
            continue;
        }
        let Some(name) = dir.file_name() else {
            continue;
        };
        let state = if zone_pid(&tools.state, name).is_some() {
            "поднята"
        } else {
            "опущена"
        };
        println!("{} — {state}", name.to_string_lossy());
    }
    0
}

/// `cellward connection [<network> [auto|ask|manual|default]]`: a network's
/// «Подключение» (`crate::connect`, `docs/PERMISSIONS.md` §11.16) — shown for
/// every network, for one, or set; `default` drops the network's own
/// setting. One declared in Nix is changed there.
fn connection(tools: &Tools, args: &[OsString]) -> u8 {
    use crate::connect::Mode;
    const USAGE: &str = "cellward connection [<сеть> [auto|ask|manual|default]]\n\
                         auto — сразу, когда в сеть запускают программу (по умолчанию); \
                         ask — спросить; manual — только вручную (cellward up <сеть>)";
    let line = |zone: &OsStr| {
        let text = zone.to_string_lossy();
        let (mode, source) = crate::connect::mode(&tools.state, &tools.config, &text);
        let from = match source {
            crate::container::Source::Nix => " (задано в Nix: programs.cellward.connection)",
            crate::container::Source::Default => " (умолчание)",
            crate::container::Source::Local => "",
        };
        println!("{text}: подключение {}{from}", mode.words());
    };
    if args.is_empty() {
        for dir in visible_entries(&tools.state) {
            if dir.join("config.conf").is_file() {
                if let Some(name) = dir.file_name() {
                    line(name);
                }
            }
        }
        return 0;
    }
    let Some(zone) = required_zone(args, 0, USAGE) else {
        return 1;
    };
    if !tools.state.join(zone).join("config.conf").is_file() {
        eprintln!("сети {} нет", zone.to_string_lossy());
        return 1;
    }
    let text = zone.to_string_lossy().into_owned();
    let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
        line(zone);
        return 0;
    };
    let mode = match value {
        "default" => None,
        word => match Mode::parse(word) {
            Some(mode) => Some(mode),
            None => {
                eprintln!("{USAGE}");
                return 1;
            }
        },
    };
    if let Err(e) = crate::connect::set(&tools.state, &tools.config, &text, mode) {
        eprintln!("{e}");
        return 1;
    }
    line(zone);
    0
}

fn status(tools: &Tools, args: &[OsString]) -> u8 {
    // The whole state, for configuration tools (`docs/CONTAINERS.md` §9).
    if args.first().is_some_and(|a| a == "--json") {
        println!("{}", crate::status::document(tools));
        return 0;
    }
    // One line for a status bar (waybar's `return-type: json` and the like).
    if args.first().is_some_and(|a| a == "--bar") {
        println!("{}", crate::status::bar(tools));
        return 0;
    }
    let Some(name) = required_zone(args, 0, "нужно имя") else {
        return 1;
    };
    let Some(pid) = zone_pid(&tools.state, name) else {
        println!("зона {} не поднята", name.to_string_lossy());
        return 1;
    };
    let code = match Command::new(&tools.nsenter)
        .args(["--preserve-credentials", "-U", "-n", "-m", "-i", "-t"])
        .arg(pid.to_string())
        .arg("--")
        .arg(&tools.ip)
        .args(["-br", "-4", "addr", "show"])
        .status()
    {
        Ok(status) => status.code().map_or(1, |c| c as u8),
        Err(e) => {
            eprintln!("не запустить {}: {e}", tools.nsenter.display());
            return EXIT_NOT_STARTED;
        }
    };
    if code != 0 {
        return code;
    }
    // The tunnel's state comes from the mirror the zone writes itself: from the
    // inside, under an ordinary uid, `awg show` has no privileges and says
    // nothing at all. (`docs/GOTCHAS.md` §4)
    if let Ok(mirror) = fs::read_to_string(tools.state.join(name).join("status")) {
        println!();
        print!("{mirror}");
    }
    0
}

/// `cellward endpoint <zone> [refresh]`: the addresses the zone's endpoint
/// names were resolved to, once, in the host's network (`LEAK-MODEL.md` §5);
/// `refresh`: forgotten — the next `up` resolves them again.
fn endpoint(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя зоны") else {
        return 1;
    };
    let dir = tools.state.join(name);
    if !dir.is_dir() {
        eprintln!("зоны {} нет", name.to_string_lossy());
        return 1;
    }
    let cache = dir.join(crate::zone::ENDPOINT_CACHE);
    match args.get(1).and_then(|a| a.to_str()) {
        None => {
            let kept = crate::zone::read_endpoint_cache(&cache);
            if kept.is_empty() {
                println!(
                    "адреса сервера не запомнены: имя (если оно в конфиге) резолвится при \
                     следующем подъёме — один раз, в сети хоста"
                );
            }
            for (host, addr) in kept {
                println!("{host} → {addr}");
            }
            0
        }
        Some("refresh") => match fs::remove_file(&cache) {
            Ok(()) => {
                println!(
                    "забыто: при следующем подъёме ({}) имя сервера резолвится снова — в сети хоста",
                    name.to_string_lossy()
                );
                0
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("запомненных адресов и так нет");
                0
            }
            Err(e) => {
                eprintln!("не удалить {}: {e}", cache.display());
                1
            }
        },
        Some(_) => {
            eprintln!("cellward endpoint <зона> [refresh]");
            1
        }
    }
}

fn set_lock(tools: &Tools, args: &[OsString], locked: bool) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя зоны") else {
        return 1;
    };
    let dir = tools.state.join(name);
    if !dir.is_dir() {
        eprintln!("зоны {} нет", name.to_string_lossy());
        return 1;
    }
    let marker = dir.join(launch::NO_ESCAPE);
    let name = name.to_string_lossy();
    if locked {
        if let Err(e) = fs::write(&marker, b"") {
            eprintln!("не записать {}: {e}", marker.display());
            return 1;
        }
        println!(
            "зона {name} заперта: программы из неё не смогут запускать что-либо в других сетях"
        );
        // The lock is kept by the broker, the only door of a hermetic space.
        // Since stage 5 the spaces are the containers' instances, not the
        // zone's (review 2026-09-28): one that is not hermetic has `systemd
        // --user` in reach, and a program there can start anything outside
        // without asking cellward. Its launch into the zone, a switch into
        // it and its attach are refused now (`launch::lock_refusal`); what
        // runs there already, and what is bound to it, is named.
        let loose = launch::lock_not_held_by(tools, &name);
        let running: Vec<&str> = loose
            .iter()
            .filter(|(_, running)| *running)
            .map(|(n, _)| n.as_str())
            .collect();
        let bound: Vec<&str> = loose
            .iter()
            .filter(|(_, running)| !*running)
            .map(|(n, _)| n.as_str())
            .collect();
        if !running.is_empty() {
            eprintln!(
                "⚠ замок держится только в герметичных контейнерах, а эти работают в зоне {name} \
                 не герметичными: {} — их программы могут запустить что угодно снаружи через \
                 systemd --user (docs/LEAK-MODEL.md §1). Закрой их (cellward container stop \
                 <контейнер>) и включи герметичность: cellward container set <контейнер> \
                 hermetic on",
                running.join(", ")
            );
        }
        if !bound.is_empty() {
            eprintln!(
                "⚠ эти контейнеры привязаны к зоне {name} и не герметичны: {} — запуск их в \
                 запертую зону отказывается; включи герметичность: cellward container set \
                 <контейнер> hermetic on",
                bound.join(", ")
            );
        }
        // Those that ask for no hermeticity and are bound to it (step 1 of
        // the permission model, 2026-09-28): a locked zone tolerates no host
        // session, so they come up hermetic there — said, since what they
        // asked for is gone.
        let zone_network = crate::container::Network::Named(name.to_string());
        let narrowed: Vec<String> = crate::container::load_all(tools)
            .into_iter()
            .filter(|c| c.network.value == zone_network && !running.contains(&c.name.as_str()))
            .filter(|c| {
                crate::hermetic::container_own(&tools.config, &c.name, "hermetic")
                    .is_some_and(|(on, _)| !on)
            })
            .map(|c| c.name)
            .collect();
        if !narrowed.is_empty() {
            eprintln!(
                "эти контейнеры привязаны к зоне {name} и просят негерметичность: {} — \
                 запертая зона её не допускает, и они поднимутся в ней герметичными \
                 (cellward explain <контейнер>)",
                narrowed.join(", ")
            );
        }
    } else {
        let _ = fs::remove_file(&marker);
        println!("зона {name} открыта: запуск из неё в другой сети снова разрешён");
    }
    0
}

/// When a network's start setting (hermetic, the Nix daemon, the host's
/// files, the audio manager) is in force, said after it is changed: since
/// stage 5 (2026-09-28) no program runs in a zone's own space, and a
/// container's instance takes its settings as it comes up — a restart of
/// the zone changes nothing for it (review 2026-09-28: the messages still
/// said so). For the containers without their own.
pub const AT_INSTANCE_START: &str = "; со следующего подъёма экземпляров контейнеров этой сети \
                                     (работающий держит свои: cellward container stop <к>)";

/// `vpn-zone hermetic <zone> default|on|off` and
/// `vpn-zone hermetic --default on|off`: `docs/HERMETICITY.md` §7 C — the
/// runtime directory closed, the session bus filtered, the broker as the way
/// out. Takes effect when a zone next comes up; `crate::hermetic` has the
/// order in which the settings win.
fn zone_hermetic(tools: &Tools, args: &[OsString]) -> u8 {
    // `default` is a word of its own where it follows something — here all
    // the zones' setting —, and is said to (the owner, 2026-09-26); where it
    // is one of the values, the value is marked instead.
    const USAGE: &str = "cellward hermetic <зона> default (как у всех зон)|on|off\n\
                         cellward hermetic --default on (по умолчанию)|off";
    let (Some(name), Some(value)) = (args.first(), args.get(1)) else {
        eprintln!("{USAGE}");
        return 1;
    };
    if name == "--default" {
        let Some(on) = value.to_str().filter(|v| matches!(*v, "on" | "off")) else {
            eprintln!("{USAGE}");
            return 1;
        };
        if let Err(e) = write_setting(tools, crate::hermetic::DEFAULT_SETTING, OsStr::new(on)) {
            eprintln!("{e}");
            return 1;
        }
        println!(
            "сети без своей настройки {}герметичны{AT_INSTANCE_START}",
            if on == "on" { "" } else { "не " }
        );
        return 0;
    }
    let dir = tools.state.join(name);
    if !safe_zone_name(name) || !dir.is_dir() {
        eprintln!("зоны {} нет", name.to_string_lossy());
        return 1;
    }
    let name = name.to_string_lossy();
    if name == crate::launch::OFFLINE && value == "off" {
        eprintln!("{}", offline_tolerates_none("hermetic"));
        return 1;
    }
    let marker = dir.join(crate::hermetic::MARKER);
    if crate::hermetic::zone_setting(&dir, &tools.config, &name).1 == crate::container::Source::Nix
        && crate::hermetic::declared_exception(&tools.config, &name)
    {
        eprintln!("зона {name} — исключение в Nix (hermetic.exceptions) и меняется там");
        return 1;
    }
    let restart = AT_INSTANCE_START;
    let written = match value.to_str() {
        Some(v @ ("on" | "off")) => fs::write(&marker, v.as_bytes()),
        Some("default") => match fs::remove_file(&marker) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
        _ => {
            eprintln!("{USAGE}");
            return 1;
        }
    };
    if let Err(e) = written {
        eprintln!("не записать {}: {e}", marker.display());
        return 1;
    }
    let (on, source) = crate::hermetic::zone_setting(&dir, &tools.config, &name);
    let from = match source {
        crate::container::Source::Local => "",
        crate::container::Source::Nix => " (умолчание из Nix)",
        crate::container::Source::Default => " (умолчание)",
    };
    if on {
        println!(
            "зона {name} герметична{from}: без systemd --user, сессионная шина через фильтр, \
             запуск наружу — через брокер; негерметичных контейнеров она не допускает{restart}"
        );
    } else {
        println!(
            "зона {name} не герметична{from}: допускает контейнеры без герметичности — такие у \
             неё все без своей настройки и те, что просят (cellward container set <к> hermetic \
             off){restart}"
        );
    }
    0
}

/// Why `offline` is not let a way around a network (`hermetic::tolerance`,
/// step 1 of the model, 2026-09-28): it tolerates none, whatever is set.
fn offline_tolerates_none(verb: &str) -> String {
    format!(
        "{verb}: offline не допускает обходов сети — без сети не бывает дороги мимо неё (Nix-демон \
         качает в сети хоста, systemd --user запускает где угодно). Контейнеру, которому это \
         нужно, дай сеть: cellward container set <контейнер> network <зона>"
    )
}

/// A per-zone allowance, off unless given (`hermetic::nix_daemon`,
/// `hermetic::host_files_writable`).
struct Switch {
    verb: &'static str,
    marker: &'static str,
    on: &'static str,
    off: &'static str,
    nix: &'static str,
    read: fn(&Path, &Path, &str) -> (bool, crate::container::Source),
    said_on: &'static str,
    said_off: &'static str,
    /// Taken when the zone comes up (a restart is said); else by each
    /// launch, from the next one on.
    at_start: bool,
    /// A way around the network (`hermetic::BYPASS_KEYS`), by its key: the
    /// zone's word is what it tolerates — `offline` tolerates none.
    bypass: Option<&'static str>,
}

const NIX_DAEMON_SWITCH: Switch = Switch {
    verb: "nix-daemon",
    marker: crate::hermetic::NIX_DAEMON,
    on: "on",
    off: "off",
    nix: "programs.cellward.nixDaemon",
    read: crate::hermetic::nix_daemon,
    said_on: "сеть допускает Nix-демон хоста: он виден контейнерам без своей настройки и тем, \
              что его просят (cellward container set <к> nix-daemon on), — а качает и собирает \
              он в сети хоста, мимо её VPN",
    said_off: "сеть не допускает Nix-демон хоста: он не виден ни одному контейнеру в ней, даже \
               просящему",
    at_start: true,
    bypass: Some("nix_daemon"),
};

const HOST_FILES_SWITCH: Switch = Switch {
    verb: "host-files",
    marker: crate::hermetic::HOST_FILES,
    on: "writable",
    off: "read-only",
    nix: "programs.cellward.hostFilesWritable",
    read: crate::hermetic::host_files_writable,
    said_on: "сеть допускает запись файлов хоста: контейнеры настоящего дома без своей настройки \
              и те, что её просят (cellward container set <к> host-files writable), могут писать \
              то, что хост потом исполняет (автозапуск, ярлыки, конфиги оболочек и композитора)",
    said_off: "сеть не допускает запись файлов хоста: то, что хост исполняет из дома, в её \
               герметичных контейнерах только для чтения, даже у просящих",
    at_start: true,
    bypass: Some("host_files_writable"),
};

/// `vpn-zone nix-daemon|host-files <zone> <off>|<on>`:
/// `<off>` is the default; `default` (the zone's marker removed) is still
/// taken, and not shown.
fn zone_allowance(tools: &Tools, args: &[OsString], switch: &Switch) -> u8 {
    let usage = format!(
        "cellward {} <зона> {} (по умолчанию)|{}",
        switch.verb, switch.off, switch.on
    );
    let (Some(name), Some(value)) = (args.first(), args.get(1)) else {
        eprintln!("{usage}");
        return 1;
    };
    let dir = tools.state.join(name);
    if !safe_zone_name(name) || !dir.is_dir() {
        eprintln!("зоны {} нет", name.to_string_lossy());
        return 1;
    }
    let name = name.to_string_lossy();
    if switch.bypass.is_some() && name == crate::launch::OFFLINE && value == switch.on {
        eprintln!("{}", offline_tolerates_none(switch.verb));
        return 1;
    }
    let marker = dir.join(switch.marker);
    let written = match value.to_str() {
        Some(v) if v == switch.on || v == switch.off => fs::write(&marker, v.as_bytes()),
        Some("default") => match fs::remove_file(&marker) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
        _ => {
            eprintln!("{usage}");
            return 1;
        }
    };
    if let Err(e) = written {
        eprintln!("не записать {}: {e}", marker.display());
        return 1;
    }
    let (on, source) = (switch.read)(&dir, &tools.config, &name);
    let from = match source {
        crate::container::Source::Local => String::new(),
        crate::container::Source::Nix => format!(" (задано в Nix: {})", switch.nix),
        crate::container::Source::Default => " (умолчание)".to_owned(),
    };
    let restart = if switch.at_start {
        AT_INSTANCE_START
    } else {
        ""
    };
    let said = if on { switch.said_on } else { switch.said_off };
    println!("зона {name}: {said}{from}{restart}");
    if on {
        if let Some(key) = switch.bypass {
            // What the network tolerates is asked for by the containers
            // (2c of docs/PERMISSIONS.md §11.15): said, with the words.
            let (asked, _) = crate::permissions::request(&tools.config, key);
            let verb = switch.verb;
            let value = switch.on;
            println!(
                "  это допуск сети: получат его те, кто просит — контейнер своим словом \
                 (cellward container set <к>|main {verb} {value}) или все без своего слова \
                 (cellward defaults set {verb} {value}; сейчас {})",
                if asked != crate::hermetic::safe_value(key) {
                    "просят"
                } else {
                    "не просят"
                }
            );
        }
    }
    0
}

/// `vpn-zone ask-again <term>|default` (`crate::grants::ask_again`): how long
/// after a refusal no program of the zone is asked again. Read when the
/// person refuses, so it applies at once.
fn ask_again(tools: &Tools, args: &[OsString]) -> u8 {
    use crate::container::Source;
    use crate::grants::{ask_again_term, term_text, ASK_AGAIN_SETTING};
    const USAGE: &str = "cellward ask-again <срок> (30s…1d; по умолчанию 3m)";
    let show = |tools: &Tools| {
        let (secs, source) = crate::grants::ask_again(&tools.config);
        let from = match source {
            Source::Local => String::new(),
            Source::Nix => " (задано в Nix: programs.cellward.askAgainAfter)".to_owned(),
            Source::Default => " (умолчание)".to_owned(),
        };
        println!(
            "срок {}{from} — не действует с 2026-09-29: после «Отказать» программу не \
             спрашивают, пока это не изменят в меню окна (☰)",
            term_text(secs)
        );
    };
    let value = match args {
        [] => {
            show(tools);
            return 0;
        }
        [value] => value.to_str().unwrap_or(""),
        _ => {
            eprintln!("{USAGE}");
            return 1;
        }
    };
    let written = if value == "default" {
        if crate::declared::declares(&tools.config, ASK_AGAIN_SETTING) {
            Err(format!(
                "«{ASK_AGAIN_SETTING}» задано в Nix (programs.cellward) и меняется там"
            ))
        } else {
            match fs::remove_file(tools.config.join(ASK_AGAIN_SETTING)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            }
        }
    } else {
        match ask_again_term(value) {
            Some(secs) => write_setting(tools, ASK_AGAIN_SETTING, OsStr::new(&term_text(secs))),
            None => {
                eprintln!("срок — число и единица, от 30s до 1d: 45s, 3m, 1h (или default)");
                return 1;
            }
        }
    };
    if let Err(e) = written {
        eprintln!("не записать {e}");
        return 1;
    }
    show(tools);
    0
}

/// `cellward <setting> [<term>|never|default]` for a term setting of
/// `crate::timings`: shown without a value; a value within its bounds
/// written; `default` removes the local one. What Nix declares is changed
/// in Nix.
fn term_setting(
    tools: &Tools,
    args: &[OsString],
    setting: &crate::timings::Setting,
    say: fn(crate::timings::Term) -> String,
) -> u8 {
    use crate::container::Source;
    let show = |tools: &Tools| {
        let (term, source) = setting.read(&tools.config);
        let from = match source {
            Source::Local => String::new(),
            Source::Nix => format!(" (задано в Nix: programs.cellward.{})", setting.nix),
            Source::Default => " (умолчание)".to_owned(),
        };
        println!("{}{from}", say(term));
    };
    let value = match args {
        [] => {
            show(tools);
            return 0;
        }
        [value] => value.to_str().unwrap_or(""),
        _ => {
            eprintln!(
                "cellward {} <срок> ({}) | default",
                setting.name,
                setting.bounds()
            );
            return 1;
        }
    };
    let written = if value == "default" {
        if crate::declared::declares(&tools.config, setting.name) {
            Err(format!(
                "«{}» задано в Nix (programs.cellward.{}) и меняется там",
                setting.name, setting.nix
            ))
        } else {
            match fs::remove_file(tools.config.join(setting.name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            }
        }
    } else {
        match setting.parse(value) {
            Some(term) => write_setting(tools, setting.name, OsStr::new(&term.text())),
            None => {
                eprintln!("срок — число и единица ({}), или default", setting.bounds());
                return 1;
            }
        }
    };
    if let Err(e) = written {
        eprintln!("не записать {e}");
        return 1;
    }
    show(tools);
    0
}

/// `cellward microphone|screencast …`: the network's word for its
/// programs, which is gone (2b of `docs/PERMISSIONS.md` §11.15, 2026-09-29)
/// — the container's, the main home's, and the template's instead. Said,
/// with the words that do it now.
fn gone_network_permission(key: &str, args: &[OsString]) -> u8 {
    let value = args.get(1).and_then(|v| v.to_str()).unwrap_or(match key {
        "x11" | "audio-manager" => "on|off",
        "camera" => "no|black|ask|yes",
        _ => "yes|no|ask",
    });
    eprintln!(
        "cellward {key}: сеть больше не решает это за программы (docs/PERMISSIONS.md §11.15):\n  \
         контейнеру      cellward container set <контейнер> {key} {value}\n  \
         настоящему дому cellward container set main {key} {value}\n  \
         всем без своего cellward defaults set {key} {value}"
    );
    1
}

fn zone_microphone(_tools: &Tools, args: &[OsString]) -> u8 {
    gone_network_permission("microphone", args)
}

fn zone_screencast(_tools: &Tools, args: &[OsString]) -> u8 {
    gone_network_permission("screencast", args)
}

/// "Is this config alive at all?" — the short answer, by the fact of a
/// handshake. The exit codes are part of the contract: 0 alive, 1 no handshake,
/// 2 zone down, 3 state unknown.
fn check(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя") else {
        return 1;
    };
    let name_text = name.to_string_lossy();
    if zone_pid(&tools.state, name).is_none() {
        println!("зона {name_text} не поднята");
        return 2;
    }
    // "No handshake" and "no data" are different answers: the mirror is written
    // by the zone itself, and a zone brought up by an older version simply has
    // no such file. Without this check `check` used to declare a live tunnel
    // dead. (`docs/GOTCHAS.md` §4)
    let Ok(mirror) = fs::read_to_string(tools.state.join(name).join("status")) else {
        println!("зона {name_text}: состояние неизвестно — она поднята старой версией,");
        println!("перезапусти её: cellward down {name_text} && cellward up {name_text}");
        return 3;
    };
    match alive_line(&tools.state.join(name), &mirror) {
        Some(line) => {
            println!("зона {name_text}: туннель живой ({line})");
            0
        }
        None => {
            println!("зона {name_text}: рукопожатия нет — конфиг мёртвый или сервер недоступен");
            1
        }
    }
}

/// [`liveness_line`], unless `vpn-zone watch` found this run of the zone's
/// tunnel dead at its last look.
///
/// A handshake line says only that there WAS one: an idle tunnel's is hours
/// old and fine, a dead one's is hours old too. `watch` tells them apart by
/// age and counters, a minute at a time; a verdict older than the zone's
/// current start is about a previous run and is not read (review 2026-09-24:
/// `check`, `status --json` and `doctor` said "alive" of a dead tunnel).
pub fn alive_line(zone_dir: &Path, mirror: &str) -> Option<String> {
    let line = liveness_line(mirror)?;
    let (Some(name), Some(state)) = (zone_dir.file_name(), zone_dir.parent()) else {
        return Some(line);
    };
    let memory = state.join(crate::watch::WATCH_DIR).join(name);
    let modified = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    let about_this_run = match (modified(&memory), modified(&zone_dir.join("zone.pid"))) {
        (Some(verdict), Some(started)) => verdict >= started,
        _ => false,
    };
    let dead = about_this_run
        && fs::read_to_string(&memory)
            .ok()
            .and_then(|t| crate::watch::parse_memory(&t))
            .is_some_and(|(_, v)| v == crate::watch::Verdict::Dead);
    (!dead).then_some(line)
}

/// The line of the status mirror that says the tunnel is alive, whichever
/// backend wrote it.
///
/// A WireGuard zone answers with a handshake; an OpenConnect one has no
/// handshake at all and writes `connected:` instead when its interface is there
/// and up (`crate::zone::oc_mirror`). Writing a fake handshake line into the
/// second kind of file would have kept `check` shorter and told the user
/// something untrue.
pub fn liveness_line(mirror: &str) -> Option<String> {
    handshake_line(mirror).or_else(|| {
        mirror
            .lines()
            .map(str::trim_start)
            .find(|line| line.starts_with("connected:"))
            .map(str::to_owned)
    })
}

/// The "latest handshake" line of a `wg show` mirror, leading spaces trimmed.
///
/// `grep -A20 peer | grep -i 'latest handshake' | head -1`, written down: the
/// line has to belong to a peer block, because the interface block has no
/// handshake in it and a future field named like one must not be read as an
/// answer.
pub fn handshake_line(mirror: &str) -> Option<String> {
    let mut window = 0;
    for line in mirror.lines() {
        if line.contains("peer") {
            window = 21;
        }
        if window == 0 {
            continue;
        }
        window -= 1;
        if line.to_lowercase().contains("latest handshake") {
            return Some(line.trim_start_matches(' ').to_owned());
        }
    }
    None
}

fn remove(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(name) = required_zone(args, 0, "нужно имя") else {
        return 1;
    };
    let name_text = name.to_string_lossy();
    // `unconfined` and `offline` are built-in choices of the picker, not zones:
    // unconfined traffic is the absence of a zone, and the empty one is
    // recreated by the first launch that asks for it. (`docs/GOTCHAS.md` §2)
    // Old directories under those names are not removed implicitly either:
    // the words now designate built-ins, never an ordinary zone.
    if name == launch::HOST
        || name == launch::UNCONFINED_ALIAS
        || name == launch::OFFLINE
        || name == launch::UNCONFINED
    {
        eprintln!("«{name_text}» — встроенный вариант, его нельзя удалить");
        return 1;
    }
    let dir = tools.state.join(name);
    if !dir.is_dir() {
        eprintln!("зоны {name_text} нет");
        return 1;
    }
    let _ = systemctl(tools, "stop", name);
    if let Err(e) = crate::sys::remove_tree(&dir) {
        eprintln!("не удалить {}: {e}", dir.display());
        return 1;
    }
    // Its entry for the portal (`desktop::zone_app_id`): a new zone of the
    // same name gets its own. Sync below would take it too; this does not
    // wait for sync to work.
    crate::desktop::remove_zone_entry(&tools.home, &name_text);
    // Pins that pointed at this zone go with it: otherwise the program stays
    // bound to a network that no longer exists and fails silently on every
    // launch. (`docs/GOTCHAS.md` §11)
    for sub in [".pinned", ".last"] {
        for file in visible_entries(&tools.state.join(sub)) {
            if read_setting(&file).as_deref() == Some(name_text.as_ref()) {
                let _ = fs::remove_file(&file);
            }
        }
    }
    // The containers bound to it here: a new zone of the same name (another
    // provider) must not take them in unasked. One declared in Nix stays as
    // declared, and does not start elsewhere (I6).
    for c in crate::container::load_all(tools) {
        let bound_here = c.network.source == crate::container::Source::Local
            && c.network.value == crate::container::Network::Named(name_text.to_string());
        if bound_here {
            match crate::container::set_network(tools, &c.name, &crate::container::Network::Ask) {
                Ok(()) => println!(
                    "контейнер {} больше не привязан к сети: {} удалена",
                    c.name, name_text
                ),
                Err(e) => eprintln!("контейнер {}: {e}", c.name),
            }
        }
    }
    // And the picker's default, if it was this zone, and the broker's
    // "always" answers from or into it: a new zone of the same name must not
    // inherit them.
    let default = tools.config.join("default");
    if read_setting(&default).as_deref() == Some(name_text.as_ref()) {
        let _ = fs::remove_file(&default);
    }
    let always = tools.config.join(crate::broker::ALWAYS);
    if let Ok(text) = fs::read_to_string(&always) {
        let kept: String = text
            .lines()
            .filter(|l| {
                let mut fields = l.split('\t');
                let origin = fields.next().unwrap_or("");
                let target = fields.next().unwrap_or("");
                origin != name_text && target != name_text
            })
            .map(|l| format!("{l}\n"))
            .collect();
        let _ = fs::write(&always, kept);
    }
    let code = run_sync(tools);
    if code != 0 {
        return code;
    }
    println!("зона {name_text} удалена");
    0
}

// --- GARBAGE COLLECTION ------------------------------------------------------

/// Sweep up the hung leftovers of zones that were killed rather than stopped.
///
/// The criteria are deliberately EXACT rather than "kill everything orphaned":
/// the first version of this command took a live zone down because it only
/// looked at `zone.pid`. So: processes under systemd (`vpn-zone@…`) are not
/// touched at all — the unit owns them; a pasta is killed only when the netns it
/// serves is dead, and its number is right there in its command line; other
/// people's sandboxes (bwrap) are left alone, there are programs in them.
/// (`docs/GOTCHAS.md` §2)
fn gc(tools: &Tools) -> u8 {
    let mut killed = 0;
    for pid in processes_named("pasta") {
        // Held from here on: every check below is of THIS process, and the
        // signal goes to it or to nobody — a number can change hands between
        // reading /proc and kill(2) (review 2026-09-25).
        let Some(pidfd) = crate::sys::pidfd_open(pid) else {
            continue;
        };
        let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        if cgroup.contains("vpn-zone@") {
            continue;
        }
        let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let Some(target) = netns_pid(&cmdline) else {
            continue;
        };
        if proc_is_alive(target) {
            continue;
        }
        // Still pasta, now that it is held: the number may have been a new
        // process's by the time the descriptor was opened.
        let still = fs::read(format!("/proc/{pid}/comm")).is_ok_and(|c| c.trim_ascii() == b"pasta");
        if still && crate::sys::pidfd_signal(&pidfd, libc::SIGTERM) {
            killed += 1;
        }
    }

    let running = tools.state.join(".running");
    let mut cleaned = registry::sweep_dead(&running, &|pid| registry::alive(&running, pid));
    registry::sweep_started(&running);

    // Abandoned throwaway containers. Their home is erased behind the last
    // tenant, but a hard kill leaves the directory. Judged by live PIDs in the
    // registry and not by the registry directory existing: after a hard kill
    // that directory stays around full of dead records, and the older check kept
    // the garbage in /tmp forever. (`docs/GOTCHAS.md` §5)
    // Below the state directory, and in /tmp, where they lived before
    // (`docs/LEAK-MODEL.md` §15).
    // Only the user's own directories, never through a link, and taken away
    // with remove_dir_all alone, which walks by descriptors: /tmp is
    // everybody's, and a directory of that name made there by somebody else,
    // with a link swapped in while it is walked, would lead the walk into
    // the user's own files (review 2026-09-27).
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid(2) takes no arguments and cannot fail.
    let uid = unsafe { libc::getuid() };
    for base in crate::launch::throwaway_bases(&tools.state) {
        for dir in visible_entries(&base) {
            let Some(name) = dir.file_name() else {
                continue;
            };
            let ours = fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && m.uid() == uid);
            if !name.as_bytes().starts_with(b"vpn-profile-") || !ours {
                continue;
            }
            let regdir = running.join(name);
            if registry::any_live(&regdir, &|pid| registry::alive(&running, pid)) {
                continue;
            }
            // Nor one whose instance runs (`crate::instance`): its programs
            // may outlive every launch, and its keeper erases it after them.
            let instance = format!("{}{}", crate::instance::TMP_PREFIX, name.to_string_lossy());
            if crate::instance::up(&tools.state, &instance).is_some() {
                continue;
            }
            let _ = fs::remove_dir_all(&dir);
            let _ = crate::sys::remove_tree(&regdir);
            cleaned += 1;
        }
    }

    // The directories of instances whose keeper was killed rather than
    // stopped — it takes its own away. Never one that is up, nor one whose
    // unit is anything but gone (starting, stopping): judged by systemd's
    // word on the unit, not by a clock.
    let instances = tools.state.join(crate::instance::INSTANCES_DIR);
    for entry in fs::read_dir(&instances).into_iter().flatten().flatten() {
        let dir = entry.path();
        let Some(id) = read_setting(&dir.join(crate::instance::ID)) else {
            continue;
        };
        let id = id.trim();
        if crate::instance::up(&tools.state, id).is_some() {
            continue;
        }
        let gone = crate::instance::unit_name(id).is_none_or(|unit| {
            Command::new(&tools.systemctl)
                .args(["--user", "is-active", unit.as_str()])
                .output()
                .is_ok_and(|out| {
                    matches!(
                        String::from_utf8_lossy(&out.stdout).trim(),
                        "inactive" | "failed"
                    )
                })
        });
        if gone && crate::sys::remove_tree(&dir).is_ok() {
            cleaned += 1;
        }
    }

    println!("остановлено зависших выходов в сеть: {killed}, подчищено записей: {cleaned}");
    0
}

/// Pids whose `comm` is exactly this — `pgrep -x`, without the process table
/// tool.
fn processes_named(name: &str) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim_end_matches('\n') == name {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

/// The pid out of the first `/proc/<pid>/ns/net` in a command line.
///
/// That is how a stray pasta is recognised: it is attached to a namespace from
/// the outside, and in the gateway layout that namespace is the zone's UPLINK.
/// (`docs/GOTCHAS.md` §2)
pub fn netns_pid(cmdline: &[u8]) -> Option<i32> {
    const PREFIX: &[u8] = b"/proc/";
    const SUFFIX: &[u8] = b"/ns/net";
    for start in 0..cmdline.len() {
        if !cmdline[start..].starts_with(PREFIX) {
            continue;
        }
        let digits_at = start + PREFIX.len();
        let end = digits_at
            + cmdline[digits_at..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
        if end > digits_at && cmdline[end..].starts_with(SUFFIX) {
            return std::str::from_utf8(&cmdline[digits_at..end])
                .ok()
                .and_then(|digits| digits.parse().ok());
        }
    }
    None
}

// --- PERMISSIONS, SANDBOXES, CONTAINERS --------------------------------------

fn perms(tools: &Tools, args: &[OsString]) -> u8 {
    let dir = tools.config.join("fs-perms");
    let sub = args
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("list"));
    let rest: &[OsString] = args.get(1..).unwrap_or(&[]);
    match sub.as_bytes() {
        b"list" => {
            let files: Vec<PathBuf> = visible_entries(&dir)
                .into_iter()
                .filter(|f| f.is_file())
                .collect();
            if files.is_empty() {
                println!("доступы никому не выдавались");
                return 0;
            }
            for file in files {
                let text = fs::read_to_string(&file)
                    .unwrap_or_default()
                    .replace('\n', " ");
                let shown = if text.is_empty() {
                    "ничего"
                } else {
                    &text
                };
                println!(
                    "{} → {shown}",
                    file.file_name().unwrap_or_default().to_string_lossy()
                );
            }
            0
        }
        b"reset" => {
            let Some(what) = required(rest, 0, "имя программы или --all") else {
                return 1;
            };
            if what == "--all" {
                let _ = crate::sys::remove_tree(&dir);
                println!("сброшено для всех — при следующем запуске спросит заново");
            } else {
                let _ = fs::remove_file(dir.join(what));
                println!("сброшено для {}", what.to_string_lossy());
            }
            0
        }
        _ => {
            eprintln!("cellward perms list|reset <программа|--all>");
            1
        }
    }
}

/// `sandbox create|list|rm`: the words from before one name per container
/// (`docs/PERMISSIONS.md` §11.7) — `container` with a home of its own.
fn sandbox(tools: &Tools, args: &[OsString]) -> u8 {
    container_kind_alias(tools, args, crate::container::Home::Private, "sandbox")
}

/// `profile create|list|rm`: `container` with a layer over the home.
fn profile(tools: &Tools, args: &[OsString]) -> u8 {
    container_kind_alias(tools, args, crate::container::Home::Layer, "profile")
}

fn container_kind_alias(
    tools: &Tools,
    args: &[OsString],
    home: crate::container::Home,
    word: &str,
) -> u8 {
    let sub = args
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("list"));
    let rest: &[OsString] = args.get(1..).unwrap_or(&[]);
    match sub.as_bytes() {
        b"create" => {
            let Some(name) = required(rest, 0, "нужно имя контейнера") else {
                return 1;
            };
            container_create(tools, name, home)
        }
        b"list" => {
            let all = crate::container::load_all(tools);
            let of_kind: Vec<_> = all.iter().filter(|c| c.home == home).collect();
            if of_kind.is_empty() {
                println!(
                    "контейнеров вида «{}» нет. Создать: cellward container create <имя> --home {}",
                    home.label(),
                    home.setting()
                );
                return 0;
            }
            for c in of_kind {
                println!("{}", container_line(tools, c));
            }
            0
        }
        b"rm" => {
            let Some(name) = required(rest, 0, "нужно имя контейнера") else {
                return 1;
            };
            container_remove(tools, name)
        }
        _ => {
            eprintln!("cellward {word} create|list|rm <имя> (то же, что cellward container)");
            1
        }
    }
}

/// `container create <name> [--home private|layer|main]`.
fn container_create(tools: &Tools, name: &OsStr, home: crate::container::Home) -> u8 {
    let name = name.to_string_lossy();
    match crate::container::create(tools, &name, home) {
        Ok(c) => {
            let what = match c.home {
                crate::container::Home::Private => {
                    "свой пустой дом, доступ наружу спросится при запуске"
                }
                crate::container::Home::Layer => "пустой слой поверх твоего ~/",
                crate::container::Home::Main => {
                    "настоящий дом: настоящий, со своими сетью и разрешениями"
                }
            };
            println!("контейнер {name} создан ({what})");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

/// `container rm <name>`: its data and its local policy. A declared one stays
/// declared — the module would make it again.
fn container_remove(tools: &Tools, name: &OsStr) -> u8 {
    let text = name.to_string_lossy();
    if text == crate::container::OPEN_RECORD && !crate::container::foreign_open_record(tools) {
        eprintln!("«без изоляции» — встроенный контейнер, его нельзя удалить");
        return 1;
    }
    if text == crate::container::MAIN_RECORD {
        eprintln!(
            "настоящий дом не удаляется; его разрешения возвращаются к умолчанию: cellward \
             container set main <настройка> default"
        );
        return 1;
    }
    let Some(c) = crate::container::load(tools, &text) else {
        eprintln!("контейнера {text} нет");
        return 1;
    };
    if let Some(busy) = crate::container::running_network(tools, &c) {
        eprintln!(
            "программы контейнера {} работают (в сети {busy}) — закрой их",
            c.name
        );
        return 1;
    }
    // The data first — it may take a while —, then the policy under the lock
    // the sound filter writes "always" under (`microphone::Policy::
    // remember`): an answer does not bring back a container removed
    // meanwhile.
    if fs::symlink_metadata(&c.dir).is_ok() {
        if let Err(e) = crate::sys::remove_tree(&c.dir) {
            eprintln!("не удалить {}: {e}", c.dir.display());
            return 1;
        }
    }
    {
        let root = tools.config.join(crate::container::POLICY_DIR);
        let _lock = match crate::registry::lock(&root) {
            Ok(lock) => lock,
            Err(e) => {
                eprintln!(
                    "не занять {}: {e} — данные контейнера {} удалены, настройки не удалены: \
                     повтори cellward container rm {}",
                    root.display(),
                    c.name,
                    c.name
                );
                return 1;
            }
        };
        if fs::symlink_metadata(&c.policy).is_ok() {
            if let Err(e) = crate::sys::remove_tree(&c.policy) {
                eprintln!("не удалить {}: {e}", c.policy.display());
                return 1;
            }
        }
    }
    let declared = crate::container::load(tools, &c.name).is_some();
    if declared {
        println!(
            "данные и местные настройки контейнера {} удалены; он объявлен в Nix и останется",
            c.name
        );
    } else if c.home == crate::container::Home::Main {
        let aside = if fs::symlink_metadata(&c.dir).is_ok() {
            ", и данные, отложенные от прежнего вида его дома"
        } else {
            ""
        };
        println!(
            "контейнер {} удалён (настоящий дом не тронут{aside})",
            c.name
        );
    } else {
        println!("контейнер {} удалён вместе со своими данными", c.name);
    }
    0
}

/// One line of a list: the name, the kind of home, the size, where it runs.
fn container_line(tools: &Tools, c: &crate::container::Container) -> String {
    let size = if c.home == crate::container::Home::Main {
        String::new()
    } else {
        format!(", {}", human_size(tree_size(&c.dir)))
    };
    let own = c
        .name
        .strip_prefix("app-")
        .filter(|_| c.home == crate::container::Home::Private)
        .map(|app| format!(" программы {app}"))
        .unwrap_or_default();
    let busy = match crate::container::running_network(tools, c) {
        Some(zone) => format!(" — открыт в сети {zone}"),
        None => String::new(),
    };
    format!("{} — {}{own}{size}{busy}", c.name, c.home.label())
}

// --- TRUSTED CERTIFICATES ----------------------------------------------------

/// `vpn-zone trust …`: extra root certificates of ONE container
/// (`docs/CERTIFICATES.md`). The layer itself is laid down at launch time by
/// `profile-run` (`crate::trust`); this is the storage and the loud part.
fn trust(tools: &Tools, args: &[OsString]) -> u8 {
    let sub = args
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("list"));
    let rest: &[OsString] = args.get(1..).unwrap_or(&[]);
    match sub.as_bytes() {
        b"add" => trust_add(tools, rest),
        b"list" => trust_list(tools, rest),
        b"rm" => trust_remove(tools, rest, false),
        b"reset" => trust_remove(tools, rest, true),
        _ => {
            eprintln!("cellward trust add|list|rm|reset <контейнер> …");
            1
        }
    }
}

/// A container a certificate can belong to.
struct TrustTarget {
    /// The container's name.
    shown: String,
    /// The container's policy directory (`container::policy_dir`); the
    /// certificates live in `trust/` there.
    policy: PathBuf,
    /// A named sandbox's home on disk: its NSS databases can be brought in line
    /// right away, from here. `None` for a data container, whose databases sit
    /// under an overlay and are only touched from inside a launch.
    home: Option<PathBuf>,
}

impl TrustTarget {
    fn trust_dir(&self) -> PathBuf {
        self.policy.join(crate::trust::DIR)
    }
}

/// A container by name (`sb:<name>` read as it was). Not the main home, and
/// no container of it: its NSS databases are the host's, and a certificate
/// there would be the host's too.
fn trust_target(tools: &Tools, name: &OsStr) -> Result<TrustTarget, String> {
    let text = name.to_string_lossy().into_owned();
    let Some(c) = crate::container::load(tools, &text) else {
        if text.is_empty() || text == registry::MAIN || crate::container::reserved_name(&text) {
            return Err(format!(
                "«{text}» — не контейнер: настоящий дом общий с хостом, и сертификат в нём был бы сертификатом хоста"
            ));
        }
        let name = crate::container::canonical(tools, &text).unwrap_or(text);
        return Err(format!(
            "контейнера {name} нет — создай: cellward container create {name}"
        ));
    };
    if c.home == crate::container::Home::Main {
        return Err(format!(
            "{} — настоящий дом: его базы сертификатов — хоста, и сертификат в них был бы сертификатом хоста",
            c.name
        ));
    }
    Ok(TrustTarget {
        home: c.private_home(),
        policy: c.policy.clone(),
        shown: c.name,
    })
}

/// `openssl x509 … -noout -fingerprint -sha256 -subject -issuer -enddate -ext
/// basicConstraints` on a certificate file.
pub fn certificate_info(
    tools: &Tools,
    file: &Path,
    inform: &str,
) -> Result<crate::trust::CertInfo, String> {
    let out = Command::new(&tools.openssl)
        .args(["x509", "-inform", inform, "-in"])
        .arg(file)
        .args([
            "-noout",
            "-fingerprint",
            "-sha256",
            "-subject",
            "-issuer",
            "-enddate",
            "-ext",
            "basicConstraints",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("не запустить {}: {e}", tools.openssl.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} не похож на сертификат X.509: {}",
            file.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    crate::trust::parse_x509_text(&String::from_utf8_lossy(&out.stdout))
        .ok_or_else(|| format!("openssl не назвал отпечаток {}", file.display()))
}

fn trust_add(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(container) = required(args, 0, "нужно имя контейнера") else {
        return 1;
    };
    let Some(file) = required(args, 1, "нужен файл сертификата (PEM или DER)")
    else {
        return 1;
    };
    let yes = args.iter().skip(2).any(|a| a == "--yes");
    let target = match trust_target(tools, container) {
        Ok(target) => target,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let file = Path::new(file);
    let raw = match fs::read(file) {
        Ok(raw) => raw,
        Err(e) => {
            eprintln!("не читается {}: {e}", file.display());
            return 1;
        }
    };
    // One certificate per file, checked before anything is run: a bundle added
    // "as a certificate" would smuggle in every root inside it.
    let pems = crate::trust::count_pem_certs(&raw);
    if pems > 1 {
        eprintln!(
            "в {} сертификатов: {pems} — добавляй по одному, иначе в контейнер уехал бы каждый корень из этого файла",
            file.display()
        );
        return 1;
    }
    let inform = if pems == 1 { "PEM" } else { "DER" };
    let info = match certificate_info(tools, file, inform) {
        Ok(info) => info,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if !info.is_ca {
        eprintln!(
            "{} — не сертификат удостоверяющего центра (нет basicConstraints CA:TRUE): корнем доверия он быть не может",
            file.display()
        );
        return 1;
    }
    let pem = match Command::new(&tools.openssl)
        .args(["x509", "-inform", inform, "-in"])
        .arg(file)
        .args(["-outform", "PEM"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() && crate::trust::count_pem_certs(&out.stdout) == 1 => {
            out.stdout
        }
        Ok(out) => {
            eprintln!(
                "openssl не перевёл {} в PEM: {}",
                file.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return 1;
        }
        Err(e) => {
            eprintln!("не запустить {}: {e}", tools.openssl.display());
            return 1;
        }
    };

    println!("Сертификат:    {}", info.subject);
    println!("Издатель:      {}", info.issuer);
    println!("Действует до:  {}", info.not_after);
    println!("SHA-256:       {}", info.sha256);
    println!();
    println!(
        "ВНИМАНИЕ. Любой, у кого есть закрытый ключ этого сертификата, сможет читать и подменять \
         зашифрованный трафик программ контейнера «{}»: пароли, переписку, банковские сессии. На \
         хост и в другие контейнеры сертификат не попадёт.",
        target.shown
    );
    if !yes {
        // SAFETY: isatty(3) takes no pointers.
        if unsafe { libc::isatty(0) } != 1 {
            eprintln!("нужно подтверждение: запусти в терминале или добавь --yes");
            return 1;
        }
        print!("Чтобы добавить, введи имя контейнера ({}): ", target.shown);
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() || answer.trim() != target.shown {
            println!("не подтверждено — ничего не добавлено");
            return 1;
        }
    }

    let dir = target.trust_dir();
    let path = dir.join(format!("{}.pem", info.sha256));
    if let Err(e) = fs::create_dir_all(&dir).and_then(|()| fs::write(&path, &pem)) {
        eprintln!("не записать {}: {e}", path.display());
        return 1;
    }
    println!(
        "сертификат {} добавлен в контейнер {}: программы, запущенные в нём с этой минуты, ему \
         доверяют; уже запущенные — нет",
        &info.sha256[..16],
        target.shown
    );
    0
}

fn trust_list(tools: &Tools, args: &[OsString]) -> u8 {
    let json = args.iter().any(|a| a == "--json");
    let named: Vec<&OsString> = args.iter().filter(|a| *a != "--json").collect();
    let targets: Vec<TrustTarget> = match named.first() {
        Some(name) => match trust_target(tools, name) {
            Ok(target) => vec![target],
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        },
        None => crate::container::load_all(tools)
            .into_iter()
            .filter(|c| c.home != crate::container::Home::Main)
            .map(|c| TrustTarget {
                home: c.private_home(),
                policy: c.policy.clone(),
                shown: c.name,
            })
            .filter(|t| t.trust_dir().is_dir())
            .collect(),
    };

    let mut rows: Vec<(String, crate::trust::CertInfo)> = Vec::new();
    for target in &targets {
        for cert in crate::trust::stored(&target.trust_dir()) {
            // A certificate openssl cannot read any more is still listed, by its
            // fingerprint: hiding it would hide that it is trusted.
            let info =
                certificate_info(tools, &cert.path, "PEM").unwrap_or(crate::trust::CertInfo {
                    sha256: cert.sha256.clone(),
                    ..crate::trust::CertInfo::default()
                });
            rows.push((target.shown.clone(), info));
        }
    }

    if json {
        let items: Vec<String> = rows
            .iter()
            .map(|(container, info)| {
                format!(
                    "{{\"container\":{},\"sha256\":{},\"subject\":{},\"issuer\":{},\"not_after\":{},\"source\":\"local\"}}",
                    crate::status::string(container),
                    crate::status::string(&info.sha256),
                    crate::status::string(&info.subject),
                    crate::status::string(&info.issuer),
                    crate::status::string(&info.not_after)
                )
            })
            .collect();
        println!("{{\"schema_version\":1,\"trust\":[{}]}}", items.join(","));
        return 0;
    }
    if rows.is_empty() {
        println!("дополнительных корневых сертификатов нет ни у одного контейнера");
        return 0;
    }
    for (container, info) in rows {
        let subject = if info.subject.is_empty() {
            "(не читается)".to_owned()
        } else {
            info.subject
        };
        println!(
            "{container}: {} — {subject}, до {}",
            &info.sha256[..16],
            info.not_after
        );
    }
    0
}

/// `rm <container> <prefix>` and `reset <container>`.
fn trust_remove(tools: &Tools, args: &[OsString], all: bool) -> u8 {
    let Some(container) = required(args, 0, "нужно имя контейнера") else {
        return 1;
    };
    let target = match trust_target(tools, container) {
        Ok(target) => target,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let stored = crate::trust::stored(&target.trust_dir());
    let doomed: Vec<&crate::trust::Stored> = if all {
        stored.iter().collect()
    } else {
        let Some(prefix) = required(
            args,
            1,
            "нужно начало отпечатка SHA-256 (cellward trust list)",
        ) else {
            return 1;
        };
        let prefix = prefix.to_string_lossy().to_ascii_lowercase();
        let matching: Vec<&crate::trust::Stored> = stored
            .iter()
            .filter(|c| c.sha256.starts_with(&prefix))
            .collect();
        match matching.len() {
            0 => {
                eprintln!("у контейнера {} нет сертификата {prefix}…", target.shown);
                return 1;
            }
            1 => matching,
            n => {
                eprintln!("«{prefix}» подходит к {n} сертификатам — укажи больше символов");
                return 1;
            }
        }
    };
    for cert in &doomed {
        if let Err(e) = fs::remove_file(&cert.path) {
            eprintln!("не удалить {}: {e}", cert.path.display());
            return 1;
        }
    }
    // A named sandbox's databases are its own directory on disk: bring them in
    // line now. A data container's sit under its overlay, and the next launch
    // does it from inside — the (possibly empty) trust directory is what makes
    // that launch lay the layer down.
    match &target.home {
        Some(home) => {
            for warning in crate::trust::sync_home(&tools.certutil, &tools.bwrap, &target.trust_dir(), home) {
                eprintln!("{warning}");
            }
            println!(
                "у контейнера {} убрано сертификатов: {}",
                target.shown,
                doomed.len()
            );
        }
        None => println!(
            "у контейнера {} убрано сертификатов: {} — из его баз NSS они уйдут при следующем запуске программы в нём",
            target.shown,
            doomed.len()
        ),
    }
    0
}

// --- LAUNCH BY ID -------------------------------------------------------------

/// `vpn-zone launch <id> [-- <arguments>]`: a launcher entry started through the
/// picker by its id, the way a click on it would start — for compositor key
/// bindings and scripts, which otherwise start the program itself, uncontained
/// (`docs/CONTAINERS.md` §5.1).
fn launch_entry(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(id) = required(
        args,
        0,
        "нужен id ярлыка: имя .desktop-файла без расширения",
    ) else {
        return 1;
    };
    let id = id.to_string_lossy().into_owned();
    let extra: &[OsString] = match args.iter().position(|a| a == "--") {
        Some(at) => &args[at + 1..],
        None if args.len() > 1 => {
            eprintln!("аргументы программы — после --: cellward launch {id} -- <аргументы>");
            return 1;
        }
        None => &[],
    };
    if id.starts_with(crate::desktop::PREFIX) {
        eprintln!("{id} — служебный ярлык cellward: его запускают как есть, не через пикер");
        return 1;
    }
    let dirs = crate::desktop::source_dirs(&tools.home);
    let Some((file, groups)) = crate::desktop::find_entry(&dirs, &tools.home, &tools.state, &id)
    else {
        eprintln!("ярлыка {id} нет ни в одном каталоге приложений");
        return 1;
    };
    let Some(entry) = crate::desktop::desktop_entry(&groups) else {
        return 1;
    };
    let (cmd, used) = crate::desktop::expand_exec(entry, &file, extra);
    if cmd.is_empty() {
        eprintln!("у ярлыка {id} нет Exec — запускать нечего");
        return 1;
    }
    if !extra.is_empty() && !used {
        eprintln!("ярлык {id} не принимает аргументов (в Exec нет %u, %f…) — они не переданы");
    }
    let mut argv: Vec<OsString> = vec![
        tools.picker.clone().into(),
        "--id".into(),
        crate::desktop::stable_key(&id).into(),
    ];
    if let Some(name) = entry.get("Name").filter(|n| !n.is_empty()) {
        argv.push("--label".into());
        argv.push(name.into());
    }
    argv.push("--".into());
    argv.extend(cmd);
    if std::env::var_os(launch::ENV_DRYRUN).is_some_and(|v| !v.is_empty()) {
        let words: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        println!("{}", words.join(" "));
        return 0;
    }
    let e = exec_command(&argv);
    eprintln!("не удалось запустить {}: {e}", tools.picker.display());
    EXIT_NOT_STARTED
}

// --- CONTAINERS --------------------------------------------------------------

/// `vpn-zone container …`: containers as identities (`docs/CONTAINERS.md`).
/// `cellward container reattach <c>`: each running instance of container
/// `c` (`kill::container_instances` — never another container's in a
/// network of that name) asked to attach to its zone as the zone is now —
/// its mark left in its directory, its keeper's doorbell rung. What comes
/// of it the keeper says in the journal and in `status`: an instance still
/// attached stays as it is, and a zone that is down attaches nothing.
fn container_reattach(tools: &Tools, name: &str) -> u8 {
    let found = crate::kill::container_instances(&tools.state, name);
    if found.is_empty() {
        eprintln!("у «{name}» нет запущенного экземпляра контейнера");
        return 1;
    }
    let mut code = 0;
    for instance in &found {
        if instance.network == crate::launch::OFFLINE {
            println!("{}: без сети — присоединять не к чему", instance.id);
            continue;
        }
        let mark = instance.dir.join(crate::instance::REATTACH);
        if let Err(e) = fs::write(&mark, "") {
            eprintln!("{}: не попросить ({e})", instance.id);
            code = 1;
            continue;
        }
        crate::enter::ring(&instance.dir);
        println!(
            "{}: попрошено снова присоединиться к зоне {} — как она есть сейчас \
             (cellward status, cellward journal)",
            instance.id, instance.network
        );
    }
    code
}

/// A word of `cellward container set <c> <word> …` that names one of a
/// container's own zone-level permissions: its key in the settings
/// (`hermetic::CONTAINER_KEYS`) and its name for a person.
fn permission_key(word: &str) -> Option<(&'static str, &'static str)> {
    match word {
        "hermetic" => Some(("hermetic", "герметичность")),
        "nix-daemon" => Some(("nix_daemon", "Nix-демон хоста")),
        "host-files" => Some(("host_files_writable", "запись файлов хоста")),
        "audio-manager" => Some(("audio_manager", "PipeWire хоста без ограничений")),
        _ => None,
    }
}

/// What a container asks for that its network does not tolerate
/// (`hermetic::explain`, step 1 of the model, 2026-09-28), said after `set`
/// gave it its own `key`: where it is bound or runs, whether that network
/// does; neither, that only those that do give it. `None` where nothing is
/// asked for that is not given.
fn not_tolerated(tools: &Tools, selector: &str, key: &str) -> Option<String> {
    // What it asks for, as "… будет" and as "… не будет" say it.
    let (word, words) = match key {
        "hermetic" => (
            "сессия хоста (без герметичности)",
            "сессии хоста (без герметичности)",
        ),
        "nix_daemon" => ("Nix-демон хоста", "Nix-демона хоста"),
        "host_files_writable" => ("запись файлов хоста", "записи файлов хоста"),
        _ => return None,
    };
    let c = crate::container::load(tools, selector)?;
    let who = crate::origin::Who::Container(c.name.clone());
    let Some(network) = crate::explain::network_of(tools, &c) else {
        let asked = crate::hermetic::container_own(&tools.config, &c.name, key)
            .is_some_and(|(on, _)| on != crate::hermetic::safe_value(key));
        return asked.then(|| {
            format!(
                "контейнер {selector} спрашивает сеть при запуске: {word} у него будет только в \
                 сетях, которые это допускают (cellward explain {selector} <сеть>)"
            )
        });
    };
    let network = crate::launch::network_name(&network);
    if network == crate::launch::UNCONFINED {
        return None;
    }
    let told = crate::hermetic::explain(
        &tools.state.join(network),
        &tools.config,
        network,
        &who,
        key,
    );
    let safe = crate::hermetic::safe_value(key);
    if told.asked.0 == safe || told.value.0 != safe {
        return None;
    }
    let locked = key == "hermetic"
        && tools
            .state
            .join(network)
            .join(crate::launch::NO_ESCAPE)
            .exists();
    let how = if network == crate::launch::OFFLINE {
        "offline не допускает обходов сети никогда — дай контейнеру сеть".to_owned()
    } else if locked {
        format!(
            "зона заперта (cellward lock) и держит только герметичных: cellward unlock {network}"
        )
    } else {
        let verb = match key {
            "hermetic" => "hermetic <зона> off",
            "nix_daemon" => "nix-daemon <зона> on",
            _ => "host-files <зона> writable",
        };
        format!(
            "допустить можно в самой сети: cellward {}",
            verb.replace("<зона>", network)
        )
    };
    Some(format!(
        "ВНИМАНИЕ: сеть {network} этого не допускает — {words} у контейнера {selector} не \
         будет, пока его сеть такая; {how}"
    ))
}

/// `cellward container set <c> network <net>` while `c`'s instance runs in
/// another network (stage 4 of the container design, `crate::switch`):
/// switched live on the instance's control socket — the programs stay, their
/// connections are broken, nothing of the old network goes on in the new —
/// after the person has read what it does (`--yes`: read already). With
/// `--restart`, the programs closed and the container bound, to be started
/// again in the new network. The new network, a zone that is down, is
/// brought up first: part of the person's asking.
fn container_switch(
    tools: &Tools,
    c: &crate::container::Container,
    instance: &crate::instance::Running,
    to: &str,
    yes: bool,
    restart: bool,
) -> u8 {
    let name = c.name.as_str();
    let from = instance.network.as_str();
    if c.network.source == crate::container::Source::Nix {
        eprintln!(
            "сеть контейнера {name} задана в Nix ({}) — меняется там",
            c.network.value.as_str()
        );
        return 1;
    }
    let unconfined = crate::launch::network_name(to) == crate::launch::UNCONFINED;
    if unconfined && !restart {
        eprintln!(
            "unconfined — сеть хоста, у экземпляра её не бывает: сменить можно только \
             перезапуском (--restart — закрыть программы и открыть их без ограничений)"
        );
        return 1;
    }
    println!("{}", crate::switch::warning(name, from, to));
    if !yes {
        // SAFETY: isatty(3) takes no pointers.
        if unsafe { libc::isatty(0) } != 1 {
            eprintln!(
                "нужно подтверждение: запусти в терминале или добавь --yes (--restart — закрыть \
                 программы и открыть их заново в «{to}»)"
            );
            return 1;
        }
        print!(
            "Сменить сейчас{}? [д/Н] ",
            if restart {
                ", закрыв программы"
            } else {
                ""
            }
        );
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let said = std::io::stdin().read_line(&mut answer).is_ok();
        if !said || !matches!(answer.trim(), "д" | "да" | "y" | "yes") {
            println!("не подтверждено — сеть не менялась");
            return 1;
        }
    }
    if restart {
        // Closed, as at a logout (TERM, waited for), then bound.
        if crate::kill::instances(tools, name, false) != 0 {
            eprintln!("программы контейнера {name} не закрылись — сеть не менялась");
            return 1;
        }
        let network = crate::container::Network::Named(to.to_owned());
        return match crate::container::set_network(tools, name, &network) {
            Ok(()) => {
                println!(
                    "программы контейнера {name} закрыты, он привязан к «{to}» — запусти их \
                     снова, они откроются в «{to}»"
                );
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        };
    }
    // The new network up first: a zone that is down is started, as a launch
    // into it would start it — where its «Подключение» lets it
    // (`crate::connect`); the container stays where it is meanwhile, and
    // stays there when the person says no.
    if to != crate::launch::OFFLINE && zone_up(&tools.state, OsStr::new(to)).is_none() {
        if let Err(why) =
            crate::connect::bring_up(tools, to, crate::connect::Wants::Container(name))
        {
            eprintln!("{why} — сеть не менялась");
            return 1;
        }
    }
    let answers = match ask_switch(&instance.dir, to) {
        Ok(answers) => answers,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut code = 1;
    let mut muted: Vec<String> = Vec::new();
    for said in &answers {
        match said {
            crate::switch::Said::Done {
                network,
                epoch,
                tcp,
                udp,
                missed,
            } => {
                println!(
                    "контейнер {name}: сеть — «{network}» (эпоха {epoch}); разорвано соединений \
                     TCP: {tcp}, UDP: {udp}{}",
                    if *missed > 0 {
                        format!(", не найдено: {missed}")
                    } else {
                        String::new()
                    }
                );
                code = 0;
            }
            crate::switch::Said::Muted { pid, name } => muted.push(format!("{name} ({pid})")),
            crate::switch::Said::Refused { code: why, text } => {
                eprintln!("сеть не сменена ({why}): {text}");
            }
            crate::switch::Said::Failed { phase, text } => {
                eprintln!(
                    "смена не удалась на шаге «{phase}» ({text}): контейнер без сети, уже в \
                     «{to}»; снова подключить — cellward container reattach {name}"
                );
            }
        }
    }
    if answers.is_empty() {
        eprintln!(
            "хранитель контейнера {name} не ответил: он поднят прошлой сборкой (сеть на ходу не \
             меняет — --restart: закрыть программы и открыть их в «{to}») или кончился \
             посреди смены (cellward status)"
        );
    }
    if !muted.is_empty() {
        println!(
            "у этих программ остались UDP-сокеты прежней сети — они немы, пока программа не \
             откроет новые; перезапусти их: {}",
            muted.join(", ")
        );
    }
    code
}

/// `SWITCH <to>` on the control socket of the instance in `dir`, and every
/// line of the keeper's answer — as long as the switch takes: its steps wait
/// for events, never for a clock. Nothing said: an instance of a previous
/// build, whose socket is a doorbell only.
fn ask_switch(dir: &Path, to: &str) -> Result<Vec<crate::switch::Said>, String> {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsRawFd;
    let held = crate::sys::open_dir(dir).map_err(|e| format!("экземпляр не найден ({e})"))?;
    let path = format!(
        "/proc/self/fd/{}/{}",
        held.as_raw_fd(),
        crate::instance::CONTROL
    );
    let mut conn = std::os::unix::net::UnixStream::connect(&path)
        .map_err(|e| format!("хранитель экземпляра не отвечает ({e})"))?;
    drop(held);
    conn.write_all(format!("{} {to}\n", crate::switch::VERB).as_bytes())
        .map_err(|e| format!("просьба не ушла ({e})"))?;
    let mut out = Vec::new();
    for line in BufReader::new(conn).lines() {
        let Ok(line) = line else {
            break;
        };
        if let Some(said) = crate::switch::parse_answer(&line) {
            out.push(said);
        }
    }
    Ok(out)
}

/// `cellward container net <c> [allow|deny|forget <program> | default
/// allow|deny|none]` (`crate::netrules`, `docs/FIREWALL.md` §9).
fn container_net(tools: &Tools, words: &[String]) -> u8 {
    use crate::verdicts::Verdict;
    const USAGE: &str = "cellward container net <контейнер> [allow|deny|forget <программа>]\n\
                         cellward container net <контейнер> default allow|deny|none\n\
                         cellward container net <контейнер> block|unblock <имя|адрес|сеть>";
    let Some(selector) = words.first() else {
        eprintln!("{USAGE}");
        return 1;
    };
    let Some(record) = crate::container::load(tools, selector) else {
        eprintln!("контейнера {selector} нет");
        return 1;
    };
    if record.name == crate::container::OPEN_RECORD && words.len() > 1 {
        eprintln!("«без изоляции» не настраивается: сеть у его программ есть");
        return 1;
    }
    let said = |verdict: Verdict| match verdict {
        Verdict::Allow => "сеть есть",
        Verdict::Deny => "сети нет",
    };
    let result = match (words.get(1).map(String::as_str), words.get(2)) {
        (None, None) => {
            let rules = crate::netrules::Rules::load(&tools.config, &record.name);
            for (program, verdict, source) in &rules.programs {
                let from = if *source == crate::container::Source::Nix {
                    " (Nix)"
                } else {
                    ""
                };
                println!("{program}: {}{from}", said(*verdict));
            }
            println!(
                "остальным программам: {}",
                match rules.default_rule().verdict() {
                    Some(v) => said(v),
                    None => "спрашивать",
                }
            );
            for (block, source) in &rules.blocks {
                let from = if *source == crate::container::Source::Nix {
                    " (Nix)"
                } else {
                    ""
                };
                println!("заблокировано: {}{from}", block.word());
            }
            return 0;
        }
        (Some(verb @ ("block" | "unblock")), Some(target)) if words.len() == 3 => {
            let add = verb == "block";
            crate::netrules::set_block(tools, &record.name, target, add).map(|block| {
                if add {
                    format!(
                        "{} заблокировано для контейнера {selector} — с новых соединений его \
                         программ (имя — с поддоменами, по ответам DNS: DNS-over-HTTPS \
                         программы его обходит, адрес — нет)",
                        block.word()
                    )
                } else {
                    format!("{} снова доступно контейнеру {selector}", block.word())
                }
            })
        }
        (Some(verb @ ("allow" | "deny" | "forget")), Some(program)) if words.len() == 3 => {
            let verdict = match verb {
                "allow" => Some(Verdict::Allow),
                "deny" => Some(Verdict::Deny),
                _ => None,
            };
            crate::netrules::set(tools, &record.name, program, verdict).map(|()| match verdict {
                Some(v) => format!(
                    "у программы {program} в контейнере {selector} {} — с её следующего \
                     соединения",
                    said(v)
                ),
                None => format!("программа {program} в контейнере {selector} снова как остальные"),
            })
        }
        (Some("default"), Some(word)) if words.len() == 3 => {
            let verdict = match word.as_str() {
                "allow" => Some(Verdict::Allow),
                "deny" => Some(Verdict::Deny),
                "none" => None,
                _ => {
                    eprintln!("{USAGE}");
                    return 1;
                }
            };
            crate::netrules::set_default(tools, &record.name, verdict).map(|()| {
                format!(
                    "у программ контейнера {selector} без своего правила {} — с их \
                     следующего соединения",
                    match verdict {
                        Some(v) => said(v),
                        None => "как в шаблоне (cellward defaults)",
                    }
                )
            })
        }
        _ => {
            eprintln!("{USAGE}");
            return 1;
        }
    };
    match result {
        Ok(line) => {
            println!("{line}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn container(tools: &Tools, args: &[OsString]) -> u8 {
    let sub = args
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("list"));
    let rest: &[OsString] = args.get(1..).unwrap_or(&[]);
    let json = rest.iter().any(|a| a == "--json");
    let yes = rest.iter().any(|a| a == "--yes");
    // `container set <c> network <net> --restart` (stage 4).
    let restart = rest.iter().any(|a| a == "--restart");
    let words: Vec<String> = rest
        .iter()
        .filter(|a| *a != "--json" && *a != "--yes" && *a != "--restart")
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match sub.as_bytes() {
        b"list" => container_list(tools, json),
        b"create" => {
            let Some(name) = words.first() else {
                eprintln!("cellward container create <имя> [--home private|layer|main]");
                return 1;
            };
            let home = match (words.get(1).map(String::as_str), words.get(2)) {
                (None, _) => crate::container::Home::Private,
                (Some("--home"), Some(kind)) if words.len() == 3 => {
                    match crate::container::Home::parse(kind) {
                        Some(home) => home,
                        None => {
                            eprintln!("--home: private, layer или main");
                            return 1;
                        }
                    }
                }
                _ => {
                    eprintln!("cellward container create <имя> [--home private|layer|main]");
                    return 1;
                }
            };
            container_create(tools, OsStr::new(name), home)
        }
        b"rm" => {
            let Some(name) = words.first() else {
                eprintln!("cellward container rm <имя>");
                return 1;
            };
            container_remove(tools, OsStr::new(name))
        }
        // Its instance (`crate::instance`): stopped — its programs asked to
        // end, as at a logout —, or killed — frozen and killed at once.
        b"stop" | b"kill" => {
            let Some(name) = words.first() else {
                eprintln!("cellward container stop|kill <контейнер>");
                return 1;
            };
            crate::kill::instances(tools, name, sub.as_bytes() == b"kill")
        }
        // Its instance cut from its zone, attached to it as the zone is now
        // (stage 2 of the container design): the person's word, the one
        // thing that takes a zone that came back as another one.
        b"reattach" => {
            let Some(name) = words.first() else {
                eprintln!("cellward container reattach <контейнер>");
                return 1;
            };
            container_reattach(tools, name)
        }
        b"show" => {
            let Some(selector) = words.first() else {
                eprintln!("нужно имя контейнера");
                return 1;
            };
            let Some(c) = crate::container::load(tools, selector) else {
                eprintln!("контейнера {selector} нет");
                return 1;
            };
            if json {
                println!(
                    "{{\"schema_version\":{},\"container\":{}}}",
                    crate::status::SCHEMA_VERSION,
                    crate::status::container(tools, &c)
                );
            } else {
                print_container(tools, &c);
            }
            0
        }
        b"set" => {
            let (Some(selector), Some(key), Some(value)) =
                (words.first(), words.get(1), words.get(2))
            else {
                eprintln!(
                    "cellward container set <контейнер> network <сеть|ask> | \
                     x11 default (как у сети)|on|off | \
                     home private|layer|main | color default (цвет сети)|<#rrggbb> | \
                     microphone|screencast default (как у зоны)|yes|no|ask | \
                     camera default (как у всех)|no|black|ask|yes | \
                     timezone default (UTC)|system|<IANA-зона> | \
                     focus default (input)|input|notify|ask|allow | \
                     hermetic|nix-daemon|audio-manager default (как у зоны)|on|off | \
                     host-files default (как у зоны)|read-only|writable"
                );
                return 1;
            };
            // A container's own zone-level permissions (stage 5 of the
            // container design, 2026-09-28; `hermetic::CONTAINER_KEYS`): from
            // its instance's next start.
            if let Some((conf_key, said)) = permission_key(key) {
                let on = match (key.as_str(), value.as_str()) {
                    (_, "default") => None,
                    ("host-files", "writable") => Some(true),
                    ("host-files", "read-only") => Some(false),
                    ("host-files", _) => {
                        eprintln!("host-files: default (как у зоны), read-only или writable");
                        return 1;
                    }
                    (_, "on") => Some(true),
                    (_, "off") => Some(false),
                    _ => {
                        eprintln!("{key}: default (как у зоны), on или off");
                        return 1;
                    }
                };
                return match crate::container::set_permission(tools, selector, conf_key, on) {
                    Ok(()) => {
                        let bypass = crate::hermetic::is_bypass(conf_key);
                        let now = match on {
                            Some(true) => "вкл.",
                            Some(false) => "выкл.",
                            None if bypass => "как у его сети",
                            None => "по умолчанию (cellward defaults)",
                        };
                        let rule = if bypass {
                            "это обход сети: открытое действует только там, где сеть его \
                             допускает, закрытое — везде"
                        } else {
                            "его слово берёт верх над умолчанием в обе стороны, сеть этого не \
                             решает"
                        };
                        if conf_key == "audio_manager" && on == Some(true) {
                            println!(
                                "ВНИМАНИЕ: контейнеру {selector} отдан PipeWire хоста без \
                                 ограничений — его программы слышат всё, что играет хост, \
                                 записывают микрофон мимо настройки microphone, двигают и глушат \
                                 чужие потоки и меняют права других клиентов; только для \
                                 доверенного микшера (pavucontrol, qpwgraph, EasyEffects)"
                            );
                        }
                        println!(
                            "{said} контейнера {selector}: {now} — со следующего подъёма его \
                             экземпляра (работающий держит свои: cellward container stop \
                             {selector}); {rule}"
                        );
                        if let Some(note) = not_tolerated(tools, selector, conf_key) {
                            println!("{note}");
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == crate::wl_focus::KEY {
                // `default`: none of its own — `input`.
                let policy = match value.as_str() {
                    "default" => None,
                    word => match crate::wl_focus::FocusPolicy::parse(word) {
                        Some(policy) => Some(policy),
                        None => {
                            eprintln!("focus: default (input), input, notify, ask или allow");
                            return 1;
                        }
                    },
                };
                return match crate::container::set_focus(tools, selector, policy) {
                    Ok(()) => {
                        let said = match policy.unwrap_or_default() {
                            crate::wl_focus::FocusPolicy::Input => {
                                "забирают фокус один раз на щелчок или клавишу (input)"
                            }
                            crate::wl_focus::FocusPolicy::Notify => {
                                "фокус не забирают: уведомление «просит внимания» с «Перейти» \
                                 (notify)"
                            }
                            crate::wl_focus::FocusPolicy::Ask => {
                                "фокус не забирают: спрашивается, переключить ли (ask)"
                            }
                            crate::wl_focus::FocusPolicy::Allow => {
                                "забирают фокус, когда просят, без ограничений (allow)"
                            }
                        };
                        println!("программы контейнера {selector} {said} — запущенные после этого");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "camera" {
                use crate::camera::Mode;
                let mode = match value.as_str() {
                    "default" => None,
                    word => match Mode::parse(word) {
                        Some(mode) => Some(mode),
                        None => {
                            eprintln!("camera: default (как у всех), no, black, ask или yes");
                            return 1;
                        }
                    },
                };
                return match crate::container::set_camera(tools, selector, mode) {
                    Ok(()) => {
                        match mode {
                            Some(Mode::Yes) => println!(
                                "программам контейнера {selector} видны камеры хоста — снимать \
                                 они могут без вопроса (программам, запущенным после этого)"
                            ),
                            Some(Mode::Black) => println!(
                                "программам контейнера {selector} видна чёрная камера: снимать \
                                 можно, но кадры чёрные, настоящая камера не открывается \
                                 (программам, запущенным после этого)"
                            ),
                            Some(Mode::Ask) => println!(
                                "программам контейнера {selector} видна камера, чёрная, пока \
                                 человек не разрешит настоящую — спросят, когда программа начнёт \
                                 снимать (программам, запущенным после этого)"
                            ),
                            Some(Mode::No) => println!(
                                "камеры хоста программам контейнера {selector} не видны \
                                 (запущенным после этого)"
                            ),
                            None => println!(
                                "у контейнера {selector} снова камера как у всех (cellward defaults)"
                            ),
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "microphone" || key == "screencast" {
                // `default`: none of its own — the zone's; a word of its
                // own, said what it follows (the owner, 2026-09-26). `zone`,
                // its first name, is still taken.
                let setting = match value.as_str() {
                    "default" | "zone" => None,
                    word => match crate::microphone::Setting::parse(word) {
                        Some(setting) => Some(setting),
                        None => {
                            eprintln!("{key}: default (как у зоны), yes, no или ask");
                            return 1;
                        }
                    },
                };
                type Set =
                    fn(&Tools, &str, Option<crate::microphone::Setting>) -> Result<(), String>;
                let set: Set = if key == "microphone" {
                    crate::container::set_microphone
                } else {
                    crate::container::set_screencast
                };
                let said = if key == "microphone" {
                    "микрофон"
                } else {
                    "трансляция экрана"
                };
                return match set(tools, selector, setting) {
                    Ok(()) => {
                        match setting {
                            Some(s) => println!(
                                "{said} контейнера {selector}: {} (действует сразу; Nix зоны \
                                 важнее, если местное шире, а строже — действует)",
                                s.as_str()
                            ),
                            None => {
                                println!("у контейнера {selector} снова {said} как у его зоны")
                            }
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "frame-width" {
                let width = match value.as_str() {
                    "default" => None,
                    "global" => Some("inherit"),
                    _ => Some(value.as_str()),
                };
                return match crate::container::set_frame_width(tools, selector, width) {
                    Ok(()) => {
                        println!("Толщина рамки контейнера {selector}: {value} (действует сразу)");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "color" {
                let color = (value != "default").then_some(value.as_str());
                return match crate::container::set_frame_color(tools, selector, color) {
                    Ok(()) if color.is_some() => {
                        println!(
                            "рамка окон контейнера {selector} теперь {value} (у окон, открытых после \
                             этого)"
                        );
                        0
                    }
                    Ok(()) => {
                        println!("у контейнера {selector} снова цвет рамки его сети");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "timezone" {
                let zone = (value != "default").then_some(value.as_str());
                return match crate::container::set_timezone(tools, selector, zone) {
                    Ok(()) => {
                        println!(
                            "часовой пояс контейнера {selector}: {} (у программ, запущенных после этого)",
                            zone.unwrap_or("UTC")
                        );
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "hostname" {
                let hostname = (value != "default").then_some(value.as_str());
                return match crate::container::set_hostname(tools, selector, hostname) {
                    Ok(()) => {
                        println!(
                            "hostname контейнера {selector}: {}",
                            hostname.unwrap_or("хоста")
                        );
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if matches!(
                key.as_str(),
                "mask-host-config" | "mask_host_config" | "hide-cellward" | "hide_cellward"
            ) {
                let on = match value.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        eprintln!("{key}: on или off");
                        return 1;
                    }
                };
                let key = key.replace('-', "_");
                return match crate::container::set_privacy_flag(tools, selector, &key, on) {
                    Ok(()) => {
                        println!("{key} контейнера {selector}: {on} (у следующих запусков)");
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "home" {
                let Some(home) = crate::container::Home::parse(value) else {
                    eprintln!("home: private, layer или main");
                    return 1;
                };
                return match crate::container::set_home(tools, selector, home) {
                    Ok(()) => {
                        println!(
                            "у контейнера {selector} теперь {}; данные прежнего вида отложены рядом \
                             (home.<вид>) и вернутся, если вид сменить обратно",
                            home.label()
                        );
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "automation" {
                let on = match value.as_str() {
                    "default" => None,
                    "on" => Some(true),
                    "off" => Some(false),
                    _ => {
                        eprintln!("automation: default (выключено), on или off");
                        return 1;
                    }
                };
                return match crate::container::set_automation(tools, selector, on) {
                    Ok(()) => {
                        if on == Some(true) {
                            println!(
                                "копии контейнера {selector} остаются локальными для automation и не становятся кандидатом на межконтейнерную вставку"
                            );
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "always-focused" || key == "always_focused" {
                let on = match value.as_str() {
                    "default" => None,
                    "on" => Some(true),
                    "off" => Some(false),
                    _ => {
                        eprintln!("always-focused: default (выключено), on или off");
                        return 1;
                    }
                };
                return match crate::container::set_always_focused(tools, selector, on) {
                    Ok(()) => {
                        if on == Some(true) {
                            println!(
                                "окна контейнера {selector} всегда думают, что они в фокусе                                  (запущенные после этого): не встают на паузу и не узнают,                                  когда от них отвернулись; мессенджеры в нём перестанут                                  уведомлять"
                            );
                        } else {
                            println!("окна контейнера {selector} снова знают, в фокусе ли они");
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key == "x11" {
                // `default`: none of its own — the template's (`x11::effective`;
                // the network's until 2026-10-15).
                let on = match value.as_str() {
                    "default" => None,
                    "on" => Some(true),
                    "off" => Some(false),
                    _ => {
                        eprintln!("x11: default (как у всех), on или off");
                        return 1;
                    }
                };
                return match crate::container::set_x11(tools, selector, on) {
                    Ok(()) => {
                        match on {
                            Some(true) => println!(
                                "у контейнера {selector} в зонах свой X-сервер \
                                 (xwayland-satellite); X-сервер хоста по-прежнему недоступен"
                            ),
                            Some(false) => {
                                println!("у контейнера {selector} X нет; запущенным после этого")
                            }
                            None => {
                                println!(
                                    "у контейнера {selector} снова X-сервер как у всех \
                                     (cellward defaults)"
                                )
                            }
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
            }
            if key != "network" {
                eprintln!(
                    "у контейнера меняются network, automation, x11, home, color, microphone, screencast, \
                     camera, focus, hermetic, nix-daemon, host-files и audio-manager"
                );
                return 1;
            }
            let Some(network) = crate::container::Network::parse(value) else {
                eprintln!("«{value}» — не имя сети");
                return 1;
            };
            if let crate::container::Network::Named(name) = &network {
                if !network_exists(tools, name) {
                    eprintln!("сети {name} нет — есть unconfined, offline и зоны из cellward list");
                    return 1;
                }
                // Its instance running in another network (stage 4): the
                // network is switched live, or its programs restarted in it.
                if let Some(c) = crate::container::load(tools, selector) {
                    let running = crate::instance::running(&tools.state)
                        .into_iter()
                        .find(|i| {
                            (i.id == c.name
                                || (c.name == crate::container::MAIN_RECORD
                                    && i.id.starts_with("main:")))
                                && i.network != *name
                        });
                    if let Some(instance) = running {
                        return container_switch(tools, &c, &instance, name, yes, restart);
                    }
                }
            }
            match crate::container::set_network(tools, selector, &network) {
                Ok(()) => {
                    match &network {
                        crate::container::Network::Ask => {
                            println!("контейнер {selector} больше не привязан: сеть спрашивается при запуске")
                        }
                        crate::container::Network::Named(name) => println!(
                            "контейнер {selector} привязан к сети {name}: его программы запускаются только в ней"
                        ),
                    }
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        b"net" => container_net(tools, &words),
        b"devices" => {
            let Some(selector) = words.first() else {
                eprintln!("cellward container devices <контейнер> [add|rm <устройство>]");
                return 1;
            };
            match (words.get(1).map(String::as_str), words.get(2)) {
                (Some(verb @ ("add" | "rm")), Some(word)) => {
                    match crate::container::set_device(tools, selector, word, verb == "add") {
                        Ok(()) if verb == "add" => {
                            println!(
                                "контейнеру {selector} выдано {word} — программам, запущенным \
                                 после этого"
                            );
                            // A device with a network of its own is a way out
                            // around the tunnel (docs/PERMISSIONS.md §11.12).
                            let own_network = matches!(
                                crate::devices::Grant::parse(word),
                                Some(
                                    crate::devices::Grant::Phone
                                        | crate::devices::Grant::Serial
                                        | crate::devices::Grant::Usb { .. }
                                        | crate::devices::Grant::All
                                )
                            );
                            if own_network {
                                eprintln!(
                                    "внимание: у такого устройства может быть своя сеть — телефон \
                                     (adb, USB-модем), плата с Wi-Fi или LTE-модем; через него \
                                     контейнер выйдет в сеть не через туннель зоны"
                                );
                            }
                            0
                        }
                        Ok(()) => {
                            println!("у контейнера {selector} больше нет {word} — у запущенных после этого");
                            0
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            1
                        }
                    }
                }
                (None, _) if crate::launch::in_zone() => {
                    eprintln!(
                        "cellward container devices: в зоне все такие устройства закрыты — \
                         запустите на хосте"
                    );
                    1
                }
                (None, _) => {
                    let Some(c) = crate::container::load(tools, selector) else {
                        eprintln!("контейнера {selector} нет");
                        return 1;
                    };
                    if c.devices.is_empty() {
                        println!("контейнеру {selector} устройства не выданы");
                        return 0;
                    }
                    let nodes = crate::devices::host_nodes();
                    for d in &c.devices {
                        let now: Vec<String> = crate::devices::Grant::parse(&d.value)
                            .map(|g| {
                                crate::devices::granted(&nodes, &[g])
                                    .iter()
                                    .map(|n| n.path.display().to_string())
                                    .collect()
                            })
                            .unwrap_or_default();
                        let now = if now.is_empty() {
                            "сейчас не подключено".to_owned()
                        } else {
                            now.join(" ")
                        };
                        println!("{} ({}): {now}", d.value, source_word(d.source));
                    }
                    0
                }
                _ => {
                    eprintln!("cellward container devices <контейнер> [add|rm <устройство>]");
                    1
                }
            }
        }
        b"links" => {
            let usage =
                "cellward container links <контейнер> [set <схема> <id ярлыка> | rm <схема>]";
            let Some(selector) = words.first() else {
                eprintln!("{usage}");
                return 1;
            };
            match (words.get(1).map(String::as_str), words.get(2), words.get(3)) {
                (Some("set"), Some(scheme), Some(id)) => {
                    match crate::container::set_link(tools, selector, scheme, Some(id)) {
                        Ok(()) => {
                            println!(
                                "ссылки {scheme}: из контейнера {selector} открываются в {id} — \
                                 без выбора программы (окно сети и контейнера остаётся)"
                            );
                            0
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            1
                        }
                    }
                }
                (Some("rm"), Some(scheme), None) => {
                    match crate::container::set_link(tools, selector, scheme, None) {
                        Ok(()) => {
                            println!("ссылки {scheme}: из контейнера {selector} — снова с выбором программы");
                            0
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            1
                        }
                    }
                }
                (None, _, _) => {
                    let Some(c) = crate::container::load(tools, selector) else {
                        eprintln!("контейнера {selector} нет");
                        return 1;
                    };
                    if c.links.is_empty() {
                        println!("у контейнера {selector} правил для ссылок нет: программу выбирают каждый раз");
                        return 0;
                    }
                    for l in &c.links {
                        println!("{}: → {} ({})", l.value.0, l.value.1, source_word(l.source));
                    }
                    0
                }
                _ => {
                    eprintln!("{usage}");
                    1
                }
            }
        }
        b"assign" => {
            let (Some(app), Some(selector)) = (words.first(), words.get(1)) else {
                eprintln!("cellward container assign <программа> <контейнер>");
                return 1;
            };
            let Some(target) = crate::container::load(tools, selector) else {
                eprintln!("контейнера {selector} нет");
                return 1;
            };
            let selector = &target.name;
            if let Some(owner) = crate::container::declared_owner(tools, app) {
                if &owner != selector {
                    eprintln!("программа {app} назначена контейнеру {owner} в Nix — меняется там");
                    return 1;
                }
            }
            let dir = tools.state.join(".pinnedprofile");
            let path = dir.join(crate::desktop::stable_key(app));
            if let Err(e) = fs::create_dir_all(&dir).and_then(|()| fs::write(&path, selector)) {
                eprintln!("не записать {}: {e}", path.display());
                return 1;
            }
            println!("программа {app} назначена контейнеру {selector}");
            0
        }
        b"unassign" => {
            let Some(app) = words.first() else {
                eprintln!("cellward container unassign <программа>");
                return 1;
            };
            let _ = fs::remove_file(
                tools
                    .state
                    .join(".pinnedprofile")
                    .join(crate::desktop::stable_key(app)),
            );
            match crate::container::declared_owner(tools, app) {
                Some(owner) => println!(
                    "локальное назначение {app} снято, но в Nix программа назначена контейнеру {owner}"
                ),
                None => println!("программа {app} больше не назначена контейнеру"),
            }
            0
        }
        b"expire" => crate::grants::expire(tools),
        b"folder" => {
            let (Some(record), Some(mode), Some(path)) =
                (words.first(), words.get(1), words.get(2))
            else {
                eprintln!("cellward container folder <контейнер> ro|rw|overlay|inherit <папка>");
                return 1;
            };
            match crate::folder_rules::set(tools, record, mode, path) {
                Ok(()) => {
                    println!("Правило сохранено. Применяется к новым запускам; для отзыва уже открытого доступа остановите контейнер.");
                    0
                }
                Err(why) => {
                    eprintln!("{why}");
                    1
                }
            }
        }
        b"grant" | b"revoke" => {
            let grant = sub == "grant";
            const USAGE: &str =
                "cellward container grant <контейнер> <каталог> [--for 30m|2h|7d]\n\
                 cellward container revoke <контейнер> <каталог>";
            let (Some(selector), Some(path)) = (words.first(), words.get(1)) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let term = match (words.get(2).map(String::as_str), words.get(3)) {
                (None, _) => None,
                (Some("--for"), Some(term)) if grant && words.len() == 4 => {
                    match crate::grants::parse_term(term) {
                        Some(secs) => Some(secs),
                        None => {
                            eprintln!("срок — число и единица: 30s, 15m, 2h, 7d (не больше 366d)");
                            return 1;
                        }
                    }
                }
                _ => {
                    eprintln!("{USAGE}");
                    return 1;
                }
            };
            let until = term.map(|secs| crate::container::now() + secs);
            match crate::container::set_path(tools, selector, path, grant, until) {
                Ok(path) if grant => {
                    let shown = path.to_string_lossy();
                    let until_text = until.map(crate::journal::utc).unwrap_or_default();
                    if let Err(e) = crate::journal::append(
                        &tools.state,
                        "grant",
                        &[
                            ("container", selector.as_str()),
                            ("path", &*shown),
                            ("until", until_text.as_str()),
                        ],
                    ) {
                        eprintln!("журнал: {e}");
                    }
                    let term_text = match term {
                        None => String::new(),
                        Some(secs) => {
                            let timer = if crate::grants::schedule_expiry(tools, secs) {
                                ""
                            } else {
                                " (таймер не поставить: уже запущенные программы сохранят \
                                 доступ до `cellward container expire`, новые его не получат)"
                            };
                            format!(
                                " до {} UTC{timer}",
                                until_text.replace(['T', 'Z'], " ").trim_end()
                            )
                        }
                    };
                    let real_home = crate::container::load(tools, selector)
                        .is_some_and(|c| c.home == crate::container::Home::Main);
                    if real_home {
                        println!(
                            "{shown}: контейнеру {selector} выдана запись — с его следующего \
                             подъёма (cellward container stop {selector}); то, что его программы \
                             туда запишут, увидят программы вне контейнера"
                        );
                        return 0;
                    }
                    println!(
                        "{shown} выдан контейнеру {selector}{term_text}: его программы видят и \
                         меняют там всё, и то, что они туда положат, увидят программы вне контейнера"
                    );
                    0
                }
                Ok(path) => {
                    let shown = path.to_string_lossy();
                    // A container of the real home was given the writing of a
                    // protected path, not a mount: nothing to take away from
                    // its running programs — and taking away what is at the
                    // path would be the path's protection (`crate::protect`).
                    if crate::container::load(tools, selector)
                        .is_some_and(|c| c.home == crate::container::Home::Main)
                    {
                        println!(
                            "{shown}: контейнер {selector} больше не пишет туда — с его \
                             следующего подъёма (cellward container stop {selector})"
                        );
                        return 0;
                    }
                    let (detached, failed) = crate::grants::detach_live(tools, selector, &path);
                    if let Err(e) = crate::journal::append(
                        &tools.state,
                        "revoke",
                        &[
                            ("container", selector.as_str()),
                            ("path", &*shown),
                            ("detached", detached.to_string().as_str()),
                            ("failed", failed.join("; ").as_str()),
                        ],
                    ) {
                        eprintln!("журнал: {e}");
                    }
                    println!("{shown} больше не выдан контейнеру {selector}");
                    if detached > 0 {
                        println!("  у запущенных программ каталог отмонтирован ({detached})");
                    }
                    if failed.is_empty() {
                        0
                    } else {
                        eprintln!(
                            "  у части запущенных программ отмонтировать не удалось ({}) — \
                             завершите их или оборвите зону: cellward kill",
                            failed.join("; ")
                        );
                        1
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        b"merge" => {
            let (Some(from), Some(into)) = (words.first(), words.get(1)) else {
                eprintln!("cellward container merge <из контейнера> <в контейнер> [--yes]");
                return 1;
            };
            match crate::container::merge(tools, from, into, yes) {
                Ok(report) => {
                    print_merge(tools, from, into, &report);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        _ => {
            eprintln!(
                "cellward container list|show|create|rm|set|assign|unassign|grant|revoke|merge …"
            );
            1
        }
    }
}

fn print_merge(tools: &Tools, from: &str, into: &str, report: &crate::container::MergeReport) {
    println!(
        "{from} объединён в {into}: перенесено {}, программ переназначено {}",
        report.copied, report.apps
    );
    if report.conflicts > 0 {
        println!(
            "  {} совпавших путей {into} оставил себе; версии из {from} лежат рядом:",
            report.conflicts
        );
        for dir in &report.conflicts_dirs {
            println!("    {}", dir.display());
        }
    }
    if report.skipped > 0 {
        println!(
            "  пропущено особых файлов (сокеты, каналы, пометки удаления слоя): {}",
            report.skipped
        );
    }
    if !report.new_certificates.is_empty() {
        eprintln!(
            "⚠ {into} теперь доверяет корневым сертификатам из {from} — их владельцы могут читать \
             TLS-трафик программ {into}:"
        );
        let dir = crate::container::load(tools, into).map(|c| c.trust_dir());
        for sha in &report.new_certificates {
            let subject = dir
                .as_ref()
                .and_then(|d| certificate_info(tools, &d.join(format!("{sha}.pem")), "PEM").ok())
                .map(|info| info.subject)
                .unwrap_or_default();
            eprintln!("    {} {subject}", &sha[..16.min(sha.len())]);
        }
        eprintln!("  убрать: cellward trust rm {into} <начало sha256>");
    }
    let remove = format!(
        "cellward container rm {}",
        crate::container::canonical(tools, from).unwrap_or_else(|| from.to_owned())
    );
    println!("  {from} остался (без программ); удалить, когда проверишь результат: {remove}");
}

/// Is there a network by this name: `unconfined` (or `direct`), `offline`,
/// `host`, or a zone?
fn network_exists(tools: &Tools, name: &str) -> bool {
    crate::container::network_exists(tools, name)
}

fn source_word(source: crate::container::Source) -> &'static str {
    match source {
        crate::container::Source::Nix => "задано в Nix",
        crate::container::Source::Local => "локально",
        crate::container::Source::Default => "по умолчанию",
    }
}

fn print_container(tools: &Tools, c: &crate::container::Container) {
    let home = format!("{} ({})", c.home.label(), source_word(c.home_source));
    let network = match &c.network.value {
        crate::container::Network::Ask => "спрашивать при запуске".to_owned(),
        crate::container::Network::Named(name) => name.clone(),
    };
    println!("{}", c.selector());
    println!("  дом:       {home}");
    println!("  сеть:      {network} ({})", source_word(c.network.source));
    if let Some(m) = &c.microphone {
        println!(
            "  микрофон:  {} ({})",
            m.value.as_str(),
            source_word(m.source)
        );
    }
    if let Some(m) = &c.camera {
        println!(
            "  камера:    {} ({})",
            m.value.as_str(),
            source_word(m.source)
        );
    }
    if let Some(m) = &c.screencast {
        println!(
            "  экран:     {} ({})",
            m.value.as_str(),
            source_word(m.source)
        );
    }
    println!(
        "  фокус:     {} ({})",
        c.focus.value.as_str(),
        source_word(c.focus.source)
    );
    if c.apps.is_empty() {
        println!("  программы: нет");
    } else {
        let apps: Vec<String> = c
            .apps
            .iter()
            .map(|a| format!("{} ({})", a.value, source_word(a.source)))
            .collect();
        println!("  программы: {}", apps.join(", "));
    }
    if !c.links.is_empty() {
        let links: Vec<String> = c
            .links
            .iter()
            .map(|l| format!("{}: → {} ({})", l.value.0, l.value.1, source_word(l.source)))
            .collect();
        println!("  ссылки:    {}", links.join(", "));
    }
    let certs = crate::trust::stored(&c.trust_dir()).len();
    if certs > 0 {
        println!(
            "  ⚠ дополнительных корневых сертификатов: {certs} (cellward trust list {})",
            c.selector()
        );
    }
    if let Some(busy) = crate::container::running_network(tools, c) {
        println!("  работает:  в сети {busy}");
    }
}

/// `cellward devices [--json]`: what is plugged in that a container can be
/// given (`crate::devices`), each device once — by the name a grant gives it
/// by (`usb:<vendor>:<product>[:<serial>]`), the sets it falls into, and its
/// nodes.
fn devices_list(args: &[OsString]) -> u8 {
    // In a zone every such node is covered: what it would list is the
    // zone's view, not the machine's.
    if crate::launch::in_zone() {
        eprintln!("cellward devices: в зоне все такие устройства закрыты — запустите на хосте");
        return 1;
    }
    let json = args.iter().any(|a| a == "--json");
    let nodes = crate::devices::host_nodes();
    let devices = crate::devices::connected(&nodes);
    if json {
        let items: Vec<String> = devices
            .iter()
            .map(|d| {
                let list = |v: &[String]| {
                    let parts: Vec<String> = v.iter().map(|x| crate::status::string(x)).collect();
                    format!("[{}]", parts.join(","))
                };
                format!(
                    "{{\"id\":{},\"name\":{},\"sets\":{},\"nodes\":{}}}",
                    d.id.as_deref()
                        .map_or("null".to_owned(), crate::status::string),
                    crate::status::string(&d.name),
                    list(&d.sets),
                    list(&d.nodes)
                )
            })
            .collect();
        println!(
            "{{\"schema_version\":{},\"devices\":[{}]}}",
            crate::status::SCHEMA_VERSION,
            items.join(",")
        );
        return 0;
    }
    if devices.is_empty() {
        println!("устройств, которые можно выдать контейнеру, не подключено");
        return 0;
    }
    for d in &devices {
        let sets = if d.sets.is_empty() {
            String::new()
        } else {
            format!(" [{}]", d.sets.join(", "))
        };
        println!(
            "{}{sets}\n  {}\n  {}",
            d.name,
            d.id.as_deref().unwrap_or("(без USB-имени)"),
            d.nodes.join(" ")
        );
    }
    0
}

fn container_list(tools: &Tools, json: bool) -> u8 {
    if json {
        println!(
            "{{\"schema_version\":{},\"containers\":{}}}",
            crate::status::SCHEMA_VERSION,
            crate::status::containers(tools)
        );
        return 0;
    }
    let all = crate::container::load_all(tools);
    if all.is_empty() {
        println!(
            "контейнеров нет. Создать: cellward container create <имя> [--home private|layer|main]"
        );
        return 0;
    }
    for c in &all {
        print_container(tools, c);
    }
    0
}

// --- SETTINGS ----------------------------------------------------------------

fn wayland_sandbox(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(value) = required(args, 0, "on или off") else {
        return 1;
    };
    if value != "on" && value != "off" {
        eprintln!("только on или off");
        return 1;
    }
    if let Err(e) = write_setting(tools, "wayland-sandbox", value) {
        eprintln!("не записать {e}");
        return 1;
    }
    if value == "on" {
        println!(
            "программы запускаются без доступа к захвату экрана, буферу в фоне и эмуляции ввода"
        );
    } else {
        println!("ограничение снято: программы снова получают полный набор протоколов композитора");
    }
    0
}

/// `vpn-zone wayland-proxy on|off`: the Wayland proxy between programs and
/// the compositor (`crate::wl_proxy`). A program it breaks can be left out
/// alone, in `~/.config/vpn-zones/wayland-no-proxy`.
fn wayland_proxy(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(value) = required(args, 0, "on или off") else {
        return 1;
    };
    if value != "on" && value != "off" {
        eprintln!("только on или off");
        return 1;
    }
    if let Err(e) = write_setting(tools, "wayland-proxy", value) {
        eprintln!("не записать {e}");
        return 1;
    }
    if value == "on" {
        println!("между программами и композитором — посредник: только свои окна, без скрытых протоколов");
    } else {
        println!(
            "посредник выключен: композитор слушает для программ сам, как раньше (ограничения \
             security-context остаются); для одной программы — строка в ~/.config/vpn-zones/wayland-no-proxy"
        );
    }
    0
}

/// `cellward tray badge dot|bar|off|default` (`crate::tray`): the zone's
/// mark on its programs' tray icons. Without an argument, what it is.
fn tray(tools: &Tools, args: &[OsString]) -> u8 {
    use crate::container::Source;
    use crate::tray::{Badge, BADGE_SETTING};
    const USAGE: &str = "cellward tray badge dot (по умолчанию)|bar|off|default";
    let words = |badge: Badge| match badge {
        Badge::Dot => "точка в углу (dot)",
        Badge::Bar => "полоска снизу (bar)",
        Badge::Off => "нет (off)",
    };
    let from = |source: Source| match source {
        Source::Local => String::new(),
        Source::Nix => " (задано в Nix: programs.cellward.tray.badge)".to_owned(),
        Source::Default => " (умолчание)".to_owned(),
    };
    match (
        args.first().and_then(|a| a.to_str()),
        args.get(1).and_then(|v| v.to_str()),
    ) {
        (None, _) | (Some("badge"), None) => {
            let (badge, source) = crate::tray::badge(&tools.config);
            println!(
                "метка зоны на значках в трее: {}{}",
                words(badge),
                from(source)
            );
            0
        }
        (Some("badge"), Some(value)) => {
            let written = if value == "default" {
                if crate::declared::declares(&tools.config, BADGE_SETTING) {
                    Err(format!(
                        "«{BADGE_SETTING}» задано в Nix (programs.cellward) и меняется там"
                    ))
                } else {
                    match fs::remove_file(tools.config.join(BADGE_SETTING)) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                        _ => Ok(()),
                    }
                }
            } else {
                match Badge::parse(value) {
                    Some(badge) => write_setting(tools, BADGE_SETTING, OsStr::new(badge.as_str())),
                    None => {
                        eprintln!("метка — dot, bar, off или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (badge, source) = crate::tray::badge(&tools.config);
            println!(
                "метка зоны на значках в трее: {}{} — со следующей перерисовки значка",
                words(badge),
                from(source)
            );
            0
        }
        _ => {
            eprintln!("{USAGE}");
            1
        }
    }
}

/// `vpn-zone frame show|hide`, `vpn-zone frame width <px>` (4),
/// `vpn-zone frame title always|hover|off` (always),
/// `vpn-zone frame style soft|full|tag` (soft),
/// `vpn-zone frame buttons cellward|gnome|kde|macos|windows|none` (cellward),
/// `vpn-zone frame radius <0–16>|niri` (0),
/// `vpn-zone frame outer-radius <0–32>|niri` (0),
/// `vpn-zone frame fullscreen width same|<0–32>` (same),
/// `vpn-zone frame fullscreen radius same|off|niri|<0–32>` (same),
/// `vpn-zone frame fullscreen title always|hover|off` (hover),
/// `vpn-zone frame fullscreen notice on|off|<0–30>` (3 seconds),
/// `vpn-zone frame fullscreen-button one|two|menu|none` (one),
/// `vpn-zone frame double-click maximize|none` (maximize),
/// `vpn-zone frame color <zone> default|<#rrggbb>` (`default`: from the
/// zone's name): the frame of the zone's
/// colour the Wayland proxy draws around its programs' windows, its title
/// strip and its look (`crate::frame`, `docs/WINDOW-FRAME.md` §0а, §8 «Вид
/// рамки»). The colour, the width, the title and the look take effect at
/// once, open windows too (their launch's supervisor watches them,
/// `wl_proxy::Live`); the switch for windows opened after it, when their
/// program connects. `default` for any but the switch drops the local
/// setting; one declared in Nix is changed there.
pub(crate) fn frame(tools: &Tools, args: &[OsString]) -> u8 {
    use crate::container::Source;
    use crate::frame::{
        ButtonStyle, DoubleClick, FullscreenButton, Radius, Rgb, Style, TitleMode, BUTTONS_SETTING,
        COLOR_FILE, DEFAULT_NOTICE, DOUBLE_CLICK_SETTING, FULLSCREEN_BUTTON_SETTING,
        FULLSCREEN_NOTICE_SETTING, FULLSCREEN_RADIUS_SETTING, FULLSCREEN_TITLE_SETTING,
        FULLSCREEN_WIDTH_SETTING, MAX_NOTICE, MAX_OUTER_RADIUS, MAX_RADIUS, MAX_WIDTH,
        OUTER_RADIUS_SETTING, RADIUS_SETTING, STYLE_SETTING, SWITCH_SETTING, TITLE_SETTING,
        WIDTH_SETTING,
    };
    const USAGE: &str = "cellward frame show|hide\ncellward frame width <0–32> (по умолчанию 4)\n\
                         cellward frame title always (по умолчанию)|hover|off\n\
                         cellward frame style soft (по умолчанию)|full|tag\n\
                         cellward frame buttons cellward (по умолчанию)|gnome|kde|macos|windows|none\n\
                         cellward frame radius <0–16>|niri (по умолчанию 0)\n\
                         cellward frame outer-radius <0–32>|niri (по умолчанию 0)\n\
                         cellward frame fullscreen width same (по умолчанию)|<0–32>\n\
                         cellward frame fullscreen radius same (по умолчанию)|off|niri|<0–32>\n\
                         cellward frame fullscreen title always|hover|off (по умолчанию)\n\
                         cellward frame fullscreen notice on (3 с, по умолчанию)|off|<0–30>\n\
                         cellward frame fullscreen-button one (по умолчанию)|two|menu|none\n\
                         cellward frame double-click maximize (по умолчанию)|none\n\
                         cellward frame hover-edge <1–12>|default (по умолчанию 2)\n\
                         cellward frame resize-corner <0–64>|default (по умолчанию 16)\n\
                         cellward frame color <зона> default (из имени зоны)|<#rrggbb>";
    let title_words = |mode: TitleMode| match mode {
        TitleMode::Always => "всегда (always)",
        TitleMode::Hover => "при наведении (hover)",
        TitleMode::Off => "нет (off)",
    };
    let style_words = |style: Style| match style {
        Style::Soft => "мягкая (soft)",
        Style::Full => "цвет зоны как есть (full)",
        Style::Tag => "бирка вместо рамки (tag)",
    };
    let buttons_words = |look: ButtonStyle| match look {
        ButtonStyle::Cellward => "свои (cellward)",
        ButtonStyle::Gnome => "как в GNOME (gnome)",
        ButtonStyle::Kde => "как в KDE (kde)",
        ButtonStyle::Macos => "как в macOS, светофор слева (macos)",
        ButtonStyle::Windows => "как в Windows (windows)",
        ButtonStyle::None => "без кнопок (none)",
    };
    // A radius: the number, or niri's and what it is now.
    let radius_words = |r: Radius| match r {
        Radius::Px(px) => px.to_string(),
        Radius::Niri(px) => format!("как у niri ({px})"),
    };
    let fullscreen_width_words = |w: Option<i32>| match w {
        None => "как без полного экрана (same)".to_owned(),
        Some(w) => w.to_string(),
    };
    let fullscreen_radius_words = |r: crate::frame::FullscreenRadius| match r {
        crate::frame::FullscreenRadius::Same => "как без полного экрана (same)".to_owned(),
        crate::frame::FullscreenRadius::Off => "квадратные (off)".to_owned(),
        crate::frame::FullscreenRadius::Override(radius) => radius_words(radius),
    };
    let notice_words = |seconds: u8| match seconds {
        0 => "нет (off)".to_owned(),
        s => format!("{s} с"),
    };
    let fullscreen_button_words = |b: FullscreenButton| match b {
        FullscreenButton::One => {
            "одна □: левый клик — весь экран, правый — весь экран внутри окна (one)"
        }
        FullscreenButton::Two => "две: □ весь экран и ▣ внутри окна (two)",
        FullscreenButton::Menu => "□ весь экран, «внутри окна» — в меню ≡ (menu)",
        FullscreenButton::None => "нет (none)",
    };
    let double_click_words = |d: DoubleClick| match d {
        DoubleClick::Maximize => "развернуть окно или вернуть (maximize)",
        DoubleClick::None => "ничего (none)",
    };
    // Now, and in the open windows too.
    const AT_ONCE: &str = "сразу, у открытых окон тоже";
    let from = |source: Source, nix: &str| match source {
        Source::Local => String::new(),
        Source::Nix => format!(" (задано в Nix: {nix})"),
        Source::Default => " (умолчание)".to_owned(),
    };
    match args.first().and_then(|a| a.to_str()) {
        None => {
            let (width, source) = crate::frame::width(&tools.config);
            let shown = if crate::frame::hidden(&tools.config) {
                "спрятаны (cellward frame show — вернуть)"
            } else {
                "рисуются"
            };
            let (title, title_source) = crate::frame::title_mode(&tools.config);
            let (style, style_source) = crate::frame::style(&tools.config);
            let (buttons, buttons_source) = crate::frame::buttons(&tools.config);
            let (radius, radius_source) = crate::frame::radius(&tools.config);
            let (outer, outer_source) = crate::frame::outer_radius(&tools.config);
            println!(
                "рамки зон: {shown}; толщина {width}{}; заголовок: {}{}; вид: {}{}; кнопки: {}{}; \
                 скругление внутри {}{}, снаружи {}{}",
                from(source, "programs.cellward.frame.width"),
                title_words(title),
                from(title_source, "programs.cellward.frame.title"),
                style_words(style),
                from(style_source, "programs.cellward.frame.style"),
                buttons_words(buttons),
                from(buttons_source, "programs.cellward.frame.buttons"),
                radius_words(radius),
                from(radius_source, "programs.cellward.frame.radius"),
                radius_words(outer),
                from(outer_source, "programs.cellward.frame.outerRadius")
            );
            let (fs_width, fs_width_source) = crate::frame::fullscreen_width(&tools.config);
            let (fs_radius, fs_radius_source) = crate::frame::fullscreen_radius(&tools.config);
            let (fs_title, fs_title_source) = crate::frame::fullscreen_title(&tools.config);
            let (notice, notice_source) = crate::frame::fullscreen_notice(&tools.config);
            let (button, button_source) = crate::frame::fullscreen_button(&tools.config);
            let (click, click_source) = crate::frame::double_click(&tools.config);
            println!(
                "во весь экран: толщина {}{}; скругление снаружи {}{}; заголовок: {}{}; \
                 имя зоны при входе: {}{}; кнопка полного экрана: {}{}; \
                 двойной клик по заголовку: {}{}",
                fullscreen_width_words(fs_width),
                from(fs_width_source, "programs.cellward.frame.fullscreen.width"),
                fullscreen_radius_words(fs_radius),
                from(
                    fs_radius_source,
                    "programs.cellward.frame.fullscreen.radius"
                ),
                title_words(fs_title),
                from(fs_title_source, "programs.cellward.frame.fullscreen.title"),
                notice_words(notice),
                from(notice_source, "programs.cellward.frame.fullscreen.notice"),
                fullscreen_button_words(button),
                from(button_source, "programs.cellward.frame.fullscreenButton"),
                double_click_words(click),
                from(click_source, "programs.cellward.frame.doubleClick")
            );
            0
        }
        Some("fullscreen") => {
            let (Some(what), Some(value)) = (
                args.get(1).and_then(|v| v.to_str()),
                args.get(2).and_then(|v| v.to_str()),
            ) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let (name, word) = match what {
                "width" => (
                    FULLSCREEN_WIDTH_SETTING,
                    crate::frame::parse_fullscreen_width(value)
                        .map(crate::frame::fullscreen_width_word),
                ),
                "radius" => (
                    FULLSCREEN_RADIUS_SETTING,
                    crate::frame::parse_fullscreen_radius(value)
                        .map(crate::frame::fullscreen_radius_word),
                ),
                "title" => (
                    FULLSCREEN_TITLE_SETTING,
                    TitleMode::parse(value).map(|m| m.as_str().to_owned()),
                ),
                "notice" => (
                    FULLSCREEN_NOTICE_SETTING,
                    match value {
                        "on" => Some(DEFAULT_NOTICE),
                        "off" => Some(0),
                        seconds => crate::frame::parse_notice(seconds),
                    }
                    .map(|s| s.to_string()),
                ),
                _ => {
                    eprintln!("{USAGE}");
                    return 1;
                }
            };
            let written = if value == "default" {
                reset_frame_preview(tools, name)
            } else {
                match word {
                    Some(word) => write_frame_preview(tools, name, OsStr::new(&word)),
                    None => {
                        let hint = match what {
                            "width" => format!("толщина — same, целое от 0 до {MAX_WIDTH} или default"),
                            "radius" => format!(
                                "скругление — same, off, niri, целое от 0 до {MAX_OUTER_RADIUS} или default"
                            ),
                            "title" => "заголовок — always, hover, off или default".to_owned(),
                            _ => format!(
                                "имя зоны при входе — on, off, секунды от 0 до {MAX_NOTICE} или default"
                            ),
                        };
                        eprintln!("{hint}");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            match what {
                "width" => {
                    let (w, source) = crate::frame::fullscreen_width(&tools.config);
                    let note = if w == Some(0) {
                        " (во весь экран окно без обводки: чьё оно, скажут строка заголовка, если \
                         включена, и имя зоны при входе)"
                    } else {
                        ""
                    };
                    println!(
                        "толщина рамки во весь экран: {}{}{note} — {AT_ONCE}",
                        fullscreen_width_words(w),
                        from(source, "programs.cellward.frame.fullscreen.width")
                    );
                }
                "radius" => {
                    let (radius, source) = crate::frame::fullscreen_radius(&tools.config);
                    println!(
                        "скругление рамки во весь экран: {}{} — {AT_ONCE}",
                        fullscreen_radius_words(radius),
                        from(source, "programs.cellward.frame.fullscreen.radius")
                    );
                }
                "title" => {
                    let (mode, source) = crate::frame::fullscreen_title(&tools.config);
                    println!(
                        "заголовок рамки во весь экран: {}{} — {AT_ONCE}",
                        title_words(mode),
                        from(source, "programs.cellward.frame.fullscreen.title")
                    );
                }
                _ => {
                    let (seconds, source) = crate::frame::fullscreen_notice(&tools.config);
                    println!(
                        "имя зоны при входе во весь экран: {}{} — {AT_ONCE}",
                        notice_words(seconds),
                        from(source, "programs.cellward.frame.fullscreen.notice")
                    );
                }
            }
            0
        }
        Some("fullscreen-button") => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let written = if value == "default" {
                reset_frame_preview(tools, FULLSCREEN_BUTTON_SETTING)
            } else {
                match FullscreenButton::parse(value) {
                    Some(b) => write_frame_preview(
                        tools,
                        FULLSCREEN_BUTTON_SETTING,
                        OsStr::new(b.as_str()),
                    ),
                    None => {
                        eprintln!("кнопка полного экрана — one, two, menu, none или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (button, source) = crate::frame::fullscreen_button(&tools.config);
            println!(
                "кнопка полного экрана: {}{} — {AT_ONCE}",
                fullscreen_button_words(button),
                from(source, "programs.cellward.frame.fullscreenButton")
            );
            0
        }
        Some("double-click") => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let written = if value == "default" {
                reset_frame_preview(tools, DOUBLE_CLICK_SETTING)
            } else {
                match DoubleClick::parse(value) {
                    Some(d) => {
                        write_frame_preview(tools, DOUBLE_CLICK_SETTING, OsStr::new(d.as_str()))
                    }
                    None => {
                        eprintln!("двойной клик — maximize, none или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (click, source) = crate::frame::double_click(&tools.config);
            println!(
                "двойной клик по заголовку: {}{} — {AT_ONCE}",
                double_click_words(click),
                from(source, "programs.cellward.frame.doubleClick")
            );
            0
        }
        Some(kind @ ("hover-edge" | "resize-corner")) => {
            use crate::frame as f;
            let Some(value) = args
                .get(1)
                .and_then(|v| v.to_str())
                .filter(|_| args.len() == 2)
            else {
                eprintln!("cellward frame hover-edge <1–12|default>; resize-corner <0–64|default>");
                return 1;
            };
            let (name, valid) = if kind == "hover-edge" {
                (f::HOVER_EDGE_SETTING, f::parse_hover_edge(value).is_some())
            } else {
                (
                    f::RESIZE_CORNER_SETTING,
                    f::parse_resize_corner(value).is_some(),
                )
            };
            let result = if value == "default" {
                reset_frame_preview(tools, name)
            } else if valid {
                write_frame_preview(tools, name, OsStr::new(value))
            } else {
                eprintln!("hover-edge: 1–12 px; resize-corner: 0–64 px (0 — только одна сторона)");
                return 1;
            };
            match result {
                Ok(()) => {
                    println!("{kind}: {value} — {AT_ONCE}");
                    0
                }
                Err(e) => {
                    eprintln!("не записать {e}");
                    1
                }
            }
        }
        Some("style") => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let written = if value == "default" {
                reset_frame_preview(tools, STYLE_SETTING)
            } else {
                match Style::parse(value) {
                    Some(style) => {
                        write_frame_preview(tools, STYLE_SETTING, OsStr::new(style.as_str()))
                    }
                    None => {
                        eprintln!("вид рамки — soft, full, tag или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (style, source) = crate::frame::style(&tools.config);
            println!(
                "вид рамки: {}{} — {AT_ONCE}",
                style_words(style),
                from(source, "programs.cellward.frame.style")
            );
            0
        }
        Some("buttons") => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let written = if value == "default" {
                reset_frame_preview(tools, BUTTONS_SETTING)
            } else {
                match ButtonStyle::parse(value) {
                    Some(look) => {
                        write_frame_preview(tools, BUTTONS_SETTING, OsStr::new(look.as_str()))
                    }
                    None => {
                        eprintln!(
                            "кнопки — cellward, gnome, kde, macos, windows, none или default"
                        );
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (look, source) = crate::frame::buttons(&tools.config);
            println!(
                "кнопки рамки: {}{} — {AT_ONCE}",
                buttons_words(look),
                from(source, "programs.cellward.frame.buttons")
            );
            0
        }
        Some(which @ ("radius" | "outer-radius")) => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let outer = which == "outer-radius";
            let (name, max) = if outer {
                (OUTER_RADIUS_SETTING, MAX_OUTER_RADIUS)
            } else {
                (RADIUS_SETTING, MAX_RADIUS)
            };
            let written = if value == "default" {
                reset_frame_preview(tools, name)
            } else {
                let parsed = if outer {
                    crate::frame::parse_outer_radius(value)
                } else {
                    crate::frame::parse_radius(value)
                };
                match parsed {
                    Some(r) => write_frame_preview(tools, name, OsStr::new(&r.word())),
                    None => {
                        eprintln!("скругление — целое от 0 до {max}, niri или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (radius, source) = if outer {
                crate::frame::outer_radius(&tools.config)
            } else {
                crate::frame::radius(&tools.config)
            };
            let tag = crate::frame::style(&tools.config).0 == Style::Tag;
            let note = match radius {
                _ if tag && radius.px() > 0 => " (у бирки углы не скругляются: вокруг нет рамки)",
                Radius::Niri(0) => " (в конфиге niri радиуса для всех окон нет — углы квадратные)",
                _ => "",
            };
            let (what, nix) = if outer {
                (
                    "скругление рамки снаружи",
                    "programs.cellward.frame.outerRadius",
                )
            } else {
                ("скругление углов окна", "programs.cellward.frame.radius")
            };
            println!(
                "{what}: {}{}{note} — {AT_ONCE}",
                radius_words(radius),
                from(source, nix)
            );
            0
        }
        Some("title") => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let written = if value == "default" {
                reset_frame_preview(tools, TITLE_SETTING)
            } else {
                match TitleMode::parse(value) {
                    Some(mode) => {
                        write_frame_preview(tools, TITLE_SETTING, OsStr::new(mode.as_str()))
                    }
                    None => {
                        eprintln!("заголовок — always, hover, off или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (title, source) = crate::frame::title_mode(&tools.config);
            println!(
                "заголовок рамки: {}{} — {AT_ONCE}",
                title_words(title),
                from(source, "programs.cellward.frame.title")
            );
            0
        }
        Some(verb @ ("show" | "hide")) => {
            let value = if verb == "hide" { "hidden" } else { "shown" };
            if let Err(e) = write_frame_preview(tools, SWITCH_SETTING, OsStr::new(value)) {
                eprintln!("не записать {e}");
                return 1;
            }
            if verb == "hide" {
                println!(
                    "рамки зон спрятаны: окна, открытые после этого, — без рамки (уже открытые \
                     остаются с ней). Вернуть: cellward frame show"
                );
            } else {
                println!("рамки зон снова рисуются — у окон, открытых после этого");
            }
            0
        }
        Some("width") => {
            let Some(value) = args.get(1).and_then(|v| v.to_str()) else {
                eprintln!("{USAGE}");
                return 1;
            };
            let written = if value == "default" {
                reset_frame_preview(tools, WIDTH_SETTING)
            } else {
                match value.parse::<i32>() {
                    Ok(w) if (0..=MAX_WIDTH).contains(&w) => {
                        write_frame_preview(tools, WIDTH_SETTING, OsStr::new(&w.to_string()))
                    }
                    _ => {
                        eprintln!("толщина — целое от 0 до {MAX_WIDTH} или default");
                        return 1;
                    }
                }
            };
            if let Err(e) = written {
                eprintln!("не записать {e}");
                return 1;
            }
            let (width, source) = crate::frame::width(&tools.config);
            println!(
                "толщина рамки: {width}{} — {AT_ONCE}",
                from(source, "programs.cellward.frame.width")
            );
            0
        }
        Some("color") => {
            let (Some(name), Some(value)) = (args.get(1), args.get(2).and_then(|v| v.to_str()))
            else {
                eprintln!("{USAGE}");
                return 1;
            };
            let dir = tools.state.join(name);
            if !safe_zone_name(name) || !dir.is_dir() {
                eprintln!("зоны {} нет", name.to_string_lossy());
                return 1;
            }
            let name = name.to_string_lossy();
            let file = dir.join(COLOR_FILE);
            let written = if value == "default" {
                let mut result = Ok(());
                for path in [crate::frame::override_path(&dir, COLOR_FILE), file.clone()] {
                    if let Err(e) = fs::remove_file(&path) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            result = Err(e);
                            break;
                        }
                    }
                }
                result
            } else {
                let Some(color) = Rgb::parse(value) else {
                    eprintln!("цвет — #rrggbb (например, #3366ff) или default");
                    return 1;
                };
                let override_path = crate::frame::override_path(&dir, COLOR_FILE);
                let path = if crate::frame::declared_zone_color(&tools.config, &name).is_some()
                    || override_path.exists()
                {
                    override_path
                } else {
                    file.clone()
                };
                fs::write(&path, color.hex())
            };
            if let Err(e) = written {
                eprintln!("не записать {}: {e}", file.display());
                return 1;
            }
            let (color, source) = crate::frame::zone_color(&tools.state, &tools.config, &name);
            println!(
                "зона {name}: рамка {}{} — {AT_ONCE}",
                color.hex(),
                from(source, "programs.cellward.frame.colors")
            );
            0
        }
        Some(_) => {
            eprintln!("{USAGE}");
            1
        }
    }
}

fn mode(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(value) = required(args, 0, "режим: picker | per-zone | both | off") else {
        return 1;
    };
    if !matches!(value.as_bytes(), b"picker" | b"per-zone" | b"both" | b"off") {
        eprintln!("неизвестный режим: {}", value.to_string_lossy());
        return 1;
    }
    if let Err(e) = write_setting(tools, "mode", value) {
        eprintln!("не записать {e}");
        return 1;
    }
    if let Some(note) = crate::desktop::Mode::parse(&value.to_string_lossy()).deprecation() {
        eprintln!("{note}");
    }
    run_sync(tools)
}

fn default_profile(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(value) = required(args, 0, "ask | main | own | <имя контейнера>") else {
        return 1;
    };
    // A container by its one name, whatever its home.
    let value = if matches!(value.as_bytes(), b"ask" | b"main" | b"own") {
        value.clone()
    } else {
        match crate::container::load(tools, &value.to_string_lossy()) {
            Some(c) => OsString::from(c.name),
            None => {
                eprintln!("контейнера {} нет", value.to_string_lossy());
                return 1;
            }
        }
    };
    let value = &value;
    if let Err(e) = write_setting(tools, "default-profile", value) {
        eprintln!("не записать {e}");
        return 1;
    }
    println!("контейнер по умолчанию: {}", value.to_string_lossy());
    0
}

fn default_network(tools: &Tools, args: &[OsString]) -> u8 {
    let Some(value) = required(args, 0, "вариант: offline | host | unconfined | <имя зоны>")
    else {
        return 1;
    };
    // The old name is accepted and never written.
    let value = if value == launch::UNCONFINED_ALIAS {
        OsStr::new(launch::UNCONFINED)
    } else {
        value.as_os_str()
    };
    // A zone that is not there would be a row the picker does not offer.
    if value != "offline"
        && value != "host"
        && value != launch::UNCONFINED
        && !tools.state.join(value).join("config.conf").is_file()
    {
        eprintln!("зоны {} нет", value.to_string_lossy());
        return 1;
    }
    if let Err(e) = write_setting(tools, "default", value) {
        eprintln!("не записать {e}");
        return 1;
    }
    println!("по умолчанию в пикере: {}", value.to_string_lossy());
    0
}

// --- PINS --------------------------------------------------------------------

/// `pins`: which program runs in which container without a question, and
/// the network that container is bound to — a network is a container's, not
/// a program's (`docs/PERMISSIONS.md` §11.8).
fn pins(tools: &Tools) -> u8 {
    let mut found = false;
    for file in visible_entries(&tools.state.join(".pinnedprofile")) {
        if !file.is_file() {
            continue;
        }
        let key = file.file_name().unwrap_or_default();
        // The label, not the key: the key is a shortcut id
        // (com.ayugram.desktop) and tells the user nothing.
        // (`docs/GOTCHAS.md` §10)
        let label = read_setting(&tools.state.join(".labels").join(key))
            .unwrap_or_else(|| key.to_string_lossy().into_owned());
        let value = read_setting(&file).unwrap_or_default();
        let shown = match value.as_str() {
            "__main__" | "" => match read_setting(&tools.state.join(".pinned").join(key)) {
                Some(network) => format!("настоящий дом (сеть {network})"),
                None => "настоящий дом, сеть спрашивается при запуске".to_owned(),
            },
            "__fs__" => "разовый контейнер, сеть спрашивается при запуске".to_owned(),
            selector => match crate::container::load(tools, selector) {
                Some(c) => match &c.network.value {
                    crate::container::Network::Named(n) => format!("{} (сеть {n})", c.name),
                    crate::container::Network::Ask => {
                        format!("{} (сеть не выбрана — спросится)", c.name)
                    }
                },
                None => format!("{selector} (его нет)"),
            },
        };
        println!("{label}: контейнер → {shown}");
        found = true;
    }
    if !found {
        println!("закреплённых программ нет — пикер спрашивает каждый раз");
    }
    0
}

fn forget(tools: &Tools, args: &[OsString]) -> u8 {
    // `.pinned` is where a program's network was pinned before it became its
    // container's: a stale one goes too.
    const SUBDIRS: [&str; 4] = [".pinned", ".last", ".lastprofile", ".pinnedprofile"];
    let Some(what) = required(args, 0, "имя программы или --all") else {
        return 1;
    };
    if what == "--all" {
        for sub in SUBDIRS {
            let _ = crate::sys::remove_tree(&tools.state.join(sub));
        }
        println!("сброшено для всех программ");
    } else {
        // The name as the picker keeps it: never a path of its own.
        let key = crate::desktop::stable_key(&what.to_string_lossy());
        for sub in SUBDIRS {
            let _ = fs::remove_file(tools.state.join(sub).join(&key));
        }
        println!("сброшено для {}", what.to_string_lossy());
    }
    0
}

// --- SHORTCUTS ---------------------------------------------------------------

/// The four arguments the `.desktop` generator takes. The runner and the picker
/// are PROFILE paths, not store ones: that is what breaks the dependency cycle
/// (`vpn-zone` calls sync, sync writes `vpn-zone` into the shortcuts) and keeps
/// the shortcuts from going stale after every rebuild. (`docs/GOTCHAS.md` §10)
fn sync_argv(tools: &Tools) -> Vec<OsString> {
    vec![
        tools.core.clone().into(),
        "sync".into(),
        tools.state.clone().into(),
        tools.home.clone().into(),
        tools.runner.clone().into(),
        tools.picker.clone().into(),
        tools.systemctl.clone().into(),
    ]
}

/// `vpn-zone sync` — become the generator, as the shell version's `exec` did.
fn exec_sync(tools: &Tools) -> u8 {
    let argv = sync_argv(tools);
    let e = exec_command(&argv);
    eprintln!("не удалось запустить {}: {e}", tools.core.display());
    EXIT_NOT_STARTED
}

/// The same, as a child: `mode` and `rm` have something to say afterwards.
fn run_sync(tools: &Tools) -> u8 {
    let argv = sync_argv(tools);
    match Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .status()
    {
        Ok(status) => status.code().map_or(1, |c| c as u8),
        Err(e) => {
            eprintln!("не запустить {}: {e}", tools.core.display());
            EXIT_NOT_STARTED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An old holder is taken only in its own zone's unit.
    #[test]
    fn an_old_holder_is_known_by_its_zones_unit() {
        let own = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/\
                   app-vpn\\x2dzone.slice/vpn-zone@nix-zone-desktop.service\n";
        assert!(in_zone_unit(own, "nix-zone-desktop"));
        assert!(!in_zone_unit(own, "nix-zone"));
        assert!(!in_zone_unit(own, "desktop"));
        let below = "0::/user.slice/user@1000.service/app.slice/vpn-zone@nl.service/sub\n";
        assert!(in_zone_unit(below, "nl"));
        // Another unit, a terminal of the user's: not the zone.
        let other = "0::/user.slice/user@1000.service/app.slice/app-Alacritty@x.service\n";
        assert!(!in_zone_unit(other, "nl"));
        // A unit named after the zone by someone else is no zone of ours.
        let lookalike = "0::/user.slice/user@1000.service/app.slice/evil-vpn-zone@nl.service\n";
        assert!(!in_zone_unit(lookalike, "nl"));
        // cgroup v1 lines are not read.
        assert!(!in_zone_unit("1:name=systemd:/vpn-zone@nl.service\n", "nl"));
    }

    /// A handshake line is "alive" unless watch found THIS run of the tunnel
    /// dead; a verdict from before the zone's start is not read.
    #[test]
    fn a_tunnel_watch_found_dead_is_not_alive() {
        let state = std::env::temp_dir().join(format!("vz-alive-{}", std::process::id()));
        let dir = state.join("nl");
        fs::create_dir_all(state.join(crate::watch::WATCH_DIR)).unwrap();
        fs::create_dir_all(&dir).unwrap();
        let mirror = "peer: p\n  latest handshake: 3 hours ago\n";
        let memory = state.join(crate::watch::WATCH_DIR).join("nl");
        // A verdict from before this run...
        fs::write(&memory, "10 10 dead\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(dir.join("zone.pid"), "1\n").unwrap();
        assert!(alive_line(&dir, mirror).is_some());
        // ...and one about it.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&memory, "10 10 dead\n").unwrap();
        assert!(alive_line(&dir, mirror).is_none());
        fs::write(&memory, "10 10 alive\n").unwrap();
        assert!(alive_line(&dir, mirror).is_some());
        let _ = fs::remove_dir_all(&state);
    }

    /// `zone.pid` outlives a stopped zone; with the holder's start time beside
    /// it, a number that went to another process is not the zone.
    #[test]
    fn a_zone_is_up_only_while_its_own_holder_lives() {
        let state = std::env::temp_dir().join(format!("vz-zone-pid-{}", std::process::id()));
        let dir = state.join("nl");
        fs::create_dir_all(&dir).unwrap();
        let me = std::process::id() as i32;
        fs::write(dir.join("zone.pid"), format!("{me}\n")).unwrap();
        // No note of the holder's start, and the test runs in no zone's
        // unit: not a zone, and no note is written for it.
        assert_eq!(zone_pid(&state, OsStr::new("nl")), None);
        assert!(!dir.join("zone.start").exists());
        let stamp = crate::sys::process_stamp(me).unwrap();
        fs::write(dir.join("zone.start"), format!("{stamp}\n")).unwrap();
        assert_eq!(zone_pid(&state, OsStr::new("nl")), Some(me));
        fs::write(dir.join("zone.start"), "1\n").unwrap();
        assert_eq!(zone_pid(&state, OsStr::new("nl")), None);
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn carriage_returns_go_only_from_the_ends_of_lines() {
        assert_eq!(strip_cr(b"a\r\nb\r\n"), b"a\nb\n".to_vec());
        // Only ONE, and only at the end — a `\r` in the middle of a value is
        // somebody's data, not a line ending.
        assert_eq!(strip_cr(b"a\r\r\n"), b"a\r\n".to_vec());
        assert_eq!(strip_cr(b"a\rb\n"), b"a\rb\n".to_vec());
        // A file without a trailing newline keeps not having one.
        assert_eq!(strip_cr(b"a\r\nb"), b"a\nb".to_vec());
        assert_eq!(strip_cr(b""), b"".to_vec());
    }

    #[test]
    fn liveness_is_a_handshake_or_the_word_connected() {
        // A WireGuard zone, unchanged.
        let wg = "interface: awg0\n\npeer: p\n  latest handshake: now\n";
        assert_eq!(liveness_line(wg).as_deref(), Some("latest handshake: now"));

        // An OpenConnect one, whose mirror has no handshake in it at all.
        let oc =
            "interface: awg0\n  backend: openconnect\n  connected: yes\n  address: 10.5.0.7/32\n";
        assert_eq!(liveness_line(oc).as_deref(), Some("connected: yes"));

        // And the two dead shapes.
        let gone = "interface: awg0\n  backend: openconnect\n  disconnected: the tunnel interface is gone\n";
        assert_eq!(liveness_line(gone), None);
        assert_eq!(liveness_line("interface: awg0\n\npeer: p\n"), None);
        assert_eq!(liveness_line(""), None);
    }

    #[test]
    fn a_handshake_is_looked_for_inside_a_peer_block() {
        let mirror = "\
interface: awg0
  public key: k
  listening port: 51820

peer: p
  endpoint: 10.0.0.1:51820
  latest handshake: 1 minute, 5 seconds ago
  transfer: 1 KiB received
";
        assert_eq!(
            handshake_line(mirror).as_deref(),
            Some("latest handshake: 1 minute, 5 seconds ago")
        );
        // A peer that has never answered has no such line at all.
        assert_eq!(
            handshake_line("interface: awg0\n\npeer: p\n  transfer: 0 B\n"),
            None
        );
        assert_eq!(handshake_line(""), None);
        // Case-insensitive, as `grep -i` was.
        assert!(handshake_line("peer: p\n  Latest Handshake: now\n").is_some());
        // Too far from any peer line: the twenty-line window of `grep -A20`.
        let far = format!("peer: p\n{}  latest handshake: now\n", "  x\n".repeat(25));
        assert_eq!(handshake_line(&far), None);
    }

    #[test]
    fn a_stray_pasta_is_recognised_by_the_namespace_in_its_command_line() {
        assert_eq!(
            netns_pid(b"pasta\0--netns\0/proc/12345/ns/net\0-I\0hostif\0"),
            Some(12345)
        );
        // The first one wins, as `head -1` did.
        assert_eq!(netns_pid(b"pasta /proc/7/ns/net /proc/9/ns/net"), Some(7));
        for junk in [
            &b"pasta"[..],
            b"pasta --netns /proc//ns/net",
            b"pasta /proc/12/ns/mnt",
            b"pasta /proc/12x/ns/net",
            b"",
        ] {
            assert!(netns_pid(junk).is_none(), "{junk:?} приняли за netns");
        }
    }

    #[test]
    fn names_that_would_break_a_dialog_or_a_path_are_refused() {
        for good in ["work", "личное", "a.b", "a_b", "a-b"] {
            assert!(
                crate::container::valid_name(good),
                "«{good}» должно быть можно"
            );
        }
        for bad in ["", "a/b", "a b", "-a", ".a", "/"] {
            assert!(
                !crate::container::valid_name(bad),
                "«{bad}» должно быть нельзя"
            );
        }
        // Zone names end up in unit names: stricter still.
        for good in ["nl", "nl-2", "a_b"] {
            assert!(safe_zone_name(OsStr::new(good)));
        }
        for bad in ["", "nl 2", "nl.2", "личное", "nl/2"] {
            assert!(
                !safe_zone_name(OsStr::new(bad)),
                "«{bad}» должно быть нельзя"
            );
        }
    }

    #[test]
    fn sizes_read_like_du() {
        assert_eq!(human_size(0), "0");
        assert_eq!(human_size(512), "512");
        assert_eq!(human_size(4096), "4.0K");
        assert_eq!(human_size(1536), "1.5K");
        // Rounded up, never down: a byte over is a tenth more.
        assert_eq!(human_size(1024 * 1024 + 1), "1.1M");
        assert_eq!(human_size(10 * 1024), "10K");
        assert_eq!(human_size(11 * 1024 + 1), "12K");
        assert_eq!(human_size(1024 * 1024), "1.0M");
        assert_eq!(human_size(3 * 1024 * 1024 * 1024), "3.0G");
    }

    #[test]
    fn the_help_text_lists_every_verb_the_dispatcher_knows() {
        for verb in [
            "add",
            "up",
            "down",
            "zone-proxy",
            "list",
            "status",
            "run",
            "open",
            "rm",
            "sync",
            "mode",
            "default",
            "gc",
            "perms",
            "sandbox",
            "profile",
            "default-profile",
            "pins",
            "forget",
            "wayland-sandbox",
            "check",
            "lock",
            "trust",
            "container",
        ] {
            assert!(
                USAGE.contains(&format!("cellward {verb}")),
                "в справке нет «{verb}»"
            );
        }
    }
}
