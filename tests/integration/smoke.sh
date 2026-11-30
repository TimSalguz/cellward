#!/usr/bin/env bash
# Смоук-тест cellward: поднимает настоящую зону в непривилегированном userns
# и проверяет её изнутри. Работает без systemd --user юнита: держатель зоны
# запускается напрямую (атрибут zoneHolder из tests/harness.nix).
#
# РАСЧЁТ НА FALLBACK: на CI-раннере нет модуля amneziawg, поэтому тест
# предполагает, что держатель зоны (`vpn-zone-core zone-holder`, rust/src/zone.rs)
# при неудаче `ip link add … type amneziawg` и конфиге БЕЗ параметров
# обфускации (Jc/S1/S2/H1-4/I1-5) поднимает ядерный wireguard (утилитой wg) на
# том же имени интерфейса awg0.
#
# Endpoint — 192.0.2.1 (TEST-NET-1, недостижим): рукопожатие для смоука не
# нужно, проверяется сама механика зоны, а не живость сервера.
#
# АРХИТЕКТУРА, КОТОРУЮ ЭТО ПРОВЕРЯЕТ (docs/LEAK-MODEL.md): у зоны ДВА сетевых
# namespace. В uplink-ns (uplink.pid) живут pasta и UDP-сокет туннеля; в app-ns
# (zone.pid — туда же ходит nsenter из cellward run/status) нет ничего, кроме lo
# и awg0. Главный ассерт теста — именно это «ничего, кроме»: пока других
# интерфейсов нет, утечка невозможна не по правилу, а по отсутствию пути.
#
# ВТОРОЙ ЭШЕЛОН проверяется МЯГКО, и это не халтура. nftables в зоне — страховка
# поверх топологии, а не её основа: держатель, которому ядро не дало создать
# таблицу (нет nf_tables — из непривилегированного userns модуль не
# автозагружается), громко пишет об этом в журнал и поднимает зону дальше.
# Раннер CI может оказаться и таким, и другим, поэтому ассерт различает ровно
# два исхода: либо правила стоят и они те самые, либо предупреждение в журнале
# держателя. Третьего — «правил нет и все молчат» — быть не должно.
#
# Тест использует зоны с именами smoke, smoke-crlf, offsmoke в
# ~/.local/state/vpn-zones, профиль smoketest-prof в ~/.local/state/vpn-profiles,
# набор доступов smoke-fsapp в ~/.config/vpn-zones/fs-perms и память пикера по
# ключу smoke-pickapp (.last/.lastprofile/.labels) — и удаляет их же в начале.
# Настройки пользователя (~/.config/vpn-zones/default и прочие) НЕ трогает: на
# рабочей машине это его настоящая конфигурация.
set -euo pipefail

step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
HARNESS="$REPO_ROOT/tests/harness.nix"
WORK=$(mktemp -d)
STATE="$HOME/.local/state/vpn-zones"
PROFILES="$HOME/.local/state/vpn-profiles"
TEST_ZONES=(smoke smoke-crlf offsmoke ocsmoke)
# Экземпляр контейнера без сети (этап 1 контейнерного дизайна): свой
# контейнер-слой и delegated user-service для strict network.
INST=smoke-inst
TEST_PROFILE=smoketest-prof
# Доверенный сертификат: контейнер, который ему доверяет, и соседний, который нет.
CA_PROFILE=smoketest-ca
NOCA_PROFILE=smoketest-noca
MARKER="$HOME/.config/vpn-smoke-marker"
# То же для контейнера в «прямом интернете» — без зоны, в своём userns.
DIRECT_MARKER="$HOME/.config/vpn-smoke-direct-marker"
# Песочница файловой системы: свой app-id (набор доступов запоминается по нему)
# и маркер в настоящем доме, которого изнутри песочницы видно быть не должно.
FSAPP=smoke-fsapp
FSPERMS="$HOME/.config/vpn-zones/fs-perms/$FSAPP"
FSMARKER="$HOME/vpn-smoke-fs-marker"
# Синтетический ключ программы для проверки пикера: свои файлы памяти в общем
# каталоге состояния, чужих (настоящих) не касаемся.
PICKKEY=smoke-pickapp
HOLDER_PIDS=()

cleanup() {
  rc=$?
  set +e
  # Сервер OpenConnect (если поднимался) — он под sudo и обычным kill не
  # гасится. Ищем по пути НАШЕГО конфига, чтобы не задеть чужой ocserv.
  if [ -n "${OCSERV_CONF:-}" ]; then
    sudo -n pkill -TERM -f "$OCSERV_CONF" 2>/dev/null
  fi
  # Каталог сервера лежит в /tmp (см. ниже, про nobody и $TMPDIR раннера), а
  # значит его не уносит уборка $WORK.
  [ -n "${OCDIR:-}" ] && rm -rf "${OCDIR:?}"
  # И адрес, который выдавали хосту под сервер.
  if [ -n "${OC_HOST_ADDR:-}" ]; then
    sudo -n ip addr del "$OC_HOST_ADDR/32" dev lo 2>/dev/null
  fi
  for p in "${HOLDER_PIDS[@]}"; do kill -TERM "$p" 2>/dev/null; done
  # Держатели экземпляров, поднятые подставным systemctl.
  for f in "$WORK"/units/*.pid; do
    [ -f "$f" ] && kill -TERM "$(cat "$f")" 2>/dev/null
  done
  for f in "$WORK"/units/*.runtime; do
    [ -f "$f" ] || continue
    unit=$(basename "$f" .runtime)
    systemctl --user stop "$unit" 2>/dev/null
    systemctl --user revert "$unit" 2>/dev/null
  done
  if [ "$rc" -ne 0 ]; then
    for f in "$WORK"/units/*.pid; do
      [ -f "$f" ] || continue
      unit=$(basename "$f" .pid)
      printf -- '--- журнал экземпляра %s ---\n' "$unit"
      journalctl --user -u "$unit" -n 60 --no-pager
    done
    for f in "$WORK"/units/*.log; do
      [ -s "$f" ] || continue
      printf -- '--- запуск экземпляра %s ---\n' "$(basename "$f")"
      tail -60 "$f"
    done
  fi
  # Оба namespace зоны: держатель гасит их вместе, но если он сам уже убит,
  # аплинк остался бы висеть с pasta на шее.
  for z in "${TEST_ZONES[@]}"; do
    for f in zone.pid uplink.pid; do
      zp=$(cat "$STATE/$z/$f" 2>/dev/null)
      [ -n "$zp" ] && kill -TERM "$zp" 2>/dev/null
    done
  done
  # Подстраховка для зон, поднятых ДОРУСТОВОЙ версией модуля: там процесс зоны
  # назывался vpn-zone-init и юниту тут не подчинялся. У нынешнего держателя
  # (`vpn-zone-core zone-holder`) зона и её зеркало состояния гаснут вместе с
  # процессом, которому мы уже послали TERM, так что шаблон обычно не находит
  # ничего. Шаблон сужен до ИМЁН ТЕСТОВЫХ зон: голый «vpn-zone-init» убил бы и
  # настоящие зоны, если смоук гоняют на рабочей машине.
  for z in "${TEST_ZONES[@]}"; do
    pkill -TERM -f "vpn-zone-init $z\$" 2>/dev/null
  done
  # Контейнер данных и его записи в реестре запусков. Маркер в настоящем
  # ~/.config появляется только при провале теста (слой не наложился), но
  # убрать его всё равно надо — чужого файла с таким именем не бывает.
  rm -rf "${PROFILES:?}/$TEST_PROFILE" "${STATE:?}/.running/$TEST_PROFILE"
  rm -rf "${PROFILES:?}/$CA_PROFILE" "${STATE:?}/.running/$CA_PROFILE" \
         "${PROFILES:?}/$NOCA_PROFILE" "${STATE:?}/.running/$NOCA_PROFILE"
  rm -rf "${PROFILES:?}/$INST" "${STATE:?}/.running/$INST" "$HOME/.config/vpn-zones/containers/$INST"
  rm -f "$MARKER" "$DIRECT_MARKER" "$FSPERMS" "$FSMARKER"
  # Память пикера по синтетическому ключу — свои файлы, чужих здесь не бывает.
  rm -f "${STATE:?}/.last/$PICKKEY" "${STATE:?}/.lastprofile/$PICKKEY" \
        "${STATE:?}/.labels/$PICKKEY" "${STATE:?}/.running/__main__/$PICKKEY"
  if [ "$rc" -ne 0 ]; then
    for z in smoke offsmoke ocsmoke inst; do
      if [ -s "$WORK/holder-$z.log" ]; then
        printf -- '--- журнал держателя %s ---\n' "$z"
        cat "$WORK/holder-$z.log"
      fi
    done
    if [ -s "$WORK/ocserv.log" ]; then
      printf -- '--- журнал ocserv ---\n'
      tail -120 "$WORK/ocserv.log"
    fi
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

# --- 0. Сборка обвязки -------------------------------------------------------
step "Собираю обвязку из $HARNESS (username=$(id -un), home=$HOME)"
build() {
  nix-build "$HARNESS" \
    --argstr username "$(id -un)" --argstr homeDirectory "$HOME" \
    -A "$1" -o "$WORK/$2" >/dev/null
}
build scripts.cellward cellward
build scripts.vpn-zone-pick vpn-zone-pick
build zoneHolder zone-holder
build containerHolder container-holder
build smokeTools tools

VPN_ZONE="$WORK/cellward/bin/cellward"
VPN_ZONE_PICK="$WORK/vpn-zone-pick/bin/vpn-zone-pick"
ZONE_HOLDER="$WORK/zone-holder/bin/zone-holder"
CONTAINER_HOLDER="$WORK/container-holder/bin/container-holder"
WG="$WORK/tools/bin/wg"
IP="$WORK/tools/bin/ip"
NSENTER="$WORK/tools/bin/nsenter"
UNSHARE="$WORK/tools/bin/unshare"
NFT="$WORK/tools/bin/nft"

# --- 1. Предусловия ----------------------------------------------------------
step "Проверяю предусловия раннера"
u=$(id -un)
grep -q "^$u:" /etc/subuid || fail "в /etc/subuid нет диапазона для $u"
grep -q "^$u:" /etc/subgid || fail "в /etc/subgid нет диапазона для $u"
[ -c /dev/net/tun ] || fail "нет /dev/net/tun"
command -v newuidmap >/dev/null || fail "нет newuidmap (пакет uidmap)"
"$UNSHARE" --user --map-root-user true || fail "непривилегированные userns запрещены"
echo "ok: subuid/subgid, tun, newuidmap, userns"

# cw — короткое имя cellward, vpn-zone — прежнее: тот же скрипт, ссылками.
step "Псевдонимы команды: cw и vpn-zone — это cellward"
for alias in cw vpn-zone; do
  [ "$(readlink -f "$WORK/cellward/bin/$alias")" = "$(readlink -f "$VPN_ZONE")" ] \
    || fail "$alias — не cellward: $(readlink -f "$WORK/cellward/bin/$alias")"
done
echo "ok: cw и vpn-zone ведут на cellward"

# --- 1а. Временные user-services для экземпляров -----------------------------
# Strict network требует делегированную cgroup: запущенный напрямую держатель
# не может зарегистрировать программы контейнера. Подставной systemctl создаёт
# transient service, а при установленном шаблоне использует runtime override;
# в домашнюю конфигурацию юниты не устанавливаются.
step "Подставной systemctl для экземпляров контейнеров"
systemctl --user show-environment >/dev/null \
  || fail "strict smoke требует работающий systemd --user с делегированием cgroup"
UNITS="$WORK/units"
mkdir -p "$UNITS"
REAL_SYSTEMCTL=$(command -v systemctl)
REAL_SYSTEMD_RUN=$(command -v systemd-run)
cat > "$WORK/fake-systemctl" <<EOF
#!/usr/bin/env bash
set -u
[ "\${1:-}" = --user ] || exit 1
verb=\${2:-} unit=\${3:-}
case "\$unit" in
  vpn-zone-container@*.service) ;;
  *) echo "подставной systemctl: \$verb \$unit — не экземпляр" >&2; exit 1 ;;
esac
id=\${unit#vpn-zone-container@}
id=\$(printf '%b' "\${id%.service}")
pidfile="$UNITS/\$unit.pid"
case "\$verb" in
  start)
    if "$REAL_SYSTEMCTL" --user is-active --quiet "\$unit"; then exit 0; fi
    log="$UNITS/\$unit.\$(date +%s%N).log"
    "$REAL_SYSTEMCTL" --user stop "\$unit" >/dev/null 2>&1
    if [ -n "\$("$REAL_SYSTEMCTL" --user show -p FragmentPath --value "\$unit")" ]; then
      touch "$UNITS/\$unit.runtime"
      "$REAL_SYSTEMCTL" --user edit --runtime --stdin "\$unit" <<UNIT
[Service]
Type=notify
TimeoutStartSec=infinity
Delegate=yes
DelegateSubgroup=infra
KillMode=mixed
Environment=HOME=$HOME
Environment=TMPDIR=$WORK
Environment=VPN_ZONE_TOOLS=$WORK/cellward-tools.json
ExecStart=
ExecStart=$CONTAINER_HOLDER \$id
UNIT
      edit_rc=\$?
      if [ "\$edit_rc" -ne 0 ]; then
        echo "не удалось создать runtime override для \$unit" >>"\$log"
        cat "\$log" >&2
        exit "\$edit_rc"
      fi
      "$REAL_SYSTEMCTL" --user start "\$unit" >"\$log" 2>&1
    else
      "$REAL_SYSTEMD_RUN" --user --quiet --unit="\$unit" \
        --service-type=notify -p Delegate=yes -p DelegateSubgroup=infra \
        -p KillMode=mixed -p TimeoutStartSec=infinity \
        --setenv=HOME="$HOME" --setenv=TMPDIR="$WORK" \
        --setenv=VPN_ZONE_TOOLS="$WORK/cellward-tools.json" \
        -- "$CONTAINER_HOLDER" "\$id" >"\$log" 2>&1
    fi
    rc=\$?
    if [ "\$rc" -ne 0 ]; then
      "$REAL_SYSTEMCTL" --user status "\$unit" --no-pager >>"\$log" 2>&1
      cat "\$log" >&2
      exit "\$rc"
    fi
    "$REAL_SYSTEMCTL" --user show -p MainPID --value "\$unit" > "\$pidfile" ;;
  stop)
    "$REAL_SYSTEMCTL" --user stop "\$unit" ;;
  is-active)
    "$REAL_SYSTEMCTL" --user is-active "\$unit" ;;
  *) exit 1 ;;
esac
EOF
chmod 755 "$WORK/fake-systemctl"
# Собранная обёртка остаётся для тех, кто читает её как файл (пути
# инструментов, шебанг — шаги песочницы ФС); запускается подменённая.
CELLWARD_BUILT="$VPN_ZONE"
VZ_BIN=$(grep -m1 -o '/nix/store/[^ "]*/bin/vpn-zone' "$CELLWARD_BUILT")
VZ_TOOLS=$(grep -m1 -o '/nix/store/[^ "]*-vpn-zone-tools.json' "$CELLWARD_BUILT")
[ -x "$VZ_BIN" ] && [ -f "$VZ_TOOLS" ] || fail "в обёртке cellward нет бинаря или манифеста"
sed -e "s|\"systemctl\"[[:space:]]*:[[:space:]]*\"[^\"]*\"|\"systemctl\": \"$WORK/fake-systemctl\"|" \
  -e "s|\"runner\"[[:space:]]*:[[:space:]]*\"[^\"]*\"|\"runner\": \"$WORK/cellward-smoke\"|" \
  "$VZ_TOOLS" > "$WORK/cellward-tools.json"
grep -q "\"systemctl\": \"$WORK/fake-systemctl\"" "$WORK/cellward-tools.json" \
  || fail "не подменился systemctl в манифесте"
grep -q "\"runner\": \"$WORK/cellward-smoke\"" "$WORK/cellward-tools.json" \
  || fail "не подменился runner в манифесте"
printf '#!/usr/bin/env bash\nexport VPN_ZONE_TOOLS=%s\nexec %s "$@"\n' \
  "$WORK/cellward-tools.json" "$VZ_BIN" > "$WORK/cellward-smoke"
chmod 755 "$WORK/cellward-smoke"
VPN_ZONE="$WORK/cellward-smoke"
echo "ok: $VPN_ZONE — cellward с подставными systemctl и runner"

step "Убираю остатки прошлых прогонов"
for z in "${TEST_ZONES[@]}"; do
  zp=$(cat "$STATE/$z/zone.pid" 2>/dev/null || true)
  if [ -n "$zp" ] && [ -d "/proc/$zp" ]; then
    fail "зона $z уже поднята (pid $zp) — сначала опусти её"
  fi
  rm -rf "${STATE:?}/$z"
done
rm -rf "${PROFILES:?}/$TEST_PROFILE" "${STATE:?}/.running/$TEST_PROFILE"
rm -rf "${PROFILES:?}/$CA_PROFILE" "${STATE:?}/.running/$CA_PROFILE" \
       "${PROFILES:?}/$NOCA_PROFILE" "${STATE:?}/.running/$NOCA_PROFILE"
rm -f "$MARKER" "$DIRECT_MARKER" "$FSPERMS" "$FSMARKER"
rm -f "${STATE:?}/.last/$PICKKEY" "${STATE:?}/.lastprofile/$PICKKEY" \
      "${STATE:?}/.labels/$PICKKEY" "${STATE:?}/.running/__main__/$PICKKEY"

# --- 2. Синтетический конфиг -------------------------------------------------
step "Генерирую синтетический конфиг WireGuard (без DNS=, без обфускации)"
priv=$("$WG" genkey)
peerpub=$("$WG" genkey | "$WG" pubkey)
cat > "$WORK/smoke.conf" <<EOF
[Interface]
PrivateKey = $priv
Address = 10.99.0.2/32

[Peer]
PublicKey = $peerpub
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.1:51820
EOF
echo "ok: $WORK/smoke.conf"

# --- 3. cellward add ---------------------------------------------------------
step "cellward add smoke"
# Нет экрана, где спросить: программам контейнеров сеть без вопроса
# (docs/FIREWALL.md §9).
"$VPN_ZONE" defaults set network yes >/dev/null
"$VPN_ZONE" add smoke "$WORK/smoke.conf"
[ -d "$STATE/smoke" ] || fail "каталог зоны не появился"
[ -f "$STATE/smoke/config.conf" ] || fail "конфиг не скопирован в зону"
grep -q "PrivateKey" "$STATE/smoke/config.conf" || fail "в копии конфига нет PrivateKey"
echo "ok: зона создана, конфиг скопирован"

step "cellward add smoke-crlf (тот же конфиг в CRLF)"
sed 's/$/\r/' "$WORK/smoke.conf" > "$WORK/smoke-crlf.conf"
"$VPN_ZONE" add smoke-crlf "$WORK/smoke-crlf.conf"
if grep -q $'\r' "$STATE/smoke-crlf/config.conf"; then
  fail "add не вычистил CRLF из конфига"
fi
echo "ok: CRLF-конфиг принят и нормализован"

# --- 4. Поднимаем зону держателем (без systemd) ------------------------------
step "Поднимаю зону smoke держателем: $ZONE_HOLDER smoke"
"$ZONE_HOLDER" smoke >"$WORK/holder-smoke.log" 2>&1 &
HOLDER_PIDS+=("$!")

wait_file() { # <файл> <попыток по 0.1с>
  local i
  for ((i = 0; i < $2; i++)); do
    [ -f "$1" ] && return 0
    sleep 0.1
  done
  return 1
}
wait_file "$STATE/smoke/ready" 200 || fail "зона smoke не поднялась за 20 секунд"
ZPID=$(cat "$STATE/smoke/zone.pid")
[ -d "/proc/$ZPID" ] || fail "ready есть, а процесса зоны (pid $ZPID) нет"
# Второй namespace шлюзовой архитектуры: связность и UDP-сокет туннеля живут в
# нём, приложения его не видят. Файл появляется РАНЬШЕ ready (uplink стартует
# первым), но ждём явно — на случай гонки при медленном раннере.
wait_file "$STATE/smoke/uplink.pid" 200 || fail "uplink.pid не появился"
UPID=$(cat "$STATE/smoke/uplink.pid")
[ -d "/proc/$UPID" ] || fail "uplink.pid есть, а процесса аплинка (pid $UPID) нет"
[ "$UPID" != "$ZPID" ] || fail "uplink.pid и zone.pid совпали — namespace один, а должно быть два"
echo "ok: зона smoke поднята, app-ns pid $ZPID, uplink pid $UPID"

in_zone() {
  "$NSENTER" --preserve-credentials -U -n -m -t "$ZPID" -- "$@"
}
in_uplink() {
  "$NSENTER" --preserve-credentials -U -n -m -t "$UPID" -- "$@"
}

# То же, но uid 0 ВНУТРИ userns зоны — только для nft. Без --preserve-credentials
# nsenter делает setuid(0)/setgid(0) уже внутри, где ноль — это subuid-«root»
# зоны со всеми capabilities. Под обычным uid они обнуляются на execve
# (docs/GOTCHAS.md §1), а nfnetlink требует CAP_NET_ADMIN даже на ЧТЕНИЕ
# ruleset'а — ровно по этой же причине зона пишет зеркало `awg show` сама изнутри
# (§4). Заодно это и есть свойство второго эшелона: программа, вошедшая в зону
# обычным `cellward run`, правил не то что снять — прочитать не может.
in_zone_root() {
  "$NSENTER" -U -n -m -t "$ZPID" -- "$@"
}
in_uplink_root() {
  "$NSENTER" -U -n -m -t "$UPID" -- "$@"
}

# Второй эшелон: правила стоят и они те самые, ЛИБО ядро раннера не даёт
# nf_tables и держатель честно сказал об этом. Третьего исхода нет.
#
# Мягкость ассерта могла бы спрятать НАШУ ошибку: битый ruleset тоже не
# загрузился бы, тоже дал бы предупреждение — и тест позеленел бы на баге.
# Поэтому «правил нет» разбирается до конца: если заведомо валидная пустая
# таблица в этом же namespace создаётся, значит nf_tables работает и не принят
# был именно наш ruleset — это провал, а не деградация.
check_echelon() { # <входилка-в-namespace> <журнал держателя> <имя> <шаблон>…
  local enter="$1" log="$2" what="$3"
  shift 3
  local err="$WORK/nft-$what.err" probe="$WORK/nft-$what.probe"
  local rules pat
  rules=$("$enter" "$NFT" list ruleset 2>"$err" || true)
  echo "${rules:-<пусто>}"
  if [ -n "$rules" ]; then
    for pat in "$@"; do
      echo "$rules" | grep -Eq "$pat" || fail "$what: в ruleset нет /$pat/"
    done
    echo "ok: $what — правила на месте"
    return 0
  fi
  grep -qi 'second echelon is off' "$log" || {
    printf 'nft сказал: %s\n' "$(cat "$err" 2>/dev/null)" >&2
    fail "$what: правил нет, а держатель о выключенном эшелоне не предупредил"
  }
  if printf 'table inet vpnzoneprobe {}\n' | "$enter" "$NFT" -f - 2>"$probe"; then
    printf 'nft о нашем ruleset: %s\n' "$(cat "$err" 2>/dev/null)" >&2
    fail "$what: пустая таблица создаётся, а наш ruleset не принят — ошибка не в ядре, а у нас"
  fi
  echo "ok (деградация): $what без nf_tables ($(head -1 "$probe")); держит топология"
}

# --- 5. Проверки внутри зоны -------------------------------------------------
# ГЛАВНЫЙ АССЕРТ ГЕРМЕТИЧНОСТИ (docs/LEAK-MODEL.md). Всё остальное — маршруты,
# IPv6, DNS — производные от него: если в namespace приложений нет ничего, кроме
# lo и туннеля, то утечь некуда физически, каким бы ни было семейство протоколов
# и что бы ни напутали в маршрутах.
step "Внутри зоны: РОВНО два линка — lo и awg0, больше ничего"
links=$(in_zone "$IP" -o link show)
echo "$links"
n=$(echo "$links" | wc -l)
[ "$n" -eq 2 ] || fail "в app-ns $n интерфейсов вместо двух — герметичность нарушена"
echo "$links" | grep -q ': lo:' || fail "в app-ns нет lo"
echo "$links" | grep -q ': awg0[:@]' || fail "в app-ns нет awg0"

step "Внутри зоны: интерфейс awg0 существует и UP"
linkline=$(in_zone "$IP" -o link show awg0) || fail "внутри зоны нет интерфейса awg0"
echo "$linkline"
echo "$linkline" | grep -q '[<,]UP[,>]' || fail "awg0 не поднят (нет флага UP)"

step "Внутри зоны: v4 default route через awg0"
def4=$(in_zone "$IP" -4 route show default)
echo "${def4:-<пусто>}"
echo "$def4" | grep -q 'dev awg0' || fail "default route не через awg0"

step "Внутри зоны: IPv6 без пути наружу (конфиг без v6)"
# Проверки disable_ipv6 больше нет: семейство не выключается, потому что и не
# нужно — других интерфейсов в app-ns не существует. Достаточно, чтобы v6
# default либо отсутствовал, либо был unreachable (пояс с подтяжками).
if ! in_zone test -e /proc/sys/net/ipv6; then
  echo "ok: IPv6 в ядре нет"
else
  def6=$(in_zone "$IP" -6 route show default 2>/dev/null || true)
  echo "v6 default: ${def6:-<пусто>}"
  if [ -z "$def6" ]; then
    echo "ok: v6 default отсутствует"
  else
    echo "$def6" | grep -q '^unreachable' \
      || fail "v6 default есть и он не unreachable: $def6"
  fi
fi

step "Внутри зоны: DNS по умолчанию 1.1.1.1 (в конфиге нет DNS=)"
resolv=$(in_zone cat /etc/resolv.conf)
echo "$resolv"
echo "$resolv" | grep -Eq '^nameserver[[:space:]]+1\.1\.1\.1' \
  || fail "в /etc/resolv.conf зоны нет nameserver 1.1.1.1"

step "Внутри зоны: маршрут до endpoint (192.0.2.1) идёт В ТУННЕЛЬ"
# Ассерт ПЕРЕВЁРНУТ по сравнению с одно-namespace версией — и это главное
# следствие шлюзовой архитектуры. Раньше в зоне был /32 до VPN-сервера мимо
# туннеля (иначе пакеты туннеля заворачивались бы в туннель) — и приложения его
# видели. Теперь шифрованный трафик рождается в uplink-ns и уходит ЕГО
# маршрутом, а в app-ns никакого исключения нет и быть не должно: петли не
# возникает по построению.
epr=$(in_zone "$IP" route get 192.0.2.1)
echo "$epr"
echo "$epr" | grep -q 'dev awg0' \
  || fail "маршрут до endpoint идёт мимо туннеля — в app-ns остался путь наружу"

step "Внутри зоны: второй эшелон — output policy drop, выпускать только в awg0"
# Страховка поверх топологии, а не её замена: если однажды в app-ns по ошибке
# появится ещё один интерфейс, трафик в него молча не уйдёт. Правило именно
# oifname (по имени), а не oif (по индексу) — оно грузится ДО приезда туннеля.
check_echelon in_zone_root "$WORK/holder-smoke.log" "app-ns" \
  'chain output' 'policy drop' 'oifname "awg0" accept'

step "Внутри аплинка: tap от pasta и default route (диагностика)"
ulinks=$(in_uplink "$IP" -o link show)
echo "$ulinks"
echo "$ulinks" | grep -q ': hostif[:@]' || fail "в uplink-ns нет интерфейса pasta (hostif)"
udef=$(in_uplink "$IP" -4 route show default)
echo "${udef:-<пусто>}"
[ -n "$udef" ] || fail "в uplink-ns нет default route — pasta не настроила выход"
# Туннеля в аплинке быть не должно: он там рождается и сразу переезжает вниз.
if in_uplink "$IP" -o link show awg0 >/dev/null 2>&1; then
  fail "awg0 остался в uplink-ns — переезд интерфейса не состоялся"
fi

step "Внутри зоны: свой nsswitch.conf — hosts: files dns"
# Резолверы хоста прятать списком сокетов мало: следующий NSS-модуль, говорящий
# с демоном хоста, в список не попадёт. У зоны свой nsswitch.conf, где для имён
# нет ничего, кроме files и dns (docs/LEAK-MODEL.md §3).
nss_hosts=$("$NSENTER" --preserve-credentials -U -n -m -t "$ZPID" -- sh -c "grep '^hosts:' /etc/nsswitch.conf")
echo "$nss_hosts"
[ "$nss_hosts" = "hosts: files dns" ] || fail "в зоне hosts в nsswitch.conf не files dns: $nss_hosts"
host_hosts=$(grep '^hosts:' /etc/nsswitch.conf || true)
echo "хост: ${host_hosts:-<нет строки>}"
echo "ok"

step "Внутри аплинка: второй эшелон — наружу только транспорт туннеля"
# Аплинк заперт до одного адреса и одного порта: даже скомпрометированный
# процесс здесь не отправит ничего, кроме пакетов туннеля. DNS и ICMP тут не
# нужны — имя endpoint'а резолвится заранее, в сети хоста. Шаблон без ведущего
# «ip»: нас интересует форма правила, а не то, как nft печатает семейство.
check_echelon in_uplink_root "$WORK/holder-smoke.log" "uplink-ns" \
  'chain output' 'policy drop' 'daddr 192\.0\.2\.1 udp dport 51820 accept'

# --- 6. Контейнер данных (профиль) через cellward run ------------------------
# Проверяется весь путь запуска: nsenter в зону с --keep-caps, свой mount
# namespace, overlay поверх XDG-каталогов и сброс ambient capabilities — то, что
# делает `vpn-zone-core profile-run` (крейт rust/, модуль profile).
step "cellward profile create $TEST_PROFILE"
"$VPN_ZONE" profile create "$TEST_PROFILE"
[ -d "$PROFILES/$TEST_PROFILE" ] || fail "каталог профиля не создан"

# Нижний слой должен существовать: несуществующий каталог профиль пропускает, и
# запись ушла бы в настоящий дом — то есть тест проверял бы не то.
mkdir -p "$HOME/.config"

step "cellward run smoke --profile $TEST_PROFILE — запись в слой профиля"
# Зона smoke сейчас поднята держателем, поэтому zone_pid её находит и systemctl
# не понадобится. Графики на раннере нет: kdialog-ветки (предупреждение «уже
# запущена в другой сети») не срабатывают, а wl-sandbox без композитора пишет
# предупреждение и запускает команду как есть — оба пути чистые.
"$VPN_ZONE" run smoke --profile "$TEST_PROFILE" -- \
  sh -c 'echo marker > "$HOME/.config/vpn-smoke-marker"'

UPPER="$PROFILES/$TEST_PROFILE/home/upper/.config/vpn-smoke-marker"
[ -f "$UPPER" ] || fail "маркера нет в верхнем слое ($UPPER) — overlay профиля не наложился"
[ ! -e "$MARKER" ] || fail "маркер попал в настоящий ~/.config — слой профиля не изолировал запись"
echo "ok: запись ушла в слой профиля, настоящий ~/.config не тронут"

# Рабочий каталог (docs/GOTCHAS.md §1): nsenter, входя в mount namespace,
# делает chdir("/"), и терминал в зоне открывался в корне. Две проверки, и
# вторая — главная: маркер есть ТОЛЬКО в верхнем слое, так что увидеть его
# относительным путём можно, лишь если chdir сделан ПОСЛЕ монтирования оверлея.
step "Рабочий каталог: программа в зоне стартует там же, где её запустили"
cwdout=$(cd "$WORK" && "$VPN_ZONE" run smoke -- pwd)
[ "$cwdout" = "$WORK" ] || fail "в зоне рабочий каталог «$cwdout», а запускали из «$WORK»"
cwdout=$(cd "$HOME/.config" && "$VPN_ZONE" run smoke --profile "$TEST_PROFILE" -- \
  sh -c 'test -f vpn-smoke-marker && echo В-СЛОЕ')
[ "$cwdout" = "В-СЛОЕ" ] \
  || fail "рабочий каталог контейнера — не слой, а каталог под ним (chdir до монтирования): «$cwdout»"
echo "ok: каталог сохранён, и это каталог внутри слоя"

# Этап 2 контейнерного дизайна (2026-09-27): программа, запущенная в зону,
# живёт в экземпляре своего контейнера — своё сетевое пространство с lo и tap
# awg0, адрес из 10.254.0.0/16, DNS — постоянный форвардер, выход — passt,
# который зона запускает для него у себя. Ни пространства зоны, ни сети хоста.
step "Запуск в зону — в экземпляре контейнера: своя сеть, lo и tap, выход через зону"
ins_ns=$("$VPN_ZONE" run smoke -- readlink /proc/self/ns/net)
echo "$ins_ns"
[ "$ins_ns" != "$(readlink "/proc/$ZPID/ns/net")" ] || fail "запуск в зону оказался в пространстве самой зоны"
[ "$ins_ns" != "$(readlink /proc/self/ns/net)" ] || fail "запуск в зону оказался в сети хоста"
links=$("$VPN_ZONE" run smoke -- "$IP" -o link show)
echo "$links"
[ "$(echo "$links" | wc -l)" -eq 2 ] || fail "в экземпляре не два линка"
echo "$links" | grep -q ': awg0[:@]' || fail "в экземпляре нет awg0"
addr=$("$VPN_ZONE" run smoke -- "$IP" -4 -o addr show dev awg0)
echo "$addr"
echo "$addr" | grep -q 'inet 10\.254\.' || fail "у tap экземпляра не его адрес"
resolv=$("$VPN_ZONE" run smoke -- cat /etc/resolv.conf)
echo "$resolv"
echo "$resolv" | grep -qx 'nameserver 10.254.255.253' || fail "в resolv.conf экземпляра нет форвардера"
if echo "$resolv" | grep -q '1\.1\.1\.1'; then
  fail "в resolv.conf экземпляра настоящий резолвер"
fi
"$VPN_ZONE" status --json | python3 -c '
import json, sys
nets = {n["name"]: n for n in json.load(sys.stdin)["networks"]}
sys.exit(0 if nets["smoke"]["bridge"] is True else 1)
' || fail "status --json не говорит, что зона smoke везёт контейнеры"
echo "ok: экземпляр main:smoke — своя сеть, tap, форвардер DNS"

# --- 6а. Тот же контейнер без ограничений зоны (unconfined, прежде direct) ----
# Раньше пикер при выборе direct просто становился командой, и выбранный
# контейнер молча терялся: программа писала в настоящий дом. Теперь unconfined идёт
# через `cellward run`, а user namespace, которого у зоны тут не занять, делает
# `unshare --map-current-user --keep-caps` (rust/src/launch.rs, entry_argv).
# Проверяется ровно то, что должно быть: запись ушла в слой, netns — хостовый
# (unconfined — это сеть хоста; второй запуск — по прежнему имени direct),
# userns — свой.
step "cellward run unconfined --profile $TEST_PROFILE — контейнер без зоны"
"$VPN_ZONE" run unconfined --profile "$TEST_PROFILE" -- \
  sh -c 'echo marker > "$HOME/.config/vpn-smoke-direct-marker"'
DIRECT_UPPER="$PROFILES/$TEST_PROFILE/home/upper/.config/vpn-smoke-direct-marker"
[ -f "$DIRECT_UPPER" ] || fail "маркера нет в верхнем слое ($DIRECT_UPPER) — контейнер в direct не наложился"
[ ! -e "$DIRECT_MARKER" ] || fail "маркер попал в настоящий ~/.config — в direct контейнер потерян"
nsout=$("$VPN_ZONE" run direct --profile "$TEST_PROFILE" -- \
  sh -c 'readlink /proc/self/ns/net; readlink /proc/self/ns/user')
echo "$nsout"
[ "$(echo "$nsout" | sed -n 1p)" = "$(readlink /proc/self/ns/net)" ] \
  || fail "direct-запуск оказался не в сети хоста: $nsout"
[ "$(echo "$nsout" | sed -n 2p)" != "$(readlink /proc/self/ns/user)" ] \
  || fail "у контейнера в direct нет своего user namespace: $nsout"
echo "ok: слой наложился, сеть хоста, свой userns"
# Запуск без ограничений обязан остаться в журнале — кто, что и когда.
grep -q "\"event\":\"launch-unconfined\".*\"container\":\"$TEST_PROFILE\"" "$STATE/.journal" 2>/dev/null \
  || fail "запуск без ограничений не записан в журнал: $(tail -3 "$STATE/.journal" 2>&1)"
[ "$(stat -c %a "$STATE/.journal")" = 600 ] || fail "журнал читаем не только пользователем: $(stat -c %a "$STATE/.journal")"
"$VPN_ZONE" journal | grep -q "без изоляции: .*контейнер $TEST_PROFILE" \
  || fail "cellward journal не показывает запуск: $("$VPN_ZONE" journal 2>&1 | tail -3)"
echo "ok: запуск без ограничений в журнале (0600), cellward journal его показывает"

step "cellward profile rm $TEST_PROFILE"
# При провале — владельцы и права всего дерева: без этого EACCES нечитаем.
"$VPN_ZONE" profile rm "$TEST_PROFILE" || {
  ls -lnRa "$PROFILES/$TEST_PROFILE" >&2 || true
  fail "profile rm не смог удалить дерево профиля"
}
[ ! -d "$PROFILES/$TEST_PROFILE" ] || fail "профиль не удалился"

# --- 6б. Песочница файловой системы ------------------------------------------
# Проверяется `vpn-zone-core fs-sandbox` (крейт rust/, модуль fs_sandbox) —
# бывший shell-скрипт vpn-fs-sandbox. Зона тут ни при чём: песочница ФС —
# отдельный слой, и запускается она в обычной сети раннера.
#
# Пути инструментов НЕ собираются отдельно, а достаются из МАНИФЕСТА — того
# самого JSON, на который показывает обёртка cellward (VPN_ZONE_TOOLS). Так тест
# проверяет ровно то, что поедет пользователю, а не свою сборку. Раньше они
# грепались из текста shell-скрипта vpn-zone; скрипта больше нет, есть бинарь и
# двухстрочная обёртка к нему.
step "Песочница ФС: достаю пути инструментов из манифеста собранного cellward"
# «grep -m1 -o», а не «grep -o | head -1»: под set -o pipefail head, закрывший
# трубу первым, обрекает пайплайн на 141, и весь смоук падал бы по случайности
# размера вывода. -m1 останавливает сам grep, а искомых подстрок в первой же
# подходящей строке ровно по одной.
TOOLS=$(grep -m1 -o '/nix/store/[^ "]*-vpn-zone-tools.json' "$CELLWARD_BUILT")
[ -n "$TOOLS" ] && [ -f "$TOOLS" ] || fail "в обёртке cellward нет пути к манифесту инструментов"
# Плоский JSON «ключ: значение» — «|| true» на случай отсутствующего ключа:
# пустое значение поймает общая проверка ниже и скажет, какого именно нет.
tool() {
  grep -m1 -o "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$TOOLS" \
    | sed 's/.*:[[:space:]]*"//; s/"$//' || true
}
FSCORE=$(tool core)
FSBWRAP=$(tool bwrap)
FSPROXY=$(tool dbus-proxy)
# Оболочка и coreutils для команды ВНУТРИ песочницы: /usr и /bin туда не
# пробрасываются, поэтому «sh» и «ls» обязаны быть store-путями. Шебанг обёртки
# — это bash, а ls берём из тех же smokeTools, откуда nsenter и ip.
FSSH=$(head -1 "$CELLWARD_BUILT" | sed 's|^#!||')
FSCOREUTILS="$WORK/tools/bin"
for v in FSCORE FSBWRAP FSPROXY FSSH FSCOREUTILS; do
  [ -n "${!v}" ] || fail "не нашёл $v в тексте собранного cellward"
done
[ -x "$FSCORE" ] || fail "vpn-zone-core не исполняемый: $FSCORE"
[ -x "$FSBWRAP" ] || fail "bwrap не исполняемый: $FSBWRAP"
[ -x "$FSCOREUTILS/ls" ] || fail "нет $FSCOREUTILS/ls"
echo "ok: core=$FSCORE"
echo "ok: bwrap=$FSBWRAP"

# Подставной kdialog: без графики диалог доступов не должен вызываться ВООБЩЕ.
# Если вызовется — оставит свидетеля и выдаст «home», то есть тест покраснеет
# сразу двумя проверками. Настоящий kdialog сюда подставлять нельзя: он ждал бы
# ответа, которого на раннере некому дать.
cat > "$WORK/fake-kdialog" <<EOF
#!$FSSH
: > "$WORK/kdialog-was-called"
echo home
EOF
chmod +x "$WORK/fake-kdialog"

step "Песочница ФС: дом пуст, маркер хоста не виден, /nix/store виден"
: > "$FSMARKER"
# Команда внутри самодостаточна: $WORK лежит в /tmp, а /tmp внутри песочницы —
# свежий tmpfs, никакой файл-скрипт оттуда виден не будет. Путь к ls приходит
# позиционным аргументом ($0 занят именем оболочки), а завершающий «exit 0»
# обязателен: последняя проверка отсутствия маркера возвращает 1, и без него
# песочница отдала бы наружу код 1.
fsout=$(env -u WAYLAND_DISPLAY -u DISPLAY "$FSCORE" fs-sandbox \
  --bwrap "$FSBWRAP" --dbus-proxy "$FSPROXY" \
  --kdialog "$WORK/fake-kdialog" --xwayland /nonexistent/xwayland-satellite \
  "$FSAPP" -- "$FSSH" -c '
    "$1" -A "$HOME" | while read -r f; do echo "SEEN:$f"; done
    [ -d /nix/store ] && echo STORE-OK
    [ -e "$HOME/vpn-smoke-fs-marker" ] && echo LEAK
    exit 0
  ' sh "$FSCOREUTILS/ls") || fail "песочница не запустилась (см. вывод выше)"
echo "${fsout:-<пусто>}"
echo "$fsout" | grep -q '^STORE-OK$' || fail "внутри песочницы не виден /nix/store"
if echo "$fsout" | grep -q '^LEAK$'; then
  fail "маркер настоящего дома виден изнутри песочницы"
fi
if echo "$fsout" | grep -q '^SEEN:'; then
  fail "дом внутри песочницы не пуст"
fi
[ -e "$FSMARKER" ] || fail "маркер пропал из настоящего дома"
echo "ok: дом внутри пуст, наружу не видно ничего"

step "Песочница ФС: hostname и скрытые конфиги работают и на симлинках /etc"
CONFIG_REAL=$(readlink -f /etc/nixos-config 2>/dev/null || true)
IPSEC_REAL=$(readlink -f /etc/ipsec.secrets 2>/dev/null || true)
fsout=$(env -u WAYLAND_DISPLAY -u DISPLAY \
  CW_TEST_CONFIG_REAL="$CONFIG_REAL" CW_TEST_IPSEC_REAL="$IPSEC_REAL" "$FSCORE" fs-sandbox \
  --bwrap "$FSBWRAP" --dbus-proxy /nonexistent/xdg-dbus-proxy \
  --kdialog /nonexistent/kdialog --xwayland /nonexistent/xwayland-satellite \
  --hostname privacy-box --mask-host-config on --hide-cellward on \
  privacy-smoke -- "$FSSH" -c '
    [ "$(cat /proc/sys/kernel/hostname)" = privacy-box ] || echo HOSTNAME-BAD
    for p in /etc/nixos /etc/nixos-config /etc/sops /etc/vpn-zones; do
      [ ! -e "$p" ] && continue
      [ -d "$p" ] || { echo "NOT-DIR:$p"; continue; }
      [ -z "$("$1" -A "$p")" ] || echo "NOT-EMPTY:$p"
    done
    [ ! -s /etc/ipsec.secrets ] || echo IPSEC-VISIBLE
    [ -z "$CW_TEST_CONFIG_REAL" ] || [ -z "$("$1" -A "$CW_TEST_CONFIG_REAL")" ] || echo TARGET-VISIBLE
    [ -z "$CW_TEST_IPSEC_REAL" ] || [ ! -s "$CW_TEST_IPSEC_REAL" ] || echo TARGET-VISIBLE
    [ -z "${VPN_ZONE_CURRENT+x}" ] || echo ZONE-MARKER
    [ -z "${VPN_ZONE_TOOLS+x}" ] || echo TOOLS-MARKER
    [ -z "${FLATPAK_ID+x}" ] || echo FLATPAK-MARKER
    exit 0
  ' sh "$FSCOREUTILS/ls") || fail "приватная песочница не запустилась"
echo "${fsout:-<пусто>}"
if echo "$fsout" | grep -qE '^(HOSTNAME-BAD|NOT-DIR:|NOT-EMPTY:|IPSEC-VISIBLE|TARGET-VISIBLE|ZONE-MARKER|TOOLS-MARKER|FLATPAK-MARKER)'; then
  fail "настройки приватности не применились"
fi
echo "ok: hostname свой, конфиги пусты, маркеры окружения скрыты"

step "Песочница ФС: доступы записаны пустыми, диалог не показывался"
[ -f "$FSPERMS" ] || fail "файл доступов $FSPERMS не создан"
[ ! -s "$FSPERMS" ] || fail "без графики доступов быть не должно, а там: $(cat "$FSPERMS")"
[ ! -e "$WORK/kdialog-was-called" ] || fail "без графики был вызван kdialog — программа зависла бы"
echo "ok: доступы пусты, kdialog не звался"

# Мягкая деградация шины: раньше сокет недоступного прокси биндился безусловно,
# bwrap падал на «Can't find source path», и программа не открывалась вовсе.
step "Песочница ФС: недоступный dbus-прокси не мешает запуску, код выхода — программы"
fsrc=0
env -u WAYLAND_DISPLAY -u DISPLAY "$FSCORE" fs-sandbox \
  --bwrap "$FSBWRAP" --dbus-proxy /nonexistent/xdg-dbus-proxy \
  --kdialog "$WORK/fake-kdialog" --xwayland /nonexistent/xwayland-satellite \
  "$FSAPP" -- "$FSSH" -c 'exit 42' || fsrc=$?
[ "$fsrc" -eq 42 ] || fail "ожидался код выхода программы (42), получен $fsrc"
[ ! -e "$WORK/kdialog-was-called" ] || fail "kdialog вызвался при готовом файле доступов"
echo "ok: без шины запуск живёт, код выхода 42 донесён"

# Свой machine-id (docs/LEAK-MODEL.md §10): /etc/machine-id хоста — один
# идентификатор на все зоны и песочницы машины. У именованной песочницы свой и
# постоянный, у одноразовой — новый на каждый запуск.
step "Песочница ФС: machine-id свой — постоянный у именованной, новый у одноразовой"
if [ -f /etc/machine-id ] && [ ! -L /etc/machine-id ]; then
  host_id=$(cat /etc/machine-id)
  sb_id() {
    env -u WAYLAND_DISPLAY -u DISPLAY "$FSCORE" fs-sandbox \
      --bwrap "$FSBWRAP" --dbus-proxy "$FSPROXY" \
      --kdialog "$WORK/fake-kdialog" --xwayland /nonexistent/xwayland-satellite \
      "$@" "$FSAPP" -- "$FSSH" -c 'read -r id < /etc/machine-id; echo "ID=$id"' \
      | sed -n 's/^ID=//p'
  }
  named1=$(sb_id --name smokeid)
  named2=$(sb_id --name smokeid)
  temp1=$(sb_id)
  temp2=$(sb_id)
  echo "хост=$host_id именованная=$named1/$named2 одноразовая=$temp1/$temp2"
  [ ${#named1} -eq 32 ] || fail "у именованной песочницы нет своего machine-id"
  [ "$named1" != "$host_id" ] || fail "именованная песочница видит machine-id хоста"
  [ "$named1" = "$named2" ] || fail "machine-id именованной песочницы не постоянный"
  [ "$temp1" != "$host_id" ] && [ "$temp1" != "$temp2" ] \
    || fail "одноразовая песочница не получает новый machine-id"
  rm -rf "$HOME/.local/state/vpn-profiles/smokeid"
  echo "ok: machine-id свой"
else
  echo "skip: у раннера нет обычного /etc/machine-id"
fi

# Выданные каталоги (docs/CONTAINERS.md §3.5): своему дому песочницы можно
# выдать каталог настоящего дома — префикс Wine, библиотеку Steam. Нельзя —
# состояние vpn-zones (там ключи зон), в том числе через symlink: bwrap идёт
# по ссылкам, поэтому путь проверяется и как написан, и как разрешён.
step "Песочница ФС: выданный каталог виден и пишется, состояние vpn-zones — нет, и через symlink тоже"
GRANTED="$HOME/smoke-granted"
KEYDIR="$HOME/.local/state/vpn-zones"
mkdir -p "$KEYDIR"
: > "$KEYDIR/.smoke-grant-marker"
rm -rf "$GRANTED" "$HOME/smoke-sneaky"
ln -s "$KEYDIR" "$HOME/smoke-sneaky"
fsout=$(env -u WAYLAND_DISPLAY -u DISPLAY "$FSCORE" fs-sandbox \
  --bwrap "$FSBWRAP" --dbus-proxy "$FSPROXY" \
  --kdialog "$WORK/fake-kdialog" --xwayland /nonexistent/xwayland-satellite \
  --name smokegrant \
  --bind-path "$GRANTED" --bind-path "$KEYDIR" --bind-path "$HOME/smoke-sneaky" \
  "$FSAPP" -- "$FSSH" -c '
    echo from-inside > "$HOME/smoke-granted/written" && echo WRITE-OK
    [ -e "$HOME/.local/state/vpn-zones/.smoke-grant-marker" ] && echo LEAK-STATE
    [ -e "$HOME/smoke-sneaky/.smoke-grant-marker" ] && echo LEAK-SYMLINK
    exit 0
  ' 2>"$WORK/grant.err") || fail "песочница с выданным каталогом не запустилась: $(cat "$WORK/grant.err")"
echo "${fsout:-<пусто>}"
echo "$fsout" | grep -q '^WRITE-OK$' || fail "в выданный каталог не пишется изнутри"
[ "$(cat "$GRANTED/written" 2>/dev/null)" = from-inside ] || fail "записанное внутри не видно снаружи"
if echo "$fsout" | grep -q '^LEAK-'; then
  fail "состояние vpn-zones выдано песочнице: $fsout"
fi
grep -q 'smoke-sneaky is not granted' "$WORK/grant.err" || fail "symlink в состояние не был отвергнут: $(cat "$WORK/grant.err")"
rm -rf "$GRANTED" "$HOME/smoke-sneaky" "$KEYDIR/.smoke-grant-marker" "$HOME/.local/state/vpn-profiles/smokegrant"
echo "ok: выданный каталог работает, ключи зон не выдаются ни прямо, ни по ссылке"

# Срок выдачи (rust/src/grants.rs): у программы, которая УЖЕ работает, каталог
# обязан исчезнуть по истечении срока, а не при следующем запуске. Запись в
# реестре делается руками: песочница здесь запускается напрямую, мимо
# `cellward run`, который пишет её сам.
step "Песочница ФС: истёкший срок забирает каталог и у запущенной программы"
LIVE="$HOME/smoke-live"
LIVEHOME="$HOME/.local/state/vpn-profiles/smokelive"
# Its policy (grants, permissions) lives apart from its home (docs/HOME-LAYER.md).
LIVEPOLICY="$HOME/.config/vpn-zones/containers/smokelive"
rm -rf "$LIVE" "$LIVEHOME"
mkdir -p "$LIVE" && : > "$LIVE/probe"
# Store-путь: /tmp внутри песочницы свой, ссылка из $WORK туда не ведёт.
# Раскрывается только КАТАЛОГ, имя остаётся sleep: coreutils в nixpkgs —
# один бинарь на все команды, и `readlink -f …/sleep` давал …/coreutils, а
# `coreutils 0.1` сразу падал. Цикл внутри тогда крутился без паузы,
# переписывая файл статуса, и проверки ниже проходили или нет — смотря
# когда им удавалось его прочитать.
LIVESLEEP="$(readlink -f "$FSCOREUTILS")/sleep"
env -u WAYLAND_DISPLAY -u DISPLAY "$FSCORE" fs-sandbox \
  --bwrap "$FSBWRAP" --dbus-proxy "$FSPROXY" \
  --kdialog "$WORK/fake-kdialog" --xwayland /nonexistent/xwayland-satellite \
  --name smokelive --bind-path "$LIVE" \
  "$FSAPP" -- "$FSSH" -c '
    while :; do
      if [ -e "$HOME/smoke-live/probe" ]; then echo SEEN; else echo GONE; fi > "$HOME/live-status"
      "$1" 0.1
    done
  ' sh "$LIVESLEEP" 2>"$WORK/live.err" &
LIVEPID=$!
# Read once per round and judge what was read: the program rewrites the file
# with `>` — truncate, then write —, and a second read after the loop could land
# between the two and see it empty (CI 2026-09-24: SEEN, then "" a moment later).
live=""
for _ in $(seq 50); do
  live=$(cat "$LIVEHOME/home/live-status" 2>/dev/null || true)
  [ "$live" = SEEN ] && break
  sleep 0.1
done
[ "$live" = SEEN ] \
  || fail "запущенная песочница не видит выданный каталог: $(cat "$WORK/live.err")"
mkdir -p "$STATE/.running/__main__"
# The record as a launch from before one name per container wrote it: under
# `__main__`, `sb:<name>` — still the same container while it lives.
printf '%s unconfined sb:smokelive\n' "$LIVEPID" > "$STATE/.running/__main__/smoke-live"
printf 'until=1 %s\n' "$LIVE" > "$LIVEPOLICY/paths"
"$VPN_ZONE" container expire || fail "expire не отмонтировал каталог у запущенной программы"
live=""
for _ in $(seq 50); do
  live=$(cat "$LIVEHOME/home/live-status" 2>/dev/null || true)
  [ "$live" = GONE ] && break
  sleep 0.1
done
[ "$live" = GONE ] \
  || fail "после истечения срока запущенная программа всё ещё видит каталог; где смонтирован: $(grep -l smoke-live /proc/[0-9]*/mountinfo 2>/dev/null | while read -r f; do echo "$f: $(grep smoke-live "$f")"; done)"
[ -e "$LIVE/probe" ] || fail "отмонтирование задело сам каталог на хосте"
[ ! -s "$LIVEPOLICY/paths" ] || fail "истёкшая выдача осталась в файле: $(cat "$LIVEPOLICY/paths")"
"$VPN_ZONE" journal --json | grep -q '"event":"grant-expired","container":"smokelive".*"detached":"1"' \
  || fail "истечение не записано в журнал: $("$VPN_ZONE" journal --json)"
kill "$LIVEPID" 2>/dev/null || true
wait "$LIVEPID" 2>/dev/null || true
rm -rf "$LIVE" "$LIVEHOME" "$STATE/.running/__main__/smoke-live"
echo "ok: срок истёк — каталог отмонтирован у работающей программы, файл и журнал это знают"

# --- 6в. Пикер сети без графики ----------------------------------------------
# Пикер интерактивен, и проверять здесь можно ровно одно: ветку «спросить
# негде». Она не косметическая — это недавний фикс: без графики kdialog падает
# сразу, а «|| exit 0» принимал это за отмену, и запуск из терминала или из
# юнита тихо заканчивался ничем. Теперь берётся то, что было бы выделено в
# меню (прошлый выбор, иначе общий дефолт), и об этом говорится в stderr.
#
# ПОЧЕМУ ИМЕННО direct, А НЕ offline. Ветка offline поднимает зону через
# `systemctl --user`, которого на раннере нет вовсе (сессионного systemd в
# контейнере CI не бывает) — тест падал бы не по делу. direct ничего не
# поднимает: пикер становится `cellward run direct`, а тот — самой командой
# (обёрнутой в wl-sandbox, который без композитора запускает её как есть).
#
# ПОЧЕМУ СВОЙ МАНИФЕСТ. В Exec и в манифесте пикер зовёт `cellward` по пути в
# ПРОФИЛЕ (docs/GOTCHAS.md §10), а профиля home-manager на раннере нет. Поэтому
# пикер запускается бинарём крейта напрямую, с копией манифеста, где `runner` —
# собранная обёртка cellward. Остальные пути — те самые, что поедут
# пользователю. Раньше это было не нужно: для direct пикер `cellward run` не
# звал вовсе — и именно поэтому терял выбранный контейнер.
#
# Выбор задаётся файлом памяти .last у синтетического ключа, а не командой
# `cellward default`: смоук гоняют и на рабочей машине, а `default` — настоящая
# настройка пользователя, её трогать нельзя. Файл памяти на своём ключе — нет.
step "Пикер без графики: берёт прошлый выбор и запускает через cellward run"
PICK_BIN=$(grep -m1 -o '/nix/store/[^ "]*/bin/vpn-zone-pick' "$VPN_ZONE_PICK")
PICK_TOOLS=$(grep -m1 -o '/nix/store/[^ "]*-vpn-zone-tools.json' "$VPN_ZONE_PICK")
[ -x "$PICK_BIN" ] && [ -f "$PICK_TOOLS" ] || fail "в обёртке vpn-zone-pick нет бинаря или манифеста"
sed "s|\"runner\"[[:space:]]*:[[:space:]]*\"[^\"]*\"|\"runner\": \"$VPN_ZONE\"|" \
  "$PICK_TOOLS" > "$WORK/pick-tools.json"
grep -q "\"runner\": \"$VPN_ZONE\"" "$WORK/pick-tools.json" || fail "не подменился runner в манифесте пикера"
mkdir -p "$STATE/.last"
# `direct` — прежнее имя unconfined: память, записанная до переименования,
# обязана читаться как новое имя (и в реестр пишется уже оно).
printf '%s' direct > "$STATE/.last/$PICKKEY"
# Основной дом, выбранный для неё раньше (пустой файл): шаг — про память СЕТИ.
# Новая программа идёт в свой дом — это следующий шаг.
mkdir -p "$STATE/.lastprofile"
: > "$STATE/.lastprofile/$PICKKEY"
pickout=$(env -u WAYLAND_DISPLAY -u DISPLAY -u VPN_ZONE_ASK -u VPN_ZONE_PROFILE \
  -u VPN_ZONE_CURRENT -u VPN_ZONE_DELEGATED VPN_ZONE_TOOLS="$WORK/pick-tools.json" \
  "$PICK_BIN" --label "Смоук-программа" --id "$PICKKEY" \
  -- sh -c 'echo ПИКЕР-ЗАПУСТИЛ' 2>"$WORK/pick.err") \
  || fail "пикер без графики завершился с ошибкой: $(cat "$WORK/pick.err")"
echo "${pickout:-<пусто>}"
[ "$pickout" = "ПИКЕР-ЗАПУСТИЛ" ] || fail "пикер не запустил команду: $pickout"
grep -q 'спросить негде' "$WORK/pick.err" \
  || fail "пикер не сказал, что спрашивать негде: $(cat "$WORK/pick.err")"
# Метку он обязан записать: из неё берутся имена программ в диалогах и в
# списке сброса закреплений (там иначе виден ключ ярлыка).
[ "$(cat "$STATE/.labels/$PICKKEY" 2>/dev/null)" = "Смоук-программа" ] \
  || fail "пикер не записал метку в $STATE/.labels/$PICKKEY"
# И запуск в direct теперь виден реестру: без записи предупреждение «уже
# запущена в другой сети» не знало о программах в прямом интернете.
grep -q '^[0-9]* unconfined ' "$STATE/.running/__main__/$PICKKEY" 2>/dev/null \
  || fail "запуск в unconfined не записан в реестр: $(cat "$STATE/.running/__main__/$PICKKEY" 2>&1)"
echo "ok: без графики выбран unconfined (из памяти с прежним именем direct), команда запущена через run, метка и реестр записаны"

step "Пикер без графики: программе, которой контейнер не выбирали, — свой дом"
# 2026-09-27: не основной дом (весь настоящий $HOME без песочницы), а свой.
# Сеть — из памяти (unconfined), контейнер — свой, и запуск обязан пройти.
# Оболочка — по store-пути: в песочнице нет ни /usr, ни /bin. Признак своего
# дома — маркер в настоящем, которого там не видно (путь тот же, дом — нет).
NEWKEY="${PICKKEY}-new"
printf '%s' unconfined > "$STATE/.last/$NEWKEY"
: > "$FSMARKER"
newout=$(env -u WAYLAND_DISPLAY -u DISPLAY -u VPN_ZONE_ASK -u VPN_ZONE_PROFILE \
  -u VPN_ZONE_CURRENT -u VPN_ZONE_DELEGATED VPN_ZONE_TOOLS="$WORK/pick-tools.json" \
  "$PICK_BIN" --label "Новая программа" --id "$NEWKEY" \
  -- "$FSSH" -c '[ -e "$HOME/vpn-smoke-fs-marker" ] && echo LEAK; echo В-СВОЁМ-ДОМЕ' \
  2>"$WORK/pick-new.err") \
  || fail "новая программа без графики не запустилась: $(cat "$WORK/pick-new.err")"
rm -f "$FSMARKER"
echo "${newout:-<пусто>}"
echo "$newout" | grep -qx 'В-СВОЁМ-ДОМЕ' || fail "команда не запустилась: $newout"
if echo "$newout" | grep -qx 'LEAK'; then
  fail "новая программа видит настоящий дом"
fi
echo "ok: новая программа — в своём доме, не в настоящем"

# --- 6г. Доверенный сертификат — только в своём контейнере -----------------
# docs/CERTIFICATES.ru.md. Всё на УЦ, сгенерированном здесь же: ничего
# настоящего. Три стороны одного свойства: контейнер с сертификатом ему
# доверяет, соседний — нет, хост — нет. Проверяется по двум путям сразу:
# системному бандлу по его обычному пути (-CAfile, бинд в mount namespace
# запуска) и хранилищу по умолчанию (переменные окружения указывают на тот же
# системный путь). Плюс база NSS: сертификат обязан лечь в слой контейнера, а
# не в настоящий ~/.pki — ловушка из docs/CERTIFICATES.ru.md §3.4.
step "Доверенный сертификат: генерирую УЦ и серверный сертификат на лету"
OPENSSL=$(tool openssl)
CERTUTIL=$(tool certutil)
[ -x "$OPENSSL" ] && [ -x "$CERTUTIL" ] || fail "в манифесте нет openssl или certutil"
CADIR="$WORK/ca"
mkdir -p "$CADIR"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vpn-zones smoke CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$CADIR/ca.key" -out "$CADIR/ca.pem" 2>/dev/null || fail "не сгенерировался УЦ"
"$OPENSSL" req -newkey rsa:2048 -nodes -subj "/CN=tls.internal" \
  -keyout "$CADIR/srv.key" -out "$CADIR/srv.csr" 2>/dev/null || fail "не сгенерировался запрос"
printf 'subjectAltName=DNS:tls.internal\nbasicConstraints=CA:FALSE\n' > "$CADIR/ext"
"$OPENSSL" x509 -req -in "$CADIR/srv.csr" -CA "$CADIR/ca.pem" -CAkey "$CADIR/ca.key" \
  -CAcreateserial -days 2 -extfile "$CADIR/ext" -out "$CADIR/srv.pem" 2>/dev/null \
  || fail "не подписался серверный сертификат"
BUNDLE=/etc/ssl/certs/ca-certificates.crt
[ -f "$BUNDLE" ] || fail "на раннере нет $BUNDLE"
echo "ok: $CADIR"

step "Доверенный сертификат: добавляю в $CA_PROFILE; лист как корень не принимается"
"$VPN_ZONE" profile create "$CA_PROFILE" >/dev/null
"$VPN_ZONE" profile create "$NOCA_PROFILE" >/dev/null
"$VPN_ZONE" trust add "$CA_PROFILE" "$CADIR/ca.pem" --yes || fail "trust add не принял УЦ"
ls "$HOME/.config/vpn-zones/containers/$CA_PROFILE/trust/"*.pem >/dev/null 2>&1 || fail "сертификат не сохранился в контейнере"
if "$VPN_ZONE" trust add "$CA_PROFILE" "$CADIR/srv.pem" --yes 2>/dev/null; then
  fail "серверный (не УЦ) сертификат принят как корень доверия"
fi
echo "ok"

verify_in() { # <профиль> <сеть> [-CAfile …]
  local prof=$1 net=$2
  shift 2
  "$VPN_ZONE" run "$net" --profile "$prof" -- "$OPENSSL" verify "$@" "$CADIR/srv.pem"
}

step "Доверенный сертификат: контейнер доверяет — в direct и в зоне"
verify_in "$CA_PROFILE" direct -CAfile "$BUNDLE" || fail "контейнер не доверяет своему УЦ (системный бандл)"
verify_in "$CA_PROFILE" direct || fail "контейнер не доверяет своему УЦ (хранилище по умолчанию)"
verify_in "$CA_PROFILE" smoke -CAfile "$BUNDLE" || fail "контейнер в зоне не доверяет своему УЦ"
# shellcheck disable=SC2016  # переменные раскрывает шелл ВНУТРИ контейнера
envout=$("$VPN_ZONE" run direct --profile "$CA_PROFILE" -- sh -c 'echo "$SSL_CERT_FILE|$NIX_SSL_CERT_FILE"')
[ "$envout" = "$BUNDLE|$BUNDLE" ] || fail "переменные указывают не на системный путь: $envout"
echo "ok: доверяет, переменные — системный путь"

step "Доверенный сертификат: соседний контейнер и хост — не доверяют"
if verify_in "$NOCA_PROFILE" direct -CAfile "$BUNDLE" 2>/dev/null; then
  fail "соседний контейнер доверяет чужому УЦ"
fi
if verify_in "$NOCA_PROFILE" smoke -CAfile "$BUNDLE" 2>/dev/null; then
  fail "соседний контейнер в той же зоне доверяет чужому УЦ"
fi
if "$OPENSSL" verify -CAfile "$BUNDLE" "$CADIR/srv.pem" 2>/dev/null; then
  fail "хост доверяет УЦ контейнера"
fi
if grep -q "vpn-zones smoke CA" "$BUNDLE"; then
  fail "УЦ контейнера оказался в бандле хоста"
fi
echo "ok"

step "Доверенный сертификат: база NSS — в слое контейнера, не в настоящем доме"
"$VPN_ZONE" run direct --profile "$CA_PROFILE" -- "$CERTUTIL" -L -d "sql:$HOME/.pki/nssdb" \
  > "$WORK/nss-in.txt" 2>&1 || fail "certutil внутри контейнера: $(cat "$WORK/nss-in.txt")"
grep -q "vpn-zones " "$WORK/nss-in.txt" || fail "в базе NSS контейнера сертификата нет: $(cat "$WORK/nss-in.txt")"
[ -f "$PROFILES/$CA_PROFILE/home/upper/.pki/nssdb/cert9.db" ] || fail "база NSS не легла в верхний слой контейнера"
if [ -f "$HOME/.pki/nssdb/cert9.db" ] && "$CERTUTIL" -L -d "sql:$HOME/.pki/nssdb" 2>/dev/null | grep -q "vpn-zones "; then
  fail "сертификат попал в настоящую базу NSS хоста"
fi
echo "ok"

step "Доверенный сертификат: слой не лёг — программа не запускается"
# docs/THREAT-MODEL.md T2: программа, которая ждёт доверия к корням
# контейнера и молча его не получила, — сломанный запуск, и «запустить без
# слоя» не должно быть путём, куда попадают случайно. Сертификат, который не
# прочитать (каталог под именем отпечатка), — отказ запуска.
BADCERT="$HOME/.config/vpn-zones/containers/$CA_PROFILE/trust/$(printf 'a%.0s' $(seq 64)).pem"
mkdir -p "$BADCERT"
trustout=$("$VPN_ZONE" run direct --profile "$CA_PROFILE" -- sh -c 'echo ЗАПУСТИЛАСЬ' 2>&1) \
  && fail "запуск прошёл, хотя слой сертификатов не лёг: $trustout"
rmdir "$BADCERT"
echo "$trustout"
if echo "$trustout" | grep -q 'ЗАПУСТИЛАСЬ'; then
  fail "программа запустилась без своего слоя сертификатов"
fi
echo "$trustout" | grep -q 'not started' || fail "отказ не сказал, почему: $trustout"
echo "ok: без слоя сертификатов программа не запускается"

step "Доверенный сертификат: сброс — контейнер больше не доверяет, база NSS вычищена"
"$VPN_ZONE" trust reset "$CA_PROFILE" || fail "trust reset"
if verify_in "$CA_PROFILE" direct -CAfile "$BUNDLE" 2>/dev/null; then
  fail "после сброса контейнер всё ещё доверяет УЦ"
fi
"$VPN_ZONE" run direct --profile "$CA_PROFILE" -- "$CERTUTIL" -L -d "sql:$HOME/.pki/nssdb" > "$WORK/nss-after.txt" 2>&1 || true
if grep -q "vpn-zones " "$WORK/nss-after.txt"; then
  fail "после сброса сертификат остался в базе NSS контейнера"
fi
"$VPN_ZONE" profile rm "$CA_PROFILE" >/dev/null
"$VPN_ZONE" profile rm "$NOCA_PROFILE" >/dev/null
echo "ok"

# --- 7. Offline-зона ---------------------------------------------------------
step "Создаю offline-зону offsmoke (как это делает пикер: mkdir + touch offline)"
mkdir -p "$STATE/offsmoke"
: > "$STATE/offsmoke/offline"
"$ZONE_HOLDER" offsmoke >"$WORK/holder-offsmoke.log" 2>&1 &
HOLDER_PIDS+=("$!")
wait_file "$STATE/offsmoke/ready" 200 || fail "offline-зона не поднялась за 20 секунд"
OPID=$(cat "$STATE/offsmoke/zone.pid")
echo "ok: offline-зона поднята, pid $OPID"

in_off() {
  "$NSENTER" --preserve-credentials -U -n -m -t "$OPID" -- "$@"
}
in_off_root() {
  "$NSENTER" -U -n -m -t "$OPID" -- "$@"
}

step "Внутри offline-зоны: только lo, default route отсутствует"
links=$(in_off "$IP" -o link show)
echo "$links"
[ "$(echo "$links" | wc -l)" -eq 1 ] || fail "в offline-зоне есть интерфейсы кроме lo"
echo "$links" | grep -q ': lo:' || fail "в offline-зоне нет даже lo"
offdef=$(in_off "$IP" -4 route show default)
[ -z "$offdef" ] || fail "в offline-зоне есть default route: $offdef"
echo "ok: сети нет физически"

step "Внутри offline-зоны: правил нет — запрещать нечего"
# Второй эшелон сюда не ставится сознательно: интерфейсов, кроме lo, здесь не
# будет никогда, и правило про них не сказало бы ничего нового.
offrules=$(in_off_root "$NFT" list ruleset 2>/dev/null || true)
[ -z "$offrules" ] || fail "в offline-зоне появился ruleset: $offrules"
echo "ok: ruleset пуст"

# --- 7а. Экземпляр контейнера без сети ---------------------------------------
# Этап 1 контейнерного дизайна (rust/src/instance.rs): у запущенного
# контейнера свои пространства имён — пользователь, сеть (только lo), точки
# монтирования, IPC, — а запуск с сетью offline идёт в него через
# `container-enter`, не через зону offline. Держатель поднимается delegated
# user-service, как и для сетевого контейнера: strict не разрешает legacy-путь
# без cgroup. Экземпляр живёт, пока в нём есть программы: одна держит его, пока
# идут проверки.
step "Экземпляр контейнера $INST: delegated holder"
"$VPN_ZONE" container create "$INST" --home layer >/dev/null
INST_UNIT="vpn-zone-container@$(systemd-escape "$INST").service"
"$WORK/fake-systemctl" --user start "$INST_UNIT"
HOLDER_PIDS+=("$("$REAL_SYSTEMCTL" --user show -p MainPID --value "$INST_UNIT")")
IPID=""
for _ in $(seq 1 300); do
  IPID=$("$VPN_ZONE" status --json | grep -o "\"id\":\"$INST\",[^}]*\"pid\":[0-9]*" \
    | grep -o '"pid":[0-9]*' | cut -d: -f2 || true)
  [ -n "$IPID" ] && break
  sleep 0.1
done
[ -n "$IPID" ] || fail "экземпляр $INST не поднялся за 30 секунд"
echo "ok: экземпляр $INST поднят, его пространство — pid $IPID"

step "Экземпляр: корень — четвёртый подчинённый id, не корень зон"
sub=$(grep "^$(id -un):" /etc/subuid | head -1 | cut -d: -f2)
iuid=$(awk '/^Uid:/ {print $2}' "/proc/$IPID/status")
[ "$iuid" = "$((sub + 3))" ] || fail "корень экземпляра — uid $iuid, а не $((sub + 3))"
echo "ok: uid $iuid"

step "Запуск offline в экземпляр: только lo, своя сеть, зона offline не нужна"
"$VPN_ZONE" run offline --container "$INST" -- sleep 300 &
KEEPER=$!
own_ns=$(readlink /proc/self/ns/net)
kept=""
for _ in $(seq 1 300); do
  for p in $(pgrep -x sleep || true); do
    ns=$(readlink "/proc/$p/ns/net" 2>/dev/null || true)
    if [ -n "$ns" ] && [ "$ns" != "$own_ns" ] && [ "$ns" = "$(readlink "/proc/$IPID/ns/net")" ]; then
      kept=1
    fi
  done
  [ -n "$kept" ] && break
  sleep 0.1
done
[ -n "$kept" ] || fail "программа запуска не оказалась в сети экземпляра"
links=$("$VPN_ZONE" run offline --container "$INST" -- "$IP" -o link show)
echo "$links"
[ "$(echo "$links" | wc -l)" -eq 1 ] || fail "в экземпляре есть интерфейсы кроме lo"
echo "$links" | grep -q ': lo:' || fail "в экземпляре нет даже lo"
ins=$("$VPN_ZONE" run offline --container "$INST" -- readlink /proc/self/ns/net)
[ "$ins" != "$own_ns" ] || fail "запуск в экземпляр оказался в сети хоста"
"$VPN_ZONE" run offline --container "$INST" -- test ! -e "$STATE/.running" \
  || fail "реестр запусков виден в экземпляре"
echo "ok: сеть экземпляра $ins, только lo"

# Этап 3 (X4): у экземпляра своё пространство pid — программа в нём видит в
# /proc процессы своего контейнера и больше ничьи. Ищем по командной строке,
# не по номеру: номер хоста в пространстве экземпляра — никто или кто-то другой.
step "Экземпляр: своё пространство pid, процессов хоста в /proc не видно (X4)"
x4marker="vpn-smoke-x4-$$"
# Маркер — отдельный argv: Nix coreutils — multicall-бинарь, поэтому exec -a с
# произвольным именем вместо sleep на нём не работает.
python3 -c 'import time; time.sleep(300)' "$x4marker" &
X4HOST=$!
for _ in $(seq 1 100); do
  grep -q "$x4marker" "/proc/$X4HOST/cmdline" 2>/dev/null && break
  sleep 0.1
done
grep -q "$x4marker" "/proc/$X4HOST/cmdline" || fail "метка хоста не появилась"
seen=$("$VPN_ZONE" run offline --container "$INST" -- \
  sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "; true')
if echo "$seen" | grep -q "$x4marker"; then
  fail "процесс хоста виден в /proc экземпляра"
fi
echo "$seen" | grep -q 'sleep 300' || fail "в экземпляре не видно даже его программы: $seen"
ipidns=$("$VPN_ZONE" run offline --container "$INST" -- readlink /proc/self/ns/pid)
[ -n "$ipidns" ] && [ "$ipidns" != "$(readlink /proc/self/ns/pid)" ] \
  || fail "у экземпляра пространство pid хоста: $ipidns"
init=$("$VPN_ZONE" run offline --container "$INST" -- sh -c 'tr "\0" " " < /proc/1/cmdline')
echo "$init" | grep -q 'container-holder' || fail "/proc/1 экземпляра — не его держатель: $init"
kill "$X4HOST" 2>/dev/null || true
echo "ok: пространство pid $ipidns, процессов хоста не видно, /proc/1 — держатель"

step "Экземпляр останавливается сигналом держателю, и его программы — с ним"
kill -TERM "${HOLDER_PIDS[-1]}"
for _ in $(seq 1 300); do
  kill -0 "$KEEPER" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$KEEPER" 2>/dev/null; then
  fail "программа пережила остановку экземпляра"
fi
for _ in $(seq 1 300); do
  "$VPN_ZONE" status --json | grep -q "\"id\":\"$INST\"" || break
  sleep 0.1
done
if "$VPN_ZONE" status --json | grep -q "\"id\":\"$INST\""; then
  fail "экземпляр остался в status после остановки"
fi
"$VPN_ZONE" container rm "$INST" >/dev/null
echo "ok: остановлен, программы закрыты"

# --- 7б. Зона OpenConnect ----------------------------------------------------
# ВТОРОЙ ТИП БЭКЕНДА (rust/src/openconnect.rs). Проверяется весь контур целиком:
# настоящий ocserv на раннере, настоящий openconnect в uplink-ns зоны, его tun
# переезжает в app-ns, и в app-ns снова обязано быть РОВНО два интерфейса.
#
# Почему сервер живёт в сети ХОСТА, а не в отдельном userns: ocserv'у нужен свой
# tun и привилегии, а внутри непривилегированного userns он их не получит —
# зато зоне до него ходить незачем иначе, чем через pasta, то есть ровно тем
# путём, которым она ходит к настоящему шлюзу. Со стороны зоны это неотличимо
# от корпоративного сервера в интернете.
#
# Сертификат и пароль синтетические и генерируются на лету: в git не попадает
# ни ключ, ни отпечаток.
step "Зона OpenConnect: поднимаю ocserv на раннере"
OC_SKIP=""
if ! command -v sudo >/dev/null || ! sudo -n true 2>/dev/null; then
  OC_SKIP="нет sudo без пароля — ocserv не поднять"
fi
if [ -n "$OC_SKIP" ] && [ -n "${VPN_ZONE_SMOKE_REQUIRE_OC:-}" ]; then
  fail "VPN_ZONE_SMOKE_REQUIRE_OC=1, но часть про OpenConnect пропускается: $OC_SKIP"
fi

if [ -n "$OC_SKIP" ]; then
  echo "ПРОПУСК (OpenConnect): $OC_SKIP"
else
  build ocTools octools
  OCSERV="$WORK/octools/bin/ocserv"
  OPENCONNECT="$WORK/octools/bin/openconnect"
  OPENSSL="$WORK/octools/bin/openssl"
  for b in "$OCSERV" "$OPENCONNECT" "$OPENSSL"; do
    [ -x "$b" ] || fail "нет $b"
  done

  # Каталог сервера — В /tmp, а НЕ в $WORK, и это не мелочь. ocserv форкает
  # воркеры под nobody, и каждый из них открывает socket-file, сертификат и
  # файл паролей САМ. $WORK лежит внутри $TMPDIR раннера
  # (/home/runner/work/_temp), а туда nobody не пройдёт ни при каких правах на
  # сам каталог — воркер молча умирает, и клиент видит только «TLS connection
  # was non-properly terminated». /tmp проходим всегда.
  OCDIR=$(mktemp -d /tmp/vpn-zones-ocserv.XXXXXX)
  OCSERV_CONF="$OCDIR/ocserv.conf"
  OCPASS="$WORK/ocsmoke.pass"          # файл пароля зоны: обязан быть 0600
  OCPASSWORD=smoke-secret
  chmod 755 "$OCDIR"

  # АДРЕС СЕРВЕРА — ОТДЕЛЬНЫЙ, а не «адрес раннера», и это важная грабля.
  # pasta КОПИРУЕТ адрес хоста в namespace: у аплинка на hostif ровно тот же
  # 10.x.x.x, что у раннера на eth0. Значит соединение из зоны на «адрес
  # хоста» уходит не наружу, а в собственный стек namespace — и получает
  # Connection refused (проверено в CI). Поэтому серверу выдаётся свой адрес
  # из TEST-NET-1 на lo хоста: в namespace такого адреса нет, пакет уходит
  # маршрутом по умолчанию в pasta, а pasta открывает соединение уже в сети
  # хоста, где адрес локальный. Со стороны зоны это неотличимо от сервера в
  # интернете — что и требуется.
  SRVIP=192.0.2.10
  sudo -n "$IP" addr add "$SRVIP/32" dev lo 2>/dev/null || true
  "$IP" -4 -o addr show dev lo | grep -q "$SRVIP" \
    || fail "не удалось выдать хосту адрес $SRVIP для ocserv"
  OC_HOST_ADDR="$SRVIP"
  echo "ocserv будет слушать на $SRVIP:4443 (адрес на lo хоста)"

  step "Зона OpenConnect: синтетический сертификат и пароль"
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=vpn-smoke.invalid" -addext "subjectAltName=IP:$SRVIP" \
    -keyout "$OCDIR/key.pem" -out "$OCDIR/cert.pem" >/dev/null 2>&1 \
    || fail "не сгенерировался сертификат"
  # Формат plain-файла ocserv: имя:группы:crypt(3). openssl passwd -6 даёт
  # ровно такой хеш ($6$…), какой понимает crypt(3) glibc.
  ochash=$("$OPENSSL" passwd -6 "$OCPASSWORD")
  printf 'smoke:*:%s\n' "$ochash" > "$OCDIR/passwd"
  printf '%s' "$OCPASSWORD" > "$OCPASS"
  chmod 600 "$OCPASS"

  cat > "$OCSERV_CONF" <<EOF
auth = "plain[passwd=$OCDIR/passwd]"
tcp-port = 4443
udp-port = 4443
run-as-user = nobody
run-as-group = nogroup
socket-file = $OCDIR/socket
server-cert = $OCDIR/cert.pem
server-key = $OCDIR/key.pem
isolate-workers = false
max-clients = 4
max-same-clients = 4
try-mtu-discovery = false
device = ocsmoketun
predictable-ips = true
ipv4-network = 192.168.222.0
ipv4-netmask = 255.255.255.0
ipv6-network = fd42:5a0e::/64
ipv6-subnet-prefix = 128
dns = 192.168.222.1
dns = fd42:5a0e::1
default-domain = smoke.example
ping-leases = false
cisco-client-compat = true
dtls-legacy = true
auth-timeout = 40
tls-priorities = "NORMAL:%SERVER_PRECEDENCE:%COMPAT"
pid-file = $OCDIR/ocserv.pid
EOF
  chmod -R a+rX "$OCDIR"

  # shellcheck disable=SC2024
  # Перенаправление делает НАШ шелл, а не sudo, — и это ровно то, что нужно:
  # журнал сервера обязан лечь в $WORK от имени раннера, иначе его потом не
  # прочитать и не удалить.
  sudo -n "$OCSERV" -c "$OCSERV_CONF" -f -d 3 >"$WORK/ocserv.log" 2>&1 &
  for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/$SRVIP/4443") 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  (exec 3<>"/dev/tcp/$SRVIP/4443") 2>/dev/null \
    || { tail -30 "$WORK/ocserv.log" >&2; fail "ocserv не начал слушать $SRVIP:4443"; }
  echo "ok: ocserv слушает"

  # Отпечаток спрашиваем У САМОГО КЛИЕНТА: он печатает готовую строку
  # «--servercert pin-sha256:…» — считать её своими руками значит однажды
  # разойтись с ним в формате. Клиент при этом обязан ОТКАЗАТЬСЯ соединяться:
  # сертификат самоподписанный, а отключать проверку мы не умеем нигде.
  step "Зона OpenConnect: спрашиваю у openconnect отпечаток сертификата"
  ocprobe=$("$OPENCONNECT" --non-inter --protocol=anyconnect "$SRVIP:4443" \
    </dev/null 2>&1 || true)
  OCPIN=$(printf '%s\n' "$ocprobe" | grep -m1 -o 'pin-sha256:[A-Za-z0-9+/=]*' || true)
  if [ -z "$OCPIN" ]; then
    printf '%s\n' "$ocprobe" >&2
    printf -- '--- журнал ocserv ---\n' >&2
    cat "$WORK/ocserv.log" >&2
    fail "openconnect не назвал отпечаток"
  fi
  echo "ok: $OCPIN"

  # Вход так, как его спрашивает шлюз (docs/PERMISSIONS.md §11.17):
  # cellward-oc-auth, единственный бинарь с libopenconnect. Проба ничего не
  # отправляет и называет тот же отпечаток, что клиент; вход идёт по формам
  # шлюза, ответы — на stdin, выходит cookie сессии (здесь не печатается).
  step "cellward-oc-auth: проба и вход по формам шлюза"
  OC_AUTH="$(dirname "$VZ_BIN")/cellward-oc-auth"
  [ -x "$OC_AUTH" ] || fail "нет $OC_AUTH"
  ocprobe=$(printf '{"server":"%s","port":4443,"protocol":"anyconnect","probe":true}\n' \
    "$SRVIP" | "$OC_AUTH" 2>&1) || true
  printf '%s\n' "$ocprobe" | grep -qF "\"probe\":{\"fingerprint\":\"$OCPIN\"" \
    || fail "проба не назвала отпечаток $OCPIN: $ocprobe"
  echo "ok: проба — тот же отпечаток"
  ocauth() {
    python3 - "$OC_AUTH" "$SRVIP" "$OCPIN" "$1" <<'PY'
import json, subprocess, sys
helper, server, pin, password = sys.argv[1:5]
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def send(obj):
    p.stdin.write(json.dumps(obj) + "\n")
    p.stdin.flush()
send({"server": server, "port": 4443, "protocol": "anyconnect", "pin": pin})
forms = 0
for line in p.stdout:
    said = json.loads(line)
    if "form" in said:
        forms += 1
        form = said["form"]
        if form["error"] or forms > 4:
            # Refused: said in the form; nothing more to try.
            print("refused: " + form["error"])
            send({"cancel": True})
            continue
        values = {}
        for f in form["fields"]:
            if f["kind"] == "select":
                values[f["name"]] = f["value"]
            elif f["kind"] == "password":
                values[f["name"]] = password
            else:
                values[f["name"]] = "smoke"
        send({"answers": values})
    elif "done" in said:
        d = said["done"]
        assert d["cookie"], "no cookie"
        assert d["fingerprint"] == pin, d["fingerprint"]
        assert d["address"] == server, d["address"]
        print(f"done after {forms} form(s)")
    elif "failed" in said:
        print("failed: " + said["failed"])
p.wait()
PY
  }
  ocwrong=$(ocauth wrong-password)
  printf '%s\n' "$ocwrong" | grep -q '^failed:' || fail "вход с неверным паролем: $ocwrong"
  if printf '%s\n' "$ocwrong" | grep -q '^done'; then
    fail "неверный пароль впустил: $ocwrong"
  fi
  ocright=$(ocauth "$OCPASSWORD")
  printf '%s\n' "$ocright" | grep -q '^done after' || fail "вход по формам: $ocright"
  echo "ok: вход по формам — $(printf '%s\n' "$ocright" | grep '^done')"

  step "cellward add ocsmoke (конфиг с секцией [OpenConnect])"
  cat > "$WORK/ocsmoke.conf" <<EOF
[OpenConnect]
Server = $SRVIP:4443
Protocol = anyconnect
User = smoke
ServerCert = $OCPIN
PasswordFile = $OCPASS
Args = --no-dtls
EOF
  "$VPN_ZONE" add ocsmoke "$WORK/ocsmoke.conf"
  [ -f "$STATE/ocsmoke/config.conf" ] || fail "конфиг OpenConnect-зоны не скопирован"

  # Тот же файл с запрещённым флагом обязан быть отвергнут ещё на add:
  # белый список Args — это не украшение, а единственное, что мешает подменить
  # --script и вывести туннель из-под стены.
  sed 's/^Args = .*/Args = --script=\/bin\/true/' "$WORK/ocsmoke.conf" > "$WORK/ocbad.conf"
  if "$VPN_ZONE" add ocbadsmoke "$WORK/ocbad.conf" >"$WORK/ocbad.out" 2>&1; then
    rm -rf "${STATE:?}/ocbadsmoke"
    fail "add принял конфиг с --script в Args"
  fi
  rm -rf "${STATE:?}/ocbadsmoke"
  grep -qi 'not allowed' "$WORK/ocbad.out" \
    || fail "add отверг --script, но не объяснил почему: $(cat "$WORK/ocbad.out")"
  echo "ok: --script в Args отвергнут на add"

  step "Поднимаю зону ocsmoke держателем"
  "$ZONE_HOLDER" ocsmoke >"$WORK/holder-ocsmoke.log" 2>&1 &
  HOLDER_PIDS+=("$!")
  wait_file "$STATE/ocsmoke/ready" 600 || fail "зона ocsmoke не поднялась за 60 секунд"
  OCZPID=$(cat "$STATE/ocsmoke/zone.pid")
  OCUPID=$(cat "$STATE/ocsmoke/uplink.pid")
  echo "ok: app-ns pid $OCZPID, uplink pid $OCUPID"

  in_oc() {
    "$NSENTER" --preserve-credentials -U -n -m -t "$OCZPID" -- "$@"
  }
  in_ocup() {
    "$NSENTER" --preserve-credentials -U -n -m -t "$OCUPID" -- "$@"
  }
  in_ocup_root() {
    "$NSENTER" -U -n -m -t "$OCUPID" -- "$@"
  }

  step "Зона OpenConnect: в app-ns РОВНО два линка — lo и awg0"
  # Тот же главный ассерт, что у WireGuard-зоны, и по той же причине: туннель
  # строит чужая программа, а свойство обязано остаться прежним.
  oclinks=$(in_oc "$IP" -o link show)
  echo "$oclinks"
  [ "$(echo "$oclinks" | wc -l)" -eq 2 ] || fail "в app-ns не два интерфейса"
  echo "$oclinks" | grep -q ': lo:' || fail "в app-ns нет lo"
  echo "$oclinks" | grep -q ': awg0[:@]' || fail "в app-ns нет awg0"
  echo "$oclinks" | grep -q 'awg0.*[<,]UP[,>]' || fail "awg0 не поднят"

  step "Зона OpenConnect: default через awg0, адрес от шлюза"
  ocdef=$(in_oc "$IP" -4 route show default)
  echo "$ocdef"
  echo "$ocdef" | grep -q 'dev awg0' || fail "default route не через awg0"
  ocaddr=$(in_oc "$IP" -br -4 addr show awg0)
  echo "$ocaddr"
  echo "$ocaddr" | grep -q '192\.168\.222\.' || fail "адрес не из пула ocserv: $ocaddr"

  step "Зона OpenConnect: маршрут до самого шлюза тоже идёт В ТУННЕЛЬ"
  # То же перевёрнутое условие, что у WireGuard-зоны: исключений в app-ns нет
  # вовсе, TLS-сессия живёт этажом выше.
  ocgw=$(in_oc "$IP" route get "$SRVIP")
  echo "$ocgw"
  echo "$ocgw" | grep -q 'dev awg0' || fail "в app-ns остался путь до шлюза мимо туннеля"

  step "Зона OpenConnect: DNS и search — от шлюза, а не от хоста"
  ocresolv=$(in_oc cat /etc/resolv.conf)
  echo "$ocresolv"
  echo "$ocresolv" | grep -Eq '^nameserver[[:space:]]+192\.168\.222\.1' \
    || fail "в resolv.conf зоны нет резолвера шлюза"
  echo "$ocresolv" | grep -Eq '^search[[:space:]]+smoke\.example' \
    || fail "в resolv.conf зоны нет search-домена шлюза"

  # Этап 2 контейнерного дизайна: зона OpenConnect везёт экземпляр контейнера
  # так же, как WireGuard-зона. В его resolv.conf — постоянный форвардер и
  # search-домен шлюза (из ответа моста), ни одного настоящего резолвера; до
  # ocserv со стороны туннеля — через passt в сети зоны и её tun.
  step "Зона OpenConnect везёт экземпляр: search шлюза в его resolv.conf, выход через туннель"
  ociresolv=$("$VPN_ZONE" run ocsmoke -- cat /etc/resolv.conf)
  echo "$ociresolv"
  echo "$ociresolv" | grep -qx 'nameserver 10.254.255.253' \
    || fail "в resolv.conf экземпляра нет форвардера"
  echo "$ociresolv" | grep -Eq '^search[[:space:]]+smoke\.example' \
    || fail "в resolv.conf экземпляра нет search-домена шлюза"
  if echo "$ociresolv" | grep -q '192\.168\.222\.1'; then
    fail "в resolv.conf экземпляра настоящий резолвер шлюза"
  fi
  "$VPN_ZONE" run ocsmoke -- timeout 10 bash -c "exec 3<>/dev/tcp/192.168.222.1/4443" \
    || fail "из экземпляра не достучаться до ocserv через туннель зоны"
  echo "ok: экземпляр в зоне OpenConnect"

  step "Зона OpenConnect: IPv6 от шлюза — через туннель, и только через него"
  # С 2026-09-27 IPv6, который выдаёт шлюз, едет в туннель, как у WireGuard-
  # зоны с v6-адресом (раньше клиент шёл с --disable-ipv6 и семейство было
  # закрыто всегда). ocserv выдаёт адрес из fd42:5a0e::/64: адрес — на awg0,
  # default — в awg0, резолвер шлюза — в resolv.conf. И соединение до самого
  # ocserv по его v6-адресу со стороны туннеля проходит.
  if in_oc test -e /proc/sys/net/ipv6; then
    ocaddr6=$(in_oc "$IP" -br -6 addr show awg0 scope global)
    echo "$ocaddr6"
    echo "$ocaddr6" | grep -q 'fd42:5a0e:' || fail "у awg0 нет v6-адреса от шлюза: $ocaddr6"
    ocdef6=$(in_oc "$IP" -6 route show default)
    echo "v6 default: ${ocdef6:-<пусто>}"
    echo "$ocdef6" | grep -q 'dev awg0' || fail "v6 default не через awg0: $ocdef6"
    in_oc cat /etc/resolv.conf | grep -Eq '^nameserver[[:space:]]+fd42:5a0e::1' \
      || fail "в resolv.conf зоны нет v6-резолвера шлюза"
    # Адрес ocserv со стороны туннеля — у его tun на раннере.
    SRV6=$(ip -6 -o addr show scope global 2>/dev/null \
      | awk '$2 ~ /^ocsmoketun/ { sub("/.*", "", $4); print $4; exit }')
    echo "ocserv со стороны туннеля (v6): ${SRV6:-<нет>}"
    [ -n "$SRV6" ] || fail "у tun ocserv нет v6-адреса — не с чем проверить трафик"
    in_oc timeout 10 bash -c "exec 3<>/dev/tcp/$SRV6/4443" \
      || fail "из зоны не достучаться до ocserv по v6 через туннель"
    echo "ok: v6 через туннель ходит"
  else
    echo "в ядре раннера нет IPv6 — проверять нечего"
  fi

  step "Зона OpenConnect: в uplink-ns есть pasta, но НЕТ туннеля"
  ocup=$(in_ocup "$IP" -o link show)
  echo "$ocup"
  echo "$ocup" | grep -q ': hostif[:@]' || fail "в uplink-ns нет интерфейса pasta"
  if in_ocup "$IP" -o link show awg0 >/dev/null 2>&1; then
    fail "awg0 остался в uplink-ns — переезд tun не состоялся"
  fi

  step "Зона OpenConnect: в uplink-ns закрыто то же, что в зоне"
  # Клиент — самая недоверенная программа зоны (ревью 2026-09-27, второе
  # мнение): демон Nix (FOD качает в сети хоста — мимо туннеля и мимо фильтра
  # аплинка), очереди и общая память хоста ему недоступны так же, как
  # программам зоны.
  if [ -S /nix/var/nix/daemon-socket/socket ]; then
    if in_ocup test -S /nix/var/nix/daemon-socket/socket; then
      fail "из uplink-ns виден сокет демона Nix"
    fi
    echo "ok: демон Nix из uplink-ns не виден"
  fi
  [ "$(readlink "/proc/$OCUPID/ns/ipc")" != "$(readlink /proc/self/ns/ipc)" ] \
    || fail "у uplink-ns IPC-пространство хоста"
  for d in /dev/mqueue /dev/shm; do
    [ -d "$d" ] || continue
    # Другое устройство — значит, своё покрытие, а не хостовая точка.
    [ "$(in_ocup stat -c %d "$d")" != "$(stat -c %d "$d")" ] \
      || fail "$d в uplink-ns — хостовый"
    [ -z "$(in_ocup ls -A "$d")" ] || fail "в $d uplink-ns видно чужое"
  done
  echo "ok: IPC, /dev/mqueue и /dev/shm у uplink-ns свои"

  step "Зона OpenConnect: второй эшелон аплинка — только адрес шлюза"
  # Правило без порта, и это единственное место, где бэкенд шире WireGuard'а:
  # DTLS уходит на порт, который выбирает сервер. «Только этот шлюз» — то же.
  check_echelon in_ocup_root "$WORK/holder-ocsmoke.log" "uplink-ns (oc)" \
    'chain output' 'policy drop' "daddr ${SRVIP//./\\.} accept"

  step "Зона OpenConnect: трафик реально идёт в туннель"
  # Конец туннеля на стороне сервера — 192.168.222.1, там же слушает сам
  # ocserv. Если TCP-соединение оттуда открывается, значит пакеты прошли весь
  # путь: app-ns → tun → openconnect в uplink-ns → pasta → ocserv.
  in_oc timeout 10 bash -c "exec 3<>/dev/tcp/192.168.222.1/4443" \
    || fail "из зоны не достучаться до конца туннеля — трафик через туннель не идёт"
  echo "ok: соединение через туннель открылось"

  step "Зона OpenConnect: зеркало состояния и cellward check"
  wait_file "$STATE/ocsmoke/status" 100 || fail "зеркало состояния не появилось"
  ocstatus=$(cat "$STATE/ocsmoke/status")
  echo "$ocstatus"
  echo "$ocstatus" | grep -q 'backend: openconnect' || fail "в зеркале нет строки о бэкенде"
  echo "$ocstatus" | grep -q 'connected: yes' || fail "в зеркале нет connected: yes"
  "$VPN_ZONE" check ocsmoke || fail "cellward check не признал OpenConnect-зону живой"

  step "Зона OpenConnect: клиент — отдельный id без прав"
  # Клиент работает НЕ как uid 0 userns'а зоны: тот владеет всеми её
  # namespace, и клиент, которого перехватил шлюз, снял бы фильтр аплинка,
  # вошёл бы в app-ns, снял бы покрытия (ревью 2026-09-27). Его id — второй
  # subuid, без capabilities, без групп, с no_new_privs.
  OCPID=$(pgrep -f 'openconnect --protocol=anyconnect' | head -1 || true)
  [ -n "$OCPID" ] || fail "процесс openconnect не найден"
  ocsub=$(awk -F: -v u="$u" '$1 == u { print $2; exit }' /etc/subuid)
  ocid=$((ocsub + 1))
  ocuids=$(awk '/^Uid:/ { print $2, $3, $4, $5 }' "/proc/$OCPID/status")
  ocgids=$(awk '/^Gid:/ { print $2, $3, $4, $5 }' "/proc/$OCPID/status")
  echo "uid клиента: $ocuids, gid: $ocgids (subuid зоны $ocsub)"
  [ "$ocuids" = "$ocid $ocid $ocid $ocid" ] || fail "клиент OpenConnect не под своим uid: $ocuids"
  ocsubg=$(awk -F: -v u="$u" '$1 == u { print $2; exit }' /etc/subgid)
  ocgid=$((ocsubg + 1))
  [ "$ocgids" = "$ocgid $ocgid $ocgid $ocgid" ] || fail "клиент OpenConnect не под своим gid: $ocgids"
  occaps=$(awk '/^Cap(Eff|Prm|Amb):/ { print $2 }' "/proc/$OCPID/status" | sort -u)
  [ "$occaps" = "0000000000000000" ] || fail "у клиента остались capabilities: $occaps"
  grep -Eq '^NoNewPrivs:[[:space:]]+1' "/proc/$OCPID/status" || fail "клиент без no_new_privs"
  # И фильтр seccomp (2 — режим filter): блоклист песочницы вместе с запретом
  # вложенных user namespace.
  grep -Eq '^Seccomp:[[:space:]]+2' "/proc/$OCPID/status" || fail "клиент без фильтра seccomp"
  ocgroups=$(awk '/^Groups:/ { $1 = ""; print }' "/proc/$OCPID/status" | tr -d ' \t')
  [ -z "$ocgroups" ] || fail "у клиента остались дополнительные группы: $ocgroups"
  # Главное следствие: снять фильтр аплинка от ЕГО имени нельзя. nft — по
  # store-пути: $WORK закрыт (mktemp -d), и отказ exec'а выглядел бы как
  # «не смог». Ждём именно EPERM от netlink, а таблица остаётся на месте.
  NFTREAL=$(readlink -f "$NFT")
  if "$NSENTER" -U -n -t "$OCUPID" -S 1 -G 1 -- "$NFTREAL" delete table inet vpnzone \
      >"$WORK/ocnft.out" 2>&1; then
    fail "от имени клиента удалось удалить таблицу аплинка"
  fi
  cat "$WORK/ocnft.out"
  grep -q 'Operation not permitted' "$WORK/ocnft.out" \
    || fail "таблицу не удалили, но не из-за прав: $(cat "$WORK/ocnft.out")"
  in_ocup_root "$NFT" list table inet vpnzone >/dev/null \
    || fail "таблица аплинка пропала"
  echo "ok: клиент под uid $ocid без прав, фильтр аплинка ему не по силам"

  step "Зона OpenConnect: у клиента свой корень, и в нём только нужное"
  # Не «копия хоста минус список», а пустой корень плюс названное
  # (zone::client_root; второе мнение 2026-09-27): store, системные программы и
  # библиотеки, хранилище CA, несколько устройств и его каталог. Ни /home, ни
  # /run, ни /var, ни /proc — и никакого сокета ничьего демона.
  # Утилиты — по store-путям: в корне клиента нет ничего другого. Ссылка
  # buildEnv — на ОДИН уровень: `readlink -f` довёл бы до многоликого
  # `coreutils`, который без имени applet'а не знает ни `ls`, ни `test`.
  LSREAL=$(readlink "$WORK/tools/bin/ls")
  TESTREAL=$(readlink "$WORK/tools/bin/test")
  in_client() {
    "$NSENTER" -U -m -t "$OCPID" -- "$@"
  }
  ocroot=$(in_client "$LSREAL" -A /)
  echo "корень клиента: $(echo "$ocroot" | tr '\n' ' ')"
  for gone in home run var proc sys root; do
    if echo "$ocroot" | grep -qx "$gone"; then
      fail "в корне клиента есть /$gone"
    fi
  done
  if in_client "$TESTREAL" -e /nix/var/nix/daemon-socket/socket; then
    fail "клиенту виден сокет демона Nix"
  fi
  in_client "$TESTREAL" -c /dev/net/tun || fail "у клиента нет /dev/net/tun"
  in_client "$TESTREAL" -d /tmp/openconnect || fail "у клиента нет своего каталога"
  echo "ok: корень клиента — только нужное"

  step "Зона OpenConnect: смерть клиента валит зону"
  # Fail-closed: клиента убиваем, и зона обязана уйти целиком — держатель
  # видит смерть аплинка и гасит всё. Убить его можно только став root ВНУТРИ
  # userns зоны: настоящий uid процесса — это subuid, и обычным kill он не
  # достаётся (docs/GOTCHAS.md §1).
  "$NSENTER" -U -t "$OCUPID" -- kill -TERM "$OCPID" || fail "не убить openconnect"
  ocgone=""
  for _ in $(seq 1 100); do
    if [ ! -d "/proc/$OCZPID" ] && [ ! -d "/proc/$OCUPID" ]; then
      ocgone=1
      break
    fi
    sleep 0.1
  done
  [ -n "$ocgone" ] || fail "клиент убит, а namespace зоны живы — зона не fail-closed"
  echo "ok: зона ушла вместе с клиентом"

  sudo -n pkill -TERM -f "$OCSERV_CONF" 2>/dev/null || true
fi

# --- 8. Гасим и проверяем уборку ---------------------------------------------
step "Гашу держателей (TERM) и добиваю процессы зон"
for p in "${HOLDER_PIDS[@]}"; do
  kill -TERM "$p" 2>/dev/null || true
done
sleep 1
for z in "${TEST_ZONES[@]}"; do
  for f in zone.pid uplink.pid; do
    zp=$(cat "$STATE/$z/$f" 2>/dev/null || true)
    if [ -n "$zp" ] && [ -d "/proc/$zp" ]; then
      kill -TERM "$zp" 2>/dev/null || true
    fi
  done
  # то же, что в cleanup: остаток дорустовой версии, шаблон сужен до тестовых
  # зон, чтобы на рабочей машине не задеть настоящие
  pkill -TERM -f "vpn-zone-init $z\$" 2>/dev/null || true
done
HOLDER_PIDS=()

step "Проверяю, что pasta умерла вместе с зоной"
# Ищем ровно НАШУ pasta, а не любую на машине. В шлюзовой архитектуре pasta
# цепляется к АПЛИНКУ, а не к namespace приложений — по этому же номеру её
# находит и `cellward gc` (он читает /proc/N/ns/net из её cmdline).
pasta_pat="pasta --netns /proc/$UPID/ns/net"
for _ in $(seq 1 50); do
  pgrep -f "$pasta_pat" >/dev/null || break
  sleep 0.1
done
if pgrep -af "$pasta_pat"; then
  fail "pasta пережила остановку зоны"
fi
echo "ok: pasta нет"

step "СМОУК ПРОЙДЕН"
