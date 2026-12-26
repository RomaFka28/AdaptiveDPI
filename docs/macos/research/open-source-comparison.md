# Открытые реализации перехвата трафика и требования Apple к подписи/распространению на macOS

**Дата обращения ко всем источникам и локальным артефактам: 2026-12-23** (если не указано иное).

Среда локальных проверок: macOS 27.3 (сборка 26C62), Xcode 27.3. Срезы репозиториев на дату обращения:
`mitmproxy/mitmproxy_rs@059b18a` (2026-12-15), `xvzc/spoofdpi@0ba4b7b` (2026-12-13), `bol-van/zapret@5fa754d` (2026-12-06), `bol-van/zapret2@6071814` (2026-12-22).

Обозначения: **[Подтверждено]** — есть прямая цитата/файл/результат команды; **[Предположение]** — вывод, который не проверялся на практике; **[Не проверено]** — явно не исследовалось.

---

## Краткий вывод

- **[Подтверждено]** Среди трёх проектов только `mitmproxy_rs` реализует локальный перехват на macOS как полноценный **System Extension типа transparent proxy** (`NETransparentProxyProvider`, entitlement `app-proxy-provider-systemextension`) и распространяет его как **Developer ID + hardened runtime + notarized + stapled** приложение. Лицензия — MIT.
- **[Подтверждено]** `spoofdpi` — обычный локальный прокси (HTTP/SOCKS5; TUN-режим помечен экспериментальным), с перехватом через libpcap/raw sockets и root для fake-пакетов и TUN. Официальный macOS-бинарник v1.8.2 — **ad-hoc/linker-signed**, без Developer ID и нотаризации; `spctl` его отклоняет. Лицензия — Apache-2.0.
- **[Подтверждено]** `zapret` v1 поддерживает macOS лишь частично: `tpws` + PF-перенаправление под root, с опорой на `DIOCNATLOOK` из старого SDK; `dvtws`/divert на macOS непригодны, Internet Sharing не поддерживается. Лицензия — MIT (`docs/LICENSE.txt`, хотя GitHub API показывает `license: null`). `zapret2` **официально не поддерживает macOS** и объясняет почему (нет подходящего перехвата, Apple убрала ipdivert). Лицензия — MIT.
- **[Подтверждено]** По документации Apple возможности **Network extensions** и **System Extension** отмечены только для платной программы (ADP) и Developer ID, но не для бесплатного аккаунта «Apple Developer». Для System Extension вне App Store нужны: Developer ID Application, provisioning profile с включённой capability, entitlement-ы, Hardened Runtime, нотаризация через `notarytool` и stapling; профиль проверяется Gatekeeper при установке и каждом запуске.
- **[Подтверждено]** Бесплатный Apple Account даёт Personal Team в Xcode (лимиты: до 10 App ID и профили на 7 дней, до 3 устройств, до 3 приложений на устройство) и не даёт распространять приложения. Ad-hoc подпись допустима локально, но не принимается для нотаризации и отклоняется Gatekeeper при скачивании.

---

## 1. `mitmproxy/mitmproxy_rs`

### 1.1. Как устроен локальный перехват на macOS — [Подтверждено]

- Репозиторий: <https://github.com/mitmproxy/mitmproxy_rs>. В `README.md` прямо указано: «Local Redirect Mode: The ability to proxy arbitrary macOS or Windows applications by name or pid», а пакет `mitmproxy-macos` содержит macOS Network Extension; бинарная поставка отдельно, «due to code signing and notarization requirements».
- Пакет `mitmproxy-macos` (PyPI `mitmproxy-macos`, проверенная версия `0.12.16`) кладёт в приложение `Mitmproxy Redirector.app` системное расширение `org.mitmproxy.macos-redirector.network-extension.systemextension` в `Contents/Library/SystemExtensions`. Тип бандла — `SYSX`, `LSMinimumSystemVersion = 12.0`.
- Сценарий запуска (из `mitmproxy-macos/redirector/README.md` и `app.swift`):
  1. `mitmproxy_rs` копирует `Mitmproxy Redirector.app` в `/Applications` (обязательное требование для системных расширений), открывает unix-сокет и запускает helper-приложение.
  2. Helper через `SystemExtensions` вызывает `OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier:queue:)` и `OSSystemExtensionManager.shared.submitRequest(_:)`, затем ждёт активации.
  3. Helper создаёт/включает конфигурацию `NETransparentProxyManager` с `NETunnelProviderProtocol` (`providerBundleIdentifier` = id расширения, `serverAddress` = путь unix-сокета) и вызывает `startVPNTunnel()`.
  4. Расширение наследует `NETransparentProxyProvider`. В `startProxy` оно подключается к тому же unix-сокету через `NWConnection(to: .unix(path:), using: .tcp)`, принимает спецификацию перехвата по IPC (SwiftProtobuf) и применяет `NETransparentProxyNetworkSettings` с `NENetworkRule(..., protocol: .any, direction: .outbound)`.
  5. В `handleNewFlow(_:)` для каждого `NEAppProxyFlow` определяется процесс по `sourceAppAuditToken`: `audit_token_to_pid` + `proc_pidpath` (libproc, `ProcessInfoCache.swift`); если процесс/pid подходит под спецификацию, поток проксируется в unix-сокет к mitmproxy. Для TCP используется `NEAppProxyTCPFlow`, для UDP — `NEAppProxyUDPFlow`.
- **[Подтверждено локально]** Заголовки Xcode SDK (`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/System/Library/Frameworks/NetworkExtension.framework/Headers/`):
  - `NETransparentProxyProvider.h`: `API_AVAILABLE(macos(11.0))`, наследует `NEAppProxyProvider`;
  - `NETransparentProxyManager.h` и `NETransparentProxyNetworkSettings.h`: `API_AVAILABLE(macos(10.15))`;
  - `NEAppProxyProvider.h`: `API_AVAILABLE(macos(10.11), ios(9.0))`.
- Это **не TUN/packet-tunnel**: перехват идёт на уровне app proxy (TCP/UDP-потоки приложений), а не через виртуальный интерфейс. WireGuard-режим в репозитории — отдельная функция для других устройств, не локальный macOS-перехват.
- В `Info.plist` расширения для регистрации класса указано: `NetworkExtension → NEProviderClasses → com.apple.networkextension.app-proxy = <Module>.TransparentProxyProvider` и `NSSystemExtensionUsageDescription`.

### 1.2. Подпись, entitlements и распространение — [Подтверждено]

- В репозитории:
  - `ExportOptions.plist`: `method = developer-id`, `signingStyle = manual`, `teamID = S8XHQB96PW`, заданы provisioning profiles для app (`org.mitmproxy.macos-redirector`) и расширения (`org.mitmproxy.macos-redirector.network-extension`), `signingCertificate = 89AACB17...`.
  - `.github/scripts/build-macos-redirector.sh`: `xcodebuild archive` → `xcodebuild -exportArchive -exportOptionsPlist ExportOptions.plist` → `xcrun notarytool store-credentials` → `xcrun notarytool submit --wait` → `xcrun stapler staple "./build/Mitmproxy Redirector.app"`. Если ключей подписи нет, собирается unsigned-вариант.
  - `macos_redirector.entitlements` (приложение): `com.apple.developer.networking.networkextension = [app-proxy-provider-systemextension]`, `com.apple.developer.system-extension.install = true`.
  - `network_extension.entitlements` (расширение): только `com.apple.developer.networking.networkextension = [app-proxy-provider-systemextension]`.
  - `mitmproxy-macos/README.md`: «The macOS Network System Extension needs to be signed and notarized during development. You need to reconfigure the XCode project to use your own (paid) Apple Developer Account.»
- **[Подтверждено локально]** Проверка распакованного wheel `mitmproxy_macos-0.12.16-py3-none-any.whl`:
  - `codesign -dv` приложения: `Authority=Developer ID Application: Maximilian Hils (S8XHQB96PW)`, `TeamIdentifier=S8XHQB96PW`, `flags=0x10000(runtime)` (Hardened Runtime), `spctl -a -vv`: `accepted`, `source=Notarized Developer ID`.
  - Entitlements приложения: `com.apple.application-identifier`, `com.apple.developer.team-identifier`, `com.apple.developer.networking.networkextension = [app-proxy-provider-systemextension]`, `com.apple.developer.system-extension.install = true`.
  - Расширение (`...systemextension`) подписано тем же Developer ID Application, `flags=0x10000(runtime)`, его entitlements: `com.apple.application-identifier`, `com.apple.developer.team-identifier`, `com.apple.developer.networking.networkextension = [app-proxy-provider-systemextension]`.
  - `Contents/embedded.provisionprofile`: `AppIDName = Mitmproxy Redirector`, `CreationDate = 2023-08-22`, `ExpirationDate = 2041-08-17` (18 лет), в профиле те же entitlements и `application-identifier`.
  - Бинарник приложения — universal `x86_64 + arm64`.
- **[Подтверждено]** При этом последний коммит main `059b18a` (2026-12-15) называется «Drop Intel macOS (x86_64) support» и переводит сборку wheels на нативный arm64. То есть опубликованный wheel 0.12.16 ещё universal, но будущие сборки по main — arm64-only.
- Лицензия: **MIT** (`LICENSE`, Copyright (c) 2022, Fabio Valentini and Maximilian Hils). Разрешает использование, изменение и распространение при сохранении copyright/notice.

---

## 2. `xvzc/spoofdpi`

### 2.1. Платформы и подход — [Подтверждено]

- Репозиторий: <https://github.com/xvzc/spoofdpi>. Описание: «Simple and fast anti-censorship tool written in Go».
- `docs/getting-started/introduction.md`: «It runs on macOS, Linux and FreeBSD». В GitHub release v1.8.2 (2026-12-13) есть архивы `darwin_arm64` и `darwin_x86_64`.
- Сборка под macOS в `.goreleaser.yaml`: `goos: darwin`, `goarch: [amd64, arm64]`, `CGO_ENABLED=1`; `docs/getting-started/install.md` требует `libpcap` на macOS (`brew install libpcap`).
- Это **не NetworkExtension и не системное расширение**, а отдельный процесс-прокси:
  - `app-mode = "http"` (по умолчанию `127.0.0.1:8080`) или `"socks5"` (`127.0.0.1:1080`), режим `"tun"` — экспериментальный (предупреждение в `docs/user-guide/app.md`).
  - На macOS `auto-configure-network` поднимает локальный HTTP-сервер с PAC (`http://127.0.0.1:<port>/spoofdpi.pac`) и настраивает системный прокси через `networksetup` (`internal/netconfig/sysproxy_darwin.go`).
  - В TUN-режиме используется `utun` через библиотеку `golang.zx2c4.com/wireguard/tun` (`internal/proxy/tun/device_unix.go`, `TUNName = "utun"` в `netconfig_darwin.go`); `auto-configure-network` обязателен для маршрутизации в TUN.
- Стратегии обхода DPI (по `docs/user-guide/`): TLS `split-mode`, `disorder`, `fake-preflight`, `fake-stutter`, fake-data/seq/ack-offset, `fake-bad-md5sig`, QUIC и UDP desync, правила по доменам/CIDR, TTL/hop-count (`fake-ttl`), а также команды `probe` и `livetest`.
- Fake-пакеты и TUN требуют root и возможностей захвата пакетов (`docs/user-guide/tls.md`, `udp.md`, `quic.md`: «require root privileges and packet capture capabilities»); захват идёт через libpcap/gopacket.
- Это не прозрачный перехват на уровне системы: приложения должны использовать системный прокси/ PAC либо весь трафик заворачивается в TUN с правами root.

### 2.2. Подпись и лицензия — [Подтверждено]

- **[Подтверждено локально]** Бинарник из официального release `v1.8.2` (`spoofdpi_1.8.2_darwin_arm64.tar.gz`):
  - `codesign -dv --verbose=4`: `Signature=adhoc`, `flags=0x20002(adhoc,linker-signed)`, `TeamIdentifier=not set`;
  - `codesign -v` проходит, но `spctl -a -vv` возвращает `rejected` (`source=no usable signature`).
  - В release есть `checksums.txt.sigstore.json` (cosign-подпись контрольных сумм), но это не заменяет Apple Developer ID/нотаризацию.
- Лицензия: **Apache License 2.0** (`LICENSE`; также `license: Apache-2.0` в `.goreleaser.yaml` и GitHub API). При переиспользовании кода нужно сохранять лицензию и уведомления, указывать изменения; в репозитории есть отдельный `internal/dns/addrselect/LICENSE` — сторонние части требуют отдельной проверки.

---

## 3. `bol-van/zapret` и `bol-van/zapret2`

### 3.1. `zapret` v1: что реально работает на macOS/BSD — [Подтверждено]

Источник: `docs/bsd.en.md` (<https://github.com/bol-van/zapret/blob/master/docs/bsd.en.md>), лицензия `docs/LICENSE.txt`.

- Заявленная поддержка: FreeBSD 11.x+, OpenBSD 6.x+, «partially MacOS Sierra+».
- На BSD механизм перехвата — divert sockets: вместо `nfqws` собирается `dvtws`; на FreeBSD используется `ipfw` + модуль `ipdivert`, на OpenBSD — `pf` (`divert-packet`). В BSD нет аналога `connbytes`, поэтому автор предупреждает о нагрузке на CPU и рекомендует фильтры.
- **macOS-специфика (цитаты/смысл из `bsd.en.md`):**
  - divert sockets в macOS фактически ведут себя как raw sockets; `divert-packet` в `/etc/pf.conf` не работает, в `pfctl` нет divert. Автор: «`dvtws` does compile but is useless».
  - Рабочий вариант — `tpws` (userspace TCP-прокси) + PF-правила `rdr`/`route-to`. Для polling `/dev/pf` нужен root; `tpws` по умолчанию сбрасывает root, поэтому требуется `--user=root`.
  - Исходящие соединения требуют `route-to`; чтобы не было петли, root исключается из правил, но тогда «DPI bypass will not work for local requests from root».
  - В новых SDK Apple убрала `DIOCNATLOOK`; в репозитории используются определения из старого SDK (`tpws/macos/net/pfvar.h`, комментарий: «taken from an older apple SDK»). Автор: «this is not guaranteed to work in the future versions».
  - Internet Sharing не поддерживается: «If you enable internet sharing tpws stops functioning. When you disable internet sharing you may lose web site access». Исправление — `pfctl -f /etc/pf.conf`.
  - Есть отдельные предупреждения про IPv6 «secured» адреса и необходимость `net.inet6.send.opmode=0`; авто-патчинг `/etc/pf.conf` может не сработать на кастомном конфиге; устанавливается LaunchDaemon `/Library/LaunchDaemons/zapret.plist`.
- **[Подтверждено локально/по репозиторию]** В актуальном `master` (`5fa754d`, 2026-12-06, коммит «codesign») macOS-цель `make mac` собирает universal-бинарник `tpws` с `-mmacosx-version-min=10.8` и подписывает его **ad-hoc**: `codesign --force --sign - tpws`. Developer ID/нотаризации в Makefile нет. (Release-архивы v72.13 отдельно на подпись не проверялись.)
- Лицензия: **MIT** в `docs/LICENSE.txt` (Copyright (c) 2016-2024 bol-van). GitHub API для репозитория возвращает `license: null`, потому что файл лежит не в корне; ориентироваться на `docs/LICENSE.txt`. При копировании кода и заголовков нужно проверять также лицензии заимствованных файлов: например, `tpws/macos/sys/tree.h` — BSD-2-Clause, `tpws/macos/net/pfvar.h` — фрагмент старого Apple SDK без явной лицензии в файле, `tpws/andr/_musl_license.txt` — отдельная лицензия.

### 3.2. `zapret2` — [Подтверждено]

Источники: <https://github.com/bol-van/zapret2>, `docs/readme.md`, `docs/manual.md`, `docs/LICENSE.txt`.

- `docs/readme.md`: «Поддерживаются традиционные Linux-системы, FreeBSD, OpenBSD, Windows. **MacOS не поддерживается и вряд ли будет по техническим причинам**».
- `docs/manual.md`: «macOS не поддерживается по причине отсутствия подходящего средства перехвата и управления пакетами. Стандартное для BSD средство ipdivert было убрано из ядра производителем…», а также в разделе про PF: «В macOS хотя и используется pf, ipdivert из ядра убран, правила работать не будут».
- Основные цели — Linux (nftables/iptables + NFQUEUE), FreeBSD (ipfw + dvtws2), OpenBSD (pf divert-packet), Windows (WinDivert); macOS-цели и macOS init-скриптов в проекте нет.
- Лицензия: **MIT** в `docs/LICENSE.txt` (Copyright (c) 2016-2026 bol-van); как и у zapret v1, GitHub API показывает `license: null` из-за расположения файла.

### 3.3. Можно ли использовать как основу распространяемого macOS-приложения — вывод

- **[Подтверждено юридически/технически]** Лицензия MIT обоих проектов сама по себе не запрещает использовать код в проприетарном распространяемом приложении при сохранении copyright и permission notice. Но:
  - `zapret2` для macOS неприменим по заявлению автора.
  - `zapret` v1 на macOS требует root, правки PF, LaunchDaemon и опирается на устаревший/недокументированный `DIOCNATLOOK`; автор прямо предупреждает о хрупкости и возможной поломке в будущих версиях. Для тиражируемого продукта это высокий риск и плохой UX (нужен root и системный firewall), а не полноценный путь распространения.
  - В репозитории используются заимствованные заголовки (Apple SDK, BSD-2-Clause), которые нужно лицензионно проверить отдельно; MIT-файл проекта не покрывает их автоматически.
- **[Предположение]** Идеи/алгоритмы desync (набор стратегий, split/disorder/fake, работа с TTL) можно перенять и реализовать в собственном userspace-прокси или NetworkExtension, но интеграцию через PF/raw sockets и копирование старых заголовков лучше не тащить в распространяемый продукт.

---

## 4. Требования Apple

### 4.1. Что доступно бесплатно: Apple Account, Personal Team, ad-hoc — [Подтверждено]

Источники: <https://developer.apple.com/help/account/basics/about-your-developer-account>, <https://developer.apple.com/help/account/membership/programs-overview>, <https://developer.apple.com/help/account/reference/supported-capabilities-macos>.

- Бесплатный аккаунт Apple Developer (без членства в программе):
  - можно скачать Xcode и тестировать приложения на своих устройствах; в Xcode аккаунт отображается как **Personal Team**;
  - лимиты Personal Team: до **10 App IDs** (истекают через 7 дней), до **3 устройств** (истекают через 7 дней), до **3 приложений на устройство**; provisioning profiles истекают через **7 дней**, после чего требуется пересобрать и переустановить;
  - «Apple Developer: … No cost is associated with this agreement and developers can’t distribute apps».
- В таблице Apple «Supported capabilities (macOS)» столбцы: **ADP** (платная Apple Developer Program), **Developer ID** (macOS-приложения, подписанные Developer ID), **Apple Developer** (бесплатный аккаунт). Для строк **«Network extensions»** и **«System Extension»** галочки стоят только в столбцах ADP и Developer ID; в столбце Apple Developer — пусто.
- **[Подтверждено локально]** В Xcode `DVTPortalCachedPortalCapabilities.json` (`/Applications/Xcode.app/Contents/SharedFrameworks/DVTPortal.framework/Versions/A/Resources/`) у capability `NETWORK_EXTENSIONS` и `SYSTEM_EXTENSION_INSTALL` поле `validTeamTypes` содержит только `APPLE_DEVELOPER_PROGRAM`, `APPLE_DEVELOPER_ENTERPRISE_PROGRAM` (и `UNIVERSITY_PROGRAM` у Network Extensions) — бесплатного Personal Team там нет.
- Ad-hoc подпись (`codesign --sign -`) позволяет собрать/запустить локальный бинарник на своей машине, но:
  - нотаризация Apple прямо требует Developer ID-сертификат и запрещает «Mac Distribution, ad hoc, Apple Developer, or local development certificate»;
  - скачанный из интернета ad-hoc/unsigned бинарник отклоняется Gatekeeper (что и подтверждено на примере release `spoofdpi`).
- Apple допускает послабления для локальной разработки System Extension (`https://developer.apple.com/documentation/driverkit/debugging-and-testing-system-extensions`): `systemextensionsctl developer on` снимает проверку каталога, отключение SIP обходит проверки нотаризации при разработке. Но это не отменяет требование, чтобы entitlements были выданы команде; бесплатный Personal Team не входит в список команд, которым доступны Network Extensions/System Extension. После разработки проверки нужно включить обратно.
- **Итог:** собирать обычные локальные приложения бесплатно можно; распространять их и активировать Network Extension/System Extension с entitlements, выданными team, без платной программы Apple Developer Program нельзя (подтверждено таблицей capability и документацией Apple).

### 4.2. Распространение System Extension вне App Store — [Подтверждено]

Источники: entitlement-документация Apple, <https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers>, <https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution>, <https://developer.apple.com/help/account/certificates/developer-id-certificates/>.

Чек-лист для transparent proxy system extension (вариант, который использует mitmproxy_rs):

1. **Сертификат:** Developer ID Application (не Mac Distribution / Apple Development / ad hoc). Сертификаты Developer ID создаются в Certificates, Identifiers & Profiles (роль Account Holder); их выпускают до 5 Application и 5 Installer.
2. **Capability и provisioning profile:**
   - В Certificates, Identifiers & Profiles включить capability **Network Extension** для Developer ID–подписанного приложения (App ID), создать новый provisioning profile и скачать его;
   - в Xcode включить manual signing, выбрать профиль и сертификат;
   - для внешнего распространения Apple описывает именно этот путь для entitlement `com.apple.developer.networking.networkextension`.
   - Developer ID provisioning profile, выпущенный после 2017-02-22, действует 18 лет; если приложение использует такой профиль, Gatekeeper проверяет его при установке и **при каждом запуске**; истёкший профиль → приложение не запустится.
3. **Entitlements (имена проверены):**
   - В **приложении-хосте**: `com.apple.developer.system-extension.install = true` (Boolean; macOS 10.15+). Документация: «Add this entitlement for all system extension types».
   - В **system extension**: `com.apple.developer.networking.networkextension` = array; для Developer ID–подписанного системного расширения transparent proxy — значение `app-proxy-provider-systemextension` («The APIs you use to proxy TCP and UDP connections, when signed with a Developer ID profile»).
   - В Apple-документации перечислены и парные значения для других типов: `dns-proxy-systemextension`, `content-filter-provider-systemextension`, `packet-tunnel-provider-systemextension`; обычные (`app-proxy-provider`, `packet-tunnel-provider`, `content-filter-provider`, `dns-proxy`) — для App Extension/App Store-сценариев.
   - В `Info.plist` расширения: `NSSystemExtensionUsageDescription` и `NetworkExtension → NEProviderClasses → com.apple.networkextension.app-proxy = <класс>`, `CFBundlePackageType = SYSX`.
   - Фактический подписанный mitmproxy-артефакт подтверждает именно такую комбинацию: app — `system-extension.install=true` + `networkextension=[app-proxy-provider-systemextension]`; extension — только `networkextension=[app-proxy-provider-systemextension]`; provisioning profile содержит те же значения.
4. **Размещение и активация:**
   - расширение лежит в `MyApp.app/Contents/Library/SystemExtensions`, само приложение — в каталоге `Applications`;
   - активация через `OSSystemExtensionRequest`/`OSSystemExtensionManager` из SystemExtensions framework;
   - система проверяет код-подпись, соответствие entitlements выданным команде, совпадение identifier в запросе и бандле, уникальность identifier.
5. **Hardened Runtime:** включить для приложения и исполняемых целей (обязательное условие нотаризации). В проверенном mitmproxy binary выставлен флаг `runtime`.
6. **Нотаризация:**
   - с 2023-11-01 Apple не принимает загрузки от `altool`/Xcode 13 и старше — нужен `notarytool` (или Xcode 14+);
   - все исполняемые файлы должны иметь валидную подпись; использовать Developer ID application/kernel extension/system extension/installer сертификат; включить Hardened Runtime; включить secure timestamp; не включать `com.apple.security.get-task-allow = true`; линковаться с macOS 10.9+ SDK; entitlements — валидный XML/ASCII;
   - начиная с macOS 10.15 всё ПО, собранное после 2019-06-01 и распространяемое с Developer ID, должно быть нотаризовано. Начиная с macOS 10.14.5 софт с новым Developer ID-сертификатом и все новые/обновлённые kernel extensions должны быть нотаризованы для запуска.
7. **Stapling:** нотаризация выдаёт ticket; Apple предлагает прикрепить его к приложению (`xcrun stapler staple`), чтобы Gatekeeper мог проверить билет офлайн; mitmproxy-скрипт делает `notarytool submit --wait` и затем `stapler staple`.
8. **API-доступность (из локальных заголовков Xcode SDK):** `NETransparentProxyProvider` — macOS 11.0+; `NETransparentProxyManager`/`NETransparentProxyNetworkSettings` — macOS 10.15+; `NEAppProxyProvider` — macOS 10.11+. Mitmproxy-приложение дополнительно требует macOS 12+.

### 4.3. Где именно проверены имена entitlement-ов и API — [Подтверждено]

- Apple docs:
  - `com.apple.developer.networking.networkextension`: <https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension>;
  - `com.apple.developer.system-extension.install`: <https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.system-extension.install>.
- Локальный Xcode:
  - шаблоны `.../Xcode/Templates/Project Templates/macOS/Application Extension/Network Extension.xctemplate/___PACKAGENAMEASIDENTIFIER___.entitlements` и `.../macOS/System Extension/Network Extension.xctemplate/...` подтверждают ключ `com.apple.developer.networking.networkextension` и значения `packet-tunnel-provider`, `app-proxy-provider`, `content-filter-provider`, `dns-proxy`;
  - `DVTPortalCachedPortalCapabilities.json` подтверждает `profileKey = com.apple.developer.networking.networkextension`, `com.apple.developer.system-extension.install` и допустимые типы команд;
  - заголовки `NetworkExtension.framework/Headers` подтверждают классы и версии доступности.
- Фактический подписанный бинарник mitmproxy_macos 0.12.16 (`codesign -d --entitlements - --xml`, `security cms -D -i Contents/embedded.provisionprofile`) подтверждает значение `app-proxy-provider-systemextension` и `system-extension.install = true`. В Xcode-шаблонах значения `*-systemextension` не перечислены — для них опорой служат документация Apple и реальный подписанный артефакт.

---

## 5. Сравнительная таблица

| Решение | Лицензия | Механизм на macOS | Apple API / entitlements | Права/доступ | Подпись и распространение | Как основа для продукта |
|---|---|---|---|---|---|---|
| **mitmproxy_rs** | MIT | Helper app + `NETransparentProxyProvider` system extension; IPC по unix-сокетам; фильтрация по pid/path | `com.apple.developer.networking.networkextension = [app-proxy-provider-systemextension]`; `com.apple.developer.system-extension.install = true`; SystemExtensions framework | Активация пользователем через системный запрос; root не требуется | Developer ID Application, Hardened Runtime, provisioning profile, notarized, stapled (проверено на wheel 0.12.16) | **Да** (MIT + архитектура, проверенная Apple-механизмами); нельзя переиспользовать чужой Team ID/сертификат |
| **spoofdpi** | Apache-2.0 | Локальный HTTP/SOCKS5-прокси; PAC + `networksetup`; экспериментальный TUN (`utun` через wireguard/tun); fake-пакеты через pcap/raw | NetworkExtension нет | Обычный процесс; fake-пакеты и TUN требуют root и packet capture | v1.8.2 macOS binary — ad-hoc/linker-signed, без Team ID; `spctl` rejected | **Частично**: идеи стратегий и probe (Apache-2.0 с уведомлениями); как модель распространения — нет |
| **zapret v1** | MIT (`docs/LICENSE.txt`) | `tpws` + PF `rdr`/`route-to`; root; `dvtws` на macOS непригоден; `DIOCNATLOOK` из старого SDK | NetworkExtension нет | root для `/dev/pf`, `--user=root`; Internet Sharing не поддерживается | `make mac` подписывает `tpws` ad-hoc; нотаризации/Developer ID в сборке нет | **Нет для продукта**; можно брать идеи desync с учётом MIT и копирайта |
| **zapret2** | MIT (`docs/LICENSE.txt`) | **macOS не поддерживается** (нет подходящего перехвата, ipdivert удалён Apple) | — | — | — | **Нет** (только Linux/FreeBSD/OpenBSD/Windows) |
| **Собственное System Extension** (рекомендуемый путь) | зависит от кода | `NETransparentProxyProvider` + свой helper/прокси | Те же entitlement-ы Apple; нужен свой Team ID, профиль, сертификат | Активация пользователем; без root | Developer ID + Hardened Runtime + notarytool + stapler | **Да**, но требует платной Apple Developer Program и соблюдения Apple-требований |

---

## 6. Что стоит перенять и что нельзя копировать без проверки

### Стоит перенять

- **Из mitmproxy_rs (MIT):** архитектуру «приложение-хост в `/Applications` + system extension transparent proxy + IPC по unix-сокетам + атрибуция потока по audit token/pid», а также процесс сборки: manual Developer ID signing, профили для app и extension, Hardened Runtime, `notarytool`, `stapler`, проверку через `spctl`/`codesign`. Код можно использовать при сохранении MIT copyright/notice.
- **Из spoofdpi (Apache-2.0):** набор стратегий (TLS split/disorder/fake-preflight, QUIC/UDP, fake TTL, правила по доменам/CIDR), идею диагностических команд `probe`/`livetest` и PAC-режим как fallback для обычного пользовательского прокси. При копировании кода — сохранить Apache-2.0, уведомления и отметить изменения.
- **Из zapret (MIT):** отдельные идеи пакетной модификации и стратегий (не PF/root-интеграцию), с сохранением MIT notice и проверкой лицензий заимствованных файлов.

### Нельзя копировать/использовать без проверки

- **Чужие сертификаты, Team ID, provisioning profiles и signing identity** (например, `S8XHQB96PW` из mitmproxy). Для своего продукта нужны собственный Developer ID Application, собственный App ID/профиль с включённой Network Extension capability и свои entitlements.
- **Сами по себе строки entitlement-ов не дают прав:** `app-proxy-provider-systemextension` и `system-extension.install` должны быть выданы вашей команде через provisioning profile; иначе активация system extension не пройдёт проверки Apple.
- **`spoofdpi`:** без соблюдения Apache-2.0 (лицензия, NOTICE/уведомления, отметка изменений); отдельные подкомпоненты имеют свои лицензии (например, `internal/dns/addrselect/LICENSE`). Его модель поставки (ad-hoc tar) не подходит для Gatekeeper-совместимого распространения.
- **`zapret`:** без сохранения MIT copyright/notice; **нельзя автоматически считать MIT-покрытием** файлы `tpws/macos/net/pfvar.h` (фрагмент старого Apple SDK без явной лицензии) и `tpws/macos/sys/tree.h` (BSD-2-Clause), а также `tpws/andr/_musl_license.txt`. Нужен отдельный лицензионный аудит этих заголовков/файлов.
- **`zapret2`:** как macOS-основу использовать нельзя — автор прямо заявляет об отсутствии поддержки macOS.
- **Не переносить в продукт** обходы проверок Apple (`systemextensionsctl developer on`, отключение SIP) как часть поставки: Apple разрешает их только для локальной разработки и требует включить проверки обратно перед релизом.

> Это технический обзор, а не юридическая консультация; условия MIT/Apache-2.0 и Apple Developer Program License Agreement стоит проверить с юристом перед релизом.

---

## 7. Источники (все открыты 2026-12-23)

### Проекты и пакеты

- mitmproxy_rs: <https://github.com/mitmproxy/mitmproxy_rs> (README, `LICENSE`, `mitmproxy-macos/README.md`, `mitmproxy-macos/redirector/README.md`, `redirector/ExportOptions.plist`, `.github/scripts/build-macos-redirector.sh`, `network-extension/TransparentProxyProvider.swift`, `macos-redirector/app.swift`, `network-extension/ProcessInfoCache.swift`, `network-extension/Info.plist`, `network-extension/network_extension.entitlements`, `macos-redirector/macos_redirector.entitlements`; коммит `059b18a29fc13fcec5358afc637053df3f24ccd7`).
- PyPI `mitmproxy-macos` 0.12.16: <https://pypi.org/pypi/mitmproxy-macos/json>; wheel: <https://files.pythonhosted.org/packages/7f/57/fecefcff11ea01f31b4cfcae3a2b7862d8a6cbf9a93b8f91bc6bbea535bc/mitmproxy_macos-0.12.16-py3-none-any.whl>.
- spoofdpi: <https://github.com/xvzc/spoofdpi> (`README.md`, `LICENSE`, `.goreleaser.yaml`, `go.mod`, `docs/getting-started/introduction.md`, `docs/getting-started/install.md`, `docs/user-guide/app.md`, `docs/user-guide/tls.md`, `docs/user-guide/udp.md`, `docs/user-guide/quic.md`, `internal/netconfig/sysproxy_darwin.go`, `internal/netconfig/netconfig_darwin.go`, `internal/proxy/tun/device_unix.go`; коммит `0ba4b7b1268803c25b0ae6d2f059ea159290fe3a`).
- Release spoofdpi v1.8.2: <https://github.com/xvzc/spoofdpi/releases/tag/v1.8.2>; артефакт `spoofdpi_1.8.2_darwin_arm64.tar.gz`.
- zapret: <https://github.com/bol-van/zapret>; `docs/bsd.en.md` <https://github.com/bol-van/zapret/blob/master/docs/bsd.en.md>; `docs/readme.en.md`; `docs/LICENSE.txt`; `tpws/Makefile`; `tpws/macos/net/pfvar.h`; `tpws/macos/sys/tree.h`; коммит `5fa754d03113d290e6ce30dc9d0d08aa9d481612`.
- zapret2: <https://github.com/bol-van/zapret2>; `docs/readme.md`; `docs/manual.md`; `docs/LICENSE.txt`; коммит `60718142ffca117b657e72d964ba91694a9ab5a2`.

### Apple

- Developer account overview: <https://developer.apple.com/help/account/basics/about-your-developer-account>
- Programs overview: <https://developer.apple.com/help/account/membership/programs-overview>
- Supported capabilities (macOS): <https://developer.apple.com/help/account/reference/supported-capabilities-macos>
- Developer ID certificates: <https://developer.apple.com/help/account/certificates/developer-id-certificates/> (редирект с <https://developer.apple.com/support/developer-id/>)
- Entitlement `com.apple.developer.networking.networkextension`: <https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension>
- Entitlement `com.apple.developer.system-extension.install`: <https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.system-extension.install>
- Installing System Extensions and Drivers: <https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers>
- Debugging and testing system extensions: <https://developer.apple.com/documentation/driverkit/debugging-and-testing-system-extensions>
- Notarizing macOS software before distribution: <https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution>
- NETransparentProxyProvider: <https://developer.apple.com/documentation/networkextension/netransparentproxyprovider>
- NETransparentProxyManager: <https://developer.apple.com/documentation/networkextension/netransparentproxyManager>
- NETransparentProxyNetworkSettings: <https://developer.apple.com/documentation/networkextension/netransparentproxynetworksettings>

### Локальные проверки

- `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/System/Library/Frameworks/NetworkExtension.framework/Headers/` (`NETransparentProxyProvider.h`, `NETransparentProxyManager.h`, `NETransparentProxyNetworkSettings.h`, `NEAppProxyProvider.h`).
- Шаблоны Xcode: `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/Library/Xcode/Templates/Project Templates/macOS/Application Extension/Network Extension.xctemplate/` и `.../macOS/System Extension/Network Extension.xctemplate/`.
- `/Applications/Xcode.app/Contents/SharedFrameworks/DVTPortal.framework/Versions/A/Resources/DVTPortalCachedPortalCapabilities.json`.
- `codesign -dv --verbose=4`, `codesign -d --entitlements - --xml`, `spctl -a -vv`, `security cms -D -i Contents/embedded.provisionprofile` для распакованных `mitmproxy_macos-0.12.16` и `spoofdpi_1.8.2_darwin_arm64`.

---

## 8. Границы достоверности / что не проверялось

- **[Не проверено]** Я не собирал и не запускал `mitmproxy_rs`, `spoofdpi`, `zapret`/`zapret2` и не активировал system extension на этой машине; выводы о механизмах основаны на исходниках, документации и проверке подписанных артефактов.
- **[Не проверено]** Не проверялась компиляция `zapret` под текущий Xcode 27.3 и работоспособность `DIOCNATLOOK`-обхода на macOS 27.3; в документе приведено предупреждение автора о хрупкости.
- **[Не проверено]** Не проверялась подпись/нотаризация release-архивов `zapret` v72.13; проверен только Makefile текущего master, где используется ad-hoc `codesign --sign -`.
- **[Не проверено]** Не проверялись условия Apple для App Store (в том числе VPN/Network Extension review guidelines) и корпоративные/enterprise-программы; рассмотрен сценарий spread вне App Store через Developer ID.
- **[Не проверено]** Не проводился полный аудит лицензий всех файлов и зависимостей (включая `epoll-shim`, `_musl_license.txt`, заголовки Apple SDK); выводы по MIT/Apache-2.0 относятся к лицензиям проектов в целом, а не заменяют юридическую проверку.
- **[Предположение]** Утверждение, что бесплатный Personal Team не сможет активировать Network Extension/System Extension даже при отключении SIP, основано на таблице capability Apple, локальном Xcode cache и описании проверки entitlements; прямого эксперимента на бесплатном аккаунте не было. Отключение SIP/developer mode описано Apple только как инструмент локальной разработки и не рассматривается как разрешённый способ поставки.