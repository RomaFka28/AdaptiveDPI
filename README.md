<div align="center">

<img src="docs/assets/logo.png" alt="AdaptiveDPI" width="112" />

<h1>AdaptiveDPI</h1>

<p>
  <strong>Локальный обход DPI-блокировок для Windows и macOS на Rust</strong><br />
  YouTube, Discord, Roblox и X работают напрямую — без VPN, чужих серверов и подмены сертификатов.
</p>

<p>
  <a href="https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/RomaFka28/AdaptiveDPI/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI" /></a>
  <a href="https://github.com/RomaFka28/AdaptiveDPI/releases/latest"><img src="https://img.shields.io/github/v/release/RomaFka28/AdaptiveDPI?style=for-the-badge&logo=github&logoColor=white&color=0ea5e9&label=Release" alt="Release" /></a>
  <a href="https://github.com/RomaFka28/AdaptiveDPI/releases"><img src="https://img.shields.io/github/downloads/RomaFka28/AdaptiveDPI/total?style=for-the-badge&color=10b981&label=Downloads" alt="Downloads" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/RomaFka28/AdaptiveDPI?style=for-the-badge&color=6366f1&label=License" alt="License: MIT" /></a>
</p>

<p>
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon-111827?style=flat-square&logo=apple&logoColor=white" alt="macOS 14+ Apple Silicon" />
  <img src="https://img.shields.io/badge/Rust-Native%20Service-F97316?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
</p>

<p>
  <a href="https://romafka28.github.io/AdaptiveDPI-site/">Сайт</a> ·
  <a href="#установка">Скачать</a> ·
  <a href="#возможности">Возможности</a> ·
  <a href="#windows-1011-x64">Windows</a> ·
  <a href="#macos-apple-silicon-macos-140">macOS</a> ·
  <a href="#как-подключить-clash-verge">Clash Verge</a> ·
  <a href="#диагностика">Диагностика</a> ·
  <a href="#english">English</a>
</p>

</div>

---

### Приложение для Windows

<div align="center">
  <img src="docs/assets/windows-overview.png" alt="AdaptiveDPI v1.2.2 в Windows (интерфейс Aurora Silk). Вкладка «Обзор» со статусом защиты сети, голоса и игр, DNS, Clash Verge, автозапуском и проверкой сайтов и доменов." width="860" />
  <br />
  <sub><em>Вкладка «Обзор» в новом интерфейсе Aurora Silk (Windows, ~32 МБ ОЗУ, 0% GPU).</em></sub>
</div>

<br />

> [!IMPORTANT]
> AdaptiveDPI — **не VPN** и не инструмент анонимности. Трафик обрабатывается локально на вашем устройстве, не проходит через чужие серверы и не скрывает ваш IP-адрес.

---

## Возможности

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>🛡️ Локально и напрямую</strong><br />
      Работает напрямую через WinDivert 2.2.2 на Windows и нативное приложение в строке меню на macOS. Без TLS MITM и чужих прокси.
    </td>
    <td width="50%" valign="top">
      <strong>⚡ Автономная служба и лёгкий GUI</strong><br />
      Служба на Rust работает в фоне и уходит в fail-open при ошибке. Новый интерфейс Aurora Silk (CPU-рендерер, Windows Mica) потребляет ~32 МБ ОЗУ и 0% GPU — работает даже без драйверов OpenGL/DirectX.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>🧩 Совместная работа с Clash Verge</strong><br />
      В 2 клика добавляет правила <code>DIRECT</code> для доменов AdaptiveDPI с резервной копией <code>.adpi-backup</code>, сохраняя ваши прокси и секреты.
    </td>
    <td width="50%" valign="top">
      <strong>🎮 Голос, игры и защита DNS</strong><br />
      Отдельная обработка UDP для Discord и Roblox, а также сверка системного DNS с DNS over HTTPS для доменов из <code>[dns_pin]</code>.
    </td>
  </tr>
</table>

---

## Установка

| Система | Файлы | Инструкция |
| --- | --- | --- |
| **Windows 10/11 x64** | [AdaptiveDPI-Setup.exe][setup] · [SHA-256][checksums] | [Установить в Windows](#установка-и-первый-запуск) |
| **macOS 14+ · Apple Silicon** | [ZIP для arm64][mac-zip] · [SHA-256][mac-sums] | [Установить на Mac](#установка-на-mac) |

---

## Windows 10/11 x64

### Установка и первый запуск

1. Скачайте [AdaptiveDPI-Setup.exe][setup] и [checksums.txt][checksums] из одного выпуска. В папке загрузки откройте PowerShell и вычислите контрольную сумму установщика:

   ```powershell
   Get-FileHash .\AdaptiveDPI-Setup.exe -Algorithm SHA256
   ```

2. Сравните значение `Hash` с контрольной суммой `AdaptiveDPI-Setup.exe` в `checksums.txt`. Если они совпали, запустите установщик и подтвердите запрос прав администратора.
3. Установщик запустит службу и откроет окно AdaptiveDPI. Позже приложение можно открыть с рабочего стола или из меню «Пуск».
4. На вкладке **«Обзор»** нажмите **«Проверить сайты»**. Если видите сообщение «Служба недоступна», [проверьте её в Windows](#если-служба-недоступна).

### Как пользоваться приложением

| Задача | Что нажать |
| --- | --- |
| **Проверить доступность сайтов** | **Обзор → Проверить сайты**. Внизу окна появятся результаты для каждого сервиса. |
| **Проверить один домен** | **Обзор → Проверка одного домена**: введите домен (например, `youtube.com`) и нажмите **«Проверить домен»**. |
| **Сделать паузу** | На вкладке **«Обзор»** нажмите **«Приостановить защиту»**. Для продолжения нажмите **«Возобновить защиту»**. |
| **Включить автозапуск с Windows** | Нажмите **«Включить»** / **«Выключить»** в карточке **«Автозапуск с Windows»** на вкладке **«Обзор»** или в **«Настройках»**. |
| **Проверить настройки для сервиса** | На вкладке **«Подбор»** выберите сервис и нажмите **«Запустить подбор»**. Проверка занимает около минуты на один сервис. Парное сравнение до/после позволяет безопасно применить результат прямо из GUI (при регрессии кнопка блокируется). |
| **Добавить свои домены** | В разделе **«Настройки» → «Свои домены»** добавьте правила, которые сохраняются при обновлении. |
| **Проверить выбор стратегии** | На вкладке **«Для профи»** найдите нужный домен, посмотрите столбцы **«Стратегия»** и **«Причина»** и раскройте строку Verdict Board для подробностей. |
| **Использовать вместе с Clash Verge** | Откройте **«Clash Verge»** и [проверьте активный профиль](#как-подключить-clash-verge). |

> [!TIP]
> AdaptiveDPI работает по принципу «включил и забыл»: в Windows нет иконки в системном трее, тумблера `[voice]` и окна подтверждения при закрытии — окно закрывается сразу, а служба продолжает работать в фоне. Если при запуске подбора, приостановке или возобновлении защиты появляется ошибка доступа, откройте AdaptiveDPI от имени администратора.

### Как подключить Clash Verge

1. На вкладке **«Clash Verge»** нажмите **«Проверить»**. Сверьте имя найденного профиля. При необходимости нажмите **«Выбрать файл...»** и укажите нужный файл YAML.
2. Нажмите **«Добавить правила в файл»**. При первой правке AdaptiveDPI создаст рядом с профилем резервную копию `.adpi-backup`, затем добавит правила `DIRECT` для своих доменов.
3. В самом Clash Verge откройте **«Профили»** и обновите изменённый профиль.

Чтобы убрать правила AdaptiveDPI, нажмите **«Отменить изменения»** и снова обновите профиль в Clash Verge.

### Если служба недоступна

1. На вкладке **«Обзор»** или в **«Настройках»** нажмите **«Запустить службу»** (подтвердите запрос UAC).
2. Если запустить из GUI не удалось, нажмите **Win + R**, введите `services.msc`, найдите службу **AdaptiveDPI** и нажмите **«Запустить»**.
3. Вернитесь на вкладку **«Обзор»** и нажмите **«Обновить статус»** в левой панели.

Отложенный автозапуск (`Delayed Auto-Start`) можно включить или выключить прямо в GUI (карточка **«Автозапуск с Windows»** на вкладке **«Обзор»** или в **«Настройках»**), либо через свойства службы в `services.msc`.

### Обновление

Самый простой способ — прямо из приложения: откройте **«Настройки» → «Проверить обновления»** (при выходе новой версии кнопка обновления также появляется в боковой панели). Подпись релиза проверяется автоматически по закреплённому ключу P-256.

Начиная с `v1.2.2`, CLI-обновление (`adpi-cli update`) использует защищённую передачу эстафеты `update --apply-staged`: старый `adpi-cli` скачивает и проверяет подпись релиза, а проверку и слияние TOML с атомарной заменой файлов выполняет уже новый `staged\adpi-cli.exe` (с откатом при сбое).

Также всегда можно скачать [новый установщик][setup], проверить его контрольную сумму и запустить поверх существующей установки — существующие файлы TOML при этом сохраняются. При ручных правках `domains.toml` и `strategies.toml` перед обновлением сохраните их копии.

### Удаление

Перед удалением сохраните копию нужных настроек из `%ProgramData%\AdaptiveDPI`. Программа удалит их вместе со службой.

Откройте **«Параметры» → «Приложения»**, найдите **AdaptiveDPI** и нажмите **«Удалить»**. В меню «Пуск» также есть ярлык **«Удалить AdaptiveDPI»**.

### Диагностика

Если проблема сохраняется после проверки сайтов, нажмите **«Скопировать отчёт»** в левой панели. Отчёт формируется через единый allowlist-редактор (`SanitizeMode::Public`) и сразу копируется в буфер обмена (внизу окна появится уведомление-тост); перед [отправкой](CONTRIBUTING.md#отправка-дампов) убедитесь, что в нём нет личных данных.

Журнал службы находится в `%ProgramData%\AdaptiveDPI\logs\adaptivedpi.log`. Для подробной проверки откройте PowerShell и перейдите в каталог службы:

```powershell
Set-Location "$env:ProgramFiles\AdaptiveDPI\service"
```

| Команда PowerShell | Результат |
| --- | --- |
| `.\adpi-cli.exe status --json` | Версия службы, состояние обработки и счётчики |
| `.\adpi-cli.exe doctor --local` | Состояние системы, даже если служба остановлена |
| `.\adpi-cli.exe diagnose --suite` | Результаты проверки сайтов по отдельности |
| `.\adpi-cli.exe log-tail 200` | Последние 200 строк журнала |
| `.\adpi-cli.exe doctor --issue` | Краткий отчёт для GitHub Issue |

Если у вас есть исходники, [скрипт диагностики](scripts/collect-diag.ps1) соберёт результаты проверок и последние 200 строк журнала в один файл в `%TEMP%`. Запустите скрипт из корня репозитория и проверьте файл перед публикацией:

```powershell
powershell -NoProfile -File .\scripts\collect-diag.ps1
```

### Пример проверки сайтов

В Томске 29 декабря 2026 года в сети ЭР-Телеком (AS56981) на Windows сравнили результаты `diagnose --suite --json` при остановленной и запущенной службе:

| Результат | Служба остановлена | Служба запущена |
| --- | ---: | ---: |
| **Успешные проверки** | 2 из 5 | **5 из 5** |
| **Время всей проверки** | 26,4 с | **2,9 с** |
| **Время TLS-проверки YouTube, Discord и X** | 7,0–7,8 с | **0,29–0,37 с** |

*Результаты относятся к этой сети. Измеряли доступность сайтов и время установления соединения; скорость загрузки файлов не проверяли.*

---

## Для опытных пользователей Windows

### Команды adpi-cli

Откройте PowerShell от имени администратора и выполните команды ниже. Первая откроет каталог службы, вторая покажет справку:

```powershell
Set-Location "$env:ProgramFiles\AdaptiveDPI\service"
.\adpi-cli.exe --help
```

Для запуска команды добавьте аргументы из таблицы после `.\adpi-cli.exe`. Проверки и сбор отчётов описаны в разделе [«Диагностика»](#диагностика).

| Аргументы | Действие |
| --- | --- |
| `calibrate --service discord` | Пробный подбор для Discord. Доступны также `youtube`, `roblox`, `x` и `all` |
| `clash status` / `clash patch` / `clash restore` | Проверка профиля Clash Verge, добавление или удаление правил AdaptiveDPI |
| `domains list --selection` | Домены с данными о выборе стратегии |
| `pause` / `resume` | Пауза и возобновление обработки |
| `autostart status` / `autostart enable` / `autostart disable` | Проверка, включение и отключение отложенного запуска службы |
| `update --check` / `update --recover` | Проверка версии или восстановление прерванного обновления |

На вкладке **«Подбор»** можно посмотреть результат без изменения настроек. Чтобы применить настройки для Discord, запустите новую проверку в PowerShell — программа запросит подтверждение перед записью результата:

```powershell
.\adpi-cli.exe calibrate --service discord --ask-apply
```

### Конфигурация

Служба хранит настройки в `%ProgramData%\AdaptiveDPI`. В [папке config](config) лежат примеры файлов из комплекта поставки:

| Файл | Назначение |
| --- | --- |
| `service.toml` | Фильтры трафика, параметры службы, голос и игры, DNS |
| `domains.toml` | Правила для доменов и групп сервисов, исключения и порядок стратегий |
| `domains.user.toml` | Пользовательские правила, которые сохраняются при обновлении |
| `strategies.toml` | Параметры стратегий |

Сохраните копию файлов перед правкой. Затем в PowerShell из каталога службы выполните команды ниже — настройки применятся, если проверка пройдёт успешно:

```powershell
$config = Join-Path $env:ProgramData 'AdaptiveDPI'
.\adpi-cli.exe config validate $config
if ($LASTEXITCODE -eq 0) {
    .\adpi-cli.exe config apply $config
}
```

Если служба вернёт `capture.restart_required`, перезапустите её через [«Службы» Windows](#если-служба-недоступна). Если после правки программа перестала запускаться, см. [инструкцию по восстановлению](docs/config-recovery.md).

### Ручная установка службы

Для установки службы без графического приложения см. [состав пакета и команды управления](installer/README.portable.md#команды-управления). Для установки с приложением и ярлыками используйте [AdaptiveDPI-Setup.exe][setup].

### Сборка из исходников

Установите набор инструментов из [rust-toolchain.toml](rust-toolchain.toml) с целевой платформой `x86_64-pc-windows-gnu`. Минимальная версия Rust указана в [Cargo.toml](Cargo.toml). Выполните команды из корня репозитория:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo test --workspace --locked --target x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-pc-windows-gnu
```

Для сборки установщика задайте в `ADPI_WINDIVERT_PACKAGE` путь к официальному ZIP-архиву WinDivert 2.2.2. [Скрипт сборки](scripts/release.ps1) проверит SHA-256 по [контрольной сумме из репозитория](installer/windivert-trust.json).

---

## macOS (Apple Silicon, macOS 14.0+)

AdaptiveDPI работает из строки меню Mac. Для запуска нужен Mac с процессором Apple Silicon. Сборка пока без подписи и нотариального заверения Apple.

### Установка на Mac

Откройте Терминал и скачайте [скрипт установки](macos/scripts/install.sh):

```sh
curl -fsSL https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/macos/scripts/install.sh -o AdaptiveDPI-install.sh
```

Просмотрите скачанный файл и запустите его для установки [последнего выпуска][latest]:

```sh
sh AdaptiveDPI-install.sh
```

Скрипт загружает архив, сверяет SHA-256 и обновляет `/Applications/AdaptiveDPI.app`. Он снимает карантин macOS (`xattr -cr`) и сохраняет настройки в `~/Library/Application Support/AdaptiveDPI`.

Для ручной установки скачайте [ZIP][mac-zip] и [контрольные суммы][mac-sums] из одного выпуска. Сверьте SHA-256, распакуйте архив и перенесите **AdaptiveDPI.app** в папку «Программы». См. [первый запуск на Mac](#первый-запуск-на-mac).

### Первый запуск на Mac

Откройте **AdaptiveDPI** из папки «Программы». При ручной распаковке ZIP можно заранее снять карантин командой `xattr -dr com.apple.quarantine /Applications/AdaptiveDPI.app`. Если macOS запросит подтверждение для неподписанного приложения, проверьте источник архива и его SHA-256. Для сборки, которой вы доверяете, следуйте [инструкции Apple по первому запуску](https://support.apple.com/ru-ru/102445) в разделе **«Системные настройки» → «Конфиденциальность и безопасность»**.

**Самостоятельный режим**

1. Нажмите значок AdaptiveDPI в строке меню и выберите **«Режим: Самостоятельно»**.
2. Нажмите **«Включить прокси»**. Чтобы завершить работу, выберите **«Остановить прокси»**.

**С Clash Verge**

1. На вкладке **«Clash Verge»** нажмите **«Настроить мой конфиг (.yaml)...»** и выберите локальный YAML-файл своего профиля.
2. Сохраните файл `ClashVerge-AdaptiveDPI.yaml`, импортируйте его в Clash Verge и выберите этот профиль.
3. В AdaptiveDPI откройте **«Обзор»** и выберите режим **«С Clash Verge»**. Если прокси остановлен, нажмите **«Включить»**.

### Диагностика на Mac

Здесь перечислены возможности встроенной диагностики. Голосовую связь Discord и игровое соединение Roblox нужно проверять отдельно:

| Сервис | TCP / Web | UDP |
| --- | --- | --- |
| YouTube (`www.youtube.com`) | direct / passthrough | QUIC/UDP не модифицируется |
| Discord (`discord.com`) | Web/TLS direct | голосовой UDP не поддерживается |
| Roblox (`www.roblox.com`) | Web/API direct | игровой UDP не поддерживается |
| Roblox Studio (`create.roblox.com`) | Web/API direct | не проверялось |
| GitHub (`github.com`) | direct / passthrough | не требуется |

К сообщению о проблеме приложите снимок экрана «Диагностика» или «Журнал», версию сборки из нижней части окна и вывод команд `sw_vers` и `uname -m`. Перед отправкой удалите личные данные. Журнал хранится в памяти приложения.

### Удаление на Mac

Если вы добавляли правила для `/etc/hosts`, откройте в приложении **«Правила» → «Очистить /etc/hosts»**. Затем запустите [скрипт удаления](macos/scripts/uninstall.sh) из корня репозитория:

```sh
sh macos/scripts/uninstall.sh --apply
```

По умолчанию скрипт сохраняет пользовательские настройки. Чтобы удалить и их, добавьте `--purge-config`. Для предварительного просмотра списка файлов запустите скрипт без `--apply`.

### Сборка для macOS

Выполните эти команды из корня репозитория. Готовое приложение появится в `target/mac-app/AdaptiveDPI.app`:

```sh
sh macos/check-offline.sh
sh macos/check-packet-offline.sh
sh macos/scripts/build-app.sh
```

[Результаты проверок и ограничения macOS](docs/macos/STATUS.md) · [Сборка приложения](docs/macos/BUILD_AND_SIGN.md)

---

## Как это работает

В Windows служба AdaptiveDPI перехватывает пакеты с помощью WinDivert. Она работает в фоне, даже когда окно закрыто. После выхода из сна или смены сети служба проверяет соединение заново.

- **Сеть.** Для доменов из конфигурации служба выбирает стратегию и отслеживает результат соединения. Если попытки подключения несколько раз подряд завершаются ошибкой, служба может перейти к следующей стратегии. По умолчанию активный подбор выключен.
- **Голос и игры.** Для Discord и Roblox предусмотрена отдельная обработка UDP. Состояние видно на карточке «Голос и игры».
- **DNS.** Для имён из `[dns_pin]` служба сравнивает системный ответ с DNS over HTTPS. При расхождении она добавляет адрес в свой блок файла `hosts` и проверяет сертификат. При остановке службы блок удаляется.
- **VPN.** Служба может автоматически приостанавливать обработку при появлении стороннего VPN, через который проходит весь трафик. В файле `service.toml` параметр `vpn_auto_pause` по умолчанию выключен. Clash Verge и Mihomo обрабатываются отдельно.

[Схема обработки трафика в Windows](docs/assets/pipeline.mmd) · [Пример диагностики](docs/assets/cli-demo.txt)

## Архитектура

Установщик Windows регистрирует службу и создаёт ярлыки. Графическое приложение опрашивает службу напрямую по локальному каналу (`adpi-ipc`), а административные действия выполняет через фиксированный набор команд `adpi-cli`.

| Компонент | Назначение |
| --- | --- |
| [adpi-gui](crates/adpi-gui) | Окно Windows, проверка сайтов, подбор и отчёты |
| [adpi-setup](crates/adpi-setup) | Установка, обновление и удаление программы |
| [adpi-cli](crates/adpi-cli) | Команды для управления службой и диагностики |
| [adpi-service](crates/adpi-service) | Запуск службы Windows, обработка трафика и восстановление соединений |
| [adpi-core](crates/adpi-core) | Классификация соединений и выбор стратегии |
| [AdaptiveDPI.app](macos/Sources/AdaptiveDPIApp) | Приложение macOS в строке меню |

## Документация

- **Для пользователей** · [Установка в Windows](installer/README.setup.txt) · [Что изменилось в выпусках](docs/release-notes.md) · [Как сообщить о проблеме](CONTRIBUTING.md#отправка-дампов)
- **Для разработчиков** · [Спецификация](docs/spec.md) · [Принятые решения](docs/decisions.md) · [WinDivert](docs/adr/0001-windivert-binding.md) · [выбор графического интерфейса](docs/adr/0002-gui-framework.md)
- **Для сборки и проверки** · [Состояние проекта](docs/status.md) · [Безопасность](docs/security-review.md) · [Чеклист релиза](docs/release-checklist.md) · [Участие в разработке](CONTRIBUTING.md)
- **macOS** · [Архитектура](docs/macos/ARCHITECTURE.md) · [Результаты проверок](docs/macos/STATUS.md)
- **Примеры** · [Схемы и образцы вывода команд](docs/assets/README.md)

---

## English

AdaptiveDPI processes traffic on your device to help you access services affected by DPI filtering. Results depend on your network. The app provides no additional encryption or anonymity.

- **Windows 10/11 x64** — verify [AdaptiveDPI-Setup.exe][setup] against [checksums.txt][checksums] and run the installer as administrator. Use **Обзор → Проверить сайты** to check connectivity. Select **Приостановить защиту** to pause protection and **Возобновить защиту** to resume it.
- **macOS 14+ on Apple Silicon** — use the [installer script](macos/scripts/install.sh) or verify the [arm64 ZIP][mac-zip] against the [SHA-256 checksums][mac-sums]. The app is unsigned. For standalone use, select **Самостоятельно** and click **Включить прокси**. To use Clash Verge, select your local YAML file under **Clash Verge → Настроить мой конфиг (.yaml)...**. Save the new profile, import and select it in Clash Verge, then choose **С Clash Verge** in AdaptiveDPI and start the proxy.
- **Support** — on Windows, click **Скопировать отчёт** in the sidebar (copies a `SanitizeMode::Public`-redacted report to the clipboard with a toast notification). On macOS, take a screenshot of the diagnostics view. Remove personal information before [opening an issue](https://github.com/RomaFka28/AdaptiveDPI/issues/new/choose).

[setup]: https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-Setup.exe
[checksums]: https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/checksums.txt
[mac-zip]: https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-macOS-arm64.zip
[mac-sums]: https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-macOS-SHA256SUMS.txt
[latest]: https://github.com/RomaFka28/AdaptiveDPI/releases/latest

---

## Лицензия

AdaptiveDPI распространяется по [лицензии MIT](LICENSE).

WinDivert распространяется по лицензии LGPL. Уведомления и предложение исходного кода WinDivert лежат в каталоге установки и в репозитории: [WinDivert-NOTICE.txt](installer/WinDivert-NOTICE.txt) и [WinDivert-SOURCE-OFFER.txt](installer/WinDivert-SOURCE-OFFER.txt).
