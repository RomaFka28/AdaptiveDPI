# Интеграционный чек-лист финальной ветки

> **Состояние на 2026-12-01.** Утверждения ниже описывают состояние до согласованного окна. Live-окно live-20261201200724 выполнено на кандидате 3c74a12 (install/start/attached/stop/uninstall); обход SNI проверен отдельно на 7f02527 (HTTP 200 для discord.com, www.youtube.com, x.com через curl). Открыты: soak, аварийный stop/kill, cross-user ACL, браузерный baseline, release key и публикация.

Короткий список для сборки main после Task 2–7. Проверяет тот же контроллер;
ветка документации не делает merge, push и PR.

## Сборка и проверки

- [ ] Собрать все task-ветки в изолированном worktree на общей базе; конфликты
      решать вручную, не перезаписывая чужие изменения.
- [ ] Синтаксис/тесты: `cargo fmt --all -- --check`,
      `cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings`,
      `cargo test --workspace --all-targets --locked --target x86_64-pc-windows-gnu`.
      CARGO_TARGET_DIR — только под `%LOCALAPPDATA%/Temp/opencode`.
- [ ] Пакет: `scripts/tests/package-portable.test.ps1` и сборка ZIP из той же
      изолированной сборки; проверить checksums, отсутствие DLL/SYS/WinDivert и
      то, что `README.md` внутри ZIP — копия installer/README.portable.md.
- [ ] Release-gate self-test: `scripts/validate-release-manifest.ps1 -SelfTest`,
      `scripts/tests/release-provenance.test.ps1`,
      `scripts/tests/release-blocked.test.ps1`.
- [ ] `git diff --check` и просмотр финального диффа без случайных правок.

## Правдивость документации

- [ ] Root README, [portable README](../installer/README.portable.md),
      [control-plane doc](testing/control-plane.md),
      [maintenance window](testing/maintenance-window.md),
      [installer policy](../installer/README.md), [spec](spec.md),
      [live runbook](testing/live-runbook.md) и
      [security review](security-review.md) описывают реальные
      install/start/stop/uninstall и config apply, а не unavailable-заглушки.
- [ ] Ни один документ не утверждает, что install/uninstall/config apply,
      WinDivert-часть установщика и packet pipeline не реализованы: они
      реализованы и покрыты mock-тестами. BLOCKED остаются updater (dispatch
      не подключён, release public key не закреплён) и live-окно с реальным
      драйвером; официальный downloader, подпись релиза/transport, loopback
      self-test, cross-user ACL, browser baseline и soak перечислены в
      [release-checklist](release-checklist.md) и [security-review](security-review.md).
- [ ] Maintenance-window различает локальную проверку CLI до IPC и отказ службы
      для кандидата, дошедшего до IPC; `active.toml` описан как
      last-known-good, который позволяет службе стартовать при испорченных
      source TOML.
- [ ] `uninstall` не требует соседних `adpi-service.exe`/TOML: он работает по
      `install.json`; это совпадает с текстом README и control-plane doc.
- [ ] Ссылки из пакетного README открываются из распакованного ZIP (документы
      `docs/` в ZIP не входят); абсолютные URL указывают на aggregate-ветку
      `feature/control-plane-mvp`, а не на `main`.
- [ ] Явно сохранены блокировки: production data path собирается и
      запускается службой; реальный WinDivert-прогон выполнен в окне
      live-20261201200724 (кандидат 3c74a12), на текущем коммите не повторялся;
      `status` даёт `pipeline=attached`/`windivert=loaded` только после
      успешного старта, иначе `not_attached`/`not_loaded`. `applied` учитывает
      версию snapshot и skipped rules; updater, подпись и публикация релиза
      заблокированы.
- [ ] Driver-level окно и live SCM-действия выполнены (live-20261201200724);
      browser baseline, реальный soak/performance и аварийный stop/kill
      остаются NOT RUN до отдельного подтверждения владельцем.

## Границы и финальный обзор

- [ ] Источник `install` — только соседние с CLI файлы; `uninstall` работает
      по `install.json` и записанным путям. Назначение — свои пути; чужой
      service/install record/Event Log source не перехватывается.
- [ ] Мутирующие IPC-команды требуют администратора; owner.sid читается из
      доверенного файла, а не из токена процесса.
- [ ] Неверный config apply сохраняет активный снимок; домены меняются через
      TOML + config apply, а не через domains add/remove.
- [ ] В пакете нет драйвера, сетевых сокетов, изменений маршрутов/DNS/файрволла.
- [ ] Финальный обзор и слияние выполняет контроллер; субагент только готовит
      документацию и отчёт.
