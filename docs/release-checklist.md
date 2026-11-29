# Release checklist — AdaptiveDPI

Релиз создаётся только из protected main по подтверждённому тегу. Агент не
публикует релиз самостоятельно. Publication в scripts/release.ps1 отключена
безусловно (-Publish бросает), пока не закрыты все gates ниже.

## Текущий статус

Task 16: **PARTIAL / BLOCKED**. Подготовка unsigned-манифеста реализована и
проверяется; installer, подпись релиза, HTTPS transport, production trust,
WinDivert trust anchor, LGPL-поставка и реальные runtime gates не реализованы.

## Code / CI

- [ ] Все Phase 0–3 задач merged через PR.
- [ ] fmt, clippy -D warnings, test и GNU build зелёные.
- [ ] Нет неизвестных Critical/Important findings.
- [ ] README и CLI help соответствуют реализации.

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo build --release --workspace --locked --target x86_64-pc-windows-gnu
    cargo metadata --offline --format-version 1 > $null

## Live / driver

- [ ] Browser baseline Discord/YouTube/X/GitHub сохранён.
- [ ] Mock/replay suite подтверждает unknown/malformed direct и отсутствие UDP-мутаций.
- [ ] Согласованное WinDivert-окно выполнено с rollback.
- [ ] Fail-open подтверждён на stop/kill/overflow/invalid config.
- [ ] Soak/performance отчёт принят.

Все пункты BLOCKED: реальное окно ещё не выполнялось.

## Packaging / manifest

- [ ] Версия в Cargo.toml совпадает с тегом vX.Y.Z и release.ps1.
- [ ] HEAD — чистый коммит protected main или detached CI checkout этого тега.
- [ ] Конфигурация провалидирована до упаковки.
- [ ] release.json собран и проверен валидатором.
- [ ] Partial dist не остался после сбоя.

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Version X.Y.Z
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -Path dist/X.Y.Z/release.json -AssetDirectory dist/X.Y.Z

Локальное имя ветки main не доказывает remote protection: provenance даёт CI на
protected main по тегу. release.ps1 принимает также detached HEAD, если это ровно
тег vX.Y.Z и дерево чистое.

- [ ] release.json подписан и проходит проверку с -RequireSigned.
      BLOCKED: сигнатура — placeholder UNSIGNED-DO-NOT-PUBLISH, ключа нет.

## Installer / licence / supply chain

- [ ] Installer реализован и протестирован.
      BLOCKED: кода установщика нет, есть только installer/README.md с политикой.
- [ ] Installer скачивает официальный WinDivert только с официального сайта.
      BLOCKED: нет загрузчика и проверки пакета.
- [ ] Pinned publisher thumbprint и SHA-256 официального WinDivert-пакета.
      BLOCKED: trust anchor не зафиксирован.
- [ ] LGPL notice и source offer для WinDivert поставляются.
      BLOCKED: notice/source offer отсутствуют.
- [ ] Self-test failure откатывает previous version на реальной установке.
      BLOCKED: реальный update/rollback не выполнялся.
- [ ] WinDivert не обновляется auto-updater.
- [ ] Uninstall не удаляет WinDivert/zapret и не меняет routes/DNS.
- [ ] MIT для собственного кода; в git нет DLL/SYS/LIB/exe/log/secret/temp files.

## Updates

- [ ] Checksum/attestation verification проходит в реальном клиенте.
      BLOCKED: production AttestationTrust — FailClosedTrust, HTTPS transport не
      подключён, поэтому ни один релиз не принимается.
- [ ] Published release не удаляется и не остаётся «latest» при отзыве.
      В GitHub нет состояния withdrawn: используйте draft, pre-release или удаление
      релиза (см. docs/rollback.md).

## Approval

- [ ] Владелец подтвердил версию и тег.
- [ ] Владелец подтвердил подпись и публикацию GitHub Release.
- [ ] Все BLOCKED-пункты выше закрыты evidence, а не обещанием.
