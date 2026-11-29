# Release checklist — AdaptiveDPI

Релиз создаётся только из protected main по подтверждённому тегу. Агент не публикует релиз самостоятельно.

## Code / CI

- [ ] Все Phase 0–3 задач merged через PR.
- [ ] fmt, clippy -D warnings, test и GNU build зелёные.
- [ ] Нет Critical/Important findings.
- [ ] README и CLI help соответствуют реализации.

## Live / driver

- [ ] Browser baseline Discord/YouTube/X/GitHub сохранён.
- [ ] Mock/replay suite подтверждает unknown/malformed direct и отсутствие UDP-мутаций.
- [ ] Согласованное WinDivert-окно выполнено с rollback.
- [ ] Fail-open подтверждён на stop/kill/overflow/invalid config.
- [ ] Soak/performance отчёт принят.

## Updates / packaging

- [ ] Checksum/attestation verification проходит.
- [ ] Self-test failure откатывает previous version.
- [ ] WinDivert не обновляется auto-updater.
- [ ] Installer скачивает официальный подписанный WinDivert и проверяет подпись/хэш.
- [ ] Uninstall не удаляет WinDivert/zapret и не меняет routes/DNS.

## License / supply chain

- [ ] MIT для собственного кода.
- [ ] LGPL notices/source offer для WinDivert.
- [ ] В git нет DLL/SYS/LIB/exe/log/secret/temp files.
- [ ] Release assets подписаны по утверждённой политике.

## Approval

- [ ] Владелец подтвердил версию и тег.
- [ ] Владелец подтвердил публикацию GitHub Release.
