## Задача

Опишите задачу или проблему в свободной форме; текущее состояние — docs/status.md.

## Изменения

Кратко перечислить изменённые файлы и границы задачи.

## Проверки

- [ ] cargo fmt --all -- --check
- [ ] cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
- [ ] cargo test --workspace --all-targets --locked --target x86_64-pc-windows-gnu
- [ ] cargo build --workspace --all-targets --locked --target x86_64-pc-windows-gnu
- [ ] cargo metadata --locked --offline --format-version 1
- [ ] PowerShell release/manifest/provenance/rollback tests проходят
- [ ] WinDivert не загружался на хосте или hosted CI
- [ ] Нет секретов, логов, бинарников и временных файлов

## Риски и откат

Описать failure modes, влияние на fail-open и способ отката.

## Runtime gates

Отметить, какие проверки остаются BLOCKED: SCM, cross-user ACL, WinDivert, browser, installer, signing/HTTPS.

## Review

Кто проверил diff и какие замечания остались.
