## Задача

Номер и название задачи из implementation-plan.md.

## Изменения

Кратко перечислить изменённые файлы и границы задачи.

## Проверки

- [ ] cargo fmt --all -- --check
- [ ] cargo clippy --workspace --all-targets --all-features -- -D warnings
- [ ] cargo test --workspace --features mock-ffi
- [ ] cargo build --release --target x86_64-pc-windows-msvc
- [ ] WinDivert не загружался на хосте или hosted CI
- [ ] Нет секретов, логов, бинарников и временных файлов

## Риски и откат

Описать failure modes, влияние на fail-open и способ отката.

## Review

Кто проверил diff и какие замечания остались.
