# AdaptiveDPI — параллельная работа и GitHub

## 1. Репозиторий

- Name: AdaptiveDPI
- Visibility: private до проверки драйверной поставки и release gates
- Default branch: main
- Merge strategy: squash only
- Владелец и финальный интегратор: RomaFka28
- Основной checkout: C:\Users\Roman\Desktop\AdaptiveDPI
- Worktree агентов: C:\Users\Roman\Desktop\AdaptiveDPI-wt\task-N

Основной checkout использует только владелец или интегратор. Агенты не переключают ветки в общем дереве.

## 2. Bootstrap

Команды выполняются после установки Git и GitHub CLI:

```powershell
winget install --id Git.Git -e --source winget
winget install --id GitHub.cli -e --source winget

gh auth login --web --git-protocol https --skip-ssh-key
gh auth setup-git
gh auth status

git init -b main
git add .
git commit -m "docs: bootstrap AdaptiveDPI plan"
gh repo create AdaptiveDPI --private --source . --push --remote origin
git branch --set-upstream-to=origin/main main
```

Перед первым коммитом проверить `.gitignore`: Cargo.lock коммитится, target, драйверы, секреты и логи игнорируются.

## 3. Защита main

Настроить через GitHub Settings или API:

- require pull request before merging;
- один approval;
- требуемые checks: fmt, clippy, test, build-gnu; MSVC build остаётся best-effort (`continue-on-error`) и не входит в обязательные checks по решению ADR Task 9;
- require branches to be up to date;
- squash merge only;
- delete branch after merge;
- запретить force push;
- admin bypass разрешён владельцу для мелких docs-исправлений; агенты им не пользуются.

Прямой push в main запрещён агентам. Владелец может обходить PR только для мелких docs-исправлений; во время параллельных волн код и общие файлы всё равно идут через PR.

## 4. Worktree агента

```powershell
cd C:\Users\Roman\Desktop\AdaptiveDPI
git fetch origin
git worktree add -b feature/task-5 ..\AdaptiveDPI-wt\task-5 origin/main
cd ..\AdaptiveDPI-wt\task-5
```

Один агент работает только в своём worktree. Для чтения main используется `git show main:<path>` или отдельный read-only worktree.

После merge:

```powershell
git worktree remove ..\AdaptiveDPI-wt\task-5
git worktree prune
```

Удаление worktree с несохранёнными изменениями требует явного подтверждения.

## 5. Реестр задач и параллельные волны

| Wave | Tasks | Режим | Зависимости |
|---|---|---|---|
| 0 | Task 0–1 | Последовательно | Репозиторий и контракты |
| 1A | Task 2 → Task 3 | Последовательно | Task 1; самый дешёвый test loop |
| 1B | Task 4, 5, 6, 7, 9 | Параллельно после стабилизации соответствующих контрактов | Task 1–4 |
| 2 | Task 8, 10, 11 | Параллельно частично, интеграция последовательная | Pure core и ADR |
| 3 | Task 12, 13 | Параллельно | IPC и adapter contracts |
| 4 | Task 14 | Последовательно | Полный сервис |
| 5 | Task 15–16 | Последовательно | Live baseline, отчёт согласованного WinDivert-окна и update suite |

Task 9 — binding spike без загрузки драйвера. Task 14 — единственная задача с реальным WinDivert, только в отдельно согласованном окне с rollback.

## 6. Владение файлами

Conflict-prone файлы имеет один владелец-интегратор:

- Cargo.toml
- Cargo.lock
- crates/*/src/lib.rs
- crates/*/src/main.rs
- общие mod.rs
- .github/workflows/
- README.md
- .gitignore
- tests/common/
- docs/implementation-plan.md

Агент может предложить изменение общего файла в описании PR, но не должен переписывать его параллельно с другими задачами.

Если задача B использует API задачи A, B ждёт merge A или получает заранее согласованный stub из Wave 0.

## 7. Pull request workflow

1. Создать ветку от свежего origin/main.
2. Сразу открыть draft PR с карточкой задачи.
3. Выполнить TDD и локальные проверки.
4. Запустить reviewer-агента на read-only diff.
5. Исправить замечания новыми коммитами.
6. Обновить ветку через rebase origin/main.
7. Перевести PR в ready for review.
8. Дождаться зелёных checks и approval.
9. Владелец выполняет squash merge и удаляет ветку.

```powershell
git push -u origin feature/task-5
gh pr create --draft --base main --head feature/task-5 --fill
gh pr ready
gh pr checks --watch
gh pr merge --squash --delete-branch
```

Force-push допустим только после rebase уже отправленной ветки и с разрешения владельца. Предпочтительный вариант — `--force-with-lease`.

## 8. Reviewer gate

Reviewer проверяет:

- соответствие карточке задачи и spec;
- границы diff и отсутствие чужих файлов;
- тесты на нормальный, ошибочный и интеграционный путь;
- unsafe-блоки и SAFETY-комментарии;
- fail-open и отсутствие drop исходного пакета;
- отсутствие Windows-зависимостей в pure core;
- отсутствие секретов, телеметрии и временных файлов;
- реалистичность README и CLI help.

Critical/Important finding блокирует merge. Minor может быть отложен с записью в plan.

## 9. CI

Workflow запускается на pull_request, push в main и workflow_dispatch.

Обязательные jobs:

- fmt: cargo fmt --all -- --check
- clippy: cargo clippy --workspace --all-targets --all-features -- -D warnings
- test: cargo test --workspace --features mock-ffi
- contract: cargo test --workspace --test contract
- build-gnu: cargo build --release --target x86_64-pc-windows-gnu
- build-msvc: cargo build --release --target x86_64-pc-windows-msvc (best-effort, `continue-on-error`; решение ADR Task 9)
- security: cargo audit и проверка секретов

GNU — обязательный локальный и CI target. MSVC остаётся best-effort по принятому ADR Task 9: джоб идёт с `continue-on-error` и не блокирует merge; перевод в обязательные — отдельное решение.

Driver-level job не входит в hosted CI. Он запускается только вручную в согласованное окно с pause и rollback; при появлении VM может быть перенесён на self-hosted runner.

Сторонние GitHub Actions закрепляются по commit SHA. Cargo registry и target кэшируются по Cargo.lock.

## 10. Review волн

Перед merge Wave 1:

- все ветки обновлены от свежего main;
- общие контракты не изменены без отдельного ADR;
- pure suite зелёный;
- reviewer подтвердил независимость файлов.

Перед merge Wave 2:

- интегрирован pipeline;
- mock WinDivert contract зелёный;
- отсутствуют циклические зависимости;
- Cargo.lock и workspace manifest согласованы интегратором.

Перед Wave 4:

- service и CLI работают в unit/integration;
- doctor обнаруживает конфликт с zapret/winws/WinDivert;
- подготовлен maintenance-window runbook и rollback-план;
- владелец подтвердил окно тестирования.

## 11. Rollback и contingency

| Ситуация | Действие |
|---|---|
| Конфликт в своём файле | fetch + rebase, решить локально, повторить CI |
| Конфликт в общем файле | rebase --abort, эскалация интегратору |
| Красный CI | merge запрещён, исправление в той же ветке |
| Плохой squash в main | отдельный PR с git revert, без force-push |
| Сломанный main | остановить волны, откатить PR, вернуть работу после зелёного CI |
| Потерян worktree | git worktree list/prune, не удалять несохранённые коммиты |
| Утечка секрета | ротировать секрет, уведомить владельца, чистка истории только с разрешения |
| Проблема с лицензией/подписью | остановить release, отозвать artifact, исправить supply chain |

## 12. Release

До Task 16 автоматических релизов нет. Auto-update реализуется в Task 15 и включается только после release gates.

Release публикуется через GitHub Releases. Он допустим только когда:

- main защищён и зелёный;
- Live baseline, согласованное WinDivert-окно, soak и performance отчёт приняты;
- auto-update, checksum/attestation и rollback проверены;
- security review не имеет Critical/Important;
- лицензия проекта и WinDivert проверены;
- installer и rollback проверены в согласованном окне;
- владелец подтвердил версию и публикацию.

Собственные драйверные бинарники не разрабатываются и не публикуются. Установщик скачивает официальный подписанный WinDivert с официального сайта и проверяет подпись/хэш. Драйвер не коммитится в git, не переподписывается и не обновляется auto-updater.
