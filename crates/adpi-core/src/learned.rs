//! Сохранение и применение выученного ранга стратегий.
//!
//! Ранг переживает перезапуск службы: файл `learned-state.json` хранит счётчики
//! попыток по парам (правило, стратегия) вместе с отпечатком конфигурации и
//! версией профиля поведения стратегий. При старте служба применяет записи
//! только к уже существующим кандидатам и только как приоритет ранга: ни один
//! вердикт, breaker, бюджет или текущая стратегия не перезаписываются.
//!
//! Формат версионирован. Битый JSON, чужая версия формата или профиля и
//! обрезанный документ возвращают None: служба стартует с чистого листа, а не
//! падает. Отпечаток конфигурации (`config_fingerprint`) делает сохранённый
//! ранг недействительным после любой правки действующего snapshot
//! `active.toml` (а без него — трёх исходных документов) или поведения
//! стратегий.
//!
//! Модуль чистый: время приходит параметром, файл пишется только явным
//! вызовом [`save_atomic`].

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adpi_model::{DomainName, StrategyId};
use serde_json::{Map, Value};

use crate::rules::RuleKey;
use crate::selection::Selector;

/// Имя файла состояния ранга в data root службы.
///
/// Общее для писателя и для uninstall: список собственных файлов data root
/// обязан знать каждое имя, которое служба создаёт, иначе первый же проход
/// удаления откажется работать.
pub const LEARNED_STATE_FILE: &str = "learned-state.json";

/// Имя кооперативного lock-файла писателя.
pub const LEARNED_LOCK_FILE: &str = ".learned-state.lock";

/// Маркер перехвата устаревшего lock.
pub const LEARNED_TAKEOVER_FILE: &str = ".learned-state.lock.takeover";

/// Версия формата файла `learned-state.json`.
pub const LEARNED_STATE_VERSION: u32 = 1;

/// Версия профиля поведения стратегий.
///
/// Бамп при ЛЮБОМ изменении поведения стратегий (пакета, разбиения, fake):
/// сохранённые ранги становятся устаревшими и не применяются до свежих
/// пассивных свидетельств. Отпечаток конфигурации включает это значение.
pub const PROFILE_VERSION: u32 = 2;

/// Срок жизни сохранённого ранга: сутки.
pub const LEARNED_RANK_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Допустимый ход часов назад: timestamp из будущего дальше этого
/// выбрасывается целиком.
pub const LEARNED_CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

/// Жёсткий предел числа записей ранга в файле и в памяти.
pub const LEARNED_MAX_ENDPOINTS: usize = 4096;

/// База FNV-1a для 64-битного хеша.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Простой множитель FNV-1a для 64-битного хеша.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Одно наблюдение ранга без привязки к настенным часам.
///
/// Селектор отдаёт монотонные метки, а сервис переводит их в сохраняемый вид.
/// Для доменного правила адреса нет: `ip` равно 0.0.0.0, потому что оценка
/// домена не привязана к одному адресу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankObservation {
    /// Ключ правила, которому принадлежит оценка.
    pub rule: RuleKey,
    /// Адрес IPv4-правила; 0.0.0.0 для доменного ключа.
    pub ip: Ipv4Addr,
    /// Стратегия, накопленная оценкой домена.
    pub strategy: StrategyId,
    /// Учтённые handshake-попытки.
    pub attempts: u32,
    /// Успешные handshake-попытки.
    pub successes: u32,
    /// Монотонная метка последнего свидетельства.
    pub last_seen: Duration,
    /// Настенное время свидетельства, если оно пришло из файла.
    ///
    /// Применённый приор помнит исходное настенное время: иначе после
    /// перезагрузки монотонный возраст насыщался бы нулём и старый ранг
    /// сохранялся бы как свежий при каждом следующем запуске.
    pub last_seen_wall_ms: Option<u64>,
}

/// Последний опубликованный снимок ранга.
///
/// `captured_at` — момент расчёта в монотонном времени packet thread; по нему
/// считается возраст записи, когда снимок читает другой поток.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RankSnapshot {
    /// Момент расчёта в монотонном времени packet thread.
    pub captured_at: Duration,
    /// Наблюдения существующих доменов.
    pub entries: Vec<RankObservation>,
}

/// Одна сохранённая запись ранга.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankEntry {
    /// Ключ правила.
    pub rule: RuleKey,
    /// Адрес IPv4-правила; 0.0.0.0 для доменного ключа.
    pub ip: Ipv4Addr,
    /// Стратегия.
    pub strategy: StrategyId,
    /// Учтённые попытки.
    pub attempts: u32,
    /// Успешные попытки.
    pub successes: u32,
    /// Настенное время последнего свидетельства в миллисекундах Unix epoch.
    ///
    /// Только настенное время переживает перезапуск службы: монотонные часы
    /// начинаются заново, и сохранённая монотонная метка сделала бы старый
    /// ранг вечно свежим.
    pub last_seen_ms: u64,
}

/// Сохранённый ранг вместе с отпечатком конфигурации, с которой он снят.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnedSeed {
    /// Загруженное состояние.
    pub state: LearnedState,
    /// Отпечаток текущих конфигурационных документов.
    pub fingerprint: u64,
}

/// Итог применения сохранённого ранга.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LearnedApplyReport {
    /// Сколько записей действительно заполнили пустую оценку.
    pub applied: usize,
    /// True, когда версия профиля или отпечаток конфигурации не совпали.
    pub stale: bool,
    /// Сколько записей отброшено как timestamp из будущего.
    pub dropped_future: usize,
    /// Сколько записей отброшено по истечении [`LEARNED_RANK_TTL`].
    pub dropped_expired: usize,
}

/// Полное состояние файла `learned-state.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnedState {
    /// Версия формата; должна совпадать с [`LEARNED_STATE_VERSION`].
    pub version: u32,
    /// Версия профиля поведения стратегий.
    pub profile: u32,
    /// Отпечаток конфигурации на момент сохранения.
    pub fingerprint: u64,
    /// Настенное время сохранения в миллисекундах Unix epoch.
    pub saved_at_wall_ms: u64,
    /// Записи ранга.
    pub entries: Vec<RankEntry>,
}

impl LearnedState {
    /// Возвращает true, когда состояние снято с этой конфигурации и профиля.
    ///
    /// Проверяются версия формата, профиль и отпечаток. Настенные часы сюда не
    /// входят: их проверяет [`LearnedState::apply`] отдельно.
    #[must_use]
    pub fn is_compatible(&self, fingerprint: u64) -> bool {
        self.version == LEARNED_STATE_VERSION
            && self.profile == PROFILE_VERSION
            && self.fingerprint == fingerprint
    }

    /// Снимает ранг с существующих доменов селектора.
    ///
    /// Записи с нулём попыток и старше [`LEARNED_RANK_TTL`] от `now` не
    /// сохраняются. Возраст свидетельства переводится в настенное время;
    /// [`LearnedState::apply`] считает его по текущим настенным часам, поэтому
    /// перезапуск не омолаживает ранг.
    #[must_use]
    pub fn capture(selector: &Selector, fingerprint: u64, now: Duration, wall_ms: u64) -> Self {
        Self::capture_observations(&selector.rank_observations(), fingerprint, now, wall_ms)
    }

    /// Снимает ранг из готового набора наблюдений.
    ///
    /// Отдельный вход нужен сервису: селектор живёт в packet thread, а снимок
    /// наблюдений публикуется в общий runtime, поэтому writer не имеет доступа
    /// к самому селектору.
    #[must_use]
    pub fn capture_observations(
        observations: &[RankObservation],
        fingerprint: u64,
        now: Duration,
        wall_ms: u64,
    ) -> Self {
        let ttl_ms = u64::try_from(LEARNED_RANK_TTL.as_millis()).unwrap_or(u64::MAX);
        let skew_ms = u64::try_from(LEARNED_CLOCK_SKEW.as_millis()).unwrap_or(u64::MAX);
        let mut entries: Vec<RankEntry> = observations
            .iter()
            .filter(|observation| {
                if observation.attempts == 0 {
                    return false;
                }
                // Применённый приор хранит настенное время: его свежесть
                // проверяется по этим часам, а не только по монотонному
                // возрасту, иначе 23-часовой приор занимал бы лимит записей.
                let wall_fresh = observation.last_seen_wall_ms.is_none_or(|wall| {
                    wall <= wall_ms.saturating_add(skew_ms)
                        && wall_ms.saturating_sub(wall) <= ttl_ms
                });
                wall_fresh && now.saturating_sub(observation.last_seen) <= LEARNED_RANK_TTL
            })
            .map(|observation| {
                // Приор уже несёт настенное время свидетельства — оно не
                // зависит от перезапуска. Живое наблюдение переводится из
                // монотонного возраста.
                let last_seen_ms = observation.last_seen_wall_ms.unwrap_or_else(|| {
                    let age = now.saturating_sub(observation.last_seen);
                    let age_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
                    wall_ms.saturating_sub(age_ms)
                });
                RankEntry {
                    rule: observation.rule.clone(),
                    ip: observation.ip,
                    strategy: observation.strategy.clone(),
                    attempts: observation.attempts,
                    successes: observation.successes.min(observation.attempts),
                    last_seen_ms,
                }
            })
            .collect();

        // Новейшие остаются: при переполнении выбрасывается самая старая
        // запись, а не произвольная. Порядок при равных метках стабилен за
        // счёт полного ключа.
        entries.sort_by(|left, right| {
            right
                .last_seen_ms
                .cmp(&left.last_seen_ms)
                .then_with(|| left.rule.cmp(&right.rule))
                .then_with(|| left.ip.cmp(&right.ip))
                .then_with(|| left.strategy.cmp(&right.strategy))
        });
        entries.truncate(LEARNED_MAX_ENDPOINTS);

        Self {
            version: LEARNED_STATE_VERSION,
            profile: PROFILE_VERSION,
            fingerprint,
            saved_at_wall_ms: wall_ms,
            entries,
        }
    }

    /// Применяет сохранённый ранг к селектору.
    ///
    /// Ничего не делает при чужом отпечатке или профиле (`stale = true`) и
    /// выбрасывает всё, когда сохранение датировано будущим больше
    /// [`LEARNED_CLOCK_SKEW`]. Для каждой записи возраст считается по
    /// настенным часам; запись из будущего больше допуска или старше
    /// [`LEARNED_RANK_TTL`] отбрасывается, остальные заполняют только пустые
    /// оценки существующих кандидатов. Breaker, бюджет, текущая
    /// стратегия и баны вердиктов не меняются: это ранг, а не вердикт.
    pub fn apply(
        &self,
        selector: &mut Selector,
        fingerprint: u64,
        now: Duration,
        wall_ms: u64,
    ) -> LearnedApplyReport {
        let mut report = LearnedApplyReport::default();
        if !self.is_compatible(fingerprint) {
            report.stale = true;
            return report;
        }

        let skew_ms = u64::try_from(LEARNED_CLOCK_SKEW.as_millis()).unwrap_or(u64::MAX);
        if self.saved_at_wall_ms > wall_ms.saturating_add(skew_ms) {
            report.dropped_future = self.entries.len();
            return report;
        }

        let ttl_ms = u64::try_from(LEARNED_RANK_TTL.as_millis()).unwrap_or(u64::MAX);
        for entry in &self.entries {
            // Каждая запись несёт настенное время свидетельства: возраст
            // считается от текущих настенных часов, поэтому перезапуск и сброс
            // монотонного счётчика не делают старый ранг свежим.
            if entry.last_seen_ms > wall_ms.saturating_add(skew_ms) {
                report.dropped_future += 1;
                continue;
            }
            let age_ms = wall_ms.saturating_sub(entry.last_seen_ms);
            if age_ms > ttl_ms {
                report.dropped_expired += 1;
                continue;
            }
            let evidence_at = now.saturating_sub(Duration::from_millis(age_ms));
            let prior = crate::domain_state::RankPrior {
                attempts: u64::from(entry.attempts),
                successes: u64::from(entry.successes),
                evidence_at,
                evidence_wall_ms: Some(entry.last_seen_ms),
            };
            if selector.seed_prior(&entry.rule, entry.ip, &entry.strategy, prior, now) {
                report.applied += 1;
            }
        }
        report
    }

    /// Сериализует состояние в JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let entries: Vec<Value> = self.entries.iter().map(entry_to_json).collect();
        let mut object = Map::new();
        object.insert("version".to_owned(), Value::from(self.version));
        object.insert("profile".to_owned(), Value::from(self.profile));
        object.insert("fingerprint".to_owned(), Value::from(self.fingerprint));
        object.insert(
            "saved_at_wall_ms".to_owned(),
            Value::from(self.saved_at_wall_ms),
        );
        object.insert("entries".to_owned(), Value::Array(entries));
        Value::Object(object).to_string()
    }

    /// Разбирает состояние из JSON.
    ///
    /// Возвращает None для битого или обрезанного документа, не-объекта,
    /// чужой версии формата или профиля. Паники на любом входе нет: служба
    /// трактует None как чистый старт.
    #[must_use]
    pub fn from_json(text: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(text).ok()?;
        let object = value.as_object()?;
        let version = u32::try_from(object.get("version")?.as_u64()?).ok()?;
        if version != LEARNED_STATE_VERSION {
            return None;
        }
        let profile = u32::try_from(object.get("profile")?.as_u64()?).ok()?;
        if profile != PROFILE_VERSION {
            return None;
        }
        let fingerprint = object.get("fingerprint")?.as_u64()?;
        let saved_at_wall_ms = object.get("saved_at_wall_ms")?.as_u64()?;
        let entries = object
            .get("entries")?
            .as_array()?
            .iter()
            .map(entry_from_json)
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            version,
            profile,
            fingerprint,
            saved_at_wall_ms,
            entries,
        })
    }
}

fn entry_to_json(entry: &RankEntry) -> Value {
    let mut object = Map::new();
    object.insert("rule".to_owned(), Value::from(rule_to_text(&entry.rule)));
    object.insert("ip".to_owned(), Value::from(entry.ip.to_string()));
    object.insert(
        "strategy".to_owned(),
        Value::from(entry.strategy.as_str().to_owned()),
    );
    object.insert("attempts".to_owned(), Value::from(entry.attempts));
    object.insert("successes".to_owned(), Value::from(entry.successes));
    object.insert("last_seen_ms".to_owned(), Value::from(entry.last_seen_ms));
    Value::Object(object)
}

fn entry_from_json(value: &Value) -> Option<RankEntry> {
    let object = value.as_object()?;
    let rule = parse_rule(object.get("rule")?.as_str()?)?;
    let ip: Ipv4Addr = object.get("ip")?.as_str()?.parse().ok()?;
    let strategy = StrategyId::new(object.get("strategy")?.as_str()?);
    let attempts = u32::try_from(object.get("attempts")?.as_u64()?).ok()?;
    let successes = u32::try_from(object.get("successes")?.as_u64()?).ok()?;
    let last_seen_ms = object.get("last_seen_ms")?.as_u64()?;
    Some(RankEntry {
        rule,
        ip,
        strategy,
        attempts,
        successes: successes.min(attempts),
        last_seen_ms,
    })
}

/// Кодирует ключ правила как `domain:<name>` или `ipv4:<address>`.
fn rule_to_text(rule: &RuleKey) -> String {
    match rule {
        RuleKey::Domain(domain) => format!("domain:{}", domain.as_str()),
        RuleKey::Ipv4(ip) => format!("ipv4:{ip}"),
    }
}

fn parse_rule(text: &str) -> Option<RuleKey> {
    if let Some(domain) = text.strip_prefix("domain:") {
        DomainName::parse(domain).ok().map(RuleKey::Domain)
    } else if let Some(ip) = text.strip_prefix("ipv4:") {
        ip.parse().ok().map(RuleKey::Ipv4)
    } else {
        None
    }
}

/// Считает отпечаток конфигурации из трёх документов и [`PROFILE_VERSION`].
///
/// FNV-1a 64: сначала версия профиля, затем части в переданном порядке.
/// Порядок частей важен, а смена профиля меняет отпечаток даже при тех же
/// документах.
#[must_use]
pub fn config_fingerprint(parts: &[&[u8]]) -> u64 {
    config_fingerprint_with_profile(parts, PROFILE_VERSION)
}

/// Отпечаток с явной версией профиля: нужен тесту «смена профиля → stale».
fn config_fingerprint_with_profile(parts: &[&[u8]], profile: u32) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for byte in profile.to_le_bytes() {
        hash = fnv_step(hash, byte);
    }
    for part in parts {
        for &byte in *part {
            hash = fnv_step(hash, byte);
        }
    }
    hash
}

fn fnv_step(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Атомарно заменяет файл: временный файл рядом, fsync, rename.
///
/// Тот же контракт, что у конфигурационного store: ошибка до rename оставляет
/// прежний файл нетронутым, а временный удаляется. Каталог должен
/// существовать; создание каталога — обязанность вызывающего.
///
/// # Errors
///
/// Возвращает ошибку ввода-вывода открытия, записи, fsync или rename.
pub fn save_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("learned-state");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temp_path = directory.join(format!(".{name}.{}.{stamp}.{sequence}.tmp", process::id()));

    let outcome = write_and_replace(&temp_path, path, bytes);
    if outcome.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    outcome
}

fn write_and_replace(temp: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, target)
}

#[cfg(test)]
mod tests {
    use super::{
        config_fingerprint, config_fingerprint_with_profile, LearnedState, RankEntry,
        LEARNED_CLOCK_SKEW, LEARNED_MAX_ENDPOINTS, LEARNED_RANK_TTL, LEARNED_STATE_VERSION,
        PROFILE_VERSION,
    };
    use crate::breaker::CircuitBreaker;
    use crate::rules::RuleKey;
    use crate::scoring::AttemptOutcome;
    use crate::selection::{SelectionPolicy, Selector};
    use adpi_model::{DomainName, StrategyId};
    use serde_json::Value;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const FINGERPRINT: u64 = 0x1234_5678_9abc_def0;
    const WALL_MS: u64 = 1_000_000;

    fn domain(name: &str) -> DomainName {
        DomainName::parse(name).expect("valid domain")
    }

    fn rank_entry(
        rule: RuleKey,
        ip: Ipv4Addr,
        strategy: &str,
        attempts: u32,
        successes: u32,
        last_seen_ms: u64,
    ) -> RankEntry {
        RankEntry {
            rule,
            ip,
            strategy: StrategyId::new(strategy),
            attempts,
            successes,
            last_seen_ms,
        }
    }

    fn learned(saved_at_wall_ms: u64, entries: Vec<RankEntry>) -> LearnedState {
        LearnedState {
            version: LEARNED_STATE_VERSION,
            profile: PROFILE_VERSION,
            fingerprint: FINGERPRINT,
            saved_at_wall_ms,
            entries,
        }
    }

    #[test]
    fn fingerprint_is_deterministic_and_order_sensitive() {
        let parts: [&[u8]; 3] = [b"service", b"domains", b"strategies"];
        let one = config_fingerprint(&parts);
        let same = config_fingerprint(&parts);
        let reordered = config_fingerprint(&[b"domains", b"service", b"strategies"]);
        assert_eq!(one, same);
        assert_ne!(one, reordered);
        for index in 0..parts.len() {
            let mut changed = parts;
            changed[index] = b"changed";
            assert_ne!(
                one,
                config_fingerprint(&changed),
                "part {index} must feed the fingerprint"
            );
        }
    }

    #[test]
    fn fingerprint_changes_with_the_profile_version() {
        let parts: &[&[u8]] = &[b"service", b"domains", b"strategies"];
        let current = config_fingerprint(parts);
        assert_eq!(
            current,
            config_fingerprint_with_profile(parts, PROFILE_VERSION)
        );
        assert_ne!(
            current,
            config_fingerprint_with_profile(parts, PROFILE_VERSION + 1),
            "a profile bump must invalidate persisted ranks"
        );
    }

    #[test]
    fn learned_state_round_trips_through_json() {
        let state = learned(
            WALL_MS,
            vec![
                rank_entry(
                    RuleKey::domain(domain("example.com")),
                    Ipv4Addr::UNSPECIFIED,
                    "tls_split",
                    9,
                    7,
                    123_456,
                ),
                rank_entry(
                    RuleKey::ipv4(Ipv4Addr::new(203, 0, 113, 7)),
                    Ipv4Addr::new(203, 0, 113, 7),
                    "fake_tls",
                    4,
                    1,
                    654_321,
                ),
            ],
        );
        let parsed = LearnedState::from_json(&state.to_json()).expect("round trip");
        assert_eq!(parsed, state);
    }

    #[test]
    fn corrupt_truncated_and_unknown_documents_are_rejected() {
        let state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain("example.com")),
                Ipv4Addr::UNSPECIFIED,
                "tls_split",
                3,
                2,
                10,
            )],
        );
        let json = state.to_json();
        assert!(LearnedState::from_json(&json[..json.len() / 2]).is_none());
        assert!(LearnedState::from_json("not json").is_none());
        assert!(LearnedState::from_json("null").is_none());
        assert!(LearnedState::from_json("[]").is_none());
        assert!(LearnedState::from_json("{}").is_none());

        let mut value: Value = serde_json::from_str(&json).expect("valid json");
        value["version"] = Value::from(LEARNED_STATE_VERSION + 1);
        assert!(LearnedState::from_json(&value.to_string()).is_none());
        value["version"] = Value::from(LEARNED_STATE_VERSION);
        value["profile"] = Value::from(PROFILE_VERSION + 1);
        assert!(LearnedState::from_json(&value.to_string()).is_none());
        value["profile"] = Value::from(PROFILE_VERSION);
        value["entries"][0]["strategy"] = Value::from(17);
        assert!(LearnedState::from_json(&value.to_string()).is_none());
    }

    fn selector_with(candidates: &[StrategyId], now: Duration) -> (Selector, DomainName) {
        let domain = domain("example.com");
        let mut selector = Selector::new(SelectionPolicy::default());
        let _ = selector.ensure_domain(&domain, candidates, now);
        (selector, domain)
    }

    #[test]
    fn a_future_saved_at_drops_every_entry() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) =
            selector_with(std::slice::from_ref(&a), Duration::from_secs(10));
        let now = Duration::from_millis(10_000);
        let state = learned(
            WALL_MS + u64::try_from(LEARNED_CLOCK_SKEW.as_millis()).expect("fits") + 1,
            vec![rank_entry(
                RuleKey::domain(domain_name.clone()),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                1_000,
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT, now, WALL_MS);
        assert_eq!(report.dropped_future, 1);
        assert_eq!(report.applied, 0);
        assert_eq!(
            selector
                .domain_state(&domain_name)
                .expect("domain")
                .score(&a)
                .expect("score")
                .attempts(),
            0
        );
    }

    #[test]
    fn expired_entries_are_dropped() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let ttl_ms = u64::try_from(LEARNED_RANK_TTL.as_millis()).expect("fits");
        // Настенная база должна быть больше TTL, иначе «старая» метка не
        // выйдет за 24 часа.
        let wall = ttl_ms * 2;
        let state = learned(
            wall,
            vec![rank_entry(
                RuleKey::domain(domain_name),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                wall.saturating_sub(ttl_ms + 1),
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, wall);
        assert_eq!(report.dropped_expired, 1);
        assert_eq!(report.applied, 0);
    }

    #[test]
    fn a_rank_saved_before_a_reboot_keeps_its_wall_clock_age() {
        let a = StrategyId::new("a");
        let wall = 10_000_000_u64;
        let evidence_at = Duration::from_secs(5);
        let captured_at = Duration::from_secs(10);
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), captured_at);
        {
            let state = selector.domain_state(&domain_name).expect("domain");
            let _ = state;
        }
        {
            let state = selector.ensure_domain(&domain_name, std::slice::from_ref(&a), captured_at);
            state.observe(&a, AttemptOutcome::Success, Duration::ZERO, evidence_at);
        }
        let saved = LearnedState::capture(&selector, FINGERPRINT, captured_at, wall);
        assert_eq!(saved.entries.len(), 1);

        // «Перезагрузка»: монотонные часы с нуля, прошло два часа.
        let two_hours = 2 * 60 * 60 * 1_000_u64;
        let (mut fresh, fresh_domain) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let report = saved.apply(&mut fresh, FINGERPRINT, Duration::ZERO, wall + two_hours);
        assert_eq!(report.applied, 1, "two hours old rank is still valid");
        let seeded = fresh
            .domain_state(&fresh_domain)
            .expect("domain")
            .score(&a)
            .expect("score")
            .evidence_at();
        assert_eq!(
            seeded,
            Duration::ZERO,
            "evidence age is clamped to the fresh monotonic epoch"
        );

        // Прошло больше 24 часов: старый ранг выбрасывается.
        let too_old = 25 * 60 * 60 * 1_000_u64;
        let (mut later, _) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let report = saved.apply(&mut later, FINGERPRINT, Duration::ZERO, wall + too_old);
        assert_eq!(report.dropped_expired, 1);
        assert_eq!(report.applied, 0);
    }

    #[test]
    fn an_entry_from_the_future_is_dropped() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                WALL_MS + 10 * 60 * 1_000,
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert_eq!(report.dropped_future, 1);
        assert_eq!(report.applied, 0);
    }
    #[test]
    fn a_seeded_rank_keeps_its_wall_timestamp_after_reboot_and_recapture() {
        let a = StrategyId::new("a");
        let ttl_ms = u64::try_from(LEARNED_RANK_TTL.as_millis()).expect("fits");
        let wall = ttl_ms * 3;
        let saved_wall = wall - 20 * 60 * 60 * 1_000;
        let saved = learned(
            wall,
            vec![rank_entry(
                RuleKey::domain(domain("example.com")),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                saved_wall,
            )],
        );
        // Первый запуск: монотонные часы с нуля, ранг применяется.
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let report = saved.apply(&mut selector, FINGERPRINT, Duration::ZERO, wall);
        assert_eq!(report.applied, 1);

        // Час работы и повторное сохранение: возраст свидетельства вырос ровно
        // на час, а не сбросился на ноль.
        let later = Duration::from_secs(3_600);
        let recaptured = LearnedState::capture(&selector, FINGERPRINT, later, wall + 3_600_000);
        assert_eq!(recaptured.entries.len(), 1);
        assert_eq!(recaptured.entries[0].last_seen_ms, saved_wall);
        let _ = domain_name;
    }
    #[test]
    fn a_real_observation_clears_the_prior_wall_timestamp() {
        let mut score = crate::scoring::StrategyScore::new();
        score.seed(5, 4, Duration::ZERO, Duration::ZERO, Some(123));
        assert_eq!(score.evidence_wall_ms(), Some(123));
        assert!(!score.is_eligible(1));
        score.record(
            crate::scoring::AttemptOutcome::Success,
            Duration::from_millis(10),
            Duration::from_secs(1),
        );
        assert_eq!(
            score.evidence_wall_ms(),
            None,
            "fresh evidence is timed by the monotonic clock"
        );
        assert_eq!((score.attempts(), score.successes()), (1, 1));
    }

    #[test]
    fn capture_drops_a_prior_that_expired_by_wall_time() {
        let a = StrategyId::new("a");
        let (mut selector, _) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let wall = 5 * 24 * 60 * 60 * 1_000_u64;
        let expired = wall - 25 * 60 * 60 * 1_000;
        let seeded = selector.seed_prior(
            &RuleKey::domain(domain("example.com")),
            Ipv4Addr::UNSPECIFIED,
            &a,
            crate::domain_state::RankPrior {
                attempts: 5,
                successes: 4,
                evidence_at: Duration::ZERO,
                evidence_wall_ms: Some(expired),
            },
            Duration::ZERO,
        );
        assert!(seeded);
        // Монотонный возраст мал (приор только что применён), но настенный
        // возраст 25 часов: сохранять его нельзя.
        let captured = LearnedState::capture(&selector, FINGERPRINT, Duration::from_secs(1), wall);
        assert!(
            captured.entries.is_empty(),
            "an expired prior must not occupy the persisted limit"
        );
    }
    #[test]
    fn fingerprint_mismatch_applies_nothing_and_reports_stale() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                0,
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT + 1, Duration::ZERO, WALL_MS);
        assert!(report.stale);
        assert_eq!(report.applied, 0);
        assert_eq!(
            selector
                .domain_state(&domain("example.com"))
                .expect("domain")
                .score(&a)
                .expect("score")
                .attempts(),
            0
        );
    }

    #[test]
    fn a_pre_bump_profile_file_is_rejected() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let mut state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                WALL_MS,
            )],
        );
        // Файл, сохранённый до смены поведения стратегии: профиль 1
        // отвергается уже при разборе JSON. JSON строится из состояния с
        // явно выставленным старым профилем, без хардкода текущего номера.
        let mut stale_state = state.clone();
        stale_state.profile = 1;
        let json = stale_state.to_json();
        assert!(
            LearnedState::from_json(&json).is_none(),
            "a pre-bump profile file must not load"
        );
        state.profile = 1;
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert!(report.stale, "ranks from another profile are stale");
        assert_eq!(report.applied, 0);
    }

    #[test]
    fn profile_mismatch_reports_stale_and_applies_nothing() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        let mut state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name),
                Ipv4Addr::UNSPECIFIED,
                "a",
                5,
                4,
                0,
            )],
        );
        state.profile = PROFILE_VERSION + 1;
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert!(report.stale);
        assert_eq!(report.applied, 0);
    }

    #[test]
    fn capture_drops_entries_older_than_the_ttl() {
        let strategy = StrategyId::new("a");
        let mut selector = Selector::new(SelectionPolicy::default());
        let stale_at = Duration::from_secs(1_000);
        let fresh_at = Duration::from_secs(2_000);
        let stale_domain = domain("stale.example.com");
        let fresh_domain = domain("fresh.example.com");
        for (name, at) in [(&stale_domain, stale_at), (&fresh_domain, fresh_at)] {
            let state =
                selector.ensure_domain(name, std::slice::from_ref(&strategy), Duration::ZERO);
            state.observe(&strategy, AttemptOutcome::Success, Duration::ZERO, at);
        }
        let now = stale_at + LEARNED_RANK_TTL + Duration::from_millis(1);
        let state = LearnedState::capture(&selector, FINGERPRINT, now, WALL_MS);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].rule, RuleKey::domain(fresh_domain));
    }

    #[test]
    fn seeding_does_not_overwrite_an_existing_score() {
        let a = StrategyId::new("a");
        let (mut selector, domain_name) = selector_with(std::slice::from_ref(&a), Duration::ZERO);
        {
            let state =
                selector.ensure_domain(&domain_name, std::slice::from_ref(&a), Duration::ZERO);
            state.observe(&a, AttemptOutcome::Success, Duration::ZERO, Duration::ZERO);
        }
        let state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name),
                Ipv4Addr::UNSPECIFIED,
                "a",
                50,
                49,
                0,
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert_eq!(report.applied, 0);
        let attempts = selector
            .domain_state(&domain("example.com"))
            .expect("domain")
            .score(&a)
            .expect("score")
            .attempts();
        assert_eq!(attempts, 1, "existing evidence must win over a prior");
    }

    #[test]
    fn seeding_skips_a_verdict_banned_strategy() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let key = RuleKey::ipv4(ip);
        let mut selector = Selector::new(SelectionPolicy::default());
        {
            let state = selector.ensure_key(key.clone(), &[a.clone(), b.clone()], Duration::ZERO);
            state.note_verdict_ban(
                ip,
                &b,
                "tls_failing",
                Duration::from_secs(3_600),
                Duration::ZERO,
            );
        }
        let state = learned(WALL_MS, vec![rank_entry(key, ip, "b", 30, 29, 0)]);
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert_eq!(
            report.applied, 0,
            "rank must not resurrect a banned strategy"
        );
        assert_eq!(
            selector
                .rule_state(&RuleKey::ipv4(ip))
                .expect("rule")
                .score(&b)
                .expect("score")
                .attempts(),
            0
        );
    }

    #[test]
    fn seeding_skips_a_breaker_blocked_strategy() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let (mut selector, domain_name) = selector_with(&[a.clone(), b.clone()], Duration::ZERO);
        {
            let state = selector.ensure_domain(&domain_name, &[a, b.clone()], Duration::ZERO);
            for _ in 0..3 {
                state.observe(&b, AttemptOutcome::Failure, Duration::ZERO, Duration::ZERO);
            }
        }
        let blocked = selector
            .domain_state(&domain_name)
            .expect("domain")
            .breaker(&b)
            .expect("breaker")
            .state();
        assert!(matches!(blocked, CircuitBreaker::Open(_)));

        let state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name.clone()),
                Ipv4Addr::UNSPECIFIED,
                "b",
                30,
                29,
                0,
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert_eq!(report.applied, 0);
        assert_eq!(
            selector
                .domain_state(&domain_name)
                .expect("domain")
                .breaker(&b)
                .expect("breaker")
                .state(),
            blocked,
            "seeding must not change the breaker state"
        );
    }

    #[test]
    fn capture_caps_at_the_endpoint_limit_keeping_the_newest() {
        let policy = SelectionPolicy {
            domain_capacity: LEARNED_MAX_ENDPOINTS * 2,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);
        let strategy = StrategyId::new("a");
        let base = Duration::from_secs(10_000);
        for index in 0..=LEARNED_MAX_ENDPOINTS {
            let name = domain(&format!("d{index}.example.com"));
            let state = selector.ensure_domain(&name, std::slice::from_ref(&strategy), base);
            state.observe(
                &strategy,
                AttemptOutcome::Success,
                Duration::ZERO,
                base + Duration::from_millis(u64::try_from(index).expect("fits")),
            );
        }
        let now = base + Duration::from_secs(10);
        let state = LearnedState::capture(&selector, FINGERPRINT, now, WALL_MS);
        assert_eq!(state.entries.len(), LEARNED_MAX_ENDPOINTS);
        let oldest = state
            .entries
            .iter()
            .map(|entry| entry.last_seen_ms)
            .min()
            .expect("entries");
        // Возраст самого старого свидетельства (base + 1 мс) в настенном
        // времени сохранения.
        let age = now.saturating_sub(base + Duration::from_millis(1));
        let oldest_kept = WALL_MS - u64::try_from(age.as_millis()).expect("fits");
        assert_eq!(oldest, oldest_kept, "only the oldest entry is dropped");
    }

    #[test]
    fn only_compatible_ranks_within_ttl_are_available_during_selection() {
        let ttl = u64::try_from(LEARNED_RANK_TTL.as_millis()).expect("fits");
        let wall = ttl * 2;
        let policy = SelectionPolicy::default();
        let candidates = [
            StrategyId::new("first"),
            StrategyId::new("probe"),
            StrategyId::new("saved"),
        ];
        for (case, fingerprint, profile, age, expected_attempts) in [
            ("fingerprint", FINGERPRINT + 1, PROFILE_VERSION, 0, 0),
            ("profile", FINGERPRINT, PROFILE_VERSION + 1, 0, 0),
            ("at TTL", FINGERPRINT, PROFILE_VERSION, ttl, 100),
            ("past TTL", FINGERPRINT, PROFILE_VERSION, ttl + 1, 0),
        ] {
            let (mut selector, name) = selector_with(&candidates, Duration::ZERO);
            let mut state = learned(
                wall,
                vec![rank_entry(
                    RuleKey::domain(name.clone()),
                    Ipv4Addr::UNSPECIFIED,
                    "saved",
                    100,
                    100,
                    wall - age,
                )],
            );
            state.profile = profile;
            state.apply(&mut selector, fingerprint, Duration::ZERO, wall);
            let domain = selector.ensure_domain(&name, &candidates, Duration::ZERO);
            assert_eq!(
                domain.choose_decision(&candidates, &policy, policy.min_dwell),
                adpi_model::Decision::Probe(candidates[1].clone()),
                "{case}"
            );
            assert_eq!(domain.current(), Some(&candidates[0]), "{case}");
            assert_eq!(
                domain.score(&candidates[2]).expect("score").attempts(),
                expected_attempts,
                "{case}"
            );
        }
    }

    #[test]
    fn seeding_does_not_switch_the_current_strategy() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let (mut selector, domain_name) = selector_with(&[a.clone(), b.clone()], Duration::ZERO);
        let state = learned(
            WALL_MS,
            vec![rank_entry(
                RuleKey::domain(domain_name.clone()),
                Ipv4Addr::UNSPECIFIED,
                "b",
                100,
                100,
                0,
            )],
        );
        let report = state.apply(&mut selector, FINGERPRINT, Duration::ZERO, WALL_MS);
        assert_eq!(report.applied, 1);
        let domain_state = selector.domain_state(&domain_name).expect("domain");
        assert_eq!(domain_state.current(), Some(&a));
        assert_eq!(domain_state.switches(), 0);
        assert_eq!(
            domain_state.score(&b).expect("score").attempts(),
            100,
            "the prior is stored as rank"
        );
        // Даже при совместимом профиле и отпечатке файл не подтверждает сеть.
        // Кандидат должен получить свежую пробу до сравнения.
        let policy = SelectionPolicy::default();
        let domain_state =
            selector.ensure_domain(&domain_name, &[a.clone(), b.clone()], Duration::ZERO);
        assert_eq!(
            domain_state.choose_decision(&[a.clone(), b.clone()], &policy, policy.min_dwell),
            adpi_model::Decision::Probe(b)
        );
        assert_eq!(domain_state.current(), Some(&a));
    }
}
