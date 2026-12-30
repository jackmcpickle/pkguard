//! Minimum release age: is the manager configured to wait before installing a
//! freshly published version?
//!
//! Ages are compared as `f64` because three of the config formats accept a
//! fractional duration ("1.5d"). The integer-to-float casts below are on
//! durations in days, minutes, or seconds, which stay exact in `f64` far
//! beyond any age a human would configure.
#![expect(
    clippy::cast_precision_loss,
    reason = "casts are on configured durations; see the module docs"
)]

use super::{fix_for, fixable_finding, setting_finding};
use crate::clock::Clock;
use crate::config::ResolvedSettings;
use crate::findings::{Finding, Severity};
use crate::fix::ConfigEdit;
use crate::format::yaml::{self, Yaml};
use crate::manager::{Manager, PackageManagerPin};
use crate::policy::Preset;
use std::collections::BTreeMap;
use std::path::Path;

#[must_use]
pub fn npm_check(
    settings: &ResolvedSettings,
    npmrc: &BTreeMap<String, String>,
    excludes: &[String],
    npmrc_path: &Path,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if excludes.iter().any(|pattern| is_match_all(pattern)) {
        findings.push(setting_finding(
            "min-age.exclude-all",
            "min-release-age-exclude must not exempt every package",
            Severity::High,
            npmrc_path,
            Manager::Npm,
        ));
    }
    let days: Option<f64> = npmrc
        .get("min-release-age")
        .and_then(|raw| raw.trim().parse().ok());
    if days.is_some_and(|d| d >= f64::from(settings.min_release_age_days)) {
        return findings;
    }
    findings.push(fixable_finding(
        "min-age.disabled",
        format!(
            "min-release-age must be at least {}",
            days_duration(settings.min_release_age_days)
        ),
        Severity::High,
        npmrc_path,
        Manager::Npm,
        fix_for(
            Manager::Npm,
            npmrc_path,
            vec![ConfigEdit::set(
                "min-release-age",
                settings.min_release_age_days.to_string(),
            )],
        ),
    ));
    findings
}

/// A glob that matches every package name, scoped ones included or not.
fn is_match_all(pattern: &str) -> bool {
    matches!(pattern, "*" | "**" | "**/*")
}

fn unit_to_hours(amount: f64, unit: &str) -> f64 {
    if unit.starts_with('w') {
        amount * 24.0 * 7.0
    } else if unit.starts_with('d') {
        amount * 24.0
    } else if unit.starts_with('m') {
        amount / 60.0
    } else {
        amount
    }
}

fn parse_age_hours_str(input: &str) -> Option<f64> {
    let trimmed = input.trim();
    let split = trimmed.find(|c: char| c.is_ascii_alphabetic());
    let (num, unit) = match split {
        Some(index) => (trimmed[..index].trim(), trimmed[index..].trim()),
        None => (trimmed, "m"),
    };
    let amount: f64 = num.parse().ok()?;
    Some(unit_to_hours(amount, unit))
}

fn parse_pnpm_age_hours(value: &Yaml) -> Option<f64> {
    if let Some(number) = yaml::as_f64(value) {
        return Some(number / 60.0);
    }
    parse_age_hours_str(yaml::as_str(value)?)
}

#[must_use]
pub fn pnpm_checks(
    settings: &ResolvedSettings,
    yaml: &Yaml,
    yaml_path: &Path,
    uses_allow_builds: bool,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let required_hours = f64::from(settings.min_release_age_days) * 24.0;
    let default_hours = if uses_allow_builds { 24.0 } else { 0.0 };
    let hours = match yaml::get(yaml, "minimumReleaseAge") {
        None => Some(default_hours),
        Some(raw) => parse_pnpm_age_hours(raw),
    };
    if !hours.is_some_and(|h| h >= required_hours) {
        findings.push(fixable_finding(
            "min-age.disabled",
            format!(
                "minimumReleaseAge must be at least {} minutes",
                required_hours * 60.0
            ),
            Severity::High,
            yaml_path,
            Manager::Pnpm,
            fix_for(
                Manager::Pnpm,
                yaml_path,
                vec![ConfigEdit::set(
                    "minimumReleaseAge",
                    i64::from(settings.min_release_age_days) * 1_440,
                )],
            ),
        ));
    }
    if yaml::is_false(yaml::get(yaml, "minimumReleaseAgeStrict")) {
        findings.push(fixable_finding(
            "min-age.non-strict",
            "pnpm minimumReleaseAgeStrict must not be false",
            Severity::High,
            yaml_path,
            Manager::Pnpm,
            fix_for(
                Manager::Pnpm,
                yaml_path,
                vec![ConfigEdit::set("minimumReleaseAgeStrict", true)],
            ),
        ));
    }
    if yaml::is_blanket_exclude(yaml::get(yaml, "minimumReleaseAgeExclude")) {
        findings.push(setting_finding(
            "min-age.exclude-all",
            "minimumReleaseAgeExclude must not exempt every package",
            Severity::High,
            yaml_path,
            Manager::Pnpm,
        ));
    }
    if settings.preset == Preset::Strict
        && !yaml::is_false(yaml::get(yaml, "minimumReleaseAgeIgnoreMissingTime"))
    {
        findings.push(fixable_finding(
            "min-age.missing-time",
            "minimumReleaseAgeIgnoreMissingTime must be false to fail closed",
            Severity::Moderate,
            yaml_path,
            Manager::Pnpm,
            fix_for(
                Manager::Pnpm,
                yaml_path,
                vec![ConfigEdit::set("minimumReleaseAgeIgnoreMissingTime", false)],
            ),
        ));
    }
    findings
}

#[must_use]
pub fn yarn_checks(
    settings: &ResolvedSettings,
    yarnrc: &Yaml,
    yarnrc_path: &Path,
    pin: Option<&PackageManagerPin>,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let required_hours = f64::from(settings.min_release_age_days) * 24.0;
    // The setting arrived in 4.10 defaulting to 0; 4.15 made it one day.
    let default_hours = if PackageManagerPin::at_least_or_unknown(pin, 4, 15) {
        24.0
    } else {
        0.0
    };
    let hours = match yaml::get(yarnrc, "npmMinimalAgeGate") {
        None => Some(default_hours),
        Some(raw) => parse_pnpm_age_hours(raw),
    };
    if !hours.is_some_and(|h| h >= required_hours) {
        findings.push(fixable_finding(
            "min-age.disabled",
            format!(
                "npmMinimalAgeGate must be at least {} minutes",
                required_hours * 60.0
            ),
            Severity::High,
            yarnrc_path,
            Manager::Yarn,
            fix_for(
                Manager::Yarn,
                yarnrc_path,
                vec![ConfigEdit::set(
                    "npmMinimalAgeGate",
                    i64::from(settings.min_release_age_days) * 1_440,
                )],
            ),
        ));
    }
    if yaml::is_blanket_exclude(yaml::get(yarnrc, "npmPreapprovedPackages")) {
        findings.push(setting_finding(
            "min-age.exclude-all",
            "npmPreapprovedPackages must not exempt every package",
            Severity::High,
            yarnrc_path,
            Manager::Yarn,
        ));
    }
    findings
}

#[must_use]
pub fn bun_checks(
    settings: &ResolvedSettings,
    install: Option<&toml::Table>,
    bunfig_path: &Path,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let required_seconds = f64::from(settings.min_release_age_days) * 86_400.0;
    let seconds = install
        .and_then(|t| t.get("minimumReleaseAge"))
        .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|n| n as f64)));
    if !seconds.is_some_and(|s| s >= required_seconds) {
        findings.push(fixable_finding(
            "min-age.disabled",
            format!("install.minimumReleaseAge must be at least {required_seconds} seconds"),
            Severity::High,
            bunfig_path,
            Manager::Bun,
            fix_for(
                Manager::Bun,
                bunfig_path,
                vec![ConfigEdit::set(
                    "install.minimumReleaseAge",
                    i64::from(settings.min_release_age_days) * 86_400,
                )],
            ),
        ));
    }
    let excludes = install.and_then(|t| t.get("minimumReleaseAgeExcludes"));
    if toml_is_blanket(excludes) {
        findings.push(setting_finding(
            "min-age.exclude-all",
            "minimumReleaseAgeExcludes must not exempt every package",
            Severity::High,
            bunfig_path,
            Manager::Bun,
        ));
    }
    findings
}

fn toml_is_blanket(value: Option<&toml::Value>) -> bool {
    match value {
        Some(toml::Value::String(s)) if s == "*" => true,
        Some(toml::Value::Array(items)) => items.iter().any(|item| item.as_str() == Some("*")),
        Some(toml::Value::Table(table)) => table.contains_key("*"),
        _ => false,
    }
}

fn days_since_ymd(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = i64::from(if month <= 2 { year - 1 } else { year });
    let month = i64::from(if month <= 2 { month + 9 } else { month - 3 });
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * month + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn uv_date_meets(trimmed: &str, min_days: u32, clock: &dyn Clock) -> Option<bool> {
    if !trimmed.contains(['T', 't', '-']) {
        return None;
    }
    let date = trimmed.split(['T', 't']).next()?;
    let mut parts = date.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let then = days_since_ymd(year, month, day)?;
    Some(clock.today().saturating_sub(then) >= i64::from(min_days))
}

/// Hours in an ISO 8601 duration (`P7D`, `PT24H`), or `None` when `input` is
/// not one. uv rejects calendar units, so months and years are not durations
/// here either.
fn iso_duration_hours(input: &str) -> Option<f64> {
    let upper = input.trim().to_ascii_uppercase();
    let body = upper.strip_prefix('P')?;
    let (date, time) = body.split_once('T').unwrap_or((body, ""));
    let mut total = 0.0;
    let mut parts = 0;
    for (section, units) in [
        (date, &[('W', 168.0), ('D', 24.0)][..]),
        (
            time,
            &[('H', 1.0), ('M', 1.0 / 60.0), ('S', 1.0 / 3_600.0)][..],
        ),
    ] {
        let mut rest = section;
        while !rest.is_empty() {
            let at = rest.find(|c: char| c.is_ascii_alphabetic())?;
            let amount: f64 = rest[..at].parse().ok()?;
            let (_, hours) = units
                .iter()
                .find(|(unit, _)| rest[at..].starts_with(*unit))?;
            total += amount * hours;
            parts += 1;
            rest = &rest[at + 1..];
        }
    }
    (parts > 0).then_some(total)
}

/// uv reads a date, a timestamp, or a duration with a unit. A bare number is
/// a parse error that stops every uv command, so it never meets the gate.
fn uv_exclude_newer_meets(value: Option<&toml::Value>, min_days: u32, clock: &dyn Clock) -> bool {
    let Some(raw) = value.and_then(toml::Value::as_str).map(str::trim) else {
        return false;
    };
    if raw.is_empty() || raw.parse::<f64>().is_ok() {
        return false;
    }
    if let Some(meets) = uv_date_meets(raw, min_days, clock) {
        return meets;
    }
    iso_duration_hours(raw)
        .or_else(|| parse_age_hours_str(raw))
        .is_some_and(|hours| hours / 24.0 >= f64::from(min_days))
}

pub fn uv_checks(
    settings: &ResolvedSettings,
    cfg: &toml::Value,
    config_path: &Path,
    key_prefix: &str,
    clock: &dyn Clock,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if !uv_exclude_newer_meets(
        cfg.get("exclude-newer"),
        settings.min_release_age_days,
        clock,
    ) {
        findings.push(fixable_finding(
            "min-age.disabled",
            format!(
                "exclude-newer must be at least {}",
                days_duration(settings.min_release_age_days)
            ),
            Severity::High,
            config_path,
            Manager::Uv,
            fix_for(
                Manager::Uv,
                config_path,
                vec![ConfigEdit::set(
                    format!("{key_prefix}exclude-newer"),
                    days_duration(settings.min_release_age_days),
                )],
            ),
        ));
    }
    if toml_is_blanket(cfg.get("exclude-newer-package")) {
        findings.push(setting_finding(
            "min-age.exclude-all",
            "exclude-newer-package must not exempt every package",
            Severity::High,
            config_path,
            Manager::Uv,
        ));
    }
    findings
}

/// `1 day`, `14 days`: the spelling both uv and cargo accept. Cargo rejects
/// the short `1d`, and both reject a bare number.
fn days_duration(days: u32) -> String {
    format!("{days} day{}", if days == 1 { "" } else { "s" })
}

/// An integer and a spelled-out unit: `7 days`, `1 week`. Not shared with
/// `parse_age_hours_str`, which reads `months` as minutes.
fn spelled_duration_hours(raw: &str) -> Option<f64> {
    let (amount, unit) = raw.trim().split_once(' ')?;
    let amount = f64::from(amount.parse::<u32>().ok()?);
    let hours = match unit.trim() {
        "second" | "seconds" => 1.0 / 3_600.0,
        "minute" | "minutes" => 1.0 / 60.0,
        "hour" | "hours" => 1.0,
        "day" | "days" => 24.0,
        "week" | "weeks" => 24.0 * 7.0,
        "month" | "months" => 24.0 * 30.0,
        _ => return None,
    };
    Some(amount * hours)
}

/// Cargo's own duration grammar: `"0"`, or an integer and a spelled-out unit.
/// Anything else is an error in cargo, so it is `None` here.
fn cargo_age_hours(value: &toml::Value) -> Option<f64> {
    let raw = value.as_str()?.trim();
    if raw == "0" {
        return Some(0.0);
    }
    spelled_duration_hours(raw)
}

/// Composer's cooldown period: an integer number of seconds, or `7 days` with
/// units up to weeks.
fn composer_period_hours(value: &serde_json::Value) -> Option<f64> {
    if let Some(seconds) = value.as_u64() {
        return u32::try_from(seconds).ok().map(|s| f64::from(s) / 3_600.0);
    }
    let raw = value.as_str()?;
    if raw.contains("month") {
        return None;
    }
    spelled_duration_hours(raw)
}

/// Composer 2.11 and later: `config.policy.cooldown`. Older versions ignore
/// the setting without saying so.
#[must_use]
pub fn composer_checks(
    settings: &ResolvedSettings,
    policy: Option<&serde_json::Value>,
    config_path: &Path,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let cooldown = policy.and_then(|p| p.get("cooldown"));
    let blocks = cooldown
        .and_then(|c| c.get("block"))
        .and_then(serde_json::Value::as_bool)
        != Some(false);
    let long_enough = cooldown
        .and_then(|c| c.get("period"))
        .and_then(composer_period_hours)
        .is_some_and(|hours| hours / 24.0 >= f64::from(settings.min_release_age_days));
    let mut findings = Vec::new();
    if !(blocks && long_enough) {
        let mut edits = Vec::new();
        if !long_enough {
            edits.push(ConfigEdit::set(
                "config.policy.cooldown.period",
                days_duration(settings.min_release_age_days),
            ));
        }
        if !blocks {
            edits.push(ConfigEdit::set("config.policy.cooldown.block", true));
        }
        findings.push(fixable_finding(
            "min-age.disabled",
            format!(
                "composer policy.cooldown must block releases newer than {}",
                days_duration(settings.min_release_age_days)
            ),
            Severity::High,
            config_path,
            Manager::Composer,
            fix_for(Manager::Composer, config_path, edits),
        ));
    }
    if super::json_names(cooldown.and_then(|c| c.get("ignore")))
        .iter()
        .any(|name| name == "*")
    {
        findings.push(setting_finding(
            "min-age.exclude-all",
            "composer policy.cooldown.ignore must not exempt every package",
            Severity::High,
            config_path,
            Manager::Composer,
        ));
    }
    findings
}

const CARGO_AGE_KEY: &str = "registry.global-min-publish-age";
const CARGO_CRATES_IO_AGE_KEY: &str = "registries.crates-io.min-publish-age";
const CARGO_RESOLVER_KEY: &str = "resolver.incompatible-publish-age";
/// What pkguard up to 1.3.4 checked and wrote. Cargo has never read it.
const CARGO_IGNORED_AGE_KEY: &str = "install.minimum-release-age";

fn toml_at<'a>(cfg: &'a toml::Value, dotted: &str) -> Option<&'a toml::Value> {
    dotted.split('.').try_fold(cfg, |value, key| value.get(key))
}

/// Cargo 1.100 and later: `registry.global-min-publish-age`, which a
/// crates.io-specific `min-publish-age` overrides and
/// `resolver.incompatible-publish-age = "allow"` switches off.
#[must_use]
pub fn cargo_check(
    settings: &ResolvedSettings,
    cfg: &toml::Value,
    config_path: &Path,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    let crates_io = toml_at(cfg, CARGO_CRATES_IO_AGE_KEY);
    let allowed = toml_at(cfg, CARGO_RESOLVER_KEY).and_then(toml::Value::as_str) == Some("allow");
    let meets = crates_io
        .or_else(|| toml_at(cfg, CARGO_AGE_KEY))
        .and_then(cargo_age_hours)
        .is_some_and(|hours| hours / 24.0 >= f64::from(settings.min_release_age_days));
    if meets && !allowed {
        return Vec::new();
    }
    let mut edits = Vec::new();
    if !meets {
        let key = if crates_io.is_some() {
            CARGO_CRATES_IO_AGE_KEY
        } else {
            CARGO_AGE_KEY
        };
        edits.push(ConfigEdit::set(
            key,
            days_duration(settings.min_release_age_days),
        ));
    }
    if allowed {
        edits.push(ConfigEdit::set(CARGO_RESOLVER_KEY, "deny"));
    }
    if toml_at(cfg, CARGO_IGNORED_AGE_KEY).is_some() {
        edits.push(ConfigEdit::unset(CARGO_IGNORED_AGE_KEY));
    }
    let message = if meets {
        format!("{CARGO_RESOLVER_KEY} must not be allow")
    } else {
        format!(
            "{CARGO_AGE_KEY} must be at least {}",
            days_duration(settings.min_release_age_days)
        )
    };
    vec![fixable_finding(
        "min-age.disabled",
        message,
        Severity::High,
        config_path,
        Manager::Cargo,
        fix_for(Manager::Cargo, config_path, edits),
    )]
}

#[must_use]
pub fn bundler_check(
    settings: &ResolvedSettings,
    cooldown: Option<f64>,
    config_path: &Path,
) -> Vec<Finding> {
    if settings.min_release_age_days == 0 {
        return Vec::new();
    }
    if cooldown.is_some_and(|days| days >= f64::from(settings.min_release_age_days)) {
        Vec::new()
    } else {
        vec![fixable_finding(
            "min-age.disabled",
            format!(
                "BUNDLE_COOLDOWN must be at least {}",
                days_duration(settings.min_release_age_days)
            ),
            Severity::High,
            config_path,
            Manager::Bundler,
            fix_for(
                Manager::Bundler,
                config_path,
                vec![ConfigEdit::set(
                    "BUNDLE_COOLDOWN",
                    settings.min_release_age_days.to_string(),
                )],
            ),
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;

    /// 2024-06-01, so date assertions do not drift with the wall clock.
    fn clock() -> FixedClock {
        FixedClock::at_day(19_875)
    }

    #[test]
    fn the_unix_epoch_is_day_zero() {
        assert_eq!(days_since_ymd(1970, 1, 1), Some(0));
    }

    #[test]
    fn days_since_ymd_matches_known_offsets() {
        assert_eq!(days_since_ymd(1970, 1, 2), Some(1));
        assert_eq!(days_since_ymd(1971, 1, 1), Some(365));
        // 1972 is a leap year, so 1973-01-01 is 366 days after 1972-01-01.
        assert_eq!(days_since_ymd(1972, 1, 1), Some(730));
        assert_eq!(days_since_ymd(1973, 1, 1), Some(1096));
        assert_eq!(days_since_ymd(2000, 1, 1), Some(10957));
        assert_eq!(days_since_ymd(2024, 2, 29), Some(19782));
    }

    #[test]
    fn dates_before_the_epoch_go_negative() {
        assert_eq!(days_since_ymd(1969, 12, 31), Some(-1));
    }

    #[test]
    fn leap_day_rules_hold_across_century_boundaries() {
        // 2000 was a leap year (divisible by 400); 1900 was not.
        let feb28 = days_since_ymd(2000, 2, 28).unwrap();
        assert_eq!(days_since_ymd(2000, 3, 1), Some(feb28 + 2));
        let feb28_1900 = days_since_ymd(1900, 2, 28).unwrap();
        assert_eq!(days_since_ymd(1900, 3, 1), Some(feb28_1900 + 1));
    }

    #[test]
    fn out_of_range_months_and_days_are_rejected() {
        assert_eq!(days_since_ymd(2024, 0, 1), None);
        assert_eq!(days_since_ymd(2024, 13, 1), None);
        assert_eq!(days_since_ymd(2024, 1, 0), None);
        assert_eq!(days_since_ymd(2024, 1, 32), None);
    }

    #[test]
    fn durations_convert_to_hours_by_unit() {
        assert_eq!(unit_to_hours(2.0, "w"), 336.0);
        assert_eq!(unit_to_hours(3.0, "d"), 72.0);
        assert_eq!(unit_to_hours(90.0, "m"), 1.5);
        assert_eq!(unit_to_hours(5.0, "h"), 5.0);
    }

    #[test]
    fn a_bare_number_is_read_as_minutes() {
        assert_eq!(parse_age_hours_str("120"), Some(2.0));
        assert_eq!(parse_age_hours_str(" 7d "), Some(168.0));
        assert_eq!(parse_age_hours_str("2 weeks"), Some(336.0));
        assert_eq!(parse_age_hours_str("nonsense"), None);
    }

    #[test]
    fn a_star_anywhere_is_a_blanket_exclude() {
        assert!(toml_is_blanket(Some(&toml::Value::String("*".into()))));
        assert!(toml_is_blanket(Some(&toml::Value::Array(vec![
            toml::Value::String("lodash".into()),
            toml::Value::String("*".into()),
        ]))));
        assert!(!toml_is_blanket(Some(&toml::Value::Array(vec![
            toml::Value::String("lodash".into()),
        ]))));
        assert!(!toml_is_blanket(None));
    }

    fn uv_meets(raw: &str, days: u32) -> bool {
        uv_exclude_newer_meets(Some(&toml::Value::String(raw.into())), days, &clock())
    }

    #[test]
    fn exclude_newer_accepts_durations() {
        for raw in ["14d", "7 days", "1 week", "P7D", "P1W", "PT168H", "P6DT24H"] {
            assert!(uv_meets(raw, 7), "{raw}");
        }
        for raw in ["", "3 days", "P3D", "PT24H", "P", "PT", "P1M", "P7"] {
            assert!(!uv_meets(raw, 7), "{raw}");
        }
        assert!(!uv_exclude_newer_meets(None, 7, &clock()));
    }

    #[test]
    fn exclude_newer_rejects_bare_numbers_because_uv_does() {
        assert!(!uv_exclude_newer_meets(
            Some(&toml::Value::Integer(10)),
            7,
            &clock()
        ));
        assert!(!uv_meets("20000", 7));
    }

    #[test]
    fn cargo_ages_follow_cargos_grammar() {
        let hours = |raw: &str| cargo_age_hours(&toml::Value::String(raw.into()));
        assert_eq!(hours("0"), Some(0.0));
        assert_eq!(hours("1 day"), Some(24.0));
        assert_eq!(hours("2 weeks"), Some(336.0));
        assert_eq!(hours("1 month"), Some(720.0));
        assert_eq!(hours("1d"), None);
        assert_eq!(hours("1440"), None);
        assert_eq!(cargo_age_hours(&toml::Value::Integer(1440)), None);
    }

    #[test]
    fn a_non_date_string_is_not_read_as_a_date() {
        assert_eq!(uv_date_meets("nodashes", 7, &clock()), None);
        // A well-formed date long past always meets any threshold.
        assert_eq!(uv_date_meets("2000-01-01", 7, &clock()), Some(true));
        assert_eq!(uv_date_meets("2000-01-01-01", 7, &clock()), None);
    }

    #[test]
    fn a_date_is_measured_against_the_injected_clock() {
        // Clock is 2024-06-01 (day 19875). 2024-05-01 is day 19844, so the
        // exclude-newer date is 31 days old.
        let at = FixedClock::at_day(19_875);
        assert_eq!(uv_date_meets("2024-05-01", 30, &at), Some(true));
        assert_eq!(uv_date_meets("2024-05-01", 31, &at), Some(true));
        assert_eq!(uv_date_meets("2024-05-01", 32, &at), Some(false));
    }

    #[test]
    fn a_future_date_never_meets_a_threshold() {
        let at = FixedClock::at_day(19_875);
        assert_eq!(uv_date_meets("2025-01-01", 1, &at), Some(false));
    }

    #[test]
    fn the_same_date_gives_different_answers_at_different_times() {
        // The whole point of the seam: this assertion is impossible against
        // the wall clock.
        let date = "2024-05-01";
        assert_eq!(
            uv_date_meets(date, 60, &FixedClock::at_day(19_875)),
            Some(false)
        );
        assert_eq!(
            uv_date_meets(date, 60, &FixedClock::at_day(19_950)),
            Some(true)
        );
    }

    #[test]
    fn timestamps_are_read_down_to_the_date() {
        let at = FixedClock::at_day(19_875);
        assert_eq!(uv_date_meets("2024-05-01T12:00:00Z", 30, &at), Some(true));
    }
}
