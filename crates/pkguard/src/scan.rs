use crate::cli::{Format, PresetArg, ScanArgs};
use crate::render::{printable, RenderOptions};
use crate::report::{JsonReporter, ProjectReport, Reporter, TableReporter};
use pkguard_core::apply::Blocked;
use pkguard_core::exec::TokioRunner;
use pkguard_core::pipeline::{scan, AuditEvent, ScanOptions};
use pkguard_core::policy::Preset;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;

fn cache_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("PKGUARD_CACHE_DIR") {
        return PathBuf::from(dir);
    }
    directories::ProjectDirs::from("dev", "pkguard", "pkguard").map_or_else(
        || std::env::temp_dir().join("pkguard-cache"),
        |dirs| dirs.cache_dir().to_path_buf(),
    )
}

fn user_config_path() -> Option<PathBuf> {
    crate::paths::user_config_if_present()
}

const fn preset_of(arg: PresetArg) -> Preset {
    match arg {
        PresetArg::Relaxed => Preset::Relaxed,
        PresetArg::Standard => Preset::Standard,
        PresetArg::Strict => Preset::Strict,
    }
}

fn color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

/// `COLUMNS` wins, so a width can be asked for. Output that is not a terminal
/// is not wrapped.
fn terminal_width(terminal: bool) -> Option<usize> {
    if !terminal {
        return None;
    }
    std::env::var("COLUMNS")
        .ok()
        .and_then(|columns| columns.parse().ok())
        .or_else(|| {
            console::Term::stdout()
                .size_checked()
                .map(|(_, w)| w.into())
        })
}

#[expect(
    clippy::future_not_send,
    reason = "holds a Box<dyn Reporter> across an await; awaited directly from \
              main and never spawned, so Send is not required"
)]
pub async fn run(args: ScanArgs) -> i32 {
    let root = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let opts = ScanOptions {
        preset_override: args.preset.map(preset_of),
        jobs: args.jobs.unwrap_or(0),
        refresh: args.refresh,
        no_cache: args.no_cache,
        cache_dir: cache_dir(),
        user_config: user_config_path(),
        no_audit: args.no_audit,
        fix: args.fix,
        force: args.force,
        dry_run: args.dry_run,
    };

    let scan_root = root.clone();
    let mut rx = scan(root, Arc::new(TokioRunner), opts);
    let terminal = std::io::stdout().is_terminal();
    let table = args.format == Format::Table;
    let show_progress = table && !args.quiet && terminal;

    let progress = if show_progress {
        let bar = indicatif::ProgressBar::new_spinner();
        bar.set_style(indicatif::ProgressStyle::with_template("{spinner} {msg}").unwrap());
        bar.enable_steady_tick(std::time::Duration::from_millis(120));
        Some(bar)
    } else {
        None
    };

    let mut reporter: Box<dyn Reporter> = if table {
        Box::new(TableReporter::new(RenderOptions {
            color: color_enabled(),
            width: terminal_width(terminal),
            scan_root,
            fixing: args.fix,
        }))
    } else {
        Box::new(JsonReporter::new(terminal))
    };
    let mut discovered = 0usize;
    let mut finished = 0usize;
    let mut exit = 0i32;

    while let Some(event) = rx.recv().await {
        match event {
            AuditEvent::ProjectDiscovered { .. } => {
                discovered += 1;
                if let Some(bar) = &progress {
                    bar.set_message(format!("auditing {finished}/{discovered} projects"));
                }
            }
            AuditEvent::ManagerFinished { .. } => {}
            AuditEvent::ProjectFinished {
                root,
                findings,
                managers,
                incomplete,
                preset,
                config_sources,
                applied,
            } => {
                finished += 1;
                if let Some(applied) = &applied {
                    if matches!(applied.blocked, Some(Blocked::DirtyGit(_))) {
                        eprintln!("refusing to write: dirty git tree (use --force)");
                    }
                }
                if let Some(bar) = &progress {
                    bar.set_message(format!("auditing {finished}/{discovered} projects"));
                }
                reporter.project(ProjectReport {
                    applied,
                    dry_run: args.dry_run,
                    ..ProjectReport::new(
                        root,
                        findings,
                        managers,
                        incomplete,
                        preset,
                        config_sources,
                    )
                });
            }
            AuditEvent::ConfigInvalid { path, message } => {
                eprintln!(
                    "{}: {}\nnothing was scanned; fix the config file and run again",
                    printable(&path.to_string_lossy()),
                    printable(&message)
                );
            }
            AuditEvent::Done(summary) => {
                exit = summary.exit.code();
                if let Some(bar) = &progress {
                    bar.finish_and_clear();
                }
                print!("{}", reporter.finish(&summary));
            }
        }
    }
    exit
}
