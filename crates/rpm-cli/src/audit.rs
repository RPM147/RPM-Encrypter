use super::{CliProgressReporter, ProgressMode, ReportBuffer, MAX_PIPELINE_THREADS_I64};
use clap::Args;
use rpm_storage::{audit_paths, AuditOptions, StorageError};
use std::{
    io::Write,
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
};

#[derive(Args, Debug)]
pub struct AuditArgs {
    /// Vaults or folders to check without credentials.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Scan only immediate children.
    #[arg(long)]
    no_recursive: bool,
    /// Include unrecognized filenames in directories.
    #[arg(long)]
    all_files: bool,
    /// Atomically repair degraded RS vaults in place and recheck parity.
    #[arg(long)]
    pub(super) auto_repair: bool,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
    threads: u16,
    #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
    progress: ProgressMode,
}

impl AuditArgs {
    pub fn run(
        self,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        tty: bool,
        cancel: Arc<AtomicBool>,
    ) -> Result<i32, StorageError> {
        let opts = AuditOptions {
            recursive: !self.no_recursive,
            include_all_files: self.all_files,
            auto_repair: self.auto_repair,
            threads: self.threads.into(),
        };
        let reporter = CliProgressReporter::new(self.progress, tty, "Auditing");
        let tick = reporter.callback_with_formatter(|label, s| {
            format!(
                "{label}: {}% ({} / {} targets)",
                s.percent, s.bytes_done, s.bytes_total
            )
        });
        let result = audit_paths(
            &self.paths,
            &opts,
            Arc::new(move |p| tick(p.vaults_done as u64, p.vaults_total as u64)),
            cancel,
        );
        reporter.finish(stderr);
        let r = result?;
        let mut buf = ReportBuffer::new(stdout);
        let out = buf.writer();
        if self.json {
            serde_json::to_writer_pretty(&mut *out, &r)?;
            writeln!(out)?;
        } else {
            writeln!(
                out,
                "Passwordless structural checks only. AEAD tags not verified."
            )?;
            for e in &r.entries {
                writeln!(
                    out,
                    "{:<24} {}  {}",
                    format!("{:?}", e.status),
                    e.path.display(),
                    e.message.lines().next().unwrap_or_default()
                )?;
            }
            writeln!(
                out,
                concat!(
                    "Scanned {} | Healthy {} | Degraded {} | Repaired {} | Opaque {} | Corrupt {}",
                    " | Missing parts {} | Journals {} | Leftover plaintext {} | Leftover encrypted {} | Errors {} | Skipped symlinks {}"
                ),
                r.scanned_count,
                r.healthy_count,
                r.degraded_count,
                r.repaired_count,
                r.opaque_count,
                r.corrupt_count,
                r.missing_part_count,
                r.journal_count,
                r.leftover_count,
                r.leftover_encrypted_count,
                r.error_count,
                r.skipped_symlinks
            )?;
        }
        out.flush()?;
        Ok(i32::from(r.has_issues()))
    }
}
