use crate::job_key::{self, JobKey};
use anyhow::{Result, ensure};
use cede::{
    Budget, Decision, EffectiveLimits, GroupMemory, HeadroomBound, MemoryLimitKind, StaticBound,
    StaticLimits, WaitBlockReason, effective_cgroup_limits, is_same_or_descendant,
    is_same_or_descendant_limit, is_valid_cgroup_path, is_valid_limit_path,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    ffi::OsStr,
    fmt, fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub const MAX_RECEIPTS: usize = 256;
pub const MAX_STATUS_UNRESOLVED: usize = MAX_RECEIPTS;
pub const MAX_RECEIPT_BYTES: u64 = 1024 * 1024;
const MAX_SCAN_RECEIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCAN_ERRORS: usize = 10;
const MAX_SCAN_ERROR_CHARS: usize = 300;
const SCAN_ERROR_HEAD_CHARS: usize = 120;
const SCAN_ERROR_TAIL_CHARS: usize = MAX_SCAN_ERROR_CHARS - SCAN_ERROR_HEAD_CHARS - 3;
pub const CURRENT_SCHEMA: u8 = 3;
pub const PAUSE_FILE: &str = "paused.json";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PauseFile {
    pub paused_at_unix_ms: u64,
}

pub fn read_pause_file(state: &Path) -> std::result::Result<Option<u64>, String> {
    let path = state.join(PAUSE_FILE);
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot inspect {}: {e}.", path.display())),
    };
    if !meta.is_file() {
        return Err(format!(
            "Pause file {} is not a regular file.",
            path.display()
        ));
    }
    let bytes = fs::read(&path).map_err(|e| format!("Cannot read {}: {e}.", path.display()))?;
    match serde_json::from_slice::<PauseFile>(&bytes) {
        Ok(f) if f.paused_at_unix_ms > 0 => Ok(Some(f.paused_at_unix_ms)),
        _ => Err(format!(
            "Pause file {} does not hold a valid pause time.",
            path.display()
        )),
    }
}

pub fn pause_hold_record(pause: &std::result::Result<Option<u64>, String>) -> Option<HoldRecord> {
    match pause {
        Ok(None) => None,
        Ok(Some(ts)) => Some(HoldRecord::Paused {
            since_unix_ms: Some(*ts),
            error: None,
        }),
        Err(e) => Some(HoldRecord::Paused {
            since_unix_ms: None,
            error: Some(e.clone()),
        }),
    }
}

#[derive(Deserialize)]
struct SchemaProbe {
    schema: u64,
}

#[derive(Debug)]
pub struct UnsupportedSchema {
    pub path: PathBuf,
    pub schema: u64,
}

impl fmt::Display for UnsupportedSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Receipt file {} uses unsupported schema {}. Cede supports only schema {CURRENT_SCHEMA}.",
            self.path.display(),
            self.schema
        )
    }
}

impl std::error::Error for UnsupportedSchema {}

#[derive(Debug)]
pub struct NonRegularReceipt {
    pub path: PathBuf,
}

impl fmt::Display for NonRegularReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Expected a regular receipt file at {}.",
            self.path.display()
        )
    }
}

impl std::error::Error for NonRegularReceipt {}

pub fn receipt_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.json"))
}

pub fn parse_receipt_filename(name: &OsStr) -> Option<Uuid> {
    let stem = name.to_str()?.strip_suffix(".json")?;
    let id = Uuid::parse_str(stem).ok()?;
    let mut buf = Uuid::encode_buffer();
    (id.hyphenated().encode_lower(&mut buf) == stem).then_some(id)
}

#[cfg(target_os = "linux")]
pub fn is_non_canonical_uuid_filename(name: &OsStr) -> bool {
    let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json")) else {
        return false;
    };
    let Ok(id) = Uuid::parse_str(stem) else {
        return false;
    };
    let mut buf = Uuid::encode_buffer();
    id.hyphenated().encode_lower(&mut buf) != stem
}

pub fn truncate_scan_error(message: &str) -> String {
    if message.char_indices().nth(MAX_SCAN_ERROR_CHARS).is_none() {
        return message.to_owned();
    }
    let head_end = message
        .char_indices()
        .nth(SCAN_ERROR_HEAD_CHARS)
        .map_or(message.len(), |(i, _)| i);
    let tail_start = message
        .char_indices()
        .rev()
        .nth(SCAN_ERROR_TAIL_CHARS - 1)
        .map_or(message.len(), |(i, _)| i);
    let mut shortened = String::with_capacity(head_end + 3 + (message.len() - tail_start));
    shortened.push_str(&message[..head_end]);
    shortened.push_str("...");
    shortened.push_str(&message[tail_start..]);
    shortened
}

pub fn parse_receipt_file(path: &Path, id: Uuid, bytes: &[u8]) -> Result<Receipt> {
    if let Ok(probe) = serde_json::from_slice::<SchemaProbe>(bytes)
        && probe.schema != u64::from(CURRENT_SCHEMA)
    {
        return Err(UnsupportedSchema {
            path: path.to_path_buf(),
            schema: probe.schema,
        }
        .into());
    }
    let receipt: Receipt = serde_json::from_slice(bytes)?;
    receipt.validate(id)?;
    Ok(receipt)
}

pub fn read_regular_receipt_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !meta.is_file() {
        return Err(NonRegularReceipt {
            path: path.to_path_buf(),
        }
        .into());
    }
    #[cfg(target_os = "linux")]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        match open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fs::File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::ISDIR | rustix::io::Errno::NXIO) => {
                return Err(NonRegularReceipt {
                    path: path.to_path_buf(),
                }
                .into());
            }
            Err(error) => return Err(io::Error::from(error).into()),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let file = {
        if let Ok(canonical) = fs::canonicalize(path)
            && canonical.file_name() != path.file_name()
        {
            return Ok(None);
        }
        match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    };
    if !file.metadata()?.is_file() {
        return Err(NonRegularReceipt {
            path: path.to_path_buf(),
        }
        .into());
    }
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut io::Read::take(file, MAX_RECEIPT_BYTES + 1), &mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_RECEIPT_BYTES,
        "Receipt file {} exceeds the 1 MiB size limit.",
        path.display()
    );
    Ok(Some(bytes))
}

#[cfg(target_os = "linux")]
pub fn read_receipt_file_if_present(path: &Path, id: Uuid) -> Result<Option<Receipt>> {
    Ok(read_sized_receipt(path, id)?.map(|(receipt, _)| receipt))
}

fn read_sized_receipt(path: &Path, id: Uuid) -> Result<Option<(Receipt, usize)>> {
    let Some(bytes) = read_regular_receipt_bytes(path)? else {
        return Ok(None);
    };
    Ok(Some((parse_receipt_file(path, id, &bytes)?, bytes.len())))
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

pub fn now_unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn format_scaled_unit(bytes: u64, unit: u64, label: &str) -> String {
    if bytes.is_multiple_of(unit) {
        format!("{} {label} ({bytes} bytes)", bytes / unit)
    } else {
        let tenths = (u128::from(bytes) * 10 + u128::from(unit) / 2) / u128::from(unit);
        let whole = tenths / 10;
        let frac = tenths % 10;
        format!("{whole}.{frac} {label} ({bytes} bytes)")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= GIB {
        format_scaled_unit(bytes, GIB, "GiB")
    } else if bytes >= MIB {
        format_scaled_unit(bytes, MIB, "MiB")
    } else {
        format!("{bytes} bytes")
    }
}

fn format_duration_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        }
    } else if secs < 86_400 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    } else {
        format!("{}d", secs / 86_400)
    }
}

pub fn format_wait_ms(ms: u64) -> String {
    if ms == 0 {
        return "0ms".to_owned();
    }
    let hours = ms / 3_600_000;
    let mins = (ms % 3_600_000) / 60_000;
    let secs = (ms % 60_000) / 1_000;
    let rem_ms = ms % 1_000;
    let mut parts = Vec::with_capacity(4);
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if secs > 0 {
        parts.push(format!("{secs}s"));
    }
    if rem_ms > 0 {
        parts.push(format!("{rem_ms}ms"));
    }
    parts.join(" ")
}

pub fn format_timestamp(unix_ms: u64, now_ms: Option<u64>) -> String {
    let Some(now) = now_ms else {
        return format!("Unix time {unix_ms} ms");
    };
    if now >= unix_ms {
        let age_secs = (now - unix_ms) / 1_000;
        format!(
            "Unix time {unix_ms} ms ({} ago)",
            format_duration_secs(age_secs)
        )
    } else {
        let ahead_ms = unix_ms - now;
        if ahead_ms < 1_000 {
            format!("Unix time {unix_ms} ms (in {ahead_ms}ms)")
        } else {
            format!(
                "Unix time {unix_ms} ms (in {})",
                format_duration_secs(ahead_ms / 1_000)
            )
        }
    }
}

pub struct ReceiptDirError {
    pub path: PathBuf,
    pub id: Uuid,
    pub error: anyhow::Error,
}

pub struct ReceiptDirListing {
    pub files: Vec<(SystemTime, PathBuf, Uuid)>,
    pub errors: Vec<ReceiptDirError>,
}

pub fn receipt_files(state: &Path) -> Result<ReceiptDirListing> {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let Some(id) = parse_receipt_filename(&entry.file_name()) else {
            continue;
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                errors.push(ReceiptDirError {
                    path,
                    id,
                    error: error.into(),
                });
                continue;
            }
        };
        if !file_type.is_file() {
            errors.push(ReceiptDirError {
                path: path.clone(),
                id,
                error: NonRegularReceipt { path }.into(),
            });
            continue;
        }
        match entry.metadata().and_then(|meta| meta.modified()) {
            Ok(modified) => files.push((modified, path, id)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => errors.push(ReceiptDirError {
                path,
                id,
                error: error.into(),
            }),
        }
    }
    files.sort_unstable();
    errors.sort_unstable_by(|a, b| a.id.cmp(&b.id).then_with(|| a.path.cmp(&b.path)));
    Ok(ReceiptDirListing { files, errors })
}

fn format_scan_errors(errors: &[String], omitted: usize) -> Option<String> {
    if errors.is_empty() {
        return None;
    }
    let mut joined = errors.join(" ");
    if omitted > 0 {
        let noun = if omitted == 1 { "error" } else { "errors" };
        let _ = fmt::Write::write_fmt(
            &mut joined,
            format_args!(" Cede omitted {omitted} more receipt {noun}."),
        );
    }
    Some(joined)
}

pub struct ReceiptScan {
    pub unresolved: Vec<Receipt>,
    pub resolved: Vec<Receipt>,
    pub omitted_unresolved: Vec<Uuid>,
    pub ok: bool,
    pub error: Option<String>,
}

#[cfg(target_os = "linux")]
impl ReceiptScan {
    /// Move the unresolved receipts that `settle` finishes to the resolved ones.
    pub fn settle(&mut self, recent_limit: usize, mut settle: impl FnMut(&mut Receipt)) {
        for mut receipt in std::mem::take(&mut self.unresolved) {
            settle(&mut receipt);
            if matches!(receipt.outcome, Outcome::Uncollected) {
                self.unresolved.push(receipt);
            } else {
                self.resolved.push(receipt);
            }
        }
        self.resolved.sort_by_key(newest_first);
        self.resolved.truncate(recent_limit);
    }
}

type ReceiptOrder = (Reverse<u64>, Reverse<u64>, Uuid);

fn newest_first(receipt: &Receipt) -> ReceiptOrder {
    (
        Reverse(receipt.recorded_at_unix_ms),
        Reverse(receipt.sampled_at_unix_ms),
        receipt.id,
    )
}

#[derive(Default)]
struct LatestReceipts {
    receipts: BTreeMap<ReceiptOrder, (Receipt, usize)>,
    bytes: usize,
    cutoff: Option<ReceiptOrder>,
}

impl LatestReceipts {
    fn keep(&mut self, saved: Receipt, bytes: usize, limit: usize, mut omit: impl FnMut(Uuid)) {
        let order = newest_first(&saved);
        if limit == 0 || self.cutoff.is_some_and(|cutoff| order >= cutoff) {
            omit(saved.id);
            return;
        }
        self.receipts.insert(order, (saved, bytes));
        self.bytes += bytes;
        while self.receipts.len() > limit || self.bytes > MAX_SCAN_RECEIPT_BYTES {
            let (order, (receipt, bytes)) = self.receipts.pop_last().expect("over budget");
            // Keep the newest prefix even when files are read out of order.
            self.cutoff = Some(order);
            self.bytes -= bytes;
            omit(receipt.id);
        }
    }

    fn into_receipts(self) -> Vec<Receipt> {
        self.receipts
            .into_values()
            .map(|(receipt, _)| receipt)
            .collect()
    }
}

pub fn scan_status_receipts(
    state: &Path,
    unresolved_limit: usize,
    recent_limit: usize,
    exclude: impl Fn(&Uuid) -> bool,
) -> ReceiptScan {
    let (mut unresolved, mut resolved) = (LatestReceipts::default(), LatestReceipts::default());
    let mut omitted_unresolved = Vec::new();
    let error = scan_receipts(state, |saved, bytes| {
        if !exclude(&saved.id) {
            if matches!(saved.outcome, Outcome::Uncollected) {
                unresolved.keep(saved, bytes, unresolved_limit, |id| {
                    omitted_unresolved.push(id);
                });
            } else {
                resolved.keep(saved, bytes, recent_limit, |_| {});
            }
        }
    });
    ReceiptScan {
        omitted_unresolved,
        unresolved: unresolved.into_receipts(),
        resolved: resolved.into_receipts(),
        ok: error.is_none(),
        error,
    }
}

pub fn scan_unresolved_ids(state: &Path) -> (Vec<Uuid>, Option<String>) {
    let mut keys = Vec::new();
    let error = scan_receipts(state, |saved, _| {
        if matches!(saved.outcome, Outcome::Uncollected) {
            keys.push(newest_first(&saved));
        }
    });
    keys.sort_unstable();
    (keys.into_iter().map(|(_, _, id)| id).collect(), error)
}

/// The job that has this key. A job that never started has given it back.
#[cfg(target_os = "linux")]
pub fn find_key(state: &Path, name: &str) -> Result<Option<(Uuid, JobKey)>> {
    let listing = receipt_files(state)?;
    let mut unreadable = listing
        .errors
        .into_iter()
        .map(|bad| (bad.id, bad.error))
        .next();
    for (_, path, id) in listing.files {
        match read_receipt_file_if_present(&path, id) {
            Ok(Some(saved)) => {
                if saved.outcome.may_have_started()
                    && let Some(key) = saved.key.filter(|key| key.name == name)
                {
                    return Ok(Some((id, key)));
                }
            }
            Ok(None) => {}
            // Receipts were older than keys.
            Err(error)
                if error
                    .downcast_ref::<UnsupportedSchema>()
                    .is_some_and(|old| old.schema < u64::from(CURRENT_SCHEMA)) => {}
            Err(error) => unreadable = Some((id, error)),
        }
    }
    if let Some((id, error)) = unreadable {
        return Err(error.context(format!(
            "Cede cannot read receipt {id}, so it cannot tell whether that job has this key. Check that job, then move its receipt file out of the state directory. Nothing started."
        )));
    }
    Ok(None)
}

fn scan_receipts(state: &Path, mut visit: impl FnMut(Receipt, usize)) -> Option<String> {
    match state.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => return Some(format!("{error}")),
        Ok(_) => {}
    }
    let listing = match receipt_files(state) {
        Ok(listing) => listing,
        Err(error) => return Some(format!("{error:#}")),
    };
    let mut errors = Vec::new();
    let mut omitted = 0;
    let mut add_error = |message: String| {
        if errors.len() < MAX_SCAN_ERRORS {
            errors.push(truncate_scan_error(&message));
        } else {
            omitted += 1;
        }
    };
    for bad in listing.errors {
        if bad.error.is::<NonRegularReceipt>() {
            add_error(format!("{:#}", bad.error));
        } else {
            add_error(format!(
                "Receipt {} could not be validated. {:#}",
                bad.id, bad.error
            ));
        }
    }
    for (_, path, id) in listing.files {
        match read_sized_receipt(&path, id) {
            Ok(Some((saved, bytes))) => visit(saved, bytes),
            Ok(None) => {}
            Err(error) => {
                if error.is::<UnsupportedSchema>() || error.is::<NonRegularReceipt>() {
                    add_error(format!("{error:#}"));
                } else {
                    add_error(format!("Receipt {id} could not be validated. {error:#}"));
                }
            }
        }
    }
    format_scan_errors(&errors, omitted)
}

pub(crate) fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let hide = ch.is_control()
            || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}');
        if hide {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    Memory,
    Busy,
    Queue,
}

impl WaitReason {
    pub fn phrase(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Busy => "a free place to run",
            Self::Queue => "an earlier queued request",
        }
    }
}

impl From<WaitBlockReason> for WaitReason {
    fn from(reason: WaitBlockReason) -> Self {
        match reason {
            WaitBlockReason::Memory => Self::Memory,
            WaitBlockReason::Busy | WaitBlockReason::Hold(_) => Self::Busy,
            WaitBlockReason::Queue => Self::Queue,
        }
    }
}

/// Percentage in hundredths (`0..=10_000`), serialized as `0.0..=100.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PressurePct(pub u16);

impl fmt::Display for PressurePct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}%", self.0 / 100, self.0 % 100)
    }
}
impl Serialize for PressurePct {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_f64(f64::from(self.0) / 100.0)
    }
}
impl<'de> Deserialize<'de> for PressurePct {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        if !v.is_finite() || !(0.0..=100.0).contains(&v) {
            return Err(serde::de::Error::custom("pressure must be from 0 to 100"));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bps = (v * 100.0).round() as u16;
        if ((f64::from(bps) / 100.0) - v).abs() > 1e-6 {
            return Err(serde::de::Error::custom(
                "pressure takes at most two decimals",
            ));
        }
        Ok(Self(bps))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiskTarget {
    StateDir,
    WorkingDir,
}
impl DiskTarget {
    fn label(self) -> &'static str {
        match self {
            Self::StateDir => "the state directory filesystem",
            Self::WorkingDir => "the working directory filesystem",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureReading {
    #[serde(rename = "avg10_percent")]
    pub avg10: PressurePct,
    #[serde(rename = "hold_above_percent")]
    pub hold_above: PressurePct,
    #[serde(rename = "resume_below_percent")]
    pub resume_below: PressurePct,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HoldRecord {
    Paused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since_unix_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    MemoryGuard,
    MemoryPressure(PressureReading),
    DiskPressure(PressureReading),
    DiskSpace {
        target: DiskTarget,
        available_bytes: u64,
        total_bytes: u64,
        floor_bytes: u64,
    },
    Pacing,
    Processors,
}

impl From<cede::ActiveHold> for HoldRecord {
    fn from(hold: cede::ActiveHold) -> Self {
        let pr = |a, h, r| PressureReading {
            avg10: PressurePct(a),
            hold_above: PressurePct(h),
            resume_below: PressurePct(r),
        };
        match hold {
            cede::ActiveHold::Paused { since_unix_ms } => Self::Paused {
                since_unix_ms,
                error: None,
            },
            cede::ActiveHold::MemoryGuard => Self::MemoryGuard,
            cede::ActiveHold::MemoryPressure(a) => {
                Self::MemoryPressure(pr(a, cede::MEM_HOLD_BPS, cede::MEM_RESUME_BPS))
            }
            cede::ActiveHold::DiskPressure(a) => {
                Self::DiskPressure(pr(a, cede::IO_HOLD_BPS, cede::IO_RESUME_BPS))
            }
            cede::ActiveHold::DiskSpace { target, disk } => Self::DiskSpace {
                target: match target {
                    cede::DiskTarget::StateDir => DiskTarget::StateDir,
                    cede::DiskTarget::WorkingDir => DiskTarget::WorkingDir,
                },
                available_bytes: disk.available_bytes,
                total_bytes: disk.total_bytes,
                floor_bytes: disk.floor_bytes(),
            },
            cede::ActiveHold::Pacing => Self::Pacing,
            cede::ActiveHold::Processors => Self::Processors,
        }
    }
}

impl HoldRecord {
    #[cfg(target_os = "linux")]
    pub fn from_active(hold: cede::ActiveHold, pause_error: Option<&str>) -> Self {
        match hold {
            cede::ActiveHold::Paused {
                since_unix_ms: None,
            } => Self::Paused {
                since_unix_ms: None,
                error: pause_error.map(str::to_owned),
            },
            other => Self::from(other),
        }
    }
    #[cfg(target_os = "linux")]
    pub fn from_wait_block(reason: WaitBlockReason, pause_error: Option<&str>) -> Option<Self> {
        match reason {
            WaitBlockReason::Hold(h) => Some(Self::from_active(h, pause_error)),
            _ => None,
        }
    }
    pub fn wait_phrase(reason: WaitReason, hold: Option<&Self>) -> &'static str {
        hold.map_or(reason.phrase(), Self::phrase)
    }
    pub fn phrase(&self) -> &'static str {
        match self {
            Self::Paused { .. } => "new jobs to resume",
            Self::MemoryGuard => "paused jobs to resume",
            Self::MemoryPressure(_) => "memory pressure to fall",
            Self::DiskPressure(_) => "host disk pressure to fall",
            Self::DiskSpace {
                target: DiskTarget::StateDir,
                ..
            } => "free disk space on the state directory filesystem",
            Self::DiskSpace {
                target: DiskTarget::WorkingDir,
                ..
            } => "free disk space on the working directory filesystem",
            Self::Pacing => "its turn to start",
            Self::Processors => "free processors",
        }
    }
    pub fn sentence(&self, live: bool) -> String {
        let verb = if live { "is" } else { "was" };
        let are = if live { "are" } else { "were" };
        // A saved pause may be over by the time someone reads this.
        let run = if live { "Run" } else { "If still paused, run" };
        match self {
            Self::Paused {
                since_unix_ms: Some(ts),
                ..
            } => format!(
                "New jobs {are} paused since {}. {run} cede resume to allow new jobs.",
                format_timestamp(*ts, now_unix_ms().ok())
            ),
            Self::Paused { error, .. } => {
                let d = error
                    .as_deref()
                    .map_or(String::new(), |e| format!(" {}", sanitize_terminal_text(e)));
                format!(
                    "New jobs {are} paused because the pause file could not be read.{d} {run} cede resume to clear it and allow new jobs."
                )
            }
            Self::MemoryGuard if live => {
                "The memory guard paused running jobs because the PC is short of memory. Cede holds new work until they resume."
                    .to_owned()
            }
            Self::MemoryGuard => {
                "The memory guard had paused running jobs because the PC was short of memory. Cede held new work until they resumed."
                    .to_owned()
            }
            Self::MemoryPressure(r) | Self::DiskPressure(r) => {
                // The figure for memory can be that of the jobs, see `MemoryLevel::stall`.
                let kind = if matches!(self, Self::MemoryPressure(_)) {
                    "Memory"
                } else {
                    "Host disk"
                };
                format!(
                    "{kind} pressure {verb} {} full avg10. Cede holds new work above {} and resumes below {}.",
                    r.avg10, r.hold_above, r.resume_below
                )
            }
            Self::DiskSpace {
                target,
                available_bytes,
                total_bytes,
                floor_bytes,
            } => format!(
                "Free disk space on {} {verb} {} of {}, below the {} floor.",
                target.label(),
                format_bytes(*available_bytes),
                format_bytes(*total_bytes),
                format_bytes(*floor_bytes)
            ),
            Self::Pacing if live => {
                "A host hold just ended. Cede is starting waiting jobs two seconds apart."
                    .to_owned()
            }
            Self::Pacing => {
                "A host hold had just ended. Cede was starting waiting jobs two seconds apart."
                    .to_owned()
            }
            Self::Processors if live => {
                "The processors are busy. Cede starts the next job when half of their time has been idle for 3 seconds, or two minutes after the last start."
                    .to_owned()
            }
            Self::Processors => {
                "The processors were busy. Cede would have started the next job when half of their time had been idle for 3 seconds, or two minutes after the last start."
                    .to_owned()
            }
        }
    }
    pub fn queued_detail(&self) -> String {
        format!("waiting for {}. {}", self.phrase(), self.sentence(true))
    }
    pub fn deferred_summary(&self, expired: bool) -> String {
        if expired {
            format!(
                "The command did not start. The wait deadline expired while waiting for {}. {}",
                self.phrase(),
                self.sentence(false)
            )
        } else {
            format!("The command did not start. {}", self.sentence(false))
        }
    }
    pub fn advice(&self) -> &'static str {
        match self {
            Self::Paused { .. } => {
                "Run cede status to check for a pause, then submit a new request."
            }
            Self::MemoryGuard => "Wait for paused jobs to resume, then submit a new request.",
            Self::MemoryPressure(_) => {
                "Wait for memory pressure to fall, then submit a new request."
            }
            Self::DiskPressure(_) => {
                "Wait for host disk pressure to fall, then submit a new request."
            }
            Self::DiskSpace {
                target: DiskTarget::StateDir,
                ..
            } => "Free disk space on the state directory filesystem, then submit a new request.",
            Self::DiskSpace {
                target: DiskTarget::WorkingDir,
                ..
            } => "Free disk space on the working directory filesystem, then submit a new request.",
            Self::Pacing => "Wait a few seconds, then submit a new request.",
            Self::Processors => "Submit a new request with a longer --wait.",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WaitResolution {
    Admitted,
    Deferred,
    Expired,
    Cancelled,
    Aborted,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct WaitRecord {
    pub queued_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    pub wait_ms: u64,
    pub ended_at_unix_ms: u64,
    pub reason: WaitReason,
    pub resolution: WaitResolution,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardRecord {
    #[serde(default)]
    pub stopped: bool,
    pub pause_count: u32,
    pub pause_total_ms: u64,
}

impl GuardRecord {
    pub fn pause_sentence(self) -> Option<String> {
        if self.pause_count == 0 {
            return None;
        }
        let times = if self.pause_count == 1 {
            "1 time".to_owned()
        } else {
            format!("{} times", self.pause_count)
        };
        Some(format!(
            "The memory guard paused this job {times} for {}.",
            format_wait_ms(self.pause_total_ms)
        ))
    }

    pub const fn stop_sentence() -> &'static str {
        "The memory guard sent SIGKILL to this job because the PC was still short of memory after pausing it."
    }

    pub const fn stop_advice() -> &'static str {
        "Check what changed, then run it again when the PC is less busy."
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerminationCause {
    JobLimit,
    SharedLimit,
    SystemdOomd,
    Memory,
    OwnerCancel,
}

impl TerminationCause {
    pub fn advice(self) -> &'static str {
        match self {
            Self::JobLimit => "Check what changed before you retry with a higher --limit-mib.",
            Self::SharedLimit | Self::SystemdOomd | Self::Memory => {
                "Check what changed, then wait or run less at once before you retry."
            }
            Self::OwnerCancel => "Check what changed before you decide whether to run it again.",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Termination {
    pub cause: TerminationCause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
}

impl Termination {
    #[cfg(target_os = "linux")]
    pub const fn new(cause: TerminationCause) -> Self {
        Self {
            cause,
            limit_cgroup: None,
            limit_bytes: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub const fn limit(
        cause: TerminationCause,
        cgroup: Option<String>,
        bytes: Option<u64>,
    ) -> Self {
        Self {
            cause,
            limit_cgroup: cgroup,
            limit_bytes: bytes,
        }
    }

    pub fn sentence(&self) -> String {
        let limit = match (&self.limit_cgroup, self.limit_bytes) {
            (Some(cgroup), Some(bytes)) => {
                format!(" of {} on {}", format_bytes(bytes), cgroup.escape_default())
            }
            (Some(cgroup), None) => format!(" on {}", cgroup.escape_default()),
            (None, _) => String::new(),
        };
        let prefix = "The kernel killed a process in this job after";
        match self.cause {
            TerminationCause::JobLimit => format!("{prefix} the job hit its memory limit{limit}."),
            TerminationCause::SharedLimit if limit.is_empty() => {
                format!("{prefix} a shared memory limit ran out.")
            }
            TerminationCause::SharedLimit => {
                format!("{prefix} the shared memory limit{limit} ran out.")
            }
            TerminationCause::SystemdOomd => "systemd-oomd killed a process in this job.".to_owned(),
            TerminationCause::Memory => {
                "The host killed a process in this job for memory, though Cede could not tell which limit fired."
                    .to_owned()
            }
            TerminationCause::OwnerCancel => {
                "The owner requested cancellation before this job exited.".to_owned()
            }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeakUsage {
    pub memory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_bytes: Option<u64>,
    /// Cede missed the last reading, so the real peak can be higher.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub at_least: bool,
    /// The most RAM that Cede saw the job hold without file cache. Swap is separate.
    /// Linux keeps no peak for this, so a short spike between two readings is missed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_bytes: Option<u64>,
}

impl PeakUsage {
    #[cfg(target_os = "linux")]
    pub fn merge(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        let (Some(x), Some(y)) = (a, b) else {
            return a.or(b);
        };
        let swap_bytes = x.swap_bytes.into_iter().chain(y.swap_bytes).max();
        // systemd can remove the group between the two reads of the last sample. Its
        // memory is then exact, but the swap comes from an earlier sample.
        let exact = |p: Self| !p.at_least && p.swap_bytes.is_some() == swap_bytes.is_some();
        Some(Self {
            memory_bytes: x.memory_bytes.max(y.memory_bytes),
            swap_bytes,
            at_least: !(exact(x) || exact(y)),
            own_bytes: x.own_bytes.max(y.own_bytes),
        })
    }

    fn format_against_request(self, req: &str) -> String {
        let swap = self
            .swap_bytes
            .filter(|&b| b > 0)
            .map_or_default(|b| format!(" and {} of swap", format_bytes(b)));
        let own = self.own_bytes.map_or_default(|b| {
            format!(" Without file cache, it held at least {}.", format_bytes(b))
        });
        format!(
            "Asked for {req}, used {} {}{swap}.{own}",
            if self.at_least { "at least" } else { "up to" },
            format_bytes(self.memory_bytes)
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Receipt {
    pub schema: u8,
    pub id: Uuid,
    pub host: String,
    pub uid: u32,
    pub sampled_at_unix_ms: u64,
    pub recorded_at_unix_ms: u64,
    pub requested_bytes: NonZeroU64,
    pub memory: Memory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_memory: Option<Memory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Boundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<WaitRecord>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<HoldRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination: Option<Termination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardRecord>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stopped_on_disconnect: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub service: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<JobKey>,
    /// The kind of job, in the caller's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The caller marked the command as a virtual machine.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak: Option<PeakUsage>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Boundary {
    pub kind: BoundaryKind,
    pub cgroup: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_limit_bytes: Option<NonZeroU64>,
    pub covers: Vec<ProcessGroup>,
    pub leaves_outside: Vec<ProcessGroup>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryKind {
    InheritedCgroup,
    CreatedScope,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessGroup {
    Command,
    OrdinaryChildren,
    SameCgroupProcesses,
    SharedAncestorCgroups,
    CallerCgroup,
    SiblingScopes,
    OtherCgroups,
    ExternalServices,
}

const CREATED_COVERS: &[ProcessGroup] = &[ProcessGroup::Command, ProcessGroup::OrdinaryChildren];
const CREATED_OUTSIDE: &[ProcessGroup] = &[
    ProcessGroup::CallerCgroup,
    ProcessGroup::SiblingScopes,
    ProcessGroup::OtherCgroups,
    ProcessGroup::ExternalServices,
];
const INHERITED_LEAF_COVERS: &[ProcessGroup] = &[
    ProcessGroup::Command,
    ProcessGroup::OrdinaryChildren,
    ProcessGroup::SameCgroupProcesses,
];
const INHERITED_LEAF_OUTSIDE: &[ProcessGroup] = &[
    ProcessGroup::SiblingScopes,
    ProcessGroup::OtherCgroups,
    ProcessGroup::ExternalServices,
];
const INHERITED_ANCESTOR_COVERS: &[ProcessGroup] = &[
    ProcessGroup::Command,
    ProcessGroup::OrdinaryChildren,
    ProcessGroup::SameCgroupProcesses,
    ProcessGroup::SharedAncestorCgroups,
];
const INHERITED_ANCESTOR_OUTSIDE: &[ProcessGroup] = &[ProcessGroup::OtherCgroups];

#[cfg(target_os = "linux")]
impl Boundary {
    pub fn inherited(cgroup: String, leaf_limited: bool) -> Self {
        Self::inherited_with_requested_limit(cgroup, leaf_limited, None)
    }

    pub fn inherited_with_requested_limit(
        cgroup: String,
        leaf_limited: bool,
        requested_limit_bytes: Option<NonZeroU64>,
    ) -> Self {
        let (covers, leaves_outside) = if leaf_limited {
            (INHERITED_LEAF_COVERS, INHERITED_LEAF_OUTSIDE)
        } else {
            (INHERITED_ANCESTOR_COVERS, INHERITED_ANCESTOR_OUTSIDE)
        };
        Self {
            kind: BoundaryKind::InheritedCgroup,
            cgroup,
            requested_limit_bytes,
            covers: covers.to_vec(),
            leaves_outside: leaves_outside.to_vec(),
        }
    }

    pub fn created_scope(cgroup: String, requested_limit_bytes: NonZeroU64) -> Self {
        Self {
            kind: BoundaryKind::CreatedScope,
            cgroup,
            requested_limit_bytes: Some(requested_limit_bytes),
            covers: CREATED_COVERS.to_vec(),
            leaves_outside: CREATED_OUTSIDE.to_vec(),
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct VmMemory {
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncounted: Vec<String>,
}

impl VmMemory {
    pub fn held_sentence(&self) -> Option<String> {
        let held = format_bytes(self.held_bytes.filter(|&b| b > 0)?);
        let subj = if self.count == 1 {
            "A running virtual machine".into()
        } else {
            format!("{} running virtual machines", self.count)
        };
        Some(format!("{subj} may still use {held}."))
    }

    pub fn uncounted_sentence(&self) -> Option<String> {
        let ns: Vec<_> = self
            .uncounted
            .iter()
            .map(|n| sanitize_terminal_text(n))
            .collect();
        let noun = match ns.len() {
            0 => return None,
            1 => "machine",
            _ => "machines",
        };
        Some(format!(
            "Cede could not count virtual {noun} {}.",
            ns.join(", ")
        ))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    MemoryMax,
    MemoryHigh,
    HostMemory,
}

impl From<MemoryLimitKind> for LimitKind {
    fn from(kind: MemoryLimitKind) -> Self {
        match kind {
            MemoryLimitKind::MemoryMax => Self::MemoryMax,
            MemoryLimitKind::MemoryHigh => Self::MemoryHigh,
            MemoryLimitKind::HostMemory => Self::HostMemory,
        }
    }
}

impl LimitKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MemoryMax => "memory.max",
            Self::MemoryHigh => "memory.high",
            Self::HostMemory => "host memory after the reserve",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BindingLimit {
    pub kind: LimitKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub limit_bytes: u64,
}

impl BindingLimit {
    pub fn phrase(&self) -> String {
        match (&self.kind, &self.path) {
            (LimitKind::MemoryMax | LimitKind::MemoryHigh, Some(path)) => format!(
                "{} on {} at {}",
                self.kind.label(),
                path.escape_default(),
                format_bytes(self.limit_bytes)
            ),
            (LimitKind::MemoryMax | LimitKind::MemoryHigh, None) | (LimitKind::HostMemory, _) => {
                format!(
                    "{} at {}",
                    self.kind.label(),
                    format_bytes(self.limit_bytes)
                )
            }
        }
    }

    pub fn short_label(&self) -> String {
        match (&self.kind, &self.path) {
            (LimitKind::MemoryMax, Some(path)) => {
                format!("the memory.max limit on {}", path.escape_default())
            }
            (LimitKind::MemoryHigh, Some(path)) => {
                format!("the memory.high throttle on {}", path.escape_default())
            }
            (LimitKind::MemoryMax, None) => "the memory.max limit".to_owned(),
            (LimitKind::MemoryHigh, None) => "the memory.high throttle".to_owned(),
            (LimitKind::HostMemory, _) => "usable host memory after the reserve".to_owned(),
        }
    }

    pub fn headroom_clause(&self) -> String {
        match self.kind {
            LimitKind::MemoryMax | LimitKind::MemoryHigh => format!("below {}", self.short_label()),
            LimitKind::HostMemory => "after the host memory reserve".to_owned(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Memory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_memory_bytes: Option<u64>,
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    #[serde(rename = "ceiling_bytes")]
    pub inherited_limit: u64,
    pub cgroup_free_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reserved_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reserved_used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vms: Option<Box<VmMemory>>,
    pub headroom_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_limit: Option<BindingLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_limit: Option<BindingLimit>,
    pub limits: Vec<GroupLimit>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct GroupLimit {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_bytes: Option<u64>,
    pub current_bytes: u64,
    // Absent when Cede could not read the breakdown, and in earlier schema 3 receipts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimable_bytes: Option<u64>,
}

impl GroupLimit {
    fn reading(&self) -> GroupMemory {
        GroupMemory {
            max_bytes: self.max_bytes,
            high_bytes: self.high_bytes,
            current_bytes: self.current_bytes,
            reclaimable_bytes: self.reclaimable_bytes.unwrap_or(0),
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.reading().used_bytes()
    }
}

/// Memory that other active workloads reserved, and how much of it they use.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reserved {
    pub bytes: u64,
    pub used_bytes: u64,
}

/// Say how much memory a group uses. `when` can add " at the check".
pub fn format_group_use(group: &GroupLimit, when: &str) -> String {
    let current = format_bytes(group.current_bytes);
    match group.reclaimable_bytes {
        Some(0) => format!("{current} in use{when}"),
        Some(cache) => format!(
            "{current} in use{when}, including {} of file cache that Linux can reclaim",
            format_bytes(cache)
        ),
        None => format!("{current} in use{when}, with no reading of reclaimable file cache"),
    }
}

/// Say what other active workloads reserved when Cede rechecked before launch.
pub fn format_recheck_reserved(memory: &Memory) -> String {
    let reserved = format_bytes(memory.reserved_bytes);
    if memory.reserved_used_bytes == 0 {
        return format!(" Other active workloads reserved {reserved} at the recheck.");
    }
    format!(
        " Other active workloads reserved {reserved} at the recheck and already used {} of it.",
        format_bytes(memory.reserved_used_bytes)
    )
}

/// Explain what Cede took off free memory for other active workloads.
pub fn format_held_back(reserved_bytes: u64, used_bytes: u64, when: &str) -> String {
    if used_bytes == 0 {
        return format!(
            "Cede subtracted {} for competing reservations{when}.",
            format_bytes(reserved_bytes)
        );
    }
    format!(
        "Competing reservations were {}{when}. Those workloads already used {} of that, so Cede subtracted the other {}.",
        format_bytes(reserved_bytes),
        format_bytes(used_bytes),
        format_bytes(reserved_bytes.saturating_sub(used_bytes))
    )
}

pub fn format_group_limit_spec(group: &GroupLimit) -> String {
    match (group.max_bytes, group.high_bytes) {
        (Some(max), Some(high)) => format!(
            "memory.max {} and memory.high {}",
            format_bytes(max),
            format_bytes(high)
        ),
        (Some(max), None) => format_bytes(max),
        (None, Some(high)) => format!("memory.high {}", format_bytes(high)),
        (None, None) => "none".to_owned(),
    }
}

pub fn effective_limits(limits: &[GroupLimit]) -> Option<EffectiveLimits> {
    let groups: Vec<GroupMemory> = limits.iter().map(GroupLimit::reading).collect();
    effective_cgroup_limits(&groups)
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    Queued { reason: WaitReason },
    Deferred { reason: Reason },
    Cancelled,
    // Written before spawn. Without a later observation we cannot even prove a start.
    Uncollected,
    LaunchFailed,
    Exited { code: u8 },
    Signaled { signal: i32 },
}

#[cfg(target_os = "linux")]
impl Outcome {
    /// False only if the command certainly never ran.
    pub fn may_have_started(&self) -> bool {
        match self {
            Self::Uncollected | Self::Exited { .. } | Self::Signaled { .. } => true,
            Self::Queued { .. } | Self::Deferred { .. } | Self::Cancelled | Self::LaunchFailed => {
                false
            }
        }
    }

    /// The code that `cede run` and `cede wait` exit with.
    pub fn exit_code(&self) -> u8 {
        match *self {
            Self::Exited { code } => code,
            Self::Signaled { signal } => {
                u8::try_from(signal.saturating_add(128)).unwrap_or(u8::MAX)
            }
            Self::Deferred {
                reason: Reason::Aborted,
            }
            | Self::Queued { .. }
            | Self::Cancelled
            | Self::Uncollected
            | Self::LaunchFailed => 1,
            Self::Deferred { .. } => 75,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Memory,
    Busy,
    Queue,
    Timeout,
    Aborted,
}

impl From<WaitBlockReason> for Reason {
    fn from(reason: WaitBlockReason) -> Self {
        match reason {
            WaitBlockReason::Memory => Self::Memory,
            WaitBlockReason::Busy | WaitBlockReason::Hold(_) => Self::Busy,
            WaitBlockReason::Queue => Self::Queue,
        }
    }
}

impl Memory {
    pub fn vm_held_bytes(&self) -> u64 {
        self.vms.as_deref().and_then(|v| v.held_bytes).unwrap_or(0)
    }

    pub fn budget(&self, boundary: Option<&Boundary>) -> Budget {
        let has_leaf = matches!(
            boundary,
            Some(Boundary {
                kind: BoundaryKind::CreatedScope,
                cgroup,
                ..
            }) if self.limits.first().is_some_and(|g| g.path == *cgroup)
        );
        let shared_free_bytes = has_leaf.then(|| {
            self.limits
                .get(1..)
                .and_then(effective_limits)
                .map_or(u64::MAX, |e| e.free_bytes)
        });
        Budget {
            available_bytes: self.available_bytes,
            reserve_bytes: self.reserve_bytes,
            vm_held_bytes: self.vm_held_bytes(),
            cgroup_free_bytes: self.cgroup_free_bytes,
            shared_free_bytes,
            reserved_bytes: self.reserved_bytes,
            reserved_used_bytes: self.reserved_used_bytes,
        }
    }

    pub fn reservations_reduced_headroom(&self, boundary: Option<&Boundary>) -> bool {
        if self.reserved_bytes == 0 {
            return false;
        }
        let budget_with = self.budget(boundary);
        let mut budget_without = budget_with;
        budget_without.reserved_bytes = 0;
        budget_with.headroom() < budget_without.headroom()
    }

    pub fn vm_tail(&self, boundary: Option<&Boundary>) -> String {
        let b = self.budget(boundary);
        let no_vm = Budget {
            vm_held_bytes: 0,
            ..b
        };
        if b.vm_held_bytes > 0 && b.headroom() < no_vm.headroom() {
            return self
                .vms
                .as_deref()
                .and_then(VmMemory::held_sentence)
                .map_or_else(String::new, |msg| format!(" {msg}"));
        }
        String::new()
    }

    pub fn expected_binding_limit(&self, boundary: Option<&Boundary>) -> Option<BindingLimit> {
        let eff = effective_limits(&self.limits)?;
        let budget = self.budget(boundary);
        let spare = self
            .available_bytes
            .saturating_sub(self.reserve_bytes)
            .saturating_sub(self.vm_held_bytes());
        match budget.headroom_bound() {
            HeadroomBound::Cgroup => {
                let group = &self.limits[eff.free_index];
                Some(BindingLimit {
                    kind: LimitKind::from(eff.free_kind),
                    path: Some(group.path.clone()),
                    limit_bytes: eff.free_limit_bytes,
                })
            }
            HeadroomBound::SharedCgroup => {
                if let Some(shared) = self.limits.get(1..).and_then(effective_limits) {
                    let group = &self.limits[1 + shared.free_index];
                    Some(BindingLimit {
                        kind: LimitKind::from(shared.free_kind),
                        path: Some(group.path.clone()),
                        limit_bytes: shared.free_limit_bytes,
                    })
                } else {
                    Some(BindingLimit {
                        kind: LimitKind::HostMemory,
                        path: None,
                        limit_bytes: spare,
                    })
                }
            }
            HeadroomBound::HostMemory => Some(BindingLimit {
                kind: LimitKind::HostMemory,
                path: None,
                limit_bytes: spare,
            }),
        }
    }

    pub fn expected_static_limit(&self, boundary: Option<&Boundary>) -> Option<BindingLimit> {
        let eff = effective_limits(&self.limits)?;
        let mut cgroup_limit = BindingLimit {
            kind: LimitKind::from(eff.ceiling_kind),
            path: Some(self.limits[eff.ceiling_index].path.clone()),
            limit_bytes: eff.ceiling_bytes,
        };
        if let Some(b) = boundary
            && let Some(requested_limit) = b.requested_limit_bytes
            && (requested_limit.get(), 0u8)
                < (
                    cgroup_limit.limit_bytes,
                    u8::from(cgroup_limit.kind == LimitKind::MemoryHigh),
                )
        {
            cgroup_limit = BindingLimit {
                kind: LimitKind::MemoryMax,
                path: match b.kind {
                    BoundaryKind::CreatedScope => Some(b.cgroup.clone()),
                    BoundaryKind::InheritedCgroup => None,
                },
                limit_bytes: requested_limit.get(),
            };
        }
        if let Some(total) = self.total_memory_bytes {
            let static_limits = StaticLimits {
                total_memory_bytes: total,
                reserve_bytes: self.reserve_bytes,
                ceiling_bytes: cgroup_limit.limit_bytes,
            };
            if static_limits.bound() == StaticBound::HostMemory {
                return Some(BindingLimit {
                    kind: LimitKind::HostMemory,
                    path: None,
                    limit_bytes: total.saturating_sub(self.reserve_bytes),
                });
            }
        }
        Some(cgroup_limit)
    }

    #[cfg(target_os = "linux")]
    pub fn reserved(&self) -> Reserved {
        Reserved {
            bytes: self.reserved_bytes,
            used_bytes: self.reserved_used_bytes,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn apply_reservation(&mut self, reserved: Reserved, boundary: Option<&Boundary>) {
        self.reserved_bytes = reserved.bytes;
        self.reserved_used_bytes = reserved.used_bytes;
        self.headroom_bytes = self.budget(boundary).headroom();
        self.binding_limit = self.expected_binding_limit(boundary);
        self.static_limit = self.expected_static_limit(boundary);
    }
}

impl Receipt {
    fn validate_wait(&self) -> Result<()> {
        let Some(wait) = &self.wait else {
            return Ok(());
        };
        ensure!(
            wait.wait_ms > 0
                && wait.wait_ms <= cede::MAX_WAIT_MS
                && wait.queued_at_unix_ms.checked_add(wait.wait_ms) == Some(wait.deadline_unix_ms)
                && wait.ended_at_unix_ms >= wait.queued_at_unix_ms,
            "The wait timings in this receipt disagree."
        );
        if wait.resolution == WaitResolution::Expired {
            ensure!(
                wait.ended_at_unix_ms >= wait.deadline_unix_ms,
                "An expired wait cannot end before its deadline."
            );
        }
        let wait_matches_outcome = match wait.resolution {
            WaitResolution::Admitted => matches!(
                self.outcome,
                Outcome::Uncollected
                    | Outcome::LaunchFailed
                    | Outcome::Exited { .. }
                    | Outcome::Signaled { .. }
            ),
            WaitResolution::Deferred => {
                matches!(
                    self.outcome,
                    Outcome::Deferred {
                        reason: Reason::Memory
                    }
                ) && match self.boundary.as_ref().map(|b| b.kind) {
                    Some(BoundaryKind::CreatedScope) => true,
                    Some(BoundaryKind::InheritedCgroup) => self.static_refusal().is_some(),
                    None => false,
                }
            }
            WaitResolution::Expired => match self.outcome {
                Outcome::Deferred {
                    reason: Reason::Memory,
                } => wait.reason == WaitReason::Memory,
                Outcome::Deferred {
                    reason: Reason::Busy,
                } => wait.reason == WaitReason::Busy,
                Outcome::Deferred {
                    reason: Reason::Queue,
                } => wait.reason == WaitReason::Queue,
                Outcome::Deferred {
                    reason: Reason::Timeout,
                } => true,
                _ => false,
            },
            WaitResolution::Aborted => matches!(
                self.outcome,
                Outcome::Deferred {
                    reason: Reason::Aborted
                }
            ),
            WaitResolution::Cancelled => matches!(self.outcome, Outcome::Cancelled),
        };
        ensure!(
            wait_matches_outcome,
            "The wait resolution contradicts the recorded outcome."
        );
        Ok(())
    }

    fn validate_boundary(&self) -> Result<()> {
        let Some(boundary) = &self.boundary else {
            anyhow::bail!("The receipt is missing boundary details.");
        };
        ensure!(
            is_valid_cgroup_path(&boundary.cgroup),
            "The boundary cgroup path is invalid."
        );
        let innermost = self
            .memory
            .limits
            .first()
            .ok_or_else(|| anyhow::anyhow!("The receipt is missing cgroup limits."))?;
        match boundary.kind {
            BoundaryKind::CreatedScope => {
                let Some(requested) = boundary.requested_limit_bytes else {
                    anyhow::bail!("A created scope receipt must record the requested limit.");
                };
                let limits_match = if innermost.path == boundary.cgroup {
                    innermost
                        .max_bytes
                        .is_some_and(|m| m > 0 && m <= requested.get())
                } else {
                    // Service admission runs before the created scope exists, so
                    // the admission reading records only shared ancestor limits.
                    self.service
                        && matches!(
                            self.outcome,
                            Outcome::Uncollected
                                | Outcome::LaunchFailed
                                | Outcome::Exited { .. }
                                | Outcome::Signaled { .. }
                        )
                        && is_same_or_descendant_limit(&boundary.cgroup, &innermost.path)
                        && self.requested_bytes <= requested
                };
                ensure!(
                    limits_match
                        && boundary.covers == CREATED_COVERS
                        && boundary.leaves_outside == CREATED_OUTSIDE,
                    "The created scope boundary disagrees with the recorded cgroup limits."
                );
            }
            BoundaryKind::InheritedCgroup => {
                let (expected_covers, expected_outside) = if innermost.path == boundary.cgroup {
                    (INHERITED_LEAF_COVERS, INHERITED_LEAF_OUTSIDE)
                } else {
                    (INHERITED_ANCESTOR_COVERS, INHERITED_ANCESTOR_OUTSIDE)
                };
                let allow_requested_limit = matches!(
                    self.outcome,
                    Outcome::Queued { .. }
                        | Outcome::Deferred { .. }
                        | Outcome::Cancelled
                        | Outcome::LaunchFailed
                );
                ensure!(
                    (boundary.requested_limit_bytes.is_none() || allow_requested_limit)
                        && is_same_or_descendant_limit(&boundary.cgroup, &innermost.path)
                        && boundary.covers == expected_covers
                        && boundary.leaves_outside == expected_outside,
                    "The inherited boundary disagrees with the recorded cgroup limits."
                );
            }
        }
        Ok(())
    }

    /// True when the PC had too little memory left for this request. False for a
    /// request that could never fit, and when a cgroup limit was the tighter one.
    #[cfg(target_os = "linux")]
    pub fn lacked_host_memory(&self) -> bool {
        matches!(
            self.outcome,
            Outcome::Deferred {
                reason: Reason::Memory
            }
        ) && self.static_refusal().is_none()
            && self
                .memory
                .binding_limit
                .as_ref()
                .is_some_and(|b| b.kind == LimitKind::HostMemory)
    }

    pub fn static_refusal(&self) -> Option<BindingLimit> {
        let requested = self.requested_bytes.get();
        self.memory
            .expected_static_limit(self.boundary.as_ref())
            .filter(|limit| requested > limit.limit_bytes)
    }

    fn validate_memory_limits(mem: &Memory) -> Result<()> {
        let limits = &mem.limits;
        ensure!(
            !limits.is_empty()
                && limits.iter().all(|g| {
                    is_valid_limit_path(&g.path)
                        && (g.max_bytes.is_some() || g.high_bytes.is_some())
                })
                && limits.iter().any(|g| g.max_bytes.is_some())
                && limits.windows(2).all(|pair| {
                    pair[0].path != pair[1].path
                        && is_same_or_descendant_limit(&pair[0].path, &pair[1].path)
                }),
            "The cgroup readings do not match the recorded limits."
        );
        ensure!(
            limits.iter().all(|g| g
                .reclaimable_bytes
                .is_none_or(|cache| cache <= g.current_bytes)),
            "The file cache readings in this receipt disagree with memory use."
        );
        let expected_eff = effective_limits(limits).ok_or_else(|| {
            anyhow::anyhow!("The cgroup readings do not match the recorded limits.")
        })?;
        ensure!(
            expected_eff.ceiling_bytes == mem.inherited_limit
                && expected_eff.free_bytes == mem.cgroup_free_bytes,
            "The cgroup readings do not match the recorded limits."
        );
        Ok(())
    }

    fn validate_memory_budget(mem: &Memory, boundary: Option<&Boundary>) -> Result<Budget> {
        if let Some(total) = mem.total_memory_bytes {
            ensure!(
                total > 0 && total >= mem.available_bytes && total >= mem.reserve_bytes,
                "The total host memory in this receipt disagrees with the memory readings."
            );
        }
        ensure!(
            mem.reserved_used_bytes <= mem.reserved_bytes,
            "The reservation readings in this receipt disagree."
        );
        if let Some(vm) = mem.vms.as_deref() {
            ensure!(
                (vm.count > 0 || !vm.uncounted.is_empty())
                    && vm.held_bytes.is_some() == (vm.count > 0)
                    && vm.uncounted.iter().all(|n| !n.trim().is_empty()),
                "The virtual machine memory readings in this receipt disagree."
            );
        }
        let budget = mem.budget(boundary);
        ensure!(
            mem.cgroup_free_bytes <= mem.inherited_limit && mem.headroom_bytes == budget.headroom(),
            "The memory readings in this receipt disagree."
        );
        let uses_high = mem
            .limits
            .iter()
            .any(|g| g.high_bytes.is_some() || g.max_bytes.is_none());
        if uses_high {
            ensure!(
                mem.binding_limit.is_some(),
                "A receipt with memory.high limits must record the binding limit."
            );
        }
        if let Some(ref binding) = mem.binding_limit {
            ensure!(
                Some(binding) == mem.expected_binding_limit(boundary).as_ref(),
                "The binding limit in this receipt disagrees with the memory readings."
            );
        }
        if let Some(ref static_limit) = mem.static_limit {
            ensure!(
                Some(static_limit) == mem.expected_static_limit(boundary).as_ref(),
                "The idle limit in this receipt disagrees with the memory readings."
            );
        }
        Ok(budget)
    }

    fn validate_recheck_memory(&self) -> Result<()> {
        let Some(ref recheck) = self.recheck_memory else {
            return Ok(());
        };
        ensure!(
            matches!(self.outcome, Outcome::LaunchFailed),
            "Final recheck readings are only valid for launch_failed outcomes."
        );
        Self::validate_memory_limits(recheck)?;
        let boundary = self
            .boundary
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("The receipt is missing boundary details."))?;
        let innermost = recheck
            .limits
            .first()
            .ok_or_else(|| anyhow::anyhow!("The final recheck is missing cgroup limits."))?;
        match boundary.kind {
            BoundaryKind::CreatedScope => {
                let requested = boundary.requested_limit_bytes.ok_or_else(|| {
                    anyhow::anyhow!("A created scope receipt must record the requested limit.")
                })?;
                ensure!(
                    innermost.path == boundary.cgroup
                        && innermost
                            .max_bytes
                            .is_some_and(|m| m > 0 && m <= requested.get()),
                    "The final recheck cgroup limits disagree with the created scope boundary."
                );
            }
            BoundaryKind::InheritedCgroup => {
                ensure!(
                    is_same_or_descendant_limit(&boundary.cgroup, &innermost.path),
                    "The final recheck cgroup limits disagree with the inherited boundary."
                );
            }
        }
        let recheck_budget = Self::validate_memory_budget(recheck, Some(boundary))?;
        ensure!(
            recheck_budget.decide(self.requested_bytes, true) != Decision::Admit,
            "A recorded final recheck failure must not fit the requested memory."
        );
        Ok(())
    }

    fn validate_termination(&self) -> Result<()> {
        let Some(ref termination) = self.termination else {
            return Ok(());
        };
        let boundary = self
            .boundary
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Missing boundary."))?;
        let limit_ok = termination
            .limit_bytes
            .is_none_or(|bytes| bytes > 0 && termination.limit_cgroup.is_some())
            && termination
                .limit_cgroup
                .as_deref()
                .is_none_or(is_valid_limit_path)
            && match (termination.cause, termination.limit_cgroup.as_deref()) {
                (TerminationCause::JobLimit, Some(cgroup)) => {
                    is_same_or_descendant(cgroup, &boundary.cgroup)
                }
                (TerminationCause::SharedLimit, Some(cgroup)) => {
                    cgroup != boundary.cgroup
                        && is_same_or_descendant_limit(&boundary.cgroup, cgroup)
                }
                (TerminationCause::JobLimit | TerminationCause::SharedLimit, None) => true,
                (_, None) => termination.limit_bytes.is_none(),
                (_, Some(_)) => false,
            };
        ensure!(
            matches!(
                self.outcome,
                Outcome::Exited { .. } | Outcome::Signaled { .. }
            ) && limit_ok,
            "The termination details disagree with the receipt."
        );
        Ok(())
    }

    fn validate_hold(&self) -> Result<()> {
        let Some(ref hold) = self.hold else {
            return Ok(());
        };
        let readings_ok = match hold {
            HoldRecord::Paused {
                since_unix_ms,
                error,
            } => match (since_unix_ms, error) {
                (Some(ts), None) => *ts > 0,
                (None, Some(err)) => !err.trim().is_empty(),
                (None, None) => true,
                (Some(_), Some(_)) => false,
            },
            HoldRecord::MemoryPressure(r) | HoldRecord::DiskPressure(r) => {
                r.avg10.0 <= 10_000
                    && r.hold_above.0 <= 10_000
                    && r.resume_below.0 < r.hold_above.0
                    && r.avg10.0 >= r.resume_below.0
            }
            HoldRecord::DiskSpace {
                available_bytes,
                total_bytes,
                floor_bytes,
                ..
            } => {
                *total_bytes > 0
                    && *floor_bytes > 0
                    && *available_bytes < *floor_bytes
                    && *available_bytes <= *total_bytes
                    && *floor_bytes <= *total_bytes
            }
            HoldRecord::MemoryGuard | HoldRecord::Pacing | HoldRecord::Processors => true,
        };
        let outcome_ok = matches!(
            self.outcome,
            Outcome::Deferred {
                reason: Reason::Busy
            }
        ) || self
            .wait
            .as_ref()
            .is_some_and(|w| w.reason == WaitReason::Busy);
        ensure!(
            readings_ok && outcome_ok,
            "The hold details disagree with the receipt."
        );
        Ok(())
    }

    fn validate_guard(&self) -> Result<()> {
        let Some(guard) = self.guard else {
            return Ok(());
        };
        let counts_ok = guard.pause_count > 0 || (guard.stopped && guard.pause_total_ms == 0);
        let outcome_ok = matches!(
            self.outcome,
            Outcome::Exited { .. } | Outcome::Signaled { .. }
        );
        // The guard never stops a virtual machine.
        let cause_ok = !guard.stopped || (self.termination.is_none() && !self.vm);
        ensure!(
            counts_ok && outcome_ok && cause_ok,
            "The guard record disagrees with the receipt."
        );
        Ok(())
    }

    fn validate_stopped_on_disconnect(&self) -> Result<()> {
        if !self.stopped_on_disconnect {
            return Ok(());
        }
        let outcome_ok = matches!(
            self.outcome,
            Outcome::Cancelled
                | Outcome::LaunchFailed
                | Outcome::Exited { .. }
                | Outcome::Signaled { .. }
        );
        let cause_ok = self.termination.is_none()
            && !self.guard.is_some_and(|g| g.stopped)
            && self.recheck_memory.is_none();
        ensure!(
            outcome_ok && cause_ok,
            "The disconnect stop record disagrees with the receipt."
        );
        Ok(())
    }

    pub fn validate(&self, id: Uuid) -> Result<()> {
        ensure!(
            self.id == id && self.schema == CURRENT_SCHEMA,
            "Unexpected receipt ID or schema."
        );
        Self::validate_memory_limits(&self.memory)?;
        self.validate_boundary()?;
        let budget = Self::validate_memory_budget(&self.memory, self.boundary.as_ref())?;
        self.validate_wait()?;
        self.validate_recheck_memory()?;
        self.validate_hold()?;
        self.validate_termination()?;
        self.validate_guard()?;
        self.validate_stopped_on_disconnect()?;
        if let Some(key) = &self.key {
            ensure!(self.service, "The job key disagrees with the receipt.");
            key.validate()?;
        }
        if let Some(label) = &self.label {
            ensure!(self.service, "The job label disagrees with the receipt.");
            job_key::parse_label(label)?;
        }
        ensure!(
            self.service || !self.vm,
            "The virtual machine mark disagrees with the receipt."
        );
        if self.peak.is_some() {
            let own_scope = self.service
                || self
                    .boundary
                    .as_ref()
                    .is_some_and(|b| b.kind == BoundaryKind::CreatedScope);
            let outcome_ok = matches!(
                self.outcome,
                Outcome::Exited { .. } | Outcome::Signaled { .. } | Outcome::Uncollected
            );
            ensure!(
                own_scope && outcome_ok,
                "The peak memory record disagrees with the receipt."
            );
        }
        if let Some(process) = self.process {
            ensure!(
                process.pid > 0
                    && self.service
                    && !matches!(
                        self.outcome,
                        Outcome::Queued { .. } | Outcome::Deferred { .. } | Outcome::Cancelled
                    ),
                "The process identity in this receipt disagrees with the outcome."
            );
        }
        // A busy slot takes precedence over headroom.
        let fits = budget.decide(self.requested_bytes, true) == Decision::Admit;
        let consistent = match self.outcome {
            Outcome::Queued { .. } => false,
            Outcome::Deferred {
                reason: Reason::Busy,
            } => true,
            Outcome::Deferred {
                reason: Reason::Timeout,
            } => {
                fits && self
                    .wait
                    .as_ref()
                    .is_some_and(|w| w.resolution == WaitResolution::Expired)
            }
            Outcome::Deferred {
                reason: Reason::Aborted,
            } => self
                .wait
                .as_ref()
                .is_some_and(|w| w.resolution == WaitResolution::Aborted),
            Outcome::Deferred {
                reason: Reason::Memory,
            } => !fits,
            Outcome::Cancelled => self
                .wait
                .as_ref()
                .is_some_and(|w| w.resolution == WaitResolution::Cancelled),
            Outcome::Signaled { signal } => fits && signal > 0,
            Outcome::Deferred {
                reason: Reason::Queue,
            }
            | Outcome::Uncollected
            | Outcome::LaunchFailed
            | Outcome::Exited { .. } => fits,
        };
        ensure!(
            consistent,
            "The outcome contradicts the recorded memory budget or signal."
        );
        Ok(())
    }
}

impl Receipt {
    fn fmt_boundary(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(boundary) = &self.boundary else {
            return Ok(());
        };
        match boundary.kind {
            BoundaryKind::CreatedScope => {
                let requested = boundary.requested_limit_bytes.map_or(0, NonZeroU64::get);
                write!(
                    f,
                    "\nCede created scope {} with a requested limit of {}.\nThe scope limit covers the command and its ordinary child processes in this scope.\nThe scope limit leaves outside the caller, sibling scopes, other cgroups and external services.",
                    boundary.cgroup.escape_default(),
                    format_bytes(requested)
                )?;
                if self.memory.limits.len() > 1
                    || self
                        .memory
                        .limits
                        .first()
                        .is_some_and(|g| g.path != boundary.cgroup)
                {
                    write!(
                        f,
                        "\nShared ancestor limits above this scope also constrain sibling scopes under those ancestors."
                    )?;
                }
            }
            BoundaryKind::InheritedCgroup => {
                write!(
                    f,
                    "\nCede inherited cgroup {}.",
                    boundary.cgroup.escape_default()
                )?;
                if let Some(requested) = boundary.requested_limit_bytes {
                    let status = match self.outcome {
                        Outcome::Queued { .. } => "Cede has not yet created that scope.",
                        Outcome::Uncollected => "Cede has not verified that scope.",
                        Outcome::LaunchFailed if self.recheck_memory.is_some() => {
                            "Cede did not create that scope."
                        }
                        Outcome::LaunchFailed => "Cede could not verify that scope.",
                        _ => "Cede did not create that scope.",
                    };
                    write!(
                        f,
                        "\nYou requested a new scope with a limit of {}. {status}",
                        format_bytes(requested.get())
                    )?;
                }
                if self
                    .memory
                    .limits
                    .first()
                    .is_some_and(|g| g.path == boundary.cgroup)
                {
                    write!(
                        f,
                        "\nThe leaf limit covers the command, its ordinary child processes and other processes in this cgroup.\nThe leaf limit leaves outside sibling scopes, other cgroups and external services."
                    )?;
                } else if let Some(ancestor) = self.memory.limits.first() {
                    write!(
                        f,
                        "\nThe ancestor limit covers the command, its ordinary child processes and all other processes under {}.\nIt does not cover processes outside that ancestor.",
                        ancestor.path.escape_default()
                    )?;
                }
            }
        }
        Ok(())
    }
    fn fmt_deferred_memory_immediate(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let with_res = if self
            .memory
            .reservations_reduced_headroom(self.boundary.as_ref())
        {
            " and active reservations"
        } else {
            ""
        };
        let vm_tail = self.memory.vm_tail(self.boundary.as_ref());
        let detail = match self.static_refusal() {
            Some(limit) if limit.kind == LimitKind::MemoryHigh => {
                "The request exceeds the cgroup memory.high throttle.".to_owned()
            }
            Some(limit) if limit.kind == LimitKind::MemoryMax => {
                "The request exceeds the cgroup memory.max limit.".to_owned()
            }
            Some(_) => "The request exceeds usable host memory after the reserve.".to_owned(),
            None => match self.memory.binding_limit.as_ref() {
                Some(binding) if binding.kind == LimitKind::MemoryHigh => {
                    if let Some(path) = &binding.path {
                        format!(
                            "The memory.high throttle on {}{with_res} left too little memory available.",
                            path.escape_default()
                        )
                    } else {
                        format!(
                            "The memory.high throttle{with_res} left too little memory available."
                        )
                    }
                }
                Some(binding) if binding.kind == LimitKind::MemoryMax => {
                    if let Some(path) = &binding.path {
                        format!(
                            "The memory.max limit on {}{with_res} left too little memory available.",
                            path.escape_default()
                        )
                    } else {
                        format!("The memory.max limit{with_res} left too little memory available.")
                    }
                }
                Some(_) => {
                    format!(
                        "Host memory after the reserve{with_res} left too little memory available.{vm_tail}"
                    )
                }
                None => "The budget had too little memory available.".to_owned(),
            },
        };
        writeln!(
            f,
            "The command did not start. {detail} Cede did not queue it."
        )
    }

    fn fmt_deferred_memory(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self
            .wait
            .as_ref()
            .is_some_and(|w| w.resolution == WaitResolution::Expired)
        {
            if let Some(binding) = &self.memory.binding_limit {
                if binding.kind == LimitKind::HostMemory {
                    let vm_tail = self.memory.vm_tail(self.boundary.as_ref());
                    if self
                        .memory
                        .reservations_reduced_headroom(self.boundary.as_ref())
                    {
                        return writeln!(
                            f,
                            "The command did not start. The wait deadline expired because host memory after the reserve and active reservations left too little memory available.{vm_tail} Cede removed it from the queue."
                        );
                    }
                    return writeln!(
                        f,
                        "The command did not start. The wait deadline expired because the host had too little memory available after the reserve.{vm_tail} Cede removed it from the queue."
                    );
                }
                return writeln!(
                    f,
                    "The command did not start. The wait deadline expired while waiting for memory below {}. Cede removed it from the queue.",
                    binding.short_label()
                );
            }
            return writeln!(
                f,
                "The command did not start. The wait deadline expired while waiting for memory. Cede removed it from the queue."
            );
        }
        if self
            .wait
            .as_ref()
            .is_some_and(|w| w.resolution == WaitResolution::Deferred)
        {
            if matches!(
                self.boundary,
                Some(Boundary {
                    kind: BoundaryKind::InheritedCgroup,
                    ..
                })
            ) {
                let detail = match self.static_refusal() {
                    Some(limit) if limit.kind == LimitKind::MemoryHigh => {
                        "The cgroup memory.high throttle became smaller than the request while it waited."
                    }
                    Some(limit) if limit.kind == LimitKind::MemoryMax => {
                        "The cgroup memory.max limit became smaller than the request while it waited."
                    }
                    Some(_) => {
                        "Usable host memory after the reserve became smaller than the request while it waited."
                    }
                    None => "The memory limit became smaller than the request while it waited.",
                };
                return writeln!(
                    f,
                    "The command did not start. {detail} Cede removed it from the queue."
                );
            }
            return writeln!(
                f,
                "The command did not start. The request waited in the queue, then the verified boundary had too little memory available."
            );
        }
        self.fmt_deferred_memory_immediate(f)
    }

    fn fmt_deferred(&self, f: &mut fmt::Formatter<'_>, reason: Reason) -> fmt::Result {
        if self
            .wait
            .as_ref()
            .is_some_and(|w| w.resolution == WaitResolution::Aborted)
        {
            return writeln!(
                f,
                "The command did not start. Cede stopped waiting because the service stopped or could not recheck host capacity while the request was queued."
            );
        }
        let expired = self
            .wait
            .as_ref()
            .filter(|w| w.resolution == WaitResolution::Expired);
        match reason {
            Reason::Memory => self.fmt_deferred_memory(f),
            Reason::Busy => {
                if let Some(hold) = &self.hold {
                    let tail = if expired.is_some() {
                        "Cede removed it from the queue."
                    } else {
                        "Cede did not queue this request."
                    };
                    writeln!(f, "{} {tail}", hold.deferred_summary(expired.is_some()))
                } else if let Some(wait) = expired {
                    writeln!(
                        f,
                        "The command did not start. The wait deadline expired while waiting for {}. Cede removed it from the queue.",
                        wait.reason.phrase()
                    )
                } else {
                    writeln!(
                        f,
                        "The command did not start. Cede had no free place to run it. Cede did not queue this request."
                    )
                }
            }
            Reason::Queue => {
                if expired.is_some() {
                    writeln!(
                        f,
                        "The command did not start. The wait deadline expired while waiting for an earlier queued request. Cede removed it from the queue."
                    )
                } else {
                    writeln!(
                        f,
                        "The command did not start. An earlier queued request has priority in the queue. Cede did not queue this request."
                    )
                }
            }
            Reason::Timeout => writeln!(
                f,
                "The command did not start. The wait deadline expired before Cede could admit the request. Cede removed it from the queue."
            ),
            Reason::Aborted => writeln!(
                f,
                "The command did not start. Cede stopped waiting because the service stopped or could not recheck host capacity. Cede removed it from the queue."
            ),
        }
    }

    pub const fn disconnect_stop_sentence() -> &'static str {
        "Cede told this job to stop because its client disconnected."
    }

    pub const fn disconnect_stop_advice() -> &'static str {
        "Check what changed before you decide whether to run it again."
    }

    pub fn termination_summary(&self) -> Option<(String, &'static str)> {
        let lead = match self.outcome {
            Outcome::Exited { code } => format!("The command exited {code}. "),
            Outcome::Signaled { signal } => format!("Signal {signal} ended the command. "),
            _ => return None,
        };
        if let Some(termination) = self.termination.as_ref() {
            return Some((
                format!("{lead}{} Files may have changed.", termination.sentence()),
                termination.cause.advice(),
            ));
        }
        if self.guard.is_some_and(|g| g.stopped) {
            return Some((
                format!(
                    "{lead}{} Files may have changed.",
                    GuardRecord::stop_sentence()
                ),
                GuardRecord::stop_advice(),
            ));
        }
        if self.stopped_on_disconnect {
            return Some((
                format!(
                    "{lead}{} Files may have changed.",
                    Self::disconnect_stop_sentence()
                ),
                Self::disconnect_stop_advice(),
            ));
        }
        None
    }

    /// Lines for stderr once a started command has ended.
    #[cfg(target_os = "linux")]
    pub fn format_end_notice(&self) -> Option<String> {
        let mut notice = self.format_termination_notice();
        if matches!(self.outcome, Outcome::Exited { code: 75 }) {
            // Cede also exits 75 when it refuses a request, so say which this was.
            let before = notice.map_or(String::new(), |notice| notice + "\n");
            notice = Some(before + "cede: The command ran and exited 75 itself.");
        }
        notice
    }

    #[cfg(target_os = "linux")]
    fn format_termination_notice(&self) -> Option<String> {
        if self.guard.is_some_and(|g| g.stopped) {
            return Some(
                "cede: The memory guard sent SIGKILL to this job because the PC was still short of memory after pausing it. Files may have changed. Check what changed, then run it again when the PC is less busy."
                    .to_owned(),
            );
        }
        let termination = self.termination.as_ref()?;
        Some(format!(
            "cede: {} Files may have changed. {}",
            termination.sentence(),
            termination.cause.advice()
        ))
    }

    pub fn fmt_outcome(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((summary, _)) = self.termination_summary() {
            return writeln!(f, "{summary}");
        }
        match self.outcome {
            Outcome::Queued { reason } => {
                if let Some(hold) = &self.hold {
                    writeln!(
                        f,
                        "The command has not started. It is queued {}",
                        hold.queued_detail()
                    )
                } else {
                    writeln!(
                        f,
                        "The command has not started. It is queued waiting for {}.",
                        reason.phrase()
                    )
                }
            }
            Outcome::Deferred { reason } => self.fmt_deferred(f, reason),
            Outcome::Cancelled if self.stopped_on_disconnect => writeln!(
                f,
                "The command did not start. Cede removed the queued request because its client disconnected."
            ),
            Outcome::Cancelled => writeln!(
                f,
                "The command did not start. Cede cancelled the queued request before it started."
            ),
            Outcome::Uncollected => writeln!(
                f,
                "Cede has no final result. Check whether the command ran and what it changed before you retry."
            ),
            Outcome::LaunchFailed if self.stopped_on_disconnect => writeln!(
                f,
                "The command did not start. Cede stopped the request before launch because its client disconnected."
            ),
            Outcome::LaunchFailed => writeln!(f, "Cede could not start the command."),
            Outcome::Exited { code } => writeln!(f, "The command exited {code}."),
            Outcome::Signaled { signal } => writeln!(
                f,
                "Signal {signal} ended the command. Cede does not know why."
            ),
        }
    }
    fn fmt_limits_and_recheck(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(vm) = self.memory.vms.as_deref() {
            let shown = matches!(
                self.outcome,
                Outcome::Deferred {
                    reason: Reason::Memory
                }
            ) && !self.memory.vm_tail(self.boundary.as_ref()).is_empty();
            if !shown && let Some(msg) = vm.held_sentence() {
                write!(f, "\n{msg}")?;
            }
            if let Some(msg) = vm.uncounted_sentence() {
                write!(f, "\n{msg}")?;
            }
        }
        for group in &self.memory.limits {
            match (group.max_bytes, group.high_bytes) {
                (Some(max), Some(high)) => write!(
                    f,
                    "\n{}: {}, memory.max {}, memory.high {}.",
                    group.path.escape_default(),
                    format_group_use(group, " at the check"),
                    format_bytes(max),
                    format_bytes(high)
                )?,
                (Some(max), None) => write!(
                    f,
                    "\n{}: {}, memory.max {}.",
                    group.path.escape_default(),
                    format_group_use(group, " at the check"),
                    format_bytes(max)
                )?,
                (None, Some(high)) => write!(
                    f,
                    "\n{}: {}, memory.high {}.",
                    group.path.escape_default(),
                    format_group_use(group, " at the check"),
                    format_bytes(high)
                )?,
                (None, None) => {}
            }
        }
        if let Some(recheck) = &self.recheck_memory {
            if let Some(binding) = &recheck.binding_limit {
                write!(
                    f,
                    "\nBefore launch, a final memory recheck found {} available, bound by {}.",
                    format_bytes(recheck.headroom_bytes),
                    binding.phrase()
                )?;
            } else {
                write!(
                    f,
                    "\nBefore launch, a final memory recheck found {} available.",
                    format_bytes(recheck.headroom_bytes)
                )?;
            }
            if recheck.reserved_bytes > 0 {
                f.write_str(&format_recheck_reserved(recheck))?;
            }
            if let Some(vm) = recheck.vms.as_deref() {
                for msg in [vm.held_sentence(), vm.uncounted_sentence()]
                    .into_iter()
                    .flatten()
                {
                    write!(f, " {msg}")?;
                }
            }
        }
        Ok(())
    }

    pub fn fmt_display(&self, f: &mut fmt::Formatter<'_>, saved_on_disk: bool) -> fmt::Result {
        writeln!(
            f,
            "{} · {} · uid {}",
            self.id,
            self.host.escape_default(),
            self.uid
        )?;
        self.fmt_outcome(f)?;
        let now_ms = now_unix_ms().ok();
        let req = format_bytes(self.requested_bytes.get());
        let usage = self.peak.map_or_else(
            || format!("You requested {req}."),
            |peak| peak.format_against_request(&req),
        );
        writeln!(
            f,
            "Cede checked memory at {}. {usage} The budget had {} available.",
            format_timestamp(self.sampled_at_unix_ms, now_ms),
            format_bytes(self.memory.headroom_bytes)
        )?;
        if let Some(binding) = &self.memory.binding_limit {
            if matches!(self.outcome, Outcome::Queued { .. }) {
                write!(
                    f,
                    "The binding limit at the last check was {}. ",
                    binding.phrase()
                )?;
            } else {
                write!(f, "The binding limit was {}. ", binding.phrase())?;
            }
        }
        if let Some(static_limit) = &self.memory.static_limit
            && Some(static_limit) != self.memory.binding_limit.as_ref()
        {
            write!(f, "The idle limit was {}. ", static_limit.phrase())?;
        }
        if !saved_on_disk || matches!(self.outcome, Outcome::Queued { .. }) {
            let label = match self.outcome {
                Outcome::Queued { .. } => "queued",
                Outcome::Uncollected => "starting",
                _ => "finalising",
            };
            write!(
                f,
                "The cgroup ceiling was {}. This {label} state is live in the service and not saved to disk yet.",
                format_bytes(self.memory.inherited_limit)
            )?;
        } else {
            write!(
                f,
                "The cgroup ceiling was {}. Cede saved this result at {}.",
                format_bytes(self.memory.inherited_limit),
                format_timestamp(self.recorded_at_unix_ms, now_ms)
            )?;
        }
        if let Some(wait) = &self.wait {
            let waited_ms = wait.ended_at_unix_ms.saturating_sub(wait.queued_at_unix_ms);
            let resolution = match wait.resolution {
                WaitResolution::Admitted => "admitted",
                WaitResolution::Deferred => "deferred",
                WaitResolution::Expired => "expired",
                WaitResolution::Cancelled => "cancelled",
                WaitResolution::Aborted => "aborted",
            };
            write!(
                f,
                "\nCede queued this request at {} with a deadline of {} (wait budget {}). The wait ended as {} after {} waiting for {}.",
                format_timestamp(wait.queued_at_unix_ms, now_ms),
                format_timestamp(wait.deadline_unix_ms, now_ms),
                format_wait_ms(wait.wait_ms),
                resolution,
                format_wait_ms(waited_ms),
                HoldRecord::wait_phrase(wait.reason, self.hold.as_ref())
            )?;
        }
        if let Some(sentence) = self.guard.and_then(GuardRecord::pause_sentence) {
            write!(f, "\n{sentence}")?;
        }
        if self.memory.reserved_bytes > 0 {
            write!(
                f,
                "\n{}",
                format_held_back(
                    self.memory.reserved_bytes,
                    self.memory.reserved_used_bytes,
                    ""
                )
            )?;
        }
        self.fmt_limits_and_recheck(f)?;
        self.fmt_boundary(f)
    }
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_display(f, true)
    }
}
