//! Read-only whole-host memory breakdown and libvirt VM accounting for Linux.
use crate::receipt::{BoundaryKind, VmMemory};
use crate::view::{
    HOST_MEMORY_GROUP_MIN_BYTES, HostMemoryFiles, HostMemoryGroup, HostMemoryLeaf as Leaf,
    HostMemoryMount, HostMemoryRemainder, HostMemoryReport, HostMemorySwap, HostMemoryTotals,
    HostMemoryUnreadable, HostMemoryVm, WorkloadView,
};
use rustix::fs::{Mode, OFlags, open};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{cmp::Ordering, sync::mpsc, thread};
use uuid::Uuid;

pub(crate) type VmSizeCache = HashMap<(String, u64), u64>;

type DirList = (Vec<(String, PathBuf)>, bool);

pub(crate) fn test_root_path() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("CEDE_TEST_HOST_MEMORY_ROOT") {
        return Some(PathBuf::from(dir));
    }
    None
}

fn test_root() -> (PathBuf, Option<Value>) {
    if let Some(dir) = test_root_path() {
        let parsed = fs::read_to_string(dir.join("test.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null);
        return (dir, Some(parsed));
    }
    (PathBuf::from("/"), None)
}

/// How long one reading may take. A test on a busy PC can allow more.
fn budget(cfg: Option<&Value>) -> Duration {
    let ms = cfg.and_then(|v| v.get("budget_ms")?.as_u64());
    Duration::from_millis(ms.unwrap_or(200))
}

/// `running_jobs` comes from a live service. Without one, only a direct run can
/// start, and that keeps the full reserve.
pub fn read_host_memory(
    workloads: &[WorkloadView],
    running_jobs: Option<usize>,
) -> HostMemoryReport {
    let scopes: HashSet<String> = workloads
        .iter()
        .filter_map(|w| match w.boundary.as_ref() {
            Some(b) if b.kind == BoundaryKind::CreatedScope => Some(b.cgroup.clone()),
            _ => None,
        })
        .collect();
    let (root, cfg) = test_root();
    #[cfg(debug_assertions)]
    let root = cfg
        .as_ref()
        .and_then(|v| v.get("root")?.as_str())
        .map_or(root, PathBuf::from);
    let ms = |k| cfg.as_ref().and_then(|v| v.get(k)?.as_u64());
    let budget = budget(cfg.as_ref());
    let delay = ms("delay_ms").unwrap_or(0);
    let (tx, rx) = mpsc::channel();
    let ok = thread::Builder::new().spawn(move || {
        let deadline = Some(Instant::now() + budget * 4 / 5);
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
        let sc = Scanner {
            root: &root,
            scopes: &scopes,
            running_jobs,
            cfg: cfg.as_ref(),
            deadline,
            trunc: false,
            cede: HostMemoryTotals::ZERO,
            groups: Vec::new(),
            bad: Vec::new(),
        };
        let _ = tx.send(sc.collect());
    });
    match ok.map(|_| rx.recv_timeout(budget)) {
        Ok(Ok(report)) => report,
        Ok(Err(mpsc::RecvTimeoutError::Timeout)) => HostMemoryReport {
            truncated: true,
            error: Some("Host memory check stopped at 200 ms.".into()),
            ..Default::default()
        },
        _ => HostMemoryReport {
            error: Some("Host memory reader failed.".into()),
            ..Default::default()
        },
    }
}

/// What holds the most memory now. Takes about 20 ms, and at most 200 ms.
pub(super) fn holders_line() -> Option<String> {
    read_host_memory(&[], None).holders_line()
}

fn read_small_bytes(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = open(path, flags, Mode::empty()).map_err(io::Error::from)?;
    let mut buf = Vec::new();
    File::from(fd).take(limit).read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_small(path: &Path) -> io::Result<String> {
    String::from_utf8(read_small_bytes(path, 4 * 1024 * 1024)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn vm_display_name(raw_name: &str) -> String {
    let dec = unesc_hex(raw_name);
    let vm = dec
        .strip_prefix("machine-qemu-")
        .or_else(|| dec.strip_prefix("machine-lxc-"))
        .and_then(|s| s.strip_suffix(".scope")?.split_once('-'))
        .filter(|(id, r)| {
            !id.is_empty() && !r.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
        });
    esc(vm.map_or(&dec, |(_, r)| r))
}

fn parse_qemu_mem_bytes(cmdline: &[u8]) -> Option<u64> {
    let mut args = cmdline.split(|&b| b == 0).filter(|a| !a.is_empty());
    let base = args.next()?.rsplit(|&b| b == b'/').next()?;
    if base != b"qemu" && base != b"kvm" && !base.starts_with(b"qemu-") {
        return None;
    }
    let mut found = None;
    while let Some(arg) = args.next() {
        if arg == b"-m" {
            let val = std::str::from_utf8(args.next()?).ok()?;
            let tok = val
                .split(',')
                .find_map(|t| t.strip_prefix("size="))
                .or_else(|| val.split(',').next().filter(|t| !t.contains('=')))?;
            let i = tok.find(|c: char| !c.is_ascii_digit()).unwrap_or(tok.len());
            let (num, suf) = tok.split_at(i);
            let unit: u64 = match suf {
                "" | "m" | "M" => 1 << 20,
                "b" | "B" => 1,
                "k" | "K" => 1 << 10,
                "g" | "G" => 1 << 30,
                "t" | "T" => 1 << 40,
                _ => 0,
            };
            found = num
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0 && unit > 0)
                .and_then(|n| n.checked_mul(unit));
        }
    }
    found
}

fn read_vm_size(root: &Path, scope: &Path, deadline: Option<Instant>) -> Option<u64> {
    let (mut seen, mut stack) = (Vec::new(), vec![(scope.to_path_buf(), 3u8)]);
    while let Some((dir, depth)) = stack.pop() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return None;
        }
        if let Ok(txt) = read_small(&dir.join("cgroup.procs")) {
            for pid in txt.lines().filter_map(|l| l.trim().parse::<u32>().ok()) {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return None;
                }
                if pid == 0 || seen.contains(&pid) || seen.len() >= 64 {
                    continue;
                }
                seen.push(pid);
                // Keep only -m bytes; drop every other command-line byte.
                if let Ok(raw) =
                    read_small_bytes(&root.join(format!("proc/{pid}/cmdline")), 1 << 20)
                    && let Some(bytes) = parse_qemu_mem_bytes(&raw)
                {
                    return Some(bytes);
                }
            }
        }
        if depth > 0
            && let Ok(entries) = fs::read_dir(&dir)
        {
            for e in entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|f| f.is_dir()))
            {
                stack.push((e.path(), depth - 1));
            }
        }
    }
    None
}

fn cgroup_is_empty(dir: &Path) -> bool {
    read_small(&dir.join("cgroup.events")).is_ok_and(|t| t.lines().any(|l| l == "populated 0"))
}

fn stat_key(stat: &str, key: &str) -> Option<u64> {
    stat.lines()
        .find_map(|l| l.strip_prefix(key)?.trim().parse().ok())
}

fn scan_vms(
    root: &Path,
    deadline: Option<Instant>,
    mut cache: Option<&mut VmSizeCache>,
) -> (Vec<HostMemoryVm>, Option<u64>, bool) {
    let entries = match fs::read_dir(root.join("sys/fs/cgroup/machine.slice")) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(c) = cache {
                c.clear();
            }
            return (Vec::new(), None, false);
        }
        Err(_) => {
            return (
                vec![HostMemoryVm {
                    name: "machine.slice".into(),
                    cgroup: "/machine.slice".into(),
                    error: Some("Cannot read /machine.slice.".into()),
                    ..Default::default()
                }],
                None,
                false,
            );
        }
    };
    let listed: Vec<_> = entries
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let ok = n.starts_with("machine-qemu")
                && n.rsplit_once('.').is_some_and(|(_, ext)| ext == "scope")
                && e.file_type().is_ok_and(|ft| ft.is_dir());
            ok.then(|| (n, e.path()))
        })
        .collect();
    let (mut vms, mut live, mut timed_names, mut timed_out) =
        (Vec::new(), HashSet::new(), HashSet::new(), false);
    for (name, path) in listed {
        let (disp, cgroup) = (
            vm_display_name(&name),
            esc(&format!("/machine.slice/{name}")),
        );
        if deadline.is_some_and(|d| Instant::now() >= d) {
            timed_out = true;
            timed_names.insert(name);
            vms.push(HostMemoryVm {
                name: disp,
                cgroup,
                error: Some("VM check timed out.".into()),
                ..Default::default()
            });
            continue;
        }
        if cgroup_is_empty(&path) {
            continue;
        }
        let key = fs::symlink_metadata(&path).ok().map(|m| (name, m.ino()));
        let cached = key.as_ref().and_then(|k| cache.as_deref()?.get(k).copied());
        let size_bytes = cached.or_else(|| {
            let sz = read_vm_size(root, &path, deadline);
            timed_out |= deadline.is_some_and(|d| Instant::now() >= d);
            sz
        });
        let used_bytes = read_small(&path.join("memory.stat"))
            .ok()
            .and_then(|s| Some(stat_key(&s, "anon ")?.saturating_add(stat_key(&s, "shmem ")?)));
        // Recheck populated after reading so an exiting VM does not hold full RAM.
        if cgroup_is_empty(&path) {
            continue;
        }
        if let (Some(k), Some(c)) = (key, cache.as_deref_mut()) {
            if let Some(sz) = size_bytes {
                c.insert(k.clone(), sz);
            }
            live.insert(k);
        }
        let held_back_bytes = size_bytes.zip(used_bytes).map(|(s, u)| s.saturating_sub(u));
        let error = held_back_bytes.is_none().then(|| "Cannot count VM.".into());
        vms.push(HostMemoryVm {
            name: disp,
            cgroup,
            size_bytes,
            used_bytes,
            held_back_bytes,
            error,
        });
    }
    if let Some(c) = cache {
        c.retain(|k, _| live.contains(k) || timed_names.contains(&k.0));
    }
    vms.sort_by(|a, b| {
        let k = |v: &HostMemoryVm| (v.held_back_bytes.unwrap_or(0), v.size_bytes.unwrap_or(0));
        k(b).cmp(&k(a)).then_with(|| a.name.cmp(&b.name))
    });
    let sum = vms
        .iter()
        .filter_map(|v| v.held_back_bytes)
        .reduce(u64::saturating_add);
    (vms, sum, timed_out)
}

pub(crate) fn read_vm_memory(cache: Option<&mut VmSizeCache>) -> Option<Box<VmMemory>> {
    let (root, cfg) = test_root();
    let deadline = Some(Instant::now() + budget(cfg.as_ref()) / 2);
    let (vms, held_bytes, _) = scan_vms(&root, deadline, cache);
    let uncounted: Vec<_> = vms
        .iter()
        .filter(|v| v.held_back_bytes.is_none())
        .take(64)
        .map(|v| v.name.clone())
        .collect();
    let count = vms.iter().filter(|v| v.held_back_bytes.is_some()).count();
    (!vms.is_empty()).then(|| {
        Box::new(VmMemory {
            count,
            held_bytes,
            uncounted,
        })
    })
}

fn add_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    Some(a?.saturating_add(b?))
}

fn sub_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    Some(a?.saturating_sub(b?))
}

fn max_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    Some(a?.max(b?))
}

fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
    out
}

fn unesc_hex(raw: &str) -> String {
    let (mut out, bytes, mut idx) = (Vec::with_capacity(raw.len()), raw.as_bytes(), 0);
    while idx < bytes.len() {
        if let Some(&[b'\\', b'x', hi, lo]) = bytes.get(idx..idx + 4)
            && let Ok(hx) = std::str::from_utf8(&[hi, lo])
            && let Ok(val) = u8::from_str_radix(hx, 16)
            && (0x20..0x7F).contains(&val)
        {
            out.push(val);
            idx += 4;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn rank(entry: &Leaf) -> u64 {
    let pv = entry.private_bytes.unwrap_or(0);
    pv.saturating_add(entry.swap_including_files_bytes.unwrap_or(0))
}

fn cmp_entry(a: &Leaf, b: &Leaf) -> Ordering {
    (rank(b), &a.cgroup).cmp(&(rank(a), &b.cgroup))
}

struct Scanner<'a> {
    root: &'a Path,
    scopes: &'a HashSet<String>,
    running_jobs: Option<usize>,
    cfg: Option<&'a Value>,
    deadline: Option<Instant>,
    trunc: bool,
    cede: HostMemoryTotals,
    groups: Vec<HostMemoryGroup>,
    bad: Vec<HostMemoryUnreadable>,
}

impl Scanner<'_> {
    fn err(&mut self, rel: &str, err: &io::Error) {
        if err.kind() != io::ErrorKind::NotFound {
            let (path, error) = (esc(rel), err.to_string());
            self.bad.push(HostMemoryUnreadable { path, error });
        }
    }

    fn is_cede(&self, rel: &str, name: &str) -> bool {
        let scope_uuid = name
            .strip_prefix("cede-")
            .and_then(|s| s.strip_suffix(".scope"))
            .is_some_and(|s| Uuid::try_parse(s).is_ok_and(|u| u.hyphenated().to_string() == s));
        self.scopes.contains(rel) || scope_uuid
    }

    fn read_swap(&self, mem: &HashMap<&str, u64>, mem_ok: bool) -> HostMemorySwap {
        let total_bytes = mem.get("SwapTotal").copied();
        let used_bytes = sub_opt(total_bytes, mem.get("SwapFree").copied());
        let swaps = read_small(&self.root.join("proc/swaps")).ok();
        let (mut orig, mut ram, mut ok) = (0u64, 0u64, mem_ok && swaps.is_some());
        let parse = |s: Option<&str>| s?.parse::<u64>().ok();
        for ln in swaps.as_deref().unwrap_or("").lines().skip(1) {
            let dev = ln.split_whitespace().next().unwrap_or("");
            if let Some(num) = dev.strip_prefix("/dev/zram")
                && !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
            {
                let mm = read_small(&self.root.join(format!("sys/block/zram{num}/mm_stat"))).ok();
                let mut it = mm.as_deref().unwrap_or("").split_whitespace();
                if let (Some(d_orig), Some(d_ram)) = (parse(it.next()), parse(it.nth(1))) {
                    orig = orig.saturating_add(d_orig);
                    ram = ram.saturating_add(d_ram);
                } else {
                    ok = false;
                }
            }
        }
        let zpair = ok
            .then(|| mem.get("Zswapped").copied().zip(mem.get("Zswap").copied()))
            .flatten();
        HostMemorySwap {
            total_bytes,
            used_bytes,
            compressed_orig_bytes: zpair.map(|(z_orig, _)| orig.saturating_add(z_orig)),
            compressed_ram_bytes: zpair.map(|(_, z_ram)| ram.saturating_add(z_ram)),
            outside_groups_bytes: None,
        }
    }

    fn read_files(&mut self, mem: &HashMap<&str, u64>) -> HostMemoryFiles {
        let mut fi = HostMemoryFiles {
            in_ram_bytes: mem.get("Shmem").copied(),
            ..Default::default()
        };
        let Ok(text) = read_small(&self.root.join("proc/self/mountinfo")) else {
            return fi;
        };
        let (mut seen, mut total) = (HashSet::new(), 0u64);
        for ln in text.lines() {
            if self.deadline.is_some_and(|d| Instant::now() >= d) {
                self.trunc = true;
                break;
            }
            if let Some((left, right)) = ln.split_once(" - ")
                && let Some(fs_ty @ ("tmpfs" | "ramfs")) = right.split(' ').next()
                && let mut lp = left.split(' ')
                && let (Some(dev), Some(raw_mp)) = (lp.nth(2), lp.nth(1))
                && seen.insert(dev)
            {
                let mp = raw_mp.replace("\\040", " ").replace("\\011", "\t");
                let mp = mp.replace("\\012", "\n").replace("\\134", "\\");
                let path = esc(&mp);
                let res = if fs_ty == "ramfs" {
                    Err("ramfs reports no size.".into())
                } else if let Some(statvfs) = self.cfg.and_then(|v| v.get("statvfs")) {
                    let ent = &statvfs[&mp];
                    if let Some(err) = ent["error"].as_str() {
                        Err(err.into())
                    } else {
                        ent["used_bytes"]
                            .as_u64()
                            .zip(ent["total_bytes"].as_u64())
                            .ok_or_else(|| "missing".into())
                    }
                } else {
                    rustix::fs::statvfs(mp.as_str())
                        .map_err(|err| err.to_string())
                        .and_then(|st| {
                            let unit = if st.f_frsize > 0 {
                                st.f_frsize
                            } else {
                                st.f_bsize
                            };
                            if unit == 0 || st.f_blocks == 0 {
                                return Err("Zero total blocks.".into());
                            }
                            let mul = |cnt| {
                                u64::try_from(u128::from(cnt) * u128::from(unit))
                                    .unwrap_or(u64::MAX)
                            };
                            let tot = mul(st.f_blocks);
                            Ok((mul(st.f_blocks.saturating_sub(st.f_bfree)).min(tot), tot))
                        })
                };
                match res {
                    Ok((used_bytes, total_bytes)) => {
                        total = total.saturating_add(used_bytes);
                        if used_bytes > 0 {
                            fi.mounts.push(HostMemoryMount {
                                path,
                                used_bytes,
                                total_bytes,
                            });
                        }
                    }
                    Err(error) => fi
                        .unreadable_mounts
                        .push(HostMemoryUnreadable { path, error }),
                }
            }
        }
        fi.mounts
            .sort_by(|a, b| (b.used_bytes, &a.path).cmp(&(a.used_bytes, &b.path)));
        fi.tmpfs_used_bytes = (!self.trunc && fi.unreadable_mounts.is_empty()).then_some(total);
        fi
    }

    fn read_entry(&mut self, dir: &Path, rel: &str, name: String) -> Option<Leaf> {
        let stat = read_small(&dir.join("memory.stat"))
            .map_err(|e| self.err(rel, &e))
            .ok()?;
        let pv = stat_key(&stat, "anon ");
        let sw = read_small(&dir.join("memory.swap.current"))
            .ok()
            .and_then(|s| s.trim().parse().ok());
        Some(Leaf {
            name,
            cgroup: esc(rel),
            private_bytes: pv,
            swap_including_files_bytes: sw,
        })
    }

    fn list(&mut self, dir: &Path, rel: &str) -> Option<DirList> {
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.trunc = true;
            return None;
        }
        let (mut dirs, mut has_stat) = (Vec::new(), false);
        for entry in fs::read_dir(dir)
            .map_err(|e| self.err(rel, &e))
            .ok()?
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "memory.stat" {
                has_stat = true;
            } else if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                dirs.push((name, entry.path()));
            }
        }
        Some((dirs, has_stat))
    }

    fn child_leaves(
        &mut self,
        rel: &str,
        lrel: &str,
        dirs: Vec<(String, PathBuf)>,
        out: &mut Vec<Leaf>,
        nested_cede: &mut HostMemoryTotals,
    ) -> bool {
        let mut had_kid = false;
        for (name, path) in dirs {
            let (crel, bad_n) = (format!("{rel}/{name}"), self.bad.len());
            if let Some((sd, true)) = self.list(&path, &crel) {
                had_kid = true;
                if self.is_cede(&crel, &name) {
                    if let Some(lf) = self.read_entry(&path, &crel, String::new()) {
                        self.cede.add_entry(&lf);
                        nested_cede.add_entry(&lf);
                    }
                } else {
                    let next = [lrel, &name].join("/").trim_start_matches('/').to_owned();
                    let sub_kid = self.child_leaves(&crel, &next, sd, out, nested_cede);
                    if !sub_kid
                        && !self.trunc
                        && let Some(lf) = self.read_entry(&path, &crel, esc(&unesc_hex(&next)))
                    {
                        out.push(lf);
                    }
                }
            } else if self.bad.len() > bad_n {
                had_kid = true;
            }
            if self.trunc {
                return had_kid;
            }
        }
        had_kid
    }

    fn walk(&mut self, dir: &Path, rel: &str, name: &str, in_vm: bool) -> bool {
        let Some((dirs, has_stat)) = self.list(dir, rel) else {
            return false;
        };
        let is_slice = |s: &str| s.rsplit_once('.').is_some_and(|(_, ext)| ext == "slice");
        if rel == "/" || is_slice(name) || dirs.iter().any(|(s, _)| is_slice(s)) {
            let base = if rel == "/" { "" } else { rel };
            for (cname, path) in dirs {
                let crel = format!("{base}/{cname}");
                self.walk(&path, &crel, &cname, in_vm || crel == "/machine.slice");
                if self.trunc {
                    break;
                }
            }
            return true;
        }
        if !has_stat {
            if !cgroup_is_empty(dir) || self.is_cede(rel, name) {
                self.bad.push(HostMemoryUnreadable {
                    path: esc(rel),
                    error: "memory.stat is missing.".into(),
                });
            }
            return true;
        }
        if self.is_cede(rel, name) {
            if let Some(lf) = self.read_entry(dir, rel, String::new()) {
                self.cede.add_entry(&lf);
            }
            return true;
        }
        if in_vm {
            if let Some(entry) = self.read_entry(dir, rel, vm_display_name(name)) {
                self.groups.push(HostMemoryGroup {
                    kind: "vm".into(),
                    entry,
                    leaf_count: 1,
                    leaves: Vec::new(),
                    remainder: None,
                });
            }
            return true;
        }
        self.collect_group(dir, rel, name, dirs);
        true
    }

    fn collect_group(&mut self, dir: &Path, rel: &str, name: &str, dirs: Vec<(String, PathBuf)>) {
        let Some(mut parent) = self.read_entry(dir, rel, esc(&unesc_hex(name))) else {
            return;
        };
        let (mut lfs, mut nested_cede) = (Vec::new(), HostMemoryTotals::ZERO);
        let bad_before = self.bad.len();
        let had_kid = self.child_leaves(rel, "", dirs, &mut lfs, &mut nested_cede);
        if self.trunc {
            return;
        }
        let kind = match name.rsplit_once('.').map(|(_, ext)| ext) {
            Some("scope") if name.starts_with("session-") => "session",
            _ if rel.contains("/session.slice/") => "session",
            Some("service") => "service",
            Some("scope") => "scope",
            _ => "other",
        };
        if !had_kid {
            self.groups.push(HostMemoryGroup {
                kind: kind.into(),
                entry: parent,
                leaf_count: 1,
                leaves: Vec::new(),
                remainder: None,
            });
            return;
        }
        let child_bad = self.bad.len() > bad_before;
        if nested_cede.count.unwrap_or(0) > 0 {
            parent.private_bytes = sub_opt(parent.private_bytes, nested_cede.private_bytes);
            parent.swap_including_files_bytes = sub_opt(
                parent.swap_including_files_bytes,
                nested_cede.swap_including_files_bytes,
            );
        }
        if lfs.is_empty()
            && !child_bad
            && parent.private_bytes == Some(0)
            && parent.swap_including_files_bytes == Some(0)
        {
            return;
        }
        let mut leaf_sum = HostMemoryTotals::ZERO;
        for lf in &lfs {
            leaf_sum.add_entry(lf);
        }
        let remainder = if child_bad {
            HostMemoryRemainder::default()
        } else {
            let po = HostMemoryRemainder {
                private_bytes: sub_opt(parent.private_bytes, leaf_sum.private_bytes),
                swap_including_files_bytes: sub_opt(
                    parent.swap_including_files_bytes,
                    leaf_sum.swap_including_files_bytes,
                ),
            };
            parent.private_bytes = max_opt(parent.private_bytes, leaf_sum.private_bytes);
            parent.swap_including_files_bytes = max_opt(
                parent.swap_including_files_bytes,
                leaf_sum.swap_including_files_bytes,
            );
            po
        };
        lfs.sort_by(cmp_entry);
        let leaf_count = lfs.len();
        self.groups.push(HostMemoryGroup {
            kind: kind.into(),
            entry: parent,
            leaf_count,
            leaves: lfs,
            remainder: Some(remainder),
        });
    }

    fn collect(mut self) -> HostMemoryReport {
        // Measure running VMs before reading MemAvailable so a growing VM
        // cannot lower held-back memory and stay unreflected in MemAvailable.
        let (vms, vm_held_bytes, vm_timed_out) = scan_vms(self.root, self.deadline, None);
        self.trunc |= vm_timed_out;
        let raw = read_small(&self.root.join("proc/meminfo"));
        let error = raw
            .as_ref()
            .err()
            .map(|err| format!("Cannot read /proc/meminfo: {err}."));
        let mut mem = HashMap::new();
        for ln in raw.as_deref().unwrap_or("").lines() {
            if let Some((key, rest)) = ln.split_once(':')
                && let mut it = rest.split_whitespace()
                && let Some(num) = it.next().and_then(|s| s.parse::<u64>().ok())
                && let Some(val) = match it.next() {
                    Some("kB") => num.checked_mul(1024),
                    None => Some(num),
                    _ => None,
                }
            {
                mem.insert(key, val);
            }
        }
        let total_bytes = mem.get("MemTotal").copied();
        let available_bytes = mem.get("MemAvailable").copied();
        let reserve_bytes = total_bytes.map(|total| {
            let full = cede::host_reserve_bytes(total);
            self.running_jobs
                .map_or(full, |jobs| cede::admission_reserve_bytes(full, jobs))
        });
        let in_use_bytes = sub_opt(total_bytes, available_bytes);
        let swap = self.read_swap(&mem, raw.is_ok());
        let files_in_memory = self.read_files(&mem);
        let root_ok = self.walk(&self.root.join("sys/fs/cgroup"), "/", "", false);
        if !root_ok && !self.trunc && self.bad.is_empty() {
            let (path, error) = ("/".into(), "Cannot read /sys/fs/cgroup.".into());
            self.bad.push(HostMemoryUnreadable { path, error });
        }
        self.groups.sort_by(|a, b| cmp_entry(&a.entry, &b.entry));
        let mut rpt = HostMemoryReport {
            total_bytes,
            available_bytes,
            reserve_bytes,
            vm_held_bytes,
            free_for_new_work_bytes: sub_opt(available_bytes, reserve_bytes)
                .map(|s| s.saturating_sub(vm_held_bytes.unwrap_or(0))),
            in_use_bytes,
            vms,
            files_in_memory,
            swap,
            unreadable_groups: self.bad,
            truncated: self.trunc,
            error,
            ..Default::default()
        };
        let (mut tot, mut rem) = (HostMemoryTotals::ZERO, HostMemoryTotals::ZERO);
        for grp in self.groups {
            tot.add_entry(&grp.entry);
            if rank(&grp.entry) > HOST_MEMORY_GROUP_MIN_BYTES {
                rpt.other_groups.groups.push(grp);
            } else {
                rem.add_entry(&grp.entry);
            }
        }
        if root_ok && !self.trunc && rpt.unreadable_groups.is_empty() {
            let lsw = add_opt(
                self.cede.swap_including_files_bytes,
                tot.swap_including_files_bytes,
            );
            rpt.swap.outside_groups_bytes = sub_opt(rpt.swap.used_bytes, lsw);
            let pv = add_opt(self.cede.private_bytes, tot.private_bytes);
            let fx = add_opt(
                rpt.files_in_memory.in_ram_bytes,
                rpt.swap.compressed_ram_bytes,
            );
            rpt.unaccounted_bytes = sub_opt(in_use_bytes, add_opt(pv, fx));
            rpt.cede_jobs = self.cede;
            rpt.other_groups.totals = tot;
            rpt.other_groups.remaining = rem;
        }
        rpt
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_qemu_mem_bytes, vm_display_name};

    #[test]
    fn parses_qemu_memory_option_and_ignores_other_args() {
        let (mib, gib) = (1024 * 1024, 1024 * 1024 * 1024);
        for (s, want) in [
            ("/usr/bin/qemu-system-x86_64|-m|4096", Some(4096 * mib)),
            ("qemu-kvm|-machine|q35|-m|4G", Some(4 * gib)),
            (
                "qemu-kvm|-m|slots=4,size=8388608k,maxmem=16G",
                Some(8 * gib),
            ),
            ("qemu-kvm|-m|0", None),
            ("virtiofsd|-m|4G", None),
        ] {
            let raw = s.replace('|', "\0");
            assert_eq!(parse_qemu_mem_bytes(raw.as_bytes()), want, "{s}");
        }
        assert_eq!(
            vm_display_name("machine-qemu\\x2d1\\x2dfedora\\x2d44.scope"),
            "fedora-44"
        );
    }
}
