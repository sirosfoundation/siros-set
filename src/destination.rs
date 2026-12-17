//! The destination grammar: one config string selects where SET lines land.
//! Identical grammar in go-siros-set's v2 so Go and Rust deployments are
//! configured alike; validated fail-fast at startup.

use std::fs::OpenOptions;
use std::io;
use std::sync::Arc;
use std::time::Duration;

/// A parsed destination. `Display` reproduces the config string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Stderr,
    Stdout,
    File {
        path: String,
        fsync: Fsync,
    },
    Unix {
        path: String,
    },
    /// Accepted by the grammar, refused at open: HTTP push is designed but
    /// not implemented; failing closed on config validation beats a silent
    /// fall back to stderr.
    Https {
        url: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fsync {
    Always,
    /// Sync at most this often. A [`Duration`] rather than a count of
    /// seconds, because go-siros-set stores a `time.Duration` here and
    /// accepts any `time.ParseDuration` value - `500ms` included.
    Interval(Duration),
}

#[derive(Debug)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "audit destination: {}", self.0)
    }
}

/// Parse an fsync interval: bare seconds, or a Go duration.
///
/// Bare seconds is what this crate took first. go-siros-set reads the
/// same value with `time.ParseDuration` and keeps it as a
/// `time.Duration`, so `30s`, `1h30m`, `1.5h` and `500ms` are all valid
/// there - and so they are here, meaning the same thing, because a
/// destination string is meant to be portable between the two.
///
/// Verified against the Go implementation rather than against its
/// documentation: `cmd/grammarprobe` in go-siros-set runs these same
/// specs through the real `emit.Open`.
fn parse_interval(spec: &str) -> Option<Duration> {
    if let Ok(secs) = spec.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let nanos = parse_duration_nanos(spec)?;
    u64::try_from(nanos).ok().map(Duration::from_nanos)
}

/// The units `time.ParseDuration` takes, in nanoseconds. Longest suffix
/// first, so "ms" is never read as "m" followed by a stray "s".
const DURATION_UNITS: [(&str, u128); 7] = [
    ("ns", 1),
    ("us", 1_000),
    ("\u{b5}s", 1_000),
    ("ms", 1_000_000),
    ("s", 1_000_000_000),
    ("m", 60_000_000_000),
    ("h", 3_600_000_000_000),
];

/// Accumulate a Go duration as nanoseconds: one or more
/// `<number><unit>` components, as in `1h30m`. Fractions are allowed,
/// as `time.ParseDuration` allows them.
fn parse_duration_nanos(spec: &str) -> Option<u128> {
    if spec.is_empty() {
        return None;
    }
    let mut rest = spec;
    let mut total: u128 = 0;

    while !rest.is_empty() {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let (number, after) = rest.split_at(digits_end);
        if number.is_empty() || number == "." {
            return None;
        }
        let (unit, factor) = DURATION_UNITS
            .iter()
            .find(|(u, _)| after.starts_with(u))
            .map(|(u, f)| (*u, *f))?;

        total = total.checked_add(scale(number, factor)?)?;
        rest = &after[unit.len()..];
    }
    Some(total)
}

/// Multiply a possibly fractional number by a nanosecond factor without
/// going through a float, so the result is exact. Sub-nanosecond parts
/// truncate, which is what `time.ParseDuration` does with them.
fn scale(number: &str, factor: u128) -> Option<u128> {
    let (whole, frac) = match number.split_once('.') {
        Some((w, f)) => (w, f),
        None => (number, ""),
    };
    if frac.contains('.') {
        return None;
    }
    let whole: u128 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let mut total = whole.checked_mul(factor)?;

    if !frac.is_empty() {
        let digits: u128 = frac.parse().ok()?;
        let divisor = 10u128.checked_pow(u32::try_from(frac.len()).ok()?)?;
        total = total.checked_add(digits.checked_mul(factor)? / divisor)?;
    }
    Some(total)
}

impl Destination {
    /// Parse a destination string. Grammar:
    /// `stderr` | `stdout` | `file://<path>[?fsync=always|interval:<secs>]` |
    /// where the interval is bare seconds or a Go duration (`30`, `30s`,
    /// `1h30m`, `500ms`);
    /// `unix://<path>` | `https://<url>`
    pub fn parse(s: &str) -> std::result::Result<Self, ParseError> {
        let s = s.trim();
        match s {
            "stderr" => return Ok(Destination::Stderr),
            "stdout" => return Ok(Destination::Stdout),
            _ => {}
        }
        if let Some(rest) = s.strip_prefix("file://") {
            let (path, query) = match rest.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (rest, None),
            };
            if path.is_empty() {
                return Err(ParseError("file:// requires a path".into()));
            }
            let mut fsync = Fsync::Always;
            if let Some(q) = query {
                match q.strip_prefix("fsync=") {
                    Some("always") => fsync = Fsync::Always,
                    Some(v) => match v.strip_prefix("interval:") {
                        Some(spec) => {
                            let d = parse_interval(spec)
                                .ok_or_else(|| ParseError(format!("bad fsync interval: {v:?}")))?;
                            if d.is_zero() {
                                return Err(ParseError("fsync interval must be > 0".into()));
                            }
                            fsync = Fsync::Interval(d);
                        }
                        None => return Err(ParseError(format!("unknown fsync mode: {q}"))),
                    },
                    None => return Err(ParseError(format!("unknown file query: {q}"))),
                }
            }
            return Ok(Destination::File {
                path: path.to_owned(),
                fsync,
            });
        }
        if let Some(rest) = s.strip_prefix("unix://") {
            if rest.is_empty() {
                return Err(ParseError("unix:// requires a socket path".into()));
            }
            return Ok(Destination::Unix {
                path: rest.to_owned(),
            });
        }
        if s.starts_with("https://") {
            return Ok(Destination::Https { url: s.to_owned() });
        }
        Err(ParseError(format!(
            "unknown destination {s:?} — expected stderr | stdout | file://<path> | unix://<path> | https://<url>"
        )))
    }

    /// A writer for the destination. File destinations open fresh per record
    /// (O_APPEND) so an fd failure is per-write visible, never buffered
    /// away; the open cost is one syscall per record.
    pub fn writer(&self) -> io::Result<Box<dyn io::Write + Send>> {
        match self {
            Destination::Stderr => Ok(Box::new(std::io::stderr())),
            Destination::Stdout => Ok(Box::new(std::io::stdout())),
            Destination::File { path, fsync } => {
                let file = OpenOptions::new().append(true).create(true).open(path)?;
                Ok(Box::new(FileWriter {
                    file: Arc::new(file),
                    fsync: *fsync,
                }))
            }
            Destination::Unix { path } => {
                let conn = std::os::unix::net::UnixStream::connect(path)?;
                Ok(Box::new(conn))
            }
            Destination::Https { url } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("https destination not yet implemented ({url}) — refuse at startup, never fall back silently"),
            )),
        }
    }
}

struct FileWriter {
    file: Arc<std::fs::File>,
    fsync: Fsync,
}

impl io::Write for FileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Durability is part of an acknowledged record. Never discard a
        // sync error: the caller's fail-closed policy depends on seeing it.
        // Interval mode deliberately takes the stronger always-sync posture
        // until a shared interval scheduler exists (writers open per record).
        match self.fsync {
            Fsync::Always | Fsync::Interval(_) => self.file.sync_all(),
        }
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Destination::Stderr => write!(f, "stderr"),
            Destination::Stdout => write!(f, "stdout"),
            Destination::File { path, .. } => write!(f, "file://{path}"),
            Destination::Unix { path } => write!(f, "unix://{path}"),
            Destination::Https { url } => write!(f, "{url}"),
        }
    }
}
