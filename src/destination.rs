//! The destination grammar: one config string selects where SET lines land.
//! Identical grammar in go-siros-set's v2 so Go and Rust deployments are
//! configured alike; validated fail-fast at startup.

use std::fs::OpenOptions;
use std::io;
use std::sync::Arc;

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
    Interval(u64),
}

#[derive(Debug)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "audit destination: {}", self.0)
    }
}

/// Parse an fsync interval: bare seconds, or a duration with a unit.
///
/// Bare seconds is the portable spelling and what this crate took first.
/// go-siros-set reads the same value with `time.ParseDuration`, so
/// configurations in the wild carry `30s` and `2m` too; accepting both
/// makes the destination grammar the two implementations document
/// actually shared. Only the units Go's parser uses are taken, and only
/// whole numbers of them - an audit fsync interval has no use for 1.5h.
fn parse_interval_secs(spec: &str) -> Option<u64> {
    if let Ok(n) = spec.parse::<u64>() {
        return Some(n);
    }
    // Only the units go-siros-set's time.ParseDuration takes, longest
    // suffix first so "ms" is not read as "s".
    const UNITS: [(&str, u64); 4] = [
        // Sub-second intervals floor to zero, which the caller then
        // rejects as "must be > 0" rather than silently never syncing.
        ("ms", 0),
        ("s", 1),
        ("m", 60),
        ("h", 3600),
    ];
    let (digits, factor) = UNITS
        .iter()
        .find_map(|(suffix, factor)| spec.strip_suffix(suffix).map(|d| (d, *factor)))?;
    let n: u64 = digits.parse().ok()?;
    n.checked_mul(factor)
}

impl Destination {
    /// Parse a destination string. Grammar:
    /// `stderr` | `stdout` | `file://<path>[?fsync=always|interval:<secs>]` |
    /// where the interval is bare seconds or a duration (`30`, `30s`, `2m`, `1h`);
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
                            let n = parse_interval_secs(spec)
                                .ok_or_else(|| ParseError(format!("bad fsync interval: {v:?}")))?;
                            if n == 0 {
                                return Err(ParseError("fsync interval must be > 0".into()));
                            }
                            fsync = Fsync::Interval(n);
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
