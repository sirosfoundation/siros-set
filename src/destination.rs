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
/// go-siros-set reads this value with `strconv.ParseUint(spec, 10, 32)`
/// and then `time.ParseDuration`, and keeps the result as a
/// `time.Duration`. A destination string is meant to be portable
/// between the two implementations, so this follows that algorithm
/// rather than approximating it - including the places where it refuses
/// something that looks reasonable.
///
/// Checked against the Go implementation rather than against its
/// documentation: `fixtures/grammar_probe.go` runs every spec in
/// `fixtures/go_grammar_verdicts.tsv` through the real `emit.Open`, and
/// `tests/fsync_grammar.rs` asserts this agrees on each.
fn parse_interval(spec: &str) -> Option<Duration> {
    // Bare seconds, through a 32-bit gate: that is the width Go parses
    // them at, so a larger bare number falls through to the duration
    // grammar and is refused there for having no unit.
    //
    // The sign is excluded deliberately. Go reads this with ParseUint,
    // which takes no sign at all, while Rust's u32::from_str accepts a
    // leading `+` - so "+30" would have been 30 seconds here and a
    // refusal there. It arrives as "%2B30".
    if !spec.starts_with('+') && !spec.starts_with('-') {
        if let Ok(secs) = spec.parse::<u32>() {
            return Some(Duration::from_secs(u64::from(secs)));
        }
    }

    // time.ParseDuration takes an optional leading sign. A negative one
    // parses there and is then refused for not being positive, so it is
    // refused here too - by the same answer, for the same reason.
    if spec.starts_with('-') {
        return None;
    }
    let nanos = parse_duration_nanos(spec.strip_prefix('+').unwrap_or(spec))?;
    u64::try_from(nanos).ok().map(Duration::from_nanos)
}

/// A unit in nanoseconds. Go takes two spellings of micro: the micro
/// sign and the Greek letter mu, which look alike and arrive from
/// different keyboards.
fn unit_nanos(unit: &str) -> Option<i64> {
    Some(match unit {
        "ns" => 1,
        "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60_000_000_000,
        "h" => 3_600_000_000_000,
        _ => return None,
    })
}

/// `time.ParseDuration`, as nanoseconds: one or more
/// `<digits>[.<digits>]<unit>` components, as in `1h30m` or `1.5h`.
///
/// The total is an `i64` because Go's is: `time.Duration` is a signed
/// 64-bit count of nanoseconds, so `2562047h` is the largest whole hour
/// it holds and `2562048h` is refused. Accepting those here would mean
/// a destination this crate starts on and go-siros-set will not.
///
/// A leading sign is not handled: `-30s` is non-positive and refused
/// either way, and `+30s` never reaches a parser, because `+` in a
/// query string decodes to a space.
fn parse_duration_nanos(spec: &str) -> Option<i64> {
    if spec.is_empty() {
        return None;
    }
    let mut rest = spec;
    let mut total: i64 = 0;

    while !rest.is_empty() {
        let first = rest.chars().next()?;
        if first != '.' && !first.is_ascii_digit() {
            return None;
        }

        let before = rest.len();
        let (whole, after) = leading_int(rest)?;
        rest = after;
        let had_whole = before != rest.len();

        let mut frac: i64 = 0;
        let mut scale: f64 = 1.0;
        let mut had_frac = false;
        if let Some(after_dot) = rest.strip_prefix('.') {
            let before = after_dot.len();
            let (f, sc, after) = leading_fraction(after_dot);
            frac = f;
            scale = sc;
            rest = after;
            had_frac = before != rest.len();
        }
        if !had_whole && !had_frac {
            return None;
        }

        // The unit is the whole run up to the next digit or point, and
        // is then looked up whole: "1hs" is an unknown unit, not an
        // hour followed by something else.
        let unit_end = rest
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(rest.len());
        if unit_end == 0 {
            return None;
        }
        let unit = unit_nanos(&rest[..unit_end])?;
        rest = &rest[unit_end..];

        if whole > i64::MAX / unit {
            return None;
        }
        let mut value = whole * unit;
        if frac > 0 {
            // Go computes this in float64 - needed to stay nanosecond
            // accurate for fractions of an hour - so the rounding is
            // reproduced rather than improved on. 1.9999999999999999999s
            // is 2s on both sides because of it.
            value = value.checked_add((frac as f64 * (unit as f64 / scale)) as i64)?;
            if value < 0 {
                return None;
            }
        }
        total = total.checked_add(value)?;
        if total < 0 {
            return None;
        }
    }
    Some(total)
}

/// Leading digits as an `i64`, refusing an overflow, as Go's
/// `leadingInt` does.
fn leading_int(s: &str) -> Option<(i64, &str)> {
    let bytes = s.as_bytes();
    let mut x: i64 = 0;
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        if x > i64::MAX / 10 {
            return None;
        }
        x = x.checked_mul(10)?.checked_add(i64::from(bytes[i] - b'0'))?;
        i += 1;
    }
    Some((x, &s[i..]))
}

/// Leading digits of a fraction, with the power of ten to divide by.
///
/// Digits past what an `i64` holds are consumed but not accumulated, so
/// a long fraction is read to its end and its insignificant tail
/// discarded, rather than refused - Go's `leadingFraction` does this,
/// and it is why a one followed by forty zeroes after the point is
/// simply one second.
fn leading_fraction(s: &str) -> (i64, f64, &str) {
    let bytes = s.as_bytes();
    let mut x: i64 = 0;
    let mut scale: f64 = 1.0;
    let mut overflowed = false;
    let mut i = 0;

    while i < bytes.len() && bytes[i].is_ascii_digit() {
        if !overflowed {
            match x
                .checked_mul(10)
                .and_then(|v| v.checked_add(i64::from(bytes[i] - b'0')))
            {
                Some(y) if y >= 0 => {
                    x = y;
                    scale *= 10.0;
                }
                _ => overflowed = true,
            }
        }
        i += 1;
    }
    (x, scale, &s[i..])
}

/// Percent-decoding, as Go's `net/url` does it.
///
/// This crate did none at all, which is not a small gap: go-siros-set
/// resolves `file:///tmp/a%2Elog` to `/tmp/a.log` and this resolved it
/// to a file literally named `a%2Elog`, so one destination string sent
/// the audit log to two different places depending on which
/// implementation read it.
///
/// `plus_is_space` separates the two rules Go uses. A query value is
/// form-encoded, where `+` means a space; a path is not, and a `+`
/// there is a plus.
///
/// Returns `None` for a malformed escape, which each caller then
/// handles the way Go does - see [`Destination::parse`].
fn percent_decode(s: &str, plus_is_space: bool) -> Option<String> {
    if !s.contains('%') && !(plus_is_space && s.contains('+')) {
        return Some(s.to_owned());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                // Both characters have to be hex digits. u8::from_str_radix
                // accepts a leading sign, so "+A" parses as 10 and "%+A"
                // would have decoded to a newline - a malformed escape
                // silently naming a different file. Go rejects it:
                //   invalid URL escape "%+A"
                let hex = bytes.get(i + 1..i + 3)?;
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                let digits = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(digits, 16).ok()?);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// The `fsync` value from a query string, decoded the way Go's
/// `url.Values` decodes it.
///
/// Go's `Query()` discards pairs it cannot unescape rather than
/// failing, so a malformed `fsync` leaves the parameter absent and the
/// policy falls back to `always`. That default syncs more often than
/// asked, never less, so matching the behaviour costs nothing in
/// safety - and differing from it would mean one implementation
/// starting on a destination string the other refuses.
fn fsync_param(query: &str) -> Option<String> {
    for pair in query.split('&') {
        let (key, value) = match pair.split_once('=') {
            Some(kv) => kv,
            None => (pair, ""),
        };
        let (key, value) = match (percent_decode(key, true), percent_decode(value, true)) {
            (Some(k), Some(v)) => (k, v),
            _ => continue, // malformed: dropped, as Go drops it
        };
        if key == "fsync" {
            return Some(value);
        }
    }
    None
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
            let path = percent_decode(path, false).ok_or_else(|| {
                ParseError(format!(
                    "file:// path {path:?} has a malformed percent escape"
                ))
            })?;
            let mut fsync = Fsync::Always;
            if let Some(v) = query.and_then(fsync_param) {
                match v.as_str() {
                    "always" => fsync = Fsync::Always,
                    _ => match v.strip_prefix("interval:") {
                        Some(spec) => {
                            let d = parse_interval(spec)
                                .ok_or_else(|| ParseError(format!("bad fsync interval: {v:?}")))?;
                            if d.is_zero() {
                                return Err(ParseError("fsync interval must be > 0".into()));
                            }
                            fsync = Fsync::Interval(d);
                        }
                        None => return Err(ParseError(format!("unknown fsync mode: {v}"))),
                    },
                }
            }
            return Ok(Destination::File { path, fsync });
        }
        if let Some(rest) = s.strip_prefix("unix://") {
            if rest.is_empty() {
                return Err(ParseError("unix:// requires a socket path".into()));
            }
            let path = percent_decode(rest, false).ok_or_else(|| {
                ParseError(format!(
                    "unix:// path {rest:?} has a malformed percent escape"
                ))
            })?;
            return Ok(Destination::Unix { path });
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

/// Percent-encode a path for display, so the text can be parsed back
/// into the same destination.
///
/// [`Destination`] holds a decoded path, so writing it out raw loses the
/// distinction between a path and its encoding: `file:///tmp/a%252Elog`
/// decodes to `/tmp/a%2Elog`, and printing that unescaped produced
/// `file:///tmp/a%2Elog`, which reads back as `/tmp/a.log`. Round-trip a
/// destination through its own `Display` and the audit log moves.
///
/// The unreserved set and the path sub-delimiters are left alone, as
/// Go's `URL.EscapedPath` leaves them; everything else, `%` above all,
/// is escaped.
fn percent_encode_path(path: &str) -> String {
    const KEEP: &[u8] = b"-._~/$&+,;:=@!*'()";
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || KEEP.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Destination::Stderr => write!(f, "stderr"),
            Destination::Stdout => write!(f, "stdout"),
            // The fsync policy is part of the destination: dropping it
            // meant a displayed file:// destination read back as the
            // default, quietly replacing an interval with always.
            Destination::File { path, fsync } => {
                write!(f, "file://{}", percent_encode_path(path))?;
                match fsync {
                    Fsync::Always => Ok(()),
                    Fsync::Interval(d) => write!(f, "?fsync=interval:{}ns", d.as_nanos()),
                }
            }
            Destination::Unix { path } => write!(f, "unix://{}", percent_encode_path(path)),
            Destination::Https { url } => write!(f, "{url}"),
        }
    }
}
