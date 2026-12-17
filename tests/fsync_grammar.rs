//! The destination grammar is shared with go-siros-set. This crate once
//! parsed the fsync interval with `secs.parse::<u64>()` and go-siros-set
//! with `time.ParseDuration`, so `interval:30` worked only here and
//! `interval:30s` only there - while both documented one grammar.
//! See sirosfoundation/siros-set#1.

use siros_set::destination::{Destination, Fsync};

fn interval_of(dest: &str) -> Option<u64> {
    match Destination::parse(dest) {
        Ok(Destination::File { fsync, .. }) => match fsync {
            Fsync::Interval(n) => Some(n),
            Fsync::Always => None,
        },
        _ => None,
    }
}

#[test]
fn bare_seconds_and_durations_both_parse() {
    for (spec, want) in [
        ("30", 30u64),
        ("30s", 30),
        ("2m", 120),
        ("1h", 3600),
        ("90", 90),
    ] {
        let dest = format!("file:///var/log/a.log?fsync=interval:{spec}");
        assert_eq!(
            interval_of(&dest),
            Some(want),
            "interval:{spec} should parse to {want}s"
        );
    }
}

#[test]
fn always_is_the_default_and_explicit() {
    assert!(matches!(
        Destination::parse("file:///var/log/a.log"),
        Ok(Destination::File {
            fsync: Fsync::Always,
            ..
        })
    ));
    assert!(matches!(
        Destination::parse("file:///var/log/a.log?fsync=always"),
        Ok(Destination::File {
            fsync: Fsync::Always,
            ..
        })
    ));
}

#[test]
fn unusable_intervals_are_refused() {
    for spec in [
        "0",     // never syncs
        "0s",    //
        "500ms", // floors to zero, which is the same thing
        "-5",    // not a duration
        "abc",   //
        "30x",   // unit this grammar does not take
        "1.5h",  // fractional
        "",      //
    ] {
        let dest = format!("file:///var/log/a.log?fsync=interval:{spec}");
        assert!(
            Destination::parse(&dest).is_err(),
            "interval:{spec} should be refused"
        );
    }
}
