//! Trial boots (`src/arch/trial.rs`): the boot words, the setting file, the feeder's
//! decision, the image path and the status file.

use crate::arch::trial::*;

fn cfg(words: &str) -> Config {
    Config::from_words(words.as_bytes())
}

#[test]
fn normal_boot_defaults() {
    let c = cfg("quiet splash");
    assert!(!c.trial);
    assert_eq!(c.trial_wait_s, DEFAULT_TRIAL_WAIT_S);
    assert_eq!(c.hang_s, DEFAULT_HANG_S);
    assert_eq!(c.watchdog, None);
    assert_eq!(c.logto, None);
}

#[test]
fn trial_entry_words() {
    let c = cfg("trial trialwait=600 watchdogtime=60 logto=10.0.2.2:5514");
    assert!(c.trial);
    assert_eq!((c.trial_wait_s, c.hang_s), (600, 60));
    assert_eq!(c.logto, Some(([10, 0, 2, 2], 5514)));
}

#[test]
fn numbers_are_clamped_and_checked() {
    assert_eq!(cfg("trial trialwait=1").trial_wait_s, 30);
    assert_eq!(cfg("trial trialwait=999999999").trial_wait_s, 86_400);
    assert_eq!(cfg("trialwait=12x").trial_wait_s, DEFAULT_TRIAL_WAIT_S);
    assert_eq!(cfg("trialwait=").trial_wait_s, DEFAULT_TRIAL_WAIT_S);
    assert_eq!(cfg("trialwait=1234567890").trial_wait_s, DEFAULT_TRIAL_WAIT_S, "too many digits");
    assert_eq!(cfg("watchdogtime=1").hang_s, 10);
    assert_eq!(cfg("watchdogtime=5000").hang_s, 1200);
}

#[test]
fn test_words_only_on_trial_boots() {
    let normal = cfg("testhang=100 testpanic=50 testnoup");
    assert_eq!((normal.test_hang_s, normal.test_panic_s, normal.test_noup), (None, None, false));
    let t = cfg("trial testhang=100 testpanic=50 testnoup");
    assert_eq!((t.test_hang_s, t.test_panic_s, t.test_noup), (Some(100), Some(50), true));
}

#[test]
fn logto_forms() {
    assert_eq!(parse_logto(b"192.168.1.10:5514"), Some(([192, 168, 1, 10], 5514)));
    assert_eq!(parse_logto(b"1.2.3.4:65535"), Some(([1, 2, 3, 4], 65535)));
    for bad in ["1.2.3.4:0", "1.2.3.4:65536", "1.2.3:5", "1.2.3.4.5:5", "256.1.1.1:5", "host:5", "1.2.3.4", ":5", "1.2.3.4:-1", ""] {
        assert_eq!(parse_logto(bad.as_bytes()), None, "{}", bad);
    }
    assert_eq!(cfg("logto=nonsense").logto, None);
}

#[test]
fn watchdog_word_and_setting() {
    assert_eq!(cfg("watchdog=on").watchdog, Some(true));
    assert_eq!(cfg("watchdog=off").watchdog, Some(false));
    assert_eq!(setting(b"on\n"), Some(true));
    assert_eq!(setting(b"  off \n"), Some(false));
    assert_eq!(setting(b"yes"), None);
    assert_eq!(setting(b""), None);
    // a trial boot always wants it; otherwise the word, then the pool, then off
    assert!(wanted(&cfg("trial watchdog=off"), Some(false)));
    assert!(!wanted(&cfg(""), None));
    assert!(wanted(&cfg(""), Some(true)));
    assert!(!wanted(&cfg("watchdog=off"), Some(true)));
    assert!(wanted(&cfg("watchdog=on"), Some(false)));
}

#[test]
fn feeding_decision() {
    let n = cfg("");
    // before the first sweep: fed for BOOT_LIMIT_S
    assert_eq!(decide(10_000, 0, 0, &n, false), Ok(()));
    assert_eq!(decide(BOOT_LIMIT_S * 1000, 0, 0, &n, false), Err(Reason::BootTooLong));
    // sweeping and well
    assert_eq!(decide(400_000, 399_500, 0, &n, false), Ok(()));
    // sweeps stopped
    assert_eq!(decide(400_000, 400_000 - SWEEP_STALE_MS - 1, 0, &n, false), Err(Reason::SweepsStopped));
    assert_eq!(decide(400_000, 400_000 - SWEEP_STALE_MS, 0, &n, false), Ok(()));
    // a core service unwell: tolerated for CORE_BAD_MS
    assert_eq!(decide(400_000, 399_000, 400_000 - CORE_BAD_MS + 1, &n, false), Ok(()));
    assert_eq!(decide(400_000, 399_000, 400_000 - CORE_BAD_MS, &n, false), Err(Reason::CoreServices));
    // a normal boot never cares about "up"
    assert_eq!(decide(10_000_000, 9_999_000, 0, &n, false), Ok(()));
}

#[test]
fn trial_must_come_up_in_time() {
    let t = cfg("trial trialwait=600");
    assert_eq!(decide(599_999, 599_000, 0, &t, false), Ok(()));
    assert_eq!(decide(600_000, 599_000, 0, &t, false), Err(Reason::TrialNotUp));
    assert_eq!(decide(600_000, 599_000, 0, &t, true), Ok(()));
    // not up beats every other reason (the log says why it fell back)
    assert_eq!(decide(700_000, 0, 0, &t, false), Err(Reason::TrialNotUp));
    // up, but then hung: the health rules still apply
    assert_eq!(decide(900_000, 800_000, 0, &t, true), Err(Reason::SweepsStopped));
    for r in [Reason::BootTooLong, Reason::SweepsStopped, Reason::CoreServices, Reason::TrialNotUp] {
        assert!(!r.text().is_empty());
    }
}

fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect()
}

#[test]
fn image_path_from_nodes() {
    let a = ucs2("\\EFI\\hydra\\trial.efi");
    let hd = [0u8; 38];
    let nodes = vec![(4u8, 1u8, &hd[..]), (4, 4, &a[..])];
    assert_eq!(image_path(nodes.into_iter()), "\\EFI\\hydra\\trial.efi");
    // split nodes and forward slashes
    let d = ucs2("\\EFI\\BOOT");
    let f = ucs2("BOOTX64.EFI");
    assert_eq!(image_path(vec![(4u8, 4u8, &d[..]), (4, 4, &f[..])].into_iter()), "\\EFI\\BOOT\\BOOTX64.EFI");
    let s = ucs2("/EFI/hydra/hydra.efi");
    assert_eq!(image_path(vec![(4u8, 4u8, &s[..])].into_iter()), "\\EFI\\hydra\\hydra.efi");
    assert_eq!(image_path(Vec::<(u8, u8, &[u8])>::new().into_iter()), "");
}

#[test]
fn status_file() {
    let t = cfg("trial trialwait=600 logto=10.0.2.2:5514");
    let s = status_text(true, true, 60, &t, false, None, true, 7);
    for want in ["found=1\n", "armed=1\n", "timeout=60\n", "trial=1\n", "trialwait=600\n", "up=0\n", "feeding=yes\n", "last_reset=watchdog\n", "feeds=7\n", "logto=10.0.2.2:5514\n"] {
        assert!(s.contains(want), "{} in {}", want, s);
    }
    let s = status_text(false, false, 0, &cfg(""), false, Some(Reason::SweepsStopped), false, 0);
    assert!(s.contains("feeding=the supervisor's sweeps stopped\n"));
    assert!(s.contains("last_reset=other\n") && s.contains("logto=-\n"));
}

#[test]
fn reason_codes_round_trip() {
    for r in [None, Some(Reason::BootTooLong), Some(Reason::SweepsStopped), Some(Reason::CoreServices), Some(Reason::TrialNotUp)] {
        assert_eq!(Reason::from_code(Reason::code(r)), r);
    }
    assert_eq!(Reason::code(None), 0);
    assert_eq!(Reason::from_code(99), None);
}

#[test]
fn history_file() {
    assert_eq!(History::parse(b""), History { prev_trial: None, resets: 0 });
    assert_eq!(History::parse(History::text(false, 2).as_bytes()), History { prev_trial: Some(false), resets: 2 });
    assert_eq!(History::parse(History::text(true, 0).as_bytes()), History { prev_trial: Some(true), resets: 0 });
    assert_eq!(History::parse(b"kind=normal\r\nresets=x\r\n"), History { prev_trial: Some(false), resets: 0 });
}

#[test]
fn watchdog_reset_streak() {
    let normal = |n| History { prev_trial: Some(false), resets: n };
    let trial = |n| History { prev_trial: Some(true), resets: n };
    // A watchdog reset that ended a normal boot counts; three in a row reach the limit
    assert_eq!(reset_streak(normal(0), false, true), 1);
    assert_eq!(reset_streak(normal(RESETS_TO_OFF - 1), false, true), RESETS_TO_OFF);
    // Any other start clears it
    assert_eq!(reset_streak(normal(2), false, false), 0);
    // A trial's watchdog reset (the fallback) does not count, nor does an unknown last boot
    assert_eq!(reset_streak(trial(2), false, true), 2);
    assert_eq!(reset_streak(History { prev_trial: None, resets: 1 }, false, true), 1);
    // Trial boots leave it as it is
    assert_eq!(reset_streak(normal(2), true, true), 2);
    assert_eq!(reset_streak(normal(2), true, false), 2);
}
