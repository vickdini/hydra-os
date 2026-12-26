use crate::acpi_s5::{suspend_test_code, SleepOptions};
use crate::rxwatch::*;

const S: u64 = HZ;

/// Sends 2 frames a second for `secs` seconds with a check after each, nothing received;
/// after a re-init the watch restarts with the ring's head, as the driver's reinit() does.
fn silent(w: &mut RxWatch, now: &mut u64, secs: u64, head: u32) -> Vec<Action> {
    let mut out = Vec::new();
    for _ in 0..secs {
        *now += S;
        w.sent(2);
        let a = w.check(*now, true, true, head);
        if let Action::Reinit { .. } = a {
            w.restart(*now, head);
        }
        if a != Action::Fine {
            out.push(a);
        }
    }
    out
}

#[test]
fn a_working_path_never_asks_for_a_re_init() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    for i in 0..600u32 {
        now += S;
        w.sent(3);
        if i % 4 == 0 {
            w.received(1, now);
        }
        assert_eq!(w.check(now, true, true, 0), Action::Fine);
    }
}

#[test]
fn the_ring_head_moving_counts_as_received() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    for i in 0..100u32 {
        now += S;
        w.sent(5);
        assert_eq!(w.check(now, true, true, i % 256), Action::Fine);
    }
}

#[test]
fn an_idle_card_is_not_dead() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    // one frame a minute: below MIN_TX in any window
    for _ in 0..30 {
        now += 60 * S;
        w.sent(1);
        assert_eq!(w.check(now, true, true, 0), Action::Fine);
    }
}

#[test]
fn no_link_no_watch_and_the_clock_starts_at_link_up() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    for _ in 0..100 {
        now += S;
        w.sent(5);
        assert_eq!(w.check(now, false, true, 0), Action::Fine);
    }
    // link up now: 15 s more before anything
    let acts = silent(&mut w, &mut now, SILENT_TICKS / S - 1, 0);
    assert!(acts.is_empty(), "{:?}", acts);
    let acts = silent(&mut w, &mut now, 2, 0);
    assert_eq!(acts.len(), 1);
}

#[test]
fn a_dead_path_gets_re_inits_with_growing_pauses_then_the_phy_cycle() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    let acts = silent(&mut w, &mut now, 16, 0);
    match acts.as_slice() {
        [Action::Reinit { attempt: 1, phy_cycle: false, tx, rx_off: false, silent_ticks }] => {
            assert!(*tx >= MIN_TX);
            assert!(*silent_ticks >= SILENT_TICKS);
        }
        a => panic!("{:?}", a),
    }
    // still dead: the next try only after the first pause (30 s)
    let acts = silent(&mut w, &mut now, BACKOFF_TICKS[0] / S - 1, 0);
    assert!(acts.is_empty(), "{:?}", acts);
    let acts = silent(&mut w, &mut now, 2, 0);
    assert!(matches!(acts.as_slice(), [Action::Reinit { attempt: 2, phy_cycle: true, .. }]), "{:?}", acts);
    let acts = silent(&mut w, &mut now, BACKOFF_TICKS[1] / S + 1, 0);
    assert!(matches!(acts.as_slice(), [Action::Reinit { attempt: 3, .. }]), "{:?}", acts);
    // a frame ends it: Back with the count, and the next dead spell starts at try 1
    now += S;
    assert_eq!(w.check(now, true, true, 7), Action::Back(3));
    let acts = silent(&mut w, &mut now, 16, 7);
    assert!(matches!(acts.as_slice(), [Action::Reinit { attempt: 1, .. }]), "{:?}", acts);
    now += S;
    assert_eq!(w.received(1, now), 1);
    assert_eq!(w.check(now, true, true, 7), Action::Fine);
}

#[test]
fn the_receive_unit_off_is_dead_at_once() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    now += S;
    assert!(matches!(w.check(now, true, false, 0), Action::Reinit { attempt: 1, rx_off: true, .. }));
}

#[test]
fn the_backoff_grows_then_the_watch_gives_up() {
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    let mut times = Vec::new();
    let mut phy = Vec::new();
    let mut gave_up = 0;
    for _ in 0..(6 * 3600) {
        now += S;
        w.sent(2);
        match w.check(now, true, true, 0) {
            Action::Reinit { attempt, phy_cycle, .. } => {
                times.push(now);
                phy.push((attempt, phy_cycle));
                w.restart(now, 0);
            }
            Action::GaveUp(n) => {
                assert_eq!(n, MAX_ATTEMPTS);
                gave_up += 1;
            }
            _ => {}
        }
    }
    let gaps: Vec<u64> = times.windows(2).map(|t| (t[1] - t[0]) / S).collect();
    assert_eq!(gaps, vec![30, 120, 600, 1800, 1800], "{:?}", gaps);
    assert_eq!(gave_up, 1, "logged once");
    // the PHY power cycle only on tries 2 and 3
    assert_eq!(phy, vec![(1, false), (2, true), (3, true), (4, false), (5, false), (6, false)]);
    // a frame ends it: Back with the tries, capped
    now += S;
    assert_eq!(w.check(now, true, true, 9), Action::Back(MAX_ATTEMPTS));
}

#[test]
fn the_rxdead_word_reaches_only_its_driver() {
    let o = SleepOptions::parse(b"rtcwake=5 rxdead=net_driver");
    assert_eq!(o.rx_dead.as_deref(), Some("net_driver"));
    assert_eq!(suspend_test_code(&o, "net_driver"), 3);
    assert_eq!(suspend_test_code(&o, "ahci_driver"), 0);
    let none = SleepOptions::parse(b"rtcwake=5");
    assert_eq!(none.rx_dead, None);
    assert_eq!(suspend_test_code(&none, "net_driver"), 0);
}

#[test]
fn slow_arp_retries_still_count_as_traffic() {
    // one frame every 3 s (ARP backing off) and nothing back: dead as soon as MIN_TX frames
    // went out (36 s)
    let mut now = 1000;
    let mut w = RxWatch::new(now);
    let mut when = None;
    for i in 1..=120u64 {
        now += S;
        if i % 3 == 0 {
            w.sent(1);
        }
        if let Action::Reinit { .. } = w.check(now, true, true, 0) {
            when = Some(i);
            break;
        }
    }
    let t = when.expect("never seen dead");
    assert!(t <= 3 * MIN_TX + 1, "{}", t);
}
