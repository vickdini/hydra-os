use crate::nest::{class, conflicts, take, Class, Take, Work};

const INPUT: u32 = 0x0A01;
const PING: u32 = 0x0F01;

#[test]
fn classes_by_label() {
    assert_eq!(class(INPUT, INPUT, PING), Class::Input);
    assert_eq!(class(PING, INPUT, PING), Class::Heartbeat);
    assert_eq!(class(0x2000, INPUT, PING), Class::Disk);
    assert_eq!(class(0x200F, INPUT, PING), Class::Disk);
    assert_eq!(class(0x2010, INPUT, PING), Class::Other);
    assert_eq!(class(0xB101, INPUT, PING), Class::UsbDev);
    assert_eq!(class(0xB1FE, INPUT, PING), Class::UsbDev);
    assert_eq!(class(0xB1FF, INPUT, PING), Class::Other);
}

#[test]
fn input_and_heartbeats_always_at_once() {
    for work in [Work::Background, Work::Request(Class::Disk), Work::Request(Class::UsbDev), Work::Request(Class::Input)] {
        for nested in [false, true] {
            for conflict in [false, true] {
                assert_eq!(take(work, nested, Class::Input, conflict), Take::Now);
                assert_eq!(take(work, nested, Class::Heartbeat, conflict), Take::Now);
                assert_eq!(take(work, nested, Class::Other, conflict), Take::Later);
            }
        }
    }
}

/// The NUC's hang (2026-12-18): a stick's set-up (the driver's own work) took ~30 s; the
/// kernel's disk list and usbnet-driver's requests waited for all of it. Now both are served
/// inside the set-up's waits.
#[test]
fn a_set_up_serves_disk_and_device_requests() {
    assert_eq!(take(Work::Background, false, Class::Disk, false), Take::Nested);
    assert_eq!(take(Work::Background, false, Class::UsbDev, false), Take::Nested);
}

#[test]
fn one_window_one_request() {
    assert_eq!(take(Work::Request(Class::Disk), false, Class::Disk, false), Take::Later);
    assert_eq!(take(Work::Request(Class::UsbDev), false, Class::UsbDev, false), Take::Later);
    assert_eq!(take(Work::Request(Class::Disk), false, Class::UsbDev, false), Take::Nested);
    assert_eq!(take(Work::Request(Class::UsbDev), false, Class::Disk, false), Take::Nested);
}

#[test]
fn never_two_deep_nor_inside_input() {
    assert_eq!(take(Work::Background, true, Class::Disk, false), Take::Later);
    assert_eq!(take(Work::Request(Class::Disk), true, Class::UsbDev, false), Take::Later);
    assert_eq!(take(Work::Request(Class::Input), false, Class::Disk, false), Take::Later);
    assert_eq!(take(Work::Request(Class::Input), false, Class::UsbDev, false), Take::Later);
}

#[test]
fn the_busy_device_and_hubs_wait() {
    assert_eq!(take(Work::Background, false, Class::Disk, conflicts(5, Some(5), false)), Take::Later);
    assert_eq!(take(Work::Background, false, Class::UsbDev, conflicts(0, Some(3), true)), Take::Later);
    assert_eq!(take(Work::Request(Class::Disk), false, Class::UsbDev, conflicts(4, Some(3), true)), Take::Later);
    assert_eq!(take(Work::Background, false, Class::Disk, conflicts(5, Some(6), false)), Take::Nested);
}

#[test]
fn conflicts_by_slot() {
    assert!(!conflicts(5, None, false)); // names no device (lists, events, polls)
    assert!(!conflicts(5, Some(0), false)); // a device that is not there (answered ENODEV)
    assert!(!conflicts(5, Some(0), true));
    assert!(conflicts(5, Some(5), false));
    assert!(!conflicts(0, Some(5), false)); // no device busy
    assert!(conflicts(0, Some(5), true)); // a hub
    assert!(!conflicts(5, Some(6), false));
}
