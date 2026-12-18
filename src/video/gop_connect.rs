//! # Finding the screen the firmware did not connect (plain logic, wave 18 group C)
//!
//! A UEFI firmware's fast-boot path connects only the devices the boot entry needs. The
//! NUC's (Intel Visual BIOS, 2026-12-18) left the graphics controller without its GOP
//! driver on 4 of 6 trial starts (a `BootNext` entry after a restart): no
//! `GraphicsOutput` handle at all, so Hydra found no framebuffer. Boot loaders (GRUB's
//! `efi_gop`, systemd-boot, Linux's EFI stub via `ConnectController` in its console set-up)
//! connect the display controllers themselves before they look for the protocol; EDK2's
//! boot manager does the same for every handle (`EfiBootManagerConnectAll`).
//!
//! [`crate::video::gop`] does that when the first look finds no usable output: first
//! `ConnectController(handle, NULL, NULL, recursive)` on the PCI functions of the display
//! class (base class 0x03); when the firmware has none (its PCI bus driver did not
//! enumerate), first the PCI root bridges without recursion. Never on other devices (review
//! 1: a firmware USB, disk or network driver would set up a controller that Hydra's own
//! driver takes over later). This file holds
//! what can be tested on the host: which PCI functions count, the test words that take the
//! firmware's GOP away on purpose, and the report line.

/// The PCI base class of display controllers (VGA, XGA, 3D, other).
pub const PCI_CLASS_DISPLAY: u8 = 0x03;

/// Whether the PCI configuration dword at offset 0x08 (`class_rev`: revision in bits 0..7,
/// programming interface, sub-class, base class in bits 24..31) names a display controller.
pub fn is_display_class(class_rev: u32) -> bool {
    (class_rev >> 24) as u8 == PCI_CLASS_DISPLAY
}

/// What the start asks of the screen search (test words): normally nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GopTest {
    /// Disconnect the display controllers' drivers before the first look, as the NUC's
    /// fast boot left them (the retry must find the screen again).
    pub disconnect: bool,
    /// No retry: a start that finds no screen stays without one (the headless path).
    pub no_retry: bool,
}

impl GopTest {
    /// From QEMU's `opt/hydra/gop` (`fw`) and the boot words' `gop=` values (`words`:
    /// whether a word is there). Values: `disconnect`, `noretry`, `none` (both: a start
    /// with no screen at all, as on a machine without a display).
    pub fn from(fw: Option<&[u8]>, words: impl Fn(&[u8]) -> bool) -> Self {
        let fw_is = |v: &[u8]| fw.is_some_and(|f| trim(f).eq_ignore_ascii_case(v));
        let say = |v: &[u8], w: &[u8]| fw_is(v) || words(w);
        let none = say(b"none", b"gop=none");
        GopTest {
            disconnect: none || say(b"disconnect", b"gop=disconnect"),
            no_retry: none || say(b"noretry", b"gop=noretry"),
        }
    }
}

/// Whether the boot words' text (`text`: words separated by white space) has `word` as a
/// whole word, any case (review 1: not as part of another word, as `nogop=none`).
pub fn has_word(text: &[u8], word: &[u8]) -> bool {
    !word.is_empty() && text.split(|c| c.is_ascii_whitespace() || *c == 0).any(|w| w.eq_ignore_ascii_case(word))
}

fn trim(s: &[u8]) -> &[u8] {
    let end = s.iter().rposition(|c| !c.is_ascii_whitespace() && *c != 0).map_or(0, |i| i + 1);
    let start = s[..end].iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(end);
    &s[start..end]
}

/// How the screen was found (or not), for the boot log once the clock is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ConnectReport {
    /// The firmware had connected it: no retry was needed.
    pub first_look: bool,
    /// Display controllers whose drivers the test words disconnected.
    pub disconnected: u32,
    /// Display-class PCI functions found (connected in the first retry step).
    pub displays: u32,
    /// Of those, the connects the firmware answered with success.
    pub displays_ok: u32,
    /// No display-class function at first: the PCI root bridges connected (not
    /// recursive): how many, and how many connects succeeded.
    pub bridges: Option<(u32, u32)>,
    /// A test word said no retry.
    pub no_retry: bool,
    /// Whether the retry found a usable output.
    pub found: bool,
    /// Time stamp counter cycles the retry took (0: no retry).
    pub cycles: u64,
}

impl ConnectReport {
    /// Whether the retry ran at all.
    pub fn retried(&self) -> bool {
        !self.first_look && !self.no_retry
    }

    /// The boot log's line (`ms`: the retry's duration, when the clock's rate is known).
    pub fn line(&self, ms: Option<u64>) -> alloc::string::String {
        use alloc::format;
        if self.first_look {
            return alloc::string::String::from("[gop] the firmware had connected the screen (no retry)");
        }
        let mut s = format!("[gop] no screen at first look");
        if self.disconnected > 0 {
            s += &format!(" ({} display controller(s) disconnected by the test word)", self.disconnected);
        }
        if self.no_retry {
            s += "; no retry (test word gop=noretry or gop=none): headless start (no framebuffer console)";
            return s;
        }
        if let Some((n, ok)) = self.bridges {
            s += &format!("; no display-class PCI function: {} PCI root bridge(s) connected ({} ok)", n, ok);
        }
        s += &format!("; ConnectController on {} display controller(s) ({} ok)", self.displays, self.displays_ok);
        s += if self.found { "; screen found" } else { "; still no screen: headless start (no framebuffer console)" };
        if let Some(ms) = ms {
            s += &format!("; took {} ms", ms);
        }
        s
    }
}
