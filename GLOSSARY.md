# Glossary

Terms the code, the docs and the reports use with one meaning. Add a term only when work
names a concept.

## Processes

**System-wide ID**
: The kernel's number for a process or thread (`Process::pid`, a task id); never reused.
  Services keep these and ask the kernel how to show them.
  *Avoid:* "real pid", "global pid", "kernel pid".

**View ID**
: A process's or thread's number as one caller sees it: its number in the caller's PID
  namespace (the system-wide ID in the first one; jails do not renumber).
  *Avoid:* "local pid", "virtual pid", "translated pid".

**Process view**
: Which processes a caller sees and by which view IDs: its innermost PID namespace and its
  jail (`lx::procview::ProcView`). Visibility and numbering only; permission rules (ptrace,
  signals) are asked after it.
  *Avoid:* "pid translation", "namespace check", "PID view" for the whole rule.

**Outward / inward**
: The process view's two return rules. Outward: an ID shown to the caller (ppid, sender,
  owner), 0 outside its PID namespace (a jail does not hide the numbers it shows, as on
  FreeBSD: a jailed process's parent outside the jail keeps its number). Inward: an ID
  the caller gave (kill, wait4, pidfd_open, `/proc/<n>`), not found outside its view
  (namespace and jail), so the call answers `ESRCH`.
  *Avoid:* "to_view"/"from_view", "translate" without saying which way.

**PID namespace**
: A Linux namespace that numbers its processes from 1 (its init) and hides those outside
  it; the kernel names it by the system-wide ID of its init.
  *Avoid:* "pidns" in prose, "container".

**Jail**
: A FreeBSD jail: its processes see those of the jail and of the jails below it, by their
  system-wide IDs; others are hidden from lookups and lists, not from the IDs shown. Jail management is `personality/fbsd_jail.rs`; which jail sees which is
  the process view's rule.
  *Avoid:* "container", "sandbox".
