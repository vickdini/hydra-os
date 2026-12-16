//! Group 29's tests, compiled into the library's test build so they reach `pub(crate)`
//! kernel items. One module per kernel file.

pub mod common;

mod dispatch;
mod execve;
mod extra;
mod futex;
mod ldt;
mod limits;
mod ns;
mod other;
mod proc;
mod process;
mod procmech;
mod procview; // wave17 G17-A review: the process view's kernel adapter
mod ptrace;
mod trace; // wave10 G8-1
