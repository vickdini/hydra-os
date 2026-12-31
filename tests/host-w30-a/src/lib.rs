//! Group 30-A's host build (wave 30): the AML interpreter (`src/arch/aml`), the kernel's
//! AML policy (`src/arch/acpi_aml_policy.rs`) and the byte search it replaces
//! (`src/arch/acpi_s5.rs`), compiled from their own sources.
#![allow(dead_code)]

extern crate alloc;

#[path = "../../../src/arch/aml/mod.rs"]
pub mod aml;

#[path = "../../../src/arch/acpi_aml_policy.rs"]
pub mod acpi_aml_policy;

#[path = "../../../src/arch/acpi_s5.rs"]
pub mod acpi_s5;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;
