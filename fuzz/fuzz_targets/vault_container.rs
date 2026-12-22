#![cfg_attr(target_os = "linux", no_main)]

#[cfg(target_os = "linux")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| rpm_fuzz::vault_container(data));

#[cfg(not(target_os = "linux"))]
fn main() {}
