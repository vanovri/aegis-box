//! Embedded `aegis-init` ELF loader into immutable sealed `memfd` (`CVE-2019-5736` defense).

use crate::error::SysResult;
use crate::fd::SysFd;
use crate::wire::InitWireConfig;

/// Stripped `aegis-init` PID 1 ELF binary compiled at build time by `build.rs`.
pub const AEGIS_INIT_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aegis-init"));

/// Materializes `AEGIS_INIT_ELF` inside an anonymous `memfd` sealed with
/// `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`.
pub fn create_sealed_init_memfd() -> SysResult<SysFd> {
    SysFd::memfd_sealed(c"aegis-init", AEGIS_INIT_ELF)
}

/// Serializes `InitWireConfig` into a second immutable sealed `memfd`.
pub fn create_sealed_config_memfd(cfg: &InitWireConfig) -> SysResult<SysFd> {
    let encoded = cfg
        .encode()
        .map_err(|e| crate::error::SysError::InvalidArgument(e.to_string()))?;
    SysFd::memfd_sealed(c"aegis-init-cfg", &encoded)
}
