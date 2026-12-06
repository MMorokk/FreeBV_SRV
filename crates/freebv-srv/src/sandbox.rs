//! Locking down the parser child (`freebv-srv extract`) before it touches
//! an untrusted file.
//!
//! - Every platform with Unix resource limits: at most 1 GiB of address
//!   space, 60 s of CPU, no file may grow past 0 bytes (a write kills the
//!   child with SIGXFSZ), few open files, no child processes.
//! - Linux: Landlock removes all filesystem access and, on kernels that
//!   support it, all TCP. The child keeps only the stdin, stdout and stderr
//!   it was started with. `no_new_privs` is set.
//! - Windows: the server's timeout and output limit apply; the child has no
//!   further restrictions yet.
//!
//! Locking down is best effort where the kernel lacks a feature; the result
//! is logged by the tests in `tests/extract.rs`.

/// What was applied, for tests and logs.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub limits: bool,
    pub filesystem: bool,
    pub network: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SandboxError(String);

/// Locks the current process down. Irreversible.
pub fn enter() -> Result<Applied, SandboxError> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut a = Applied::default();
    #[cfg(unix)]
    {
        use rlimit::Resource;
        let set =
            |r: Resource, v: u64| r.set(v, v).map_err(|e| SandboxError(format!("{r:?}: {e}")));
        // Address space is not limited on macOS, where it breaks allocation.
        #[cfg(not(target_os = "macos"))]
        set(Resource::AS, 1 << 30)?;
        set(Resource::CPU, 60)?;
        set(Resource::FSIZE, 0)?;
        set(Resource::NOFILE, 16)?;
        set(Resource::NPROC, 0).ok();
        set(Resource::CORE, 0)?;
        a.limits = true;
    }
    #[cfg(target_os = "linux")]
    {
        use landlock::{Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetStatus, ABI};
        let abi = ABI::V5;
        let status = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
            .and_then(|r| r.create())
            .and_then(|r| r.restrict_self())
            .map_err(|e| SandboxError(format!("landlock: {e}")))?;
        a.filesystem = status.ruleset != RulesetStatus::NotEnforced;
        // Network rules need Landlock ABI 4 (Linux 6.7); fully enforced
        // means every right asked for, network included.
        a.network = status.ruleset == RulesetStatus::FullyEnforced;
    }
    Ok(a)
}
