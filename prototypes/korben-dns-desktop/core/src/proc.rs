//! Handle on the resolver process. A plain `std` child everywhere, except when
//! the Windows controller runs as LocalSystem: Unbound is then created under
//! the low-privilege LocalService account, which `std::process` cannot do.
use crate::Result;
use std::{io::Read, process::Child};

pub enum Process {
    Child(Child),
    #[cfg(windows)]
    Native(crate::os::windows::NativeProcess),
}
impl Process {
    pub fn id(&self) -> u32 {
        match self {
            Process::Child(child) => child.id(),
            #[cfg(windows)]
            Process::Native(native) => native.pid,
        }
    }
    /// True once the process has exited, without blocking.
    pub fn exited(&mut self) -> Result<bool> {
        match self {
            Process::Child(child) => Ok(child.try_wait().map_err(|e| e.to_string())?.is_some()),
            #[cfg(windows)]
            Process::Native(native) => Ok(native.exited()),
        }
    }
    /// Terminates the process and reaps it.
    pub fn kill(&mut self) {
        match self {
            Process::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            Process::Native(native) => native.kill(),
        }
    }
    pub fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        match self {
            Process::Child(child) => child
                .stderr
                .take()
                .map(|stream| Box::new(stream) as Box<dyn Read + Send>),
            #[cfg(windows)]
            Process::Native(native) => native
                .stderr
                .take()
                .map(|stream| Box::new(stream) as Box<dyn Read + Send>),
        }
    }
}
