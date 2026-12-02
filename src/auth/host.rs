use crate::prelude::*;

// never put a credential in the args, a failing command's line ends up in
// errors, the journal and the action log
pub trait HostControl: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Result<()>;

    fn systemctl(&self, args: &[&str]) -> Result<()> {
        self.run("systemctl", args)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHost;

impl HostControl for SystemHost {
    fn run(&self, program: &str, args: &[&str]) -> Result<()> {
        crate::agent::host_command::HostCommand::new(program)
            .args(args)
            .run()
            .map(drop)
    }
}
