//! `river completions` — generate shell completion scripts via `clap_complete`.

use std::io::{self, Write};

use clap::{Args, CommandFactory};
use clap_complete::{Shell, generate};

use crate::Cli;
use crate::error::{CliError, CliResult};

#[derive(Debug, Args)]
#[command(
    about = "Generate shell completion scripts for river",
    after_help = "Examples:\n  river completions zsh > ~/.zfunc/_river\n  river completions bash > /usr/local/etc/bash_completion.d/river\n  river completions fish > ~/.config/fish/completions/river.fish"
)]
pub struct CompletionsArgs {
    /// Target shell (bash, zsh, fish, powershell)
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl From<CompletionShell> for Shell {
    fn from(s: CompletionShell) -> Self {
        match s {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Zsh => Shell::Zsh,
            CompletionShell::Fish => Shell::Fish,
            CompletionShell::Powershell => Shell::PowerShell,
        }
    }
}

pub fn run(args: CompletionsArgs) -> CliResult<()> {
    let mut cmd = Cli::command();
    let shell: Shell = args.shell.into();
    let mut buf = Vec::new();
    generate(shell, &mut cmd, "river", &mut buf);
    match io::stdout().write_all(&buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(CliError::io(format!(
            "Failed writing completion script to stdout: {err}"
        ))),
    }
}
