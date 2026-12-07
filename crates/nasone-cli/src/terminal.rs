//! The controlled terminal (ADR-002 §4.5(a)).
//!
//! Human confirmation is read from the process's controlling console, never
//! from stdin: on Windows `CONIN$`/`CONOUT$`, elsewhere `/dev/tty`. Opening
//! them works even when stdin, stdout and stderr are redirected (L2-00 Q2),
//! so a confirmation can be combined with `--<field>-stdin`, and text piped
//! into stdin can never answer a prompt. Only std is used: `File` opens the
//! console devices by name.
//!
//! Whether a prompt may be shown at all is decided by the session
//! ([`crate::Session::controlled_terminal`]): the controlled terminal opens,
//! stderr is a terminal, and JSON mode is off.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};

/// A terminal a human answers on.
pub trait Terminal {
    /// Shows `text` (no newline added).
    fn show(&mut self, text: &str) -> io::Result<()>;
    /// Reads one typed line without its line ending; `None` at end of input
    /// (Ctrl+Z / Ctrl+D, a closed console).
    fn read_line(&mut self) -> io::Result<Option<String>>;
}

/// How the runtime opens the controlled terminal.
pub type OpenTerminal = dyn Fn() -> io::Result<Box<dyn Terminal>>;

/// The process's controlling console.
pub struct ControlledTerminal {
    input: BufReader<File>,
    output: File,
}

impl ControlledTerminal {
    /// Opens the controlling console; fails when the process has none
    /// (e.g. started with `DETACHED_PROCESS`, a service, a daemon).
    pub fn open() -> io::Result<Self> {
        #[cfg(windows)]
        let (input, output) = (
            OpenOptions::new().read(true).write(true).open("CONIN$")?,
            OpenOptions::new().read(true).write(true).open("CONOUT$")?,
        );
        #[cfg(not(windows))]
        let (input, output) = {
            let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
            (tty.try_clone()?, tty)
        };
        Ok(Self {
            input: BufReader::new(input),
            output,
        })
    }
}

impl Terminal for ControlledTerminal {
    fn show(&mut self, text: &str) -> io::Result<()> {
        self.output.write_all(text.as_bytes())?;
        self.output.flush()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        let mut buf = Vec::new();
        if self.input.read_until(b'\n', &mut buf)? == 0 {
            return Ok(None);
        }
        Ok(Some(
            strip_line_end(&String::from_utf8_lossy(&buf)).to_owned(),
        ))
    }
}

/// Opens the [`ControlledTerminal`] as a boxed [`Terminal`].
pub fn open_controlled() -> io::Result<Box<dyn Terminal>> {
    Ok(Box::new(ControlledTerminal::open()?))
}

/// `line` without one trailing LF or CRLF.
pub fn strip_line_end(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Why no confirmation prompt may be shown (`details.terminal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoTerminal {
    /// The controlling console / `/dev/tty` cannot be opened.
    Unavailable,
    /// stderr is not a terminal.
    StderrNotTerminal,
    /// `--json` was given or stdout is not a terminal.
    JsonMode,
}

impl NoTerminal {
    /// Stable string for `details.terminal`.
    pub const fn as_str(self) -> &'static str {
        match self {
            NoTerminal::Unavailable => "no_controlled_terminal",
            NoTerminal::StderrNotTerminal => "stderr_not_terminal",
            NoTerminal::JsonMode => "json_mode",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_endings_are_stripped_once() {
        assert_eq!(strip_line_end("media\r\n"), "media");
        assert_eq!(strip_line_end("media\n"), "media");
        assert_eq!(strip_line_end("media"), "media");
        assert_eq!(strip_line_end("media\n\n"), "media\n");
        assert_eq!(strip_line_end(" media \r\n"), " media ");
    }
}
