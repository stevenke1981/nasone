//! L2-00 Q2 probe: opens the controlled console (CONOUT$/CONIN$) independently of
//! redirected stdio, prompts, reads one line, and reports on stdout.
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};

fn main() {
    let tty = format!(
        "TTY in={} out={} err={}",
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal()
    );
    println!("{tty}");
    let out = OpenOptions::new().write(true).open("CONOUT$");
    let inp = File::open("CONIN$");
    let (mut out, inp) = match (out, inp) {
        (Ok(o), Ok(i)) => (o, i),
        (o, i) => {
            println!(
                "OPEN_FAIL out={:?} in={:?}",
                o.err().map(|e| e.to_string()),
                i.err().map(|e| e.to_string())
            );
            std::process::exit(4);
        }
    };
    println!("OPEN_OK");
    let _ = write!(out, "Type name to confirm: ");
    let _ = out.flush();
    let mut line = String::new();
    let _ = BufReader::new(inp).read_line(&mut line);
    println!("CONIN_LINE={:?}", line.trim_end());
    // stdin stays an independent (redirected) channel
    let mut s = String::new();
    let _ = std::io::stdin().read_to_string(&mut s);
    println!("STDIN_DATA={:?}", s.trim_end());
}
