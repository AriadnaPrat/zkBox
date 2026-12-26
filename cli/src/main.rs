use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Result, bail};
use cli::identity::IdentityUser;
use cli::tui::App;

const USAGE: &str = "\
Usage:
  zkbox                            open the app
  zkbox identity show              print your identity commitment
  zkbox identity export            print your identity secret (to back it up)
  zkbox identity import [--force]  read a secret from stdin and use it here";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => run_app(),
        ["identity", "show"] => {
            println!("{}", IdentityUser::new().get_commitment());
            Ok(())
        }
        ["identity", "export"] => export(),
        ["identity", "import"] => import(false),
        ["identity", "import", "--force"] => import(true),
        ["-h" | "--help" | "help"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => bail!("unknown command\n\n{USAGE}"),
    }
}

fn run_app() -> Result<()> {
    // Load the identity and connect before taking over the terminal,
    // so keychain prompts or errors are visible.
    eprintln!("zkBox: loading identity...");
    let mut app = App::new()?;
    ratatui::run(|terminal| app.run(terminal))?;
    Ok(())
}

fn export() -> Result<()> {
    let Some(identity) = IdentityUser::stored() else {
        bail!("there is no identity on this machine yet (open zkbox once to create it)");
    };
    if std::io::stdout().is_terminal() {
        eprintln!(
            "This secret IS your identity: anyone who has it can act as you in your groups.\n\
             Store it somewhere safe (a password manager) and never send it to anyone.\n\
             On the other machine: zkbox identity import   (then paste it)\n"
        );
    }
    println!("{}", identity.export_secret());
    Ok(())
}

fn import(force: bool) -> Result<()> {
    // Read from stdin rather than the command line, so the secret doesn't
    // end up in the shell history.
    if std::io::stdin().is_terminal() {
        eprint!("Paste your identity secret and press Enter: ");
        std::io::stderr().flush()?;
    }
    let mut secret = String::new();
    std::io::stdin().lock().read_line(&mut secret)?;
    let identity = IdentityUser::import(&secret, force)?;
    eprintln!("Identity imported. Your commitment is:");
    println!("{}", identity.get_commitment());
    Ok(())
}
