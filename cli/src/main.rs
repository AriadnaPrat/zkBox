use cli::tui::App;

fn main() -> anyhow::Result<()> {
    // Load the identity and connect before taking over the terminal,
    // so keychain prompts or errors are visible.
    eprintln!("zkBox: loading identity...");
    let mut app = App::new()?;
    ratatui::run(|terminal| app.run(terminal))?;
    Ok(())
}
