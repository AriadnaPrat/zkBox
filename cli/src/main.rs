use cli::tui::App;
use std::io;

fn main() -> io::Result<()> {
    // Load the identity and connect before taking over the terminal,
    // so keychain prompts or errors are visible.
    let mut app = App::new();
    ratatui::run(|terminal| app.run(terminal))
}
