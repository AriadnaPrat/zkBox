

fn main() -> io::Result<()> {
    ratatui::run(|terminal| App::default().run(terminal))
}
