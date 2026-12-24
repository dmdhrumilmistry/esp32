//! The interactive screen.

use crate::Args;
use crate::device::{self, Event, Found, Job, Setup};
use crate::image::Project;
use anyhow::Result;
use ratatui::crossterm::event::{self, Event as Input, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Block, Gauge, List, ListState, Padding, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const LOG_LINES: usize = 500;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Screen {
    Project,
    Port,
    Settings,
    Working,
    Done,
    Failed,
}

struct App {
    args: Args,
    screen: Screen,
    list: ListState,
    ports: Vec<Found>,
    project: Project,
    port: String,
    step: String,
    progress: f64,
    log: VecDeque<String>,
    setup: Setup,
    error: String,
    events: Option<Receiver<Event>>,
}

pub fn run(args: Args) -> Result<()> {
    let mut app = App::new(args);
    let result = app.run(&mut ratatui::init());
    ratatui::restore();
    // The password is shown only once by the board, so leave it on the normal screen too.
    if let Some((wifi, password)) = app.setup.ready() {
        println!("Join Wi-Fi {wifi} with password {password}, then open http://192.168.4.1/");
    }
    result
}

impl App {
    fn new(args: Args) -> Self {
        let mut app = App {
            screen: Screen::Project,
            list: ListState::default().with_selected(Some(0)),
            ports: Vec::new(),
            project: Project::P2ptun,
            port: String::new(),
            step: String::new(),
            progress: 0.0,
            log: VecDeque::new(),
            setup: Setup::default(),
            error: String::new(),
            events: None,
            args,
        };
        if let Some(project) = app.args.project {
            app.project = project;
            app.after_project();
        }
        app
    }

    fn run(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        let mut scanned = None::<Instant>;
        loop {
            if self.screen == Screen::Port && scanned.is_none_or(|t| t.elapsed() > Duration::from_secs(1)) {
                self.set_ports(device::ports().unwrap_or_default());
                scanned = Some(Instant::now());
            }
            self.receive();
            terminal.draw(|f| self.draw(f))?;
            if !event::poll(Duration::from_millis(100))? {
                continue;
            }
            if let Input::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                let force = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
                if force || !self.key(key.code) {
                    return Ok(());
                }
            }
        }
    }

    fn set_ports(&mut self, ports: Vec<Found>) {
        // Keep the same board selected when another one is plugged in or removed.
        let chosen = self.list.selected().and_then(|i| self.ports.get(i)).map(|p| p.path.clone());
        let index = ports.iter().position(|p| Some(&p.path) == chosen.as_ref()).unwrap_or(0);
        self.ports = ports;
        self.list.select(Some(index));
    }

    fn receive(&mut self) {
        let Some(events) = &self.events else { return };
        while let Ok(event) = events.try_recv() {
            match event {
                Event::Step(s) => self.step = s,
                Event::Progress(p) => self.progress = p,
                Event::Written => self.screen = Screen::Done,
                Event::Failed(e) => {
                    self.error = e;
                    self.screen = Screen::Failed;
                }
                Event::Log(line) => {
                    self.setup.read(&line);
                    if self.log.len() == LOG_LINES {
                        self.log.pop_front();
                    }
                    self.log.push_back(line);
                }
            }
        }
    }

    fn go(&mut self, screen: Screen) {
        self.screen = screen;
        self.list.select(Some(0));
    }

    fn after_project(&mut self) {
        match self.args.port.clone() {
            Some(port) => {
                self.port = port;
                self.open_settings();
            }
            None => self.go(Screen::Port),
        }
    }

    fn open_settings(&mut self) {
        self.go(Screen::Settings);
        self.list.select(Some(usize::from(self.args.keep_settings)));
    }

    /// Returns false to quit.
    fn key(&mut self, key: KeyCode) -> bool {
        match (self.screen, key) {
            (Screen::Working, _) => {} // an interrupted write leaves the board without firmware
            (_, KeyCode::Char('q')) => return false,
            (Screen::Project | Screen::Done, KeyCode::Esc) => return false,
            (Screen::Port | Screen::Failed, KeyCode::Esc) => self.go(Screen::Project),
            (Screen::Settings, KeyCode::Esc) if self.args.port.is_some() => self.go(Screen::Project),
            (Screen::Settings, KeyCode::Esc) => self.go(Screen::Port),
            (_, KeyCode::Up | KeyCode::Char('k')) => self.list.select_previous(),
            (_, KeyCode::Down | KeyCode::Char('j')) => {
                let count = if self.screen == Screen::Port { self.ports.len() } else { 2 };
                let next = self.list.selected().map_or(0, |i| i + 1);
                self.list.select(Some(next.min(count.saturating_sub(1))));
            }
            (screen, KeyCode::Enter) => self.enter(screen),
            _ => {}
        }
        true
    }

    fn enter(&mut self, screen: Screen) {
        let index = self.list.selected().unwrap_or(0);
        match screen {
            Screen::Project => {
                self.project = Project::ALL[index.min(1)];
                self.after_project();
            }
            Screen::Port => {
                if let Some(port) = self.ports.get(index) {
                    self.port = port.path.clone();
                    self.open_settings();
                }
            }
            Screen::Settings => self.start(index == 1),
            Screen::Failed => self.go(Screen::Project),
            Screen::Working | Screen::Done => {}
        }
    }

    fn start(&mut self, keep_settings: bool) {
        let job = Job {
            project: self.project,
            port: self.port.clone(),
            keep_settings,
            file: self.args.file.clone(),
            baud: self.args.baud,
        };
        let (tx, rx) = mpsc::channel();
        self.events = Some(rx);
        self.progress = 0.0;
        self.step = "Starting".into();
        self.log.clear();
        self.setup = Setup::default();
        self.go(Screen::Working);
        std::thread::spawn(move || device::run(job, tx));
    }

    fn draw(&mut self, frame: &mut Frame) {
        let [body, help] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(frame.area());
        let title = match self.screen {
            Screen::Project => " What do you want to install? ",
            Screen::Port => " Which board? ",
            Screen::Settings => " Settings saved on the board ",
            Screen::Working => " Installing ",
            Screen::Done => " Installed ",
            Screen::Failed => " Something went wrong ",
        };
        let color = match self.screen {
            Screen::Done => Color::Green,
            Screen::Failed => Color::Red,
            _ => Color::Cyan,
        };
        let block = Block::bordered().border_style(color).title(title.bold()).padding(Padding::uniform(1));
        let area = block.inner(body);
        frame.render_widget(block, body);

        let keys = match self.screen {
            Screen::Project => "↑↓ choose   Enter next   q quit",
            Screen::Port => "↑↓ choose   Enter next   Esc back   q quit",
            Screen::Settings => "↑↓ choose   Enter install   Esc back   q quit",
            Screen::Working => "Please wait. Keep the board connected",
            Screen::Done => "q quit",
            Screen::Failed => "Enter start again   q quit",
        };
        frame.render_widget(Line::from(keys).dim(), help);

        match self.screen {
            Screen::Project => {
                let items = Project::ALL.map(|p| choice(p.name(), p.about()));
                self.draw_list(frame, area, items.into());
            }
            Screen::Port if self.ports.is_empty() => {
                let text = "Looking for a board...\n\nConnect it with a USB cable that carries data. If it has two \
                            USB ports, use the one for programming (PROG on the Edgehax S3-PRO).\n\nStill nothing? \
                            Hold BOOT, tap RESET, release BOOT.";
                frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
            }
            Screen::Port => {
                let items = self.ports.iter().map(|p| choice(&p.path, &p.label)).collect();
                self.draw_list(frame, area, items);
            }
            Screen::Settings => {
                let items = vec![
                    choice("First installation", "erases any Wi-Fi details, keys and password on the board"),
                    choice("Update", "keeps them"),
                ];
                self.draw_list(frame, area, items);
            }
            Screen::Working => {
                let [text, bar] = Layout::vertical([Constraint::Length(2), Constraint::Length(1)]).areas(area);
                frame.render_widget(format!("{}...", self.step), text);
                frame.render_widget(Gauge::default().gauge_style(Color::Cyan).ratio(self.progress.clamp(0.0, 1.0)), bar);
            }
            Screen::Done => self.draw_done(frame, area),
            Screen::Failed => {
                frame.render_widget(Paragraph::new(self.error.as_str()).wrap(Wrap { trim: true }), area);
            }
        }
    }

    fn draw_list(&mut self, frame: &mut Frame, area: ratatui::layout::Rect, items: Vec<Text<'static>>) {
        let list = List::new(items).highlight_symbol("> ").highlight_style(Style::new().fg(Color::Cyan));
        frame.render_stateful_widget(list, area, &mut self.list);
    }

    fn draw_done(&self, frame: &mut Frame, area: ratatui::layout::Rect) {
        let next = match self.setup.ready() {
            Some((wifi, password)) => vec![
                Line::from(vec!["1. Join this Wi-Fi:  ".into(), wifi.to_owned().bold()]),
                Line::from(vec!["   Password:         ".into(), password.to_owned().bold().yellow()]),
                Line::from(vec!["2. Open              ".into(), "http://192.168.4.1/".bold()]),
            ],
            None => vec![
                Line::from("Waiting for the board. A new one shows its setup Wi-Fi here."),
                Line::from("Nothing after 10 seconds? Press RESET on the board."),
                Line::from(format!("Already set up? Open http://{}.local/", self.project.name())),
            ],
        };
        let [top, bottom] = Layout::vertical([Constraint::Length(4), Constraint::Min(0)]).areas(area);
        frame.render_widget(Text::from(next), top);
        let skip = self.log.len().saturating_sub(bottom.height.saturating_sub(1).into());
        let lines: Vec<Line> = self.log.iter().skip(skip).map(|l| Line::from(l.as_str()).dim()).collect();
        frame.render_widget(Paragraph::new(lines).block(Block::new().title("Board log".dim())), bottom);
    }
}

fn choice(name: &str, about: &str) -> Text<'static> {
    Text::from(vec![Line::from(name.to_owned()).bold(), Line::from(about.to_owned()).dim(), Line::default()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use ratatui::{Terminal, backend::TestBackend};

    fn app(args: &[&str]) -> App {
        App::new(Args::parse_from([&["x"], args].concat()))
    }

    fn screen(app: &mut App) -> String {
        let mut t = Terminal::new(TestBackend::new(76, 16)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let text = t.backend().to_string();
        println!("{text}");
        text
    }

    #[test]
    fn walks_through_the_choices() {
        let mut a = app(&[]);
        assert!(screen(&mut a).contains("sentinel"));
        a.key(KeyCode::Down);
        a.key(KeyCode::Down);
        a.key(KeyCode::Enter);
        assert_eq!((a.project, a.screen), (Project::Sentinel, Screen::Port));
        assert!(screen(&mut a).contains("Looking for a board"));
        a.key(KeyCode::Enter); // nothing to choose yet
        assert_eq!(a.screen, Screen::Port);
        let found = |p: &str| Found { path: p.into(), label: "ESP32 built-in USB".into() };
        a.set_ports(vec![found("COM5")]);
        a.set_ports(vec![found("COM3"), found("COM5")]);
        assert!(screen(&mut a).contains("COM3"));
        a.key(KeyCode::Enter);
        assert_eq!((a.port.as_str(), a.screen), ("COM5", Screen::Settings));
        assert!(screen(&mut a).contains("erases"));
        a.key(KeyCode::Esc);
        assert_eq!(a.screen, Screen::Port);
        assert!(!a.key(KeyCode::Char('q')));
    }

    #[test]
    fn options_preselect() {
        let mut a = app(&["--project", "sentinel", "--port", "COM9", "--keep-settings"]);
        assert_eq!((a.screen, a.list.selected()), (Screen::Settings, Some(1)));
        a.key(KeyCode::Esc);
        assert_eq!(a.screen, Screen::Project);
    }

    #[test]
    fn shows_the_setup_password_and_cannot_quit_while_writing() {
        let mut a = app(&[]);
        let (tx, rx) = mpsc::channel();
        a.events = Some(rx);
        a.screen = Screen::Working;
        tx.send(Event::Step("Writing".into())).unwrap();
        tx.send(Event::Progress(0.5)).unwrap();
        a.receive();
        assert!(screen(&mut a).contains("50%"));
        assert!(a.key(KeyCode::Char('q')));
        tx.send(Event::Written).unwrap();
        tx.send(Event::Log("W (8) wifi:   Wi-Fi:    p2ptun-setup-3fa2".into())).unwrap();
        tx.send(Event::Log("W (8) wifi:   Password: k7xq2mvh9tnp".into())).unwrap();
        a.receive();
        let text = screen(&mut a);
        assert!(text.contains("Password:         k7xq2mvh9tnp"));
        tx.send(Event::Failed("boom".into())).unwrap();
        a.receive();
        assert!(screen(&mut a).contains("boom"));
    }
}
