//! Installs p2ptun or Sentinel on an ESP32 or ESP32-S3 board.

mod device;
mod image;
mod ui;

use anyhow::{Context, Result, bail};
use clap::Parser;
use device::{Event, Job, Setup};
use image::Project;
use std::path::PathBuf;
use std::sync::mpsc;

/// Install p2ptun or Sentinel on an ESP32 or ESP32-S3 board.
///
/// Without --yes it opens an interactive screen, with the given options preselected.
#[derive(Parser, Clone, Debug)]
#[command(version)]
pub struct Args {
    /// What to install
    #[arg(long, value_enum)]
    project: Option<Project>,
    /// Serial port of the board, such as COM5, /dev/cu.usbmodem101 or /dev/ttyACM0
    #[arg(long)]
    port: Option<String>,
    /// Keep the Wi-Fi details, keys and password saved on the board (for updates)
    #[arg(long)]
    keep_settings: bool,
    /// Write this merged image instead of downloading the latest release
    #[arg(long)]
    file: Option<PathBuf>,
    /// Speed while writing. Try 115200 if writing fails
    #[arg(long, default_value_t = 460_800)]
    baud: u32,
    /// List the connected boards and exit
    #[arg(long)]
    list_ports: bool,
    /// Install without the interactive screen. ERASES saved settings unless --keep-settings is given
    #[arg(long, requires = "project")]
    yes: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.list_ports {
        for p in device::ports()? {
            println!("{}  {}", p.path, p.label);
        }
        return Ok(());
    }
    if args.yes { plain(args) } else { ui::run(args) }
}

fn plain(args: Args) -> Result<()> {
    let port = match args.port {
        Some(p) => p,
        None => match &device::ports()?[..] {
            [one] => one.path.clone(),
            [] => bail!("no board found. Use a USB cable that carries data, or give --port"),
            _ => bail!("several boards found. Choose one with --port (see --list-ports)"),
        },
    };
    let job = Job {
        project: args.project.context("--project is required")?,
        port,
        keep_settings: args.keep_settings,
        file: args.file,
        baud: args.baud,
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || device::run(job, tx));
    let (mut setup, mut shown, mut last) = (Setup::default(), false, 0);
    for event in rx {
        match event {
            Event::Step(s) => println!("{s}..."),
            Event::Progress(f) => {
                let tenth = (f * 10.0) as u32;
                if tenth > last {
                    last = tenth;
                    println!("  {}%", tenth * 10);
                }
            }
            Event::Written => println!("Installed. Board log (Ctrl+C to quit):"),
            Event::Failed(e) => bail!(e),
            Event::Log(line) => {
                println!("{line}");
                setup.read(&line);
                if let (false, Some((wifi, password))) = (shown, setup.ready()) {
                    shown = true;
                    println!("\n>>> Join Wi-Fi {wifi} with password {password}, then open http://192.168.4.1/\n");
                }
            }
        }
    }
    Ok(())
}
