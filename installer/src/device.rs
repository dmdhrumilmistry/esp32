//! Talking to the board: finding ports, writing flash, reading its serial log.

use crate::image::{self, Board, Project};
use anyhow::{Context, Result, bail, ensure};
use espflash::connection::{Connection, Port, ResetAfterOperation, ResetBeforeOperation};
use espflash::flasher::Flasher;
use espflash::image_format::Segment;
use espflash::target::{Chip, ProgressCallbacks};
use serialport::{SerialPort, SerialPortType, UsbPortInfo};
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::Duration;

const MONITOR_BAUD: u32 = 115_200;

#[derive(Clone, Debug)]
pub struct Job {
    pub project: Project,
    pub port: String,
    pub keep_settings: bool,
    pub file: Option<PathBuf>,
    pub baud: u32,
}

#[derive(Debug)]
pub enum Event {
    Step(String),
    Progress(f64),
    /// Flash is written and verified; from here on it is safe to unplug.
    Written,
    Log(String),
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct Found {
    pub path: String,
    pub label: String,
}

/// USB serial ports only: built-in ones are never the board. macOS lists every port twice.
pub fn ports() -> Result<Vec<Found>> {
    let all = serialport::available_ports().context("can't list serial ports")?;
    Ok(all
        .into_iter()
        .filter(|p| !p.port_name.starts_with("/dev/tty."))
        .filter_map(|p| match p.port_type {
            SerialPortType::UsbPort(usb) => Some(Found { label: describe(&usb), path: p.port_name }),
            _ => None,
        })
        .collect())
}

fn describe(usb: &UsbPortInfo) -> String {
    match usb.vid {
        0x303A => "ESP32 built-in USB".into(),
        0x1A86 => "USB-UART chip (WCH)".into(),
        0x10C4 => "USB-UART chip (Silicon Labs)".into(),
        0x0403 => "USB-UART chip (FTDI)".into(),
        _ => usb.product.clone().unwrap_or_else(|| "USB serial device".into()),
    }
}

/// Runs the whole installation, then follows the board's log until the receiver goes away.
pub fn run(job: Job, events: Sender<Event>) {
    let result = install(&job, &events).and_then(|serial| {
        let _ = events.send(Event::Written);
        follow_log(serial, &job.port, &events)
    });
    if let Err(e) = result {
        let _ = events.send(Event::Failed(format!("{e:#}")));
    }
}

fn install(job: &Job, events: &Sender<Event>) -> Result<Port> {
    let step = |text: String| {
        let _ = events.send(Event::Step(text));
    };
    step(format!("Connecting to {}", job.port));
    let mut flasher = connect(job)?;
    let board = match flasher.chip() {
        Chip::Esp32 => Board::Esp32,
        Chip::Esp32s3 => Board::Esp32s3,
        other => bail!("this board has an {other} chip. Only ESP32 and ESP32-S3 are supported."),
    };
    refuse_locked(&mut flasher, board)?;

    let image = match &job.file {
        Some(path) => std::fs::read(path).with_context(|| format!("can't read {}", path.display()))?,
        None => {
            step(format!("Found an {}. Downloading {}", board.name(), job.project.name()));
            image::download(job.project, board)?
        }
    };
    image::check(&image, board)?;

    step(format!("Writing to the {}. Don't unplug it", board.name()));
    let parts = image::parts(&image, job.keep_settings)?;
    let segments: Vec<_> = parts.iter().map(|(addr, data)| Segment::new(*addr, data)).collect();
    let mut progress = Progress {
        parts: parts.iter().map(|(addr, data)| (*addr, data.len())).collect(),
        current: 0,
        chunks: 1,
        events,
    };
    flasher
        .write_bins_to_flash(&segments, &mut progress)
        .context("writing failed. The board can't be damaged by this: run the installer again")?;

    step("Restarting the board".into());
    let mut connection = flasher.into_connection();
    connection.reset().context("written, but the board didn't restart. Press RESET")?;
    let mut serial = connection.into_serial();
    // The board's own log is always at this speed. Errors here show up again when reading.
    let _ = serial.set_baud_rate(MONITOR_BAUD);
    Ok(serial)
}

fn connect(job: &Job) -> Result<Flasher> {
    let usb = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .find(|p| p.port_name == job.port)
        .and_then(|p| match p.port_type {
            SerialPortType::UsbPort(usb) => Some(usb),
            _ => None,
        })
        .unwrap_or(UsbPortInfo {
            vid: 0,
            pid: 0,
            serial_number: None,
            manufacturer: None,
            product: None,
        });
    let serial = open(&job.port).with_context(|| {
        let hint = if cfg!(target_os = "linux") {
            ". If permission is denied: sudo usermod -aG dialout $USER (uucp on Arch), then log in again"
        } else {
            ". Close other programs that use it, such as a serial monitor"
        };
        format!("can't open {}{hint}", job.port)
    })?;
    let connection = Connection::new(
        serial,
        usb,
        ResetAfterOperation::HardReset,
        ResetBeforeOperation::DefaultReset,
        MONITOR_BAUD,
    );
    Flasher::connect(connection, true, true, false, None, Some(job.baud))
        .context("the board doesn't answer. Hold BOOT, tap RESET, release BOOT, then try again")
}

fn open(path: &str) -> serialport::Result<Port> {
    serialport::new(path, MONITOR_BAUD).timeout(Duration::from_millis(200)).open_native()
}

/// These images are unsigned and unencrypted, so a hardened board would stop booting.
fn refuse_locked(flasher: &mut Flasher, board: Board) -> Result<()> {
    ensure!(!flasher.secure_download_mode(), "this board is locked (secure download mode)");
    if board == Board::Esp32s3 {
        let info = flasher.connection().security_info(true).context("can't read the board's security state")?;
        ensure!(
            info.flags & 1 == 0 && info.flash_crypt_cnt.count_ones() % 2 == 0,
            "Secure Boot or flash encryption is on. Build and sign the firmware yourself for this board"
        );
    }
    Ok(())
}

struct Progress<'a> {
    parts: Vec<(u32, usize)>,
    current: usize,
    chunks: usize,
    events: &'a Sender<Event>,
}

impl Progress<'_> {
    fn send(&self, part_done: f64) {
        let all: usize = self.parts.iter().map(|p| p.1).sum();
        let before: usize = self.parts[..self.current].iter().map(|p| p.1).sum();
        let done = before as f64 + part_done.clamp(0.0, 1.0) * self.parts[self.current].1 as f64;
        let _ = self.events.send(Event::Progress(done / all as f64));
    }
}

impl ProgressCallbacks for Progress<'_> {
    fn init(&mut self, addr: u32, total: usize) {
        self.current = self.parts.iter().position(|p| p.0 == addr).unwrap_or(0);
        self.chunks = total.max(1);
        self.send(0.0);
    }
    fn update(&mut self, current: usize) {
        self.send(current as f64 / self.chunks as f64);
    }
    fn verifying(&mut self) {}
    fn finish(&mut self, _skipped: bool) {
        self.send(1.0);
    }
}

/// Built-in USB can disappear for a moment when the chip restarts, so a lost port is reopened.
fn follow_log(serial: Port, path: &str, events: &Sender<Event>) -> Result<()> {
    let mut serial = Some(serial);
    let (mut line, mut buf) = (Vec::new(), [0u8; 512]);
    loop {
        let Some(port) = serial.as_mut() else {
            std::thread::sleep(Duration::from_millis(300));
            serial = open(path).ok();
            continue;
        };
        match port.read(&mut buf) {
            Ok(0) => serial = None,
            Ok(n) => {
                for &byte in &buf[..n] {
                    if byte == b'\n' || line.len() > 1000 {
                        if events.send(Event::Log(clean(&line))).is_err() {
                            return Ok(());
                        }
                        line.clear();
                    }
                    if byte != b'\n' {
                        line.push(byte);
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            Err(_) => serial = None,
        }
    }
}

/// Removes color codes and control characters, so the board can't send commands to the terminal.
fn clean(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// The setup Wi-Fi that an unconfigured board prints in its log.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Setup {
    pub wifi: Option<String>,
    pub password: Option<String>,
}

impl Setup {
    pub fn read(&mut self, line: &str) {
        if let Some((_, rest)) = line.split_once("SETUP MODE: join Wi-Fi '") {
            // Sentinel: one line, both values in quotes.
            let mut quoted = rest.split('\'');
            self.wifi = quoted.next().map(Into::into);
            self.password = quoted.nth(1).map(Into::into);
        } else if let Some((_, name)) = line.split_once("  Wi-Fi: ") {
            self.wifi = Some(name.trim().into());
        } else if let Some((_, password)) = line.split_once("  Password: ") {
            self.password = Some(password.trim().into());
        }
    }

    pub fn ready(&self) -> Option<(&str, &str)> {
        Some((self.wifi.as_deref()?, self.password.as_deref()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_setup_details_of_both_projects() {
        let mut s = Setup::default();
        for l in ["W (812) wifi:  SETUP MODE", "W (812) wifi:   Wi-Fi:    p2ptun-setup-3fa2", "W (812) wifi:   Password: k7xq2mvh9tnp"] {
            s.read(l);
        }
        assert_eq!(s.ready(), Some(("p2ptun-setup-3fa2", "k7xq2mvh9tnp")));

        let mut s = Setup::default();
        s.read("W (9) net: SETUP MODE: join Wi-Fi 'sentinel-setup-0a1b' with password 'abcd2345efgh', then open http://192.168.4.1/");
        assert_eq!(s.ready(), Some(("sentinel-setup-0a1b", "abcd2345efgh")));
    }

    #[test]
    fn cleans_terminal_codes() {
        assert_eq!(clean(b"\x1b[0;33mW (8) wifi: hi\x1b[0m\r"), "W (8) wifi: hi");
        assert_eq!(clean(b"\x1b]0;title\x07x"), "]0;titlex");
    }

    #[test]
    fn progress_covers_all_parts() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut p = Progress { parts: vec![(0, 100), (0xF000, 300)], current: 0, chunks: 1, events: &tx };
        p.init(0, 4);
        p.update(2);
        p.finish(false);
        p.init(0xF000, 10);
        p.finish(false);
        let seen: Vec<f64> = rx.try_iter().map(|e| if let Event::Progress(f) = e { f } else { panic!() }).collect();
        assert_eq!(seen, [0.0, 0.125, 0.25, 0.25, 1.0]);
    }
}
