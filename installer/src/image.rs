//! Finding, checking and splitting the merged flash images that CI builds.

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::ops::Range;

const RELEASE: &str = "https://github.com/dmdhrumilmistry/esp32/releases/latest/download";
const MAX_IMAGE: u64 = 16 * 1024 * 1024;
const PARTITION_TABLE: usize = 0x8000;
const SECTOR: usize = 0x1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Project {
    P2ptun,
    Sentinel,
}

impl Project {
    pub const ALL: [Project; 2] = [Project::P2ptun, Project::Sentinel];

    pub fn name(self) -> &'static str {
        match self {
            Project::P2ptun => "p2ptun",
            Project::Sentinel => "sentinel",
        }
    }

    pub fn about(self) -> &'static str {
        match self {
            Project::P2ptun => "reach your home network from anywhere over WireGuard",
            Project::Sentinel => "watch your network for attacks and alert your phone",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Board {
    Esp32,
    Esp32s3,
}

impl Board {
    pub fn name(self) -> &'static str {
        match self {
            Board::Esp32 => "esp32",
            Board::Esp32s3 => "esp32s3",
        }
    }

    /// Where this chip's ROM looks for the bootloader, and the chip id in the image header.
    fn bootloader(self) -> (usize, u16) {
        match self {
            Board::Esp32 => (0x1000, 0),
            Board::Esp32s3 => (0x0, 9),
        }
    }
}

/// Downloads the image from the latest release and checks it against the release's checksum list.
pub fn download(project: Project, board: Board) -> Result<Vec<u8>> {
    let file = format!("{}-{}.bin", project.name(), board.name());
    let sums = String::from_utf8(get("SHA256SUMS")?).context("SHA256SUMS is not text")?;
    let expected = checksum_for(&sums, &file)
        .with_context(|| format!("the latest release has no image named {file}"))?;
    let image = get(&file)?;
    let actual: String = Sha256::digest(&image).iter().map(|b| format!("{b:02x}")).collect();
    ensure!(actual == expected, "{file} is damaged: its checksum doesn't match. Try again.");
    Ok(image)
}

fn get(file: &str) -> Result<Vec<u8>> {
    let url = format!("{RELEASE}/{file}");
    let mut response = match ureq::get(&url).call() {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(404)) => {
            bail!("{url} doesn't exist. Has a release been published? You can use --file instead.")
        }
        Err(e) => return Err(e).with_context(|| format!("can't download {url}")),
    };
    response
        .body_mut()
        .with_config()
        .limit(MAX_IMAGE)
        .read_to_vec()
        .with_context(|| format!("can't download {url}"))
}

fn checksum_for(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (sum, name) = line.split_once(char::is_whitespace)?;
        (name.trim_start().trim_start_matches('*') == file).then(|| sum.to_lowercase())
    })
}

/// Refuses files that aren't a merged image for this chip, before anything is written.
pub fn check(image: &[u8], board: Board) -> Result<()> {
    let (offset, chip_id) = board.bootloader();
    let header = image.get(offset..offset + 16).context("this file is too short to be an image")?;
    ensure!(
        header[0] == 0xE9,
        "this isn't a merged flash image for {} (no bootloader at {offset:#x})",
        board.name()
    );
    let id = u16::from_le_bytes([header[12], header[13]]);
    ensure!(id == chip_id, "this image was built for another chip, not {}", board.name());
    settings_area(image).map(|_| ())
}

/// The flash area with Wi-Fi details, keys and passwords ("nvs"), from the image's partition table.
fn settings_area(image: &[u8]) -> Result<Range<usize>> {
    let table = image.get(PARTITION_TABLE..).context("this file has no partition table")?;
    for entry in table.chunks_exact(32).take_while(|e| e[..2] == [0xAA, 0x50]) {
        let word = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap()) as usize;
        if entry[2..4] == [1, 2] {
            let (start, size) = (word(4), word(8));
            let end = start.checked_add(size).context("bad partition table")?;
            ensure!(
                start > PARTITION_TABLE && end <= image.len() && start % SECTOR == 0 && end % SECTOR == 0,
                "bad partition table"
            );
            return Ok(start..end);
        }
    }
    bail!("this image has no settings partition")
}

/// The parts to write. Leaving out the settings area is what keeps a configured device configured.
pub fn parts(image: &[u8], keep_settings: bool) -> Result<Vec<(u32, &[u8])>> {
    if !keep_settings {
        return Ok(vec![(0, image)]);
    }
    let nvs = settings_area(image)?;
    Ok(vec![(0, &image[..nvs.start]), (nvs.end as u32, &image[nvs.end..])])
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample(board: Board) -> Vec<u8> {
        let mut image = vec![0xFF; 0x20000];
        let (at, id) = board.bootloader();
        image[at] = 0xE9;
        image[at + 12..at + 14].copy_from_slice(&id.to_le_bytes());
        let mut entry = |i: usize, kind: [u8; 2], start: u32, size: u32| {
            let e = &mut image[PARTITION_TABLE + 32 * i..][..32];
            e[..2].copy_from_slice(&[0xAA, 0x50]);
            e[2..4].copy_from_slice(&kind);
            e[4..8].copy_from_slice(&start.to_le_bytes());
            e[8..12].copy_from_slice(&size.to_le_bytes());
        };
        entry(0, [1, 2], 0x9000, 0x6000);
        entry(1, [1, 1], 0xF000, 0x1000);
        entry(2, [0, 0], 0x10000, 0x177000);
        image
    }

    #[test]
    fn accepts_only_the_right_chip() {
        for (image, board) in [(Board::Esp32, Board::Esp32s3), (Board::Esp32s3, Board::Esp32)] {
            check(&sample(image), image).unwrap();
            assert!(check(&sample(image), board).is_err());
        }
        assert!(check(b"short", Board::Esp32s3).is_err());
        assert!(check(&[0xE9; 0x9000], Board::Esp32s3).is_err());
    }

    #[test]
    fn keeping_settings_skips_exactly_the_nvs_partition() {
        let image = sample(Board::Esp32s3);
        let kept = parts(&image, true).unwrap();
        assert_eq!(kept.iter().map(|(a, d)| (*a, d.len())).collect::<Vec<_>>(), [(0, 0x9000), (0xF000, 0x11000)]);
        assert_eq!(parts(&image, false).unwrap(), [(0, &image[..])]);
    }

    #[test]
    fn rejects_a_partition_table_pointing_outside_the_image() {
        let mut image = sample(Board::Esp32s3);
        image[PARTITION_TABLE + 8..PARTITION_TABLE + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(check(&image, Board::Esp32s3).is_err());
    }

    #[test]
    fn finds_checksums() {
        let sums = "AB12  p2ptun-esp32.bin\ncd34 *p2ptun-esp32s3.bin\n";
        assert_eq!(checksum_for(sums, "p2ptun-esp32.bin").unwrap(), "ab12");
        assert_eq!(checksum_for(sums, "p2ptun-esp32s3.bin").unwrap(), "cd34");
        assert!(checksum_for(sums, "esp32.bin").is_none());
    }
}
