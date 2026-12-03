use clap::{Arg, Command};
use kog::binary::{SECTOR_4K, pack_book_to_kog4, select_active_sector};
use kog::{KogBook, KogLesson};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let matches = Command::new("kog")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Kōgnitara Object Geometry (.kog) — KOG4.1-Turbo compiler & inspector")
        .subcommand_required(true)
        .subcommand(
            Command::new("pack")
                .about(
                    "Compile a .kogbook and its .kog chapters into a binary KOG4.1-Turbo container",
                )
                .arg(
                    Arg::new("input")
                        .required(true)
                        .help("Path to the source .kogbook file"),
                )
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Output binary .kog file path"),
                ),
        )
        .subcommand(
            Command::new("inspect")
                .about("Zero-copy inspection of a binary KOG4.1-Turbo container")
                .arg(
                    Arg::new("file")
                        .required(true)
                        .help("Path to the binary .kog file"),
                ),
        )
        .get_matches();

    match matches.subcommand() {
        Some(("pack", sub)) => {
            let input_path = PathBuf::from(sub.get_one::<String>("input").expect("input required"));
            let output_path =
                PathBuf::from(sub.get_one::<String>("output").expect("output required"));

            if let Err(err) = run_pack(&input_path, &output_path) {
                eprintln!("Error packing {}: {err}", input_path.display());
                std::process::exit(1);
            }
        }
        Some(("inspect", sub)) => {
            let file_path = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            if let Err(err) = run_inspect(&file_path) {
                eprintln!("Error inspecting {}: {err}", file_path.display());
                std::process::exit(1);
            }
        }
        _ => unreachable!(),
    }
}

fn run_pack(input_path: &Path, output_path: &Path) -> Result<(), String> {
    let raw_book = fs::read_to_string(input_path)
        .map_err(|e| format!("Cannot read {}: {e}", input_path.display()))?;
    let book =
        KogBook::from_kogbook(&raw_book).map_err(|e| format!("Invalid .kogbook format: {e:?}"))?;

    let base_dir = input_path.parent().unwrap_or_else(|| Path::new("."));
    let mut lessons = Vec::with_capacity(book.chapters.len());

    for chapter_file in &book.chapters {
        let chapter_path = base_dir.join(chapter_file);
        let raw_lesson = fs::read_to_string(&chapter_path)
            .map_err(|e| format!("Cannot read chapter {}: {e}", chapter_path.display()))?;
        let lesson = KogLesson::from_kog(&raw_lesson)
            .map_err(|e| format!("Invalid .kog chapter {}: {e:?}", chapter_path.display()))?;
        lessons.push(lesson);
    }

    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let binary_blob = pack_book_to_kog4(&book, &lessons, now_epoch);
    fs::write(output_path, &binary_blob)
        .map_err(|e| format!("Cannot write {}: {e}", output_path.display()))?;

    println!(
        "Packed '{}' ({} chapters) -> {} ({} bytes, KOG4.1-Turbo dual-sector 4KiB)",
        book.title,
        lessons.len(),
        output_path.display(),
        binary_blob.len()
    );
    Ok(())
}

fn run_inspect(file_path: &Path) -> Result<(), String> {
    let bytes =
        fs::read(file_path).map_err(|e| format!("Cannot read {}: {e}", file_path.display()))?;

    if bytes.len() < SECTOR_4K * 2 {
        return Err(format!(
            "File too small ({} bytes < 8192 bytes dual-sector header)",
            bytes.len()
        ));
    }

    let sector_a: &[u8; SECTOR_4K] = bytes[0..SECTOR_4K].try_into().unwrap();
    let sector_b: &[u8; SECTOR_4K] = bytes[SECTOR_4K..SECTOR_4K * 2].try_into().unwrap();

    let (slot, hdr, anchor) = select_active_sector(sector_a, sector_b)
        .ok_or("Corrupted KOG4 container: neither Slot A nor Slot B passed CRC32C")?;

    let slot_name = if slot == 0 {
        "Slot A (0x0000)"
    } else {
        "Slot B (0x1000)"
    };

    print!("Format        : KOG4.1-Turbo v{} [", hdr.version);
    println!("active: {slot_name}]");
    println!("Generation    : {}", hdr.generation);
    println!(
        "Nodes / Edges : {} nodes, {} edges",
        hdr.node_count, hdr.edge_count
    );
    println!("Max Depth     : {} levels (1..=9)", hdr.max_depth);
    println!(
        "Resource Env  : peak_ram={} KiB, L0_fallback={} KiB, fuel={}",
        hdr.peak_ram_kib, hdr.l0_fallback_ram_kib, hdr.max_ops_per_frame
    );
    println!("Now Epoch     : {}", anchor.now_epoch);
    println!(
        "Metabolism    : vitality={}, drift={}, sap_pool={}",
        anchor.vitality_u16, anchor.drift_u16, anchor.sap_pool_u32
    );
    print!("Seed BLAKE3   : ");
    for b in &anchor.immutable_seed[..8] {
        print!("{b:02x}");
    }
    println!("...");

    Ok(())
}
