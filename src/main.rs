use clap::{Arg, Command};
use kog::binary::{
    SECTOR_4K, compute_resonance_report, merge_kog4_containers, pack_book_to_kog4,
    select_active_sector, unpack_kog4_nodes,
};
use kog::container::{Container, ContainerBuilder, detect_from_extension};
use kog::html::render_book_html;
use kog::{KogBook, KogLesson};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn run_resonate(left_path: &Path, right_path: &Path) -> Result<(), String> {
    let buf_a =
        fs::read(left_path).map_err(|e| format!("Cannot read {}: {e}", left_path.display()))?;
    let buf_b =
        fs::read(right_path).map_err(|e| format!("Cannot read {}: {e}", right_path.display()))?;

    let (_, _, nodes_a) = unpack_kog4_nodes(&buf_a).map_err(|e| e.to_string())?;
    let (_, _, nodes_b) = unpack_kog4_nodes(&buf_b).map_err(|e| e.to_string())?;
    let report = compute_resonance_report(&nodes_a, &nodes_b);

    let prune_pct = if report.total_pairs > 0 {
        (report.pruned_by_popcnt as f64 / report.total_pairs as f64) * 100.0
    } else {
        0.0
    };

    println!(
        "Resonance Scan : {} x {} = {} candidate pairs",
        report.left_nodes, report.right_nodes, report.total_pairs
    );
    println!(
        "POPCNT Pruned  : {} pairs skipped ({:.1}% saved before 16D dot product)",
        report.pruned_by_popcnt, prune_pct
    );
    println!(
        "Creative Links : {} Overlays (>=0.968), {} Bridges (>=0.75), {} Dialectics (<=-0.50)",
        report.overlays, report.bridges, report.dialectics
    );
    Ok(())
}

fn run_merge(left_path: &Path, right_path: &Path, output_path: &Path) -> Result<(), String> {
    let buf_a =
        fs::read(left_path).map_err(|e| format!("Cannot read {}: {e}", left_path.display()))?;
    let buf_b =
        fs::read(right_path).map_err(|e| format!("Cannot read {}: {e}", right_path.display()))?;

    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (merged_blob, report) =
        merge_kog4_containers(&buf_a, &buf_b, now_epoch).map_err(|e| e.to_string())?;
    fs::write(output_path, &merged_blob)
        .map_err(|e| format!("Cannot write {}: {e}", output_path.display()))?;

    println!(
        "Merged {} + {} -> {} ({} bytes)",
        left_path.display(),
        right_path.display(),
        output_path.display(),
        merged_blob.len()
    );
    println!(
        "Creative Ops   : {} Overlays, {} Bridges, {} Dialectics (4D synthesis nodes generated)",
        report.overlays, report.bridges, report.dialectics
    );
    Ok(())
}

fn run_html(input_path: &Path, output_path: &Path) -> Result<(), String> {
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

    let html_doc = render_book_html(&book, &lessons);
    fs::write(output_path, html_doc)
        .map_err(|e| format!("Cannot write {}: {e}", output_path.display()))?;

    println!(
        "Exported standalone HTML5 Cassette reader -> {} ({} chapters)",
        output_path.display(),
        lessons.len()
    );
    Ok(())
}

fn main() {
    let matches = Command::new("kog")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Kōgnitara Object Geometry (.kog) — KOG4.1-Turbo compiler & inspector")
        .subcommand_required(true)
        .subcommand(
            Command::new("resonate")
                .about("Compute POPCNT-pruned semantic resonance (Overlay/Bridge/Dialectic) between two .kog files")
                .arg(Arg::new("left").required(true).help("First .kog file"))
                .arg(Arg::new("right").required(true).help("Second .kog file")),
        )
        .subcommand(
            Command::new("merge")
                .about("Semantically merge two KOG4.1-Turbo containers into a new 4D layered .kog file")
                .arg(Arg::new("left").required(true).help("First .kog file"))
                .arg(Arg::new("right").required(true).help("Second .kog file"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Output merged .kog file path"),
                ),
        )
        .subcommand(
         Command::new("html")
             .about("Export a .kogbook into a standalone offline HTML5 Cassette & 9-Depth reader")
             .arg(Arg::new("input").required(true).help("Path to the source .kogbook file"))
             .arg(
                 Arg::new("output")
                     .short('o')
                     .long("output")
                     .required(true)
                     .help("Output .html file path"),
             ),
     )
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
            Command::new("bundle")
                .about("Embed any media files (text, image, audio, video, data) into a standalone KOG3 container")
                .arg(Arg::new("files").required(true).num_args(1..).help("Files to embed"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Output KOG3 .kog file path"),
                ),
        )
        .subcommand(
            Command::new("list")
                .about("List the sections of a KOG3 container (validates bounds and checksums)")
                .arg(Arg::new("file").required(true).help("Path to the KOG3 .kog file")),
        )
        .subcommand(
            Command::new("extract")
                .about("Extract the sections of a KOG3 container into a directory")
                .arg(Arg::new("file").required(true).help("Path to the KOG3 .kog file"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Destination directory"),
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
        Some(("html", sub)) => {
            let input = PathBuf::from(sub.get_one::<String>("input").expect("input required"));
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            if let Err(err) = run_html(&input, &output) {
                eprintln!("Error exporting HTML {}: {err}", input.display());
                std::process::exit(1);
            }
        }

        Some(("resonate", sub)) => {
            let left = PathBuf::from(sub.get_one::<String>("left").expect("left required"));
            let right = PathBuf::from(sub.get_one::<String>("right").expect("right required"));
            if let Err(err) = run_resonate(&left, &right) {
                eprintln!("Error computing resonance: {err}");
                std::process::exit(1);
            }
        }
        Some(("merge", sub)) => {
            let left = PathBuf::from(sub.get_one::<String>("left").expect("left required"));
            let right = PathBuf::from(sub.get_one::<String>("right").expect("right required"));
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            if let Err(err) = run_merge(&left, &right, &output) {
                eprintln!("Error merging containers: {err}");
                std::process::exit(1);
            }
        }
        Some(("pack", sub)) => {
            let input_path = PathBuf::from(sub.get_one::<String>("input").expect("input required"));
            let output_path =
                PathBuf::from(sub.get_one::<String>("output").expect("output required"));

            if let Err(err) = run_pack(&input_path, &output_path) {
                eprintln!("Error packing {}: {err}", input_path.display());
                std::process::exit(1);
            }
        }
        Some(("bundle", sub)) => {
            let files: Vec<PathBuf> = sub.get_many::<String>("files").unwrap().map(PathBuf::from).collect();
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            if let Err(err) = run_bundle(&files, &output) {
                eprintln!("Error bundling: {err}");
                std::process::exit(1);
            }
        }
        Some(("list", sub)) => {
            let file = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            if let Err(err) = run_list(&file) {
                eprintln!("Error listing {}: {err}", file.display());
                std::process::exit(1);
            }
        }
        Some(("extract", sub)) => {
            let file = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            if let Err(err) = run_extract(&file, &output) {
                eprintln!("Error extracting {}: {err}", file.display());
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

fn run_bundle(files: &[PathBuf], output: &Path) -> Result<(), String> {
    let mut builder = ContainerBuilder::new();
    for path in files {
        let data = fs::read(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("Invalid file name: {}", path.display()))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let (kind, codec) = detect_from_extension(ext);
        builder.add(name, kind, codec, data);
    }
    let blob = builder.build();
    fs::write(output, &blob).map_err(|e| format!("Cannot write {}: {e}", output.display()))?;
    println!("Bundled {} files -> {} ({} bytes, KOG3)", files.len(), output.display(), blob.len());
    Ok(())
}

fn run_list(file: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let container = Container::parse(&bytes).map_err(|e| e.to_string())?;
    println!("Format        : KOG3 container ({} sections)", container.sections().len());
    for s in container.sections() {
        println!("{:<9} codec={:<3} {:>10} B  crc32c={:08x}  {}", s.kind.label(), s.codec, s.data.len(), s.crc32c, s.name);
    }
    Ok(())
}

fn run_extract(file: &Path, output: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let container = Container::parse(&bytes).map_err(|e| e.to_string())?;
    fs::create_dir_all(output).map_err(|e| format!("Cannot create {}: {e}", output.display()))?;
    for s in container.sections() {
        // Le nom vient du fichier : on ne garde que le dernier composant pour empêcher toute évasion de répertoire.
        let safe = Path::new(s.name)
            .file_name()
            .ok_or_else(|| format!("Unsafe section name: {:?}", s.name))?;
        let dest = output.join(safe);
        fs::write(&dest, s.data).map_err(|e| format!("Cannot write {}: {e}", dest.display()))?;
        println!("Extracted {}", dest.display());
    }
    Ok(())
}
