use clap::{Arg, Command};
use kog::container::{Container, ContainerBuilder, detect_from_extension};
use std::fs;
use std::path::{Path, PathBuf};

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
    let blob = builder.build().map_err(|e| e.to_string())?;
    fs::write(output, &blob).map_err(|e| format!("Cannot write {}: {e}", output.display()))?;
    println!(
        "Bundled {} files -> {} ({} bytes, KOG3)",
        files.len(),
        output.display(),
        blob.len()
    );
    Ok(())
}

fn run_list(file: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let container = Container::parse(&bytes).map_err(|e| e.to_string())?;
    println!(
        "Format        : KOG3 container ({} sections)",
        container.sections().len()
    );
    println!(
        "Integrity     : BLAKE3 tree, {} KiB groups",
        container.group_size() / 1024
    );
    for s in container.sections() {
        println!(
            "{:<9} codec={:<3} {:>10} B  blake3={}  {}",
            s.kind.label(),
            s.codec,
            s.data.len(),
            hex_prefix(&s.root, 8),
            s.name
        );
    }
    println!(
        "Records       : {} nodes, {} vectors, {} edges, {} changes, {} form slots",
        container.nodes().count(),
        container.vectors().count(),
        container.edges().count(),
        container.changes().count(),
        container.form_slots().count()
    );
    Ok(())
}

fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes.iter().take(n).map(|b| format!("{b:02x}")).collect()
}

fn run_extract(file: &Path, output: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let container = Container::parse(&bytes).map_err(|e| e.to_string())?;
    fs::create_dir_all(output).map_err(|e| format!("Cannot create {}: {e}", output.display()))?;
    for s in container.sections() {
        // Keep only the last path component so a section name cannot escape the output directory.
        let safe = Path::new(s.name)
            .file_name()
            .ok_or_else(|| format!("Unsafe section name: {:?}", s.name))?;
        let dest = output.join(safe);
        fs::write(&dest, s.data).map_err(|e| format!("Cannot write {}: {e}", dest.display()))?;
        println!("Extracted {}", dest.display());
    }
    Ok(())
}

fn main() {
    let matches = Command::new("kog")
        .version(env!("CARGO_PKG_VERSION"))
        .about("KOG3 section container: bundle, list and extract typed, checksummed media")
        .subcommand_required(true)
        .subcommand(
            Command::new("bundle")
                .about("Embed files into a KOG3 container")
                .arg(
                    Arg::new("files")
                        .required(true)
                        .num_args(1..)
                        .help("Files to embed"),
                )
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Output .kog file path"),
                ),
        )
        .subcommand(
            Command::new("list")
                .about("List the sections of a KOG3 container (validates bounds and checksums)")
                .arg(
                    Arg::new("file")
                        .required(true)
                        .help("Path to the KOG3 .kog file"),
                ),
        )
        .subcommand(
            Command::new("extract")
                .about("Extract the sections of a KOG3 container into a directory")
                .arg(
                    Arg::new("file")
                        .required(true)
                        .help("Path to the KOG3 .kog file"),
                )
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Destination directory"),
                ),
        )
        .get_matches();

    match matches.subcommand() {
        Some(("bundle", sub)) => {
            let files: Vec<PathBuf> = sub
                .get_many::<String>("files")
                .expect("files required")
                .map(PathBuf::from)
                .collect();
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
        _ => unreachable!(),
    }
}
