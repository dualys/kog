use clap::{Arg, ArgAction, Command, value_parser};
use kog::container::{Container, ContainerBuilder, detect_from_extension};
use kog::crypto::{self, Key};
use kog::merge;
use kog::repair;
use std::fs;
use std::path::{Path, PathBuf};

fn read_optional_key(path: Option<&PathBuf>) -> Result<Option<Key>, String> {
    path.map(|p| read_key(p)).transpose()
}

fn read_key(path: &Path) -> Result<Key, String> {
    let bytes = fs::read(path).map_err(|e| format!("Cannot read key {}: {e}", path.display()))?;
    <Key>::try_from(bytes.as_slice()).map_err(|_| {
        format!(
            "Key file {} must hold exactly {} bytes",
            path.display(),
            crypto::KEY_LEN
        )
    })
}

fn run_bundle(
    files: &[PathBuf],
    output: &Path,
    erasure: bool,
    group_log2: u8,
    key: Option<Key>,
    compress: bool,
) -> Result<(), String> {
    let mut builder = ContainerBuilder::new();
    builder
        .set_group_log2(group_log2)
        .set_erasure(erasure)
        .set_compression(compress);
    if let Some(key) = key {
        builder.set_key(key);
    }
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
        "Bundled {} files -> {} ({} bytes, KOG3, erasure {}, {} KiB groups)",
        files.len(),
        output.display(),
        blob.len(),
        if erasure { "6+2" } else { "off" },
        (1usize << group_log2) / 1024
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
    println!(
        "Encryption    : {}",
        if container.encrypted() {
            "XChaCha20-Poly1305 per group"
        } else {
            "none"
        }
    );
    println!(
        "Compression   : KPACK on {} of {} payloads",
        container
            .sections()
            .iter()
            .filter(|s| s.is_compressed())
            .count(),
        container.sections().len()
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

/// Checks the structure first, then every payload. Reports the first failure.
fn run_verify(file: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let container = Container::open(&bytes).map_err(|e| e.to_string())?;
    container.verify().map_err(|e| e.to_string())?;
    println!(
        "OK: {} sections verified (BLAKE3 trees{})",
        container.sections().len(),
        if container.erasure() {
            " and parity"
        } else {
            ""
        }
    );
    Ok(())
}

fn run_repair(file: &Path, output: &Path) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let (blob, report) = repair::repair(&bytes).map_err(|e| e.to_string())?;
    fs::write(output, &blob).map_err(|e| format!("Cannot write {}: {e}", output.display()))?;
    println!(
        "Repaired {} payload(s), {} already intact -> {}",
        report.repaired.len(),
        report.intact,
        output.display()
    );
    for name in &report.repaired {
        println!("  repaired {name}");
    }
    Ok(())
}

fn run_merge(left: &Path, right: &Path, output: &Path) -> Result<(), String> {
    let a = fs::read(left).map_err(|e| format!("Cannot read {}: {e}", left.display()))?;
    let b = fs::read(right).map_err(|e| format!("Cannot read {}: {e}", right.display()))?;
    let merged = merge::merge_files(&a, &b).map_err(|e| e.to_string())?;
    fs::write(output, &merged.bytes)
        .map_err(|e| format!("Cannot write {}: {e}", output.display()))?;
    println!(
        "Merged change logs: {} entries -> {} ({} bytes)",
        merged.changes,
        output.display(),
        merged.bytes.len()
    );
    Ok(())
}

fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes.iter().take(n).map(|b| format!("{b:02x}")).collect()
}

fn run_extract(file: &Path, output: &Path, key: Option<Key>) -> Result<(), String> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let container = Container::parse(&bytes).map_err(|e| e.to_string())?;
    fs::create_dir_all(output).map_err(|e| format!("Cannot create {}: {e}", output.display()))?;
    for s in container.sections() {
        // Keep only the last path component so a section name cannot escape the output directory.
        let safe = Path::new(s.name)
            .file_name()
            .ok_or_else(|| format!("Unsafe section name: {:?}", s.name))?;
        let dest = output.join(safe);
        if s.is_encrypted() && key.is_none() {
            return Err("the container is encrypted; pass --key-file".to_string());
        }
        let plain = s.contents(key.as_ref()).map_err(|e| e.to_string())?;
        fs::write(&dest, plain).map_err(|e| format!("Cannot write {}: {e}", dest.display()))?;
        println!("Extracted {}", dest.display());
    }
    Ok(())
}

fn main() {
    let matches = Command::new("kog")
        .version(env!("CARGO_PKG_VERSION"))
        .about("KOG3 section container: bundle, list, verify, repair and extract")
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
                )
                .arg(
                    Arg::new("erasure")
                        .long("erasure")
                        .action(ArgAction::SetTrue)
                        .help("Add Reed-Solomon 6+2 parity, so damage in up to two shards can be repaired"),
                )
                .arg(
                    Arg::new("group-log2")
                        .long("group-log2")
                        .value_parser(value_parser!(u8).range(10..=24))
                        .default_value("14")
                        .help("Integrity group size as log2 of bytes (10 to 24; 14 = 16 KiB)"),
                )
                .arg(
                    Arg::new("compress")
                        .long("compress")
                        .action(ArgAction::SetTrue)
                        .help("Store each payload as a KPACK recipe"),
                )
                .arg(
                    Arg::new("key-file")
                        .long("key-file")
                        .value_parser(value_parser!(PathBuf))
                        .help("Encrypt every payload with the 32-byte key in this file"),
                ),
        )
        .subcommand(
            Command::new("list")
                .about("List the sections of a KOG3 container (validates everything)")
                .arg(Arg::new("file").required(true).help("Path to the KOG3 .kog file")),
        )
        .subcommand(
            Command::new("verify")
                .about("Check the structure, then every payload against its BLAKE3 tree and parity")
                .arg(Arg::new("file").required(true).help("Path to the KOG3 .kog file")),
        )
        .subcommand(
            Command::new("repair")
                .about("Write a copy with damaged payloads repaired from their parity")
                .arg(Arg::new("file").required(true).help("Path to the damaged .kog file"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Output .kog file path"),
                ),
        )
        .subcommand(
            Command::new("merge")
                .about("Merge the change logs of two files that share a base")
                .arg(Arg::new("left").required(true).help("First .kog file"))
                .arg(Arg::new("right").required(true).help("Second .kog file"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .required(true)
                        .help("Output .kog file path"),
                ),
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
                )
                .arg(
                    Arg::new("key-file")
                        .long("key-file")
                        .value_parser(value_parser!(PathBuf))
                        .help("32-byte key, required to extract an encrypted container"),
                ),
        )
        .get_matches();

    let result = match matches.subcommand() {
        Some(("bundle", sub)) => {
            let files: Vec<PathBuf> = sub
                .get_many::<String>("files")
                .expect("files required")
                .map(PathBuf::from)
                .collect();
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            let erasure = sub.get_flag("erasure");
            let group_log2 = *sub.get_one::<u8>("group-log2").expect("default set");
            read_optional_key(sub.get_one::<PathBuf>("key-file")).and_then(|key| {
                run_bundle(
                    &files,
                    &output,
                    erasure,
                    group_log2,
                    key,
                    sub.get_flag("compress"),
                )
            })
        }
        Some(("list", sub)) => {
            let file = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            run_list(&file)
        }
        Some(("verify", sub)) => {
            let file = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            run_verify(&file)
        }
        Some(("repair", sub)) => {
            let file = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            run_repair(&file, &output)
        }
        Some(("merge", sub)) => {
            let left = PathBuf::from(sub.get_one::<String>("left").expect("left required"));
            let right = PathBuf::from(sub.get_one::<String>("right").expect("right required"));
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            run_merge(&left, &right, &output)
        }
        Some(("extract", sub)) => {
            let file = PathBuf::from(sub.get_one::<String>("file").expect("file required"));
            let output = PathBuf::from(sub.get_one::<String>("output").expect("output required"));
            read_optional_key(sub.get_one::<PathBuf>("key-file"))
                .and_then(|key| run_extract(&file, &output, key))
        }
        _ => unreachable!(),
    };
    if let Err(err) = result {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}
