use clap::{Arg, Command};
use kog::{KogBook, KogLesson, PrintProfile};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as SysCommand;

fn cli() -> Command {
    Command::new("kog")
        .about("Kōgnitara Open Guide (.kog / .kogbook) validator and print compiler")
        .version(env!("CARGO_PKG_VERSION"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("check")
                .about("Validate the syntax of a .kog lesson or .kogbook manifest")
                .arg(
                    Arg::new("input")
                        .required(true)
                        .help("Path to .kog or .kogbook file"),
                ),
        )
        .subcommand(
            Command::new("md")
                .about("Render a .kog lesson to Markdown")
                .arg(Arg::new("input").required(true).help("Path to .kog file"))
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .help("Optional output .md file (prints to stdout if omitted)"),
                ),
        )
        .subcommand(
            Command::new("pdf")
                .about("Compile a .kog lesson or .kogbook book into a print-ready PDF via Typst")
                .arg(
                    Arg::new("input")
                        .required(true)
                        .help("Path to .kog or .kogbook file"),
                )
                .arg(
                    Arg::new("output")
                        .short('o')
                        .long("output")
                        .help("Output .pdf path (defaults to <input>.pdf)"),
                )
                .arg(
                    Arg::new("style")
                        .short('s')
                        .long("style")
                        .help("Path to a .kogstyle typographic profile"),
                )
                .arg(
                    Arg::new("keep-typ")
                        .long("keep-typ")
                        .action(clap::ArgAction::SetTrue)
                        .help("Keep the intermediate .typ source file"),
                ),
        )
        .subcommand(
            Command::new("style")
                .about("Manage reusable typographic print profiles (.kogstyle)")
                .subcommand_required(true)
                .subcommand(
                    Command::new("init")
                        .about("Generate a .kogstyle profile file")
                        .arg(
                            Arg::new("output")
                                .required(true)
                                .help("Output .kogstyle path"),
                        )
                        .arg(Arg::new("name").long("name").default_value("Standard A5"))
                        .arg(Arg::new("paper").long("paper").default_value("a5"))
                        .arg(
                            Arg::new("font")
                                .long("font")
                                .default_value("Libertinus Serif"),
                        )
                        .arg(Arg::new("size").long("size").default_value("10.5"))
                        .arg(Arg::new("leading").long("leading").default_value("0.65"))
                        .arg(Arg::new("lang").long("lang").default_value("auto"))
                        .arg(Arg::new("accent").long("accent").default_value("#4F46E5")),
                ),
        )
}

fn load_profile(style_path: Option<&String>) -> Result<PrintProfile, String> {
    match style_path {
        Some(p) => {
            let raw = fs::read_to_string(p)
                .map_err(|e| format!("Cannot read style profile '{p}': {e}"))?;
            Ok(PrintProfile::from_kogstyle(&raw))
        }
        None => Ok(PrintProfile::default()),
    }
}

fn render_typst_source(input_path: &Path, profile: &PrintProfile) -> Result<String, String> {
    let raw = fs::read_to_string(input_path)
        .map_err(|e| format!("Cannot read '{}': {e}", input_path.display()))?;

    let ext = input_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if ext.eq_ignore_ascii_case("kogbook") {
        let book = KogBook::from_kogbook(&raw).map_err(|e| e.to_string())?;
        let base_dir = input_path.parent().unwrap_or_else(|| Path::new("."));
        let mut lessons = Vec::with_capacity(book.chapters.len());

        for ch_rel in &book.chapters {
            let ch_path = base_dir.join(ch_rel);
            let ch_raw = fs::read_to_string(&ch_path)
                .map_err(|e| format!("Cannot read chapter '{}': {e}", ch_path.display()))?;
            let lesson = KogLesson::from_kog(&ch_raw)
                .map_err(|e| format!("Error in chapter '{}': {e}", ch_path.display()))?;
            lessons.push(lesson);
        }

        Ok(book.to_typst_book(&lessons, profile))
    } else {
        let lesson = KogLesson::from_kog(&raw).map_err(|e| e.to_string())?;
        Ok(lesson.to_typst_document(profile))
    }
}

fn run() -> Result<(), String> {
    let matches = cli().get_matches();

    match matches.subcommand() {
        Some(("check", sub)) => {
            let input = Path::new(sub.get_one::<String>("input").unwrap());
            let profile = PrintProfile::default();
            let _ = render_typst_source(input, &profile)?;
            println!("✓ Valid: {}", input.display());
        }
        Some(("md", sub)) => {
            let input = Path::new(sub.get_one::<String>("input").unwrap());
            let raw = fs::read_to_string(input)
                .map_err(|e| format!("Cannot read '{}': {e}", input.display()))?;
            let lesson = KogLesson::from_kog(&raw).map_err(|e| e.to_string())?;
            let md = lesson.to_markdown();

            if let Some(out_path) = sub.get_one::<String>("output") {
                fs::write(out_path, md).map_err(|e| format!("Cannot write '{out_path}': {e}"))?;
                println!("✓ Wrote Markdown to {out_path}");
            } else {
                print!("{md}");
            }
        }
        Some(("pdf", sub)) => {
            let input = Path::new(sub.get_one::<String>("input").unwrap());
            let profile = load_profile(sub.get_one::<String>("style"))?;
            let typ_source = render_typst_source(input, &profile)?;

            let pdf_path: PathBuf = match sub.get_one::<String>("output") {
                Some(o) => PathBuf::from(o),
                None => input.with_extension("pdf"),
            };
            let typ_path = pdf_path.with_extension("typ");

            fs::write(&typ_path, &typ_source)
                .map_err(|e| format!("Cannot write '{}': {e}", typ_path.display()))?;

            let status = SysCommand::new("typst")
                .arg("compile")
                .arg(&typ_path)
                .arg(&pdf_path)
                .status()
                .map_err(|e| format!("Failed to run 'typst' (is it installed?): {e}"))?;

            if !sub.get_flag("keep-typ") {
                let _ = fs::remove_file(&typ_path);
            }

            if !status.success() {
                return Err(format!("Typst compilation failed with status {status}"));
            }

            println!(
                "✓ Compiled {} using style '{}' ({}, {}pt)",
                pdf_path.display(),
                profile.name,
                profile.font_family,
                profile.font_size_pt
            );
        }
        Some(("style", sub)) => match sub.subcommand() {
            Some(("init", s)) => {
                let out_path = s.get_one::<String>("output").unwrap();
                let mut profile = PrintProfile::default();
                profile.name = s.get_one::<String>("name").unwrap().clone();
                profile.paper = s.get_one::<String>("paper").unwrap().clone();
                profile.font_family = s.get_one::<String>("font").unwrap().clone();
                profile.lang = s.get_one::<String>("lang").unwrap().clone();
                profile.accent_hex = s.get_one::<String>("accent").unwrap().clone();

                if let Ok(sz) = s.get_one::<String>("size").unwrap().parse::<f32>() {
                    profile.font_size_pt = sz;
                }
                if let Ok(ld) = s.get_one::<String>("leading").unwrap().parse::<f32>() {
                    profile.line_leading_em = ld;
                }

                fs::write(out_path, profile.to_kogstyle())
                    .map_err(|e| format!("Cannot write '{out_path}': {e}"))?;
                println!("✓ Saved print profile to {out_path}");
            }
            _ => unreachable!(),
        },
        _ => unreachable!(),
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("× {err}");
        std::process::exit(1);
    }
}
