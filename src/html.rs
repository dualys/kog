use crate::model::{KogBook, KogLesson};
extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};

const READER_CSS: &str = include_str!("assets/reader.css");
const READER_JS: &str = include_str!("assets/reader.js");
const TEMPLATE_HTML: &str = include_str!("assets/index.html");

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn spark_sentence(text: &str) -> String {
    let trimmed = text.trim();
    if let Some(idx) = trimmed.find(['.', '!', '?']) {
        let end = idx + trimmed[idx..].chars().next().map_or(1, char::len_utf8);
        return trimmed[..end].to_string();
    }
    trimmed.chars().take(120).collect()
}

pub fn render_book_html(book: &KogBook, chapters: &[KogLesson]) -> String {
    let mut chapters_html = String::new();
    let mut toc_html = String::new();

    for (idx, lesson) in chapters.iter().enumerate() {
        let num = idx + 1;
        let title_esc = escape_html(&lesson.title);
        let essence_esc = escape_html(&lesson.essence);
        let spark_esc = escape_html(&spark_sentence(&lesson.essence));
        let example_esc = escape_html(&lesson.example);
        let question_esc = escape_html(&lesson.question);
        let slug_esc = escape_html(&lesson.slug);
        let roots_inline = if lesson.roots.is_empty() {
            String::from("Sanctuaire")
        } else {
            escape_html(&lesson.roots.join(", "))
        };

        let depth_score: u8 = match lesson.essence.len() {
            0..=150 => 3,
            151..=450 => 5,
            451..=1200 => 6,
            _ => 8,
        };

        let mut roots_html = String::new();
        for r in &lesson.roots {
            roots_html.push_str(&format!("<span class=\"tag\">{}</span>", escape_html(r)));
        }

        toc_html.push_str(&format!(
            "<li><a href=\"#ch-{num}\"><span class=\"num\">{num:02}</span> {title_esc}</a></li>\n"
        ));

        let example_block = if lesson.example.trim().is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"box box-example depth-block\" data-min-depth=\"4\">
                    <div class=\"box-label\">Exemple concret &amp; Analogie (Niveau 4+)</div>
                    <p>{example_esc}</p>
                </div>"
            )
        };

        let question_block = if lesson.question.trim().is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"box box-socratic depth-block\" data-min-depth=\"6\">
                    <div class=\"box-label\">Défi Socratique &amp; Photosynthèse (Règle des 72 caractères)</div>
                    <p class=\"q-text\">{question_esc}</p>
                    <textarea class=\"kof-input\" data-slug=\"{slug_esc}\" rows=\"2\" placeholder=\"Écris ta réflexion (minimum 72 caractères pour nourrir les racines)...\"></textarea>
                    <div class=\"kof-bar\">
                        <span class=\"char-count\">0 / 72 caractères</span>
                        <button type=\"button\" class=\"btn-photo\" onclick=\"harvestLight(this, '{slug_esc}')\">&#9728; Déposer la lumière</button>
                    </div>
                </div>"
            )
        };

        chapters_html.push_str(&format!(
            "<article class=\"chapter\" id=\"ch-{num}\" data-chapter-depth=\"{depth_score}\">
                <header class=\"ch-head\">
                    <span class=\"ch-badge\">Chapitre {num} &bull; Profondeur {depth_score}/9</span>
                    <h2>{title_esc}</h2>
                    <div class=\"tags\">{roots_html}</div>
                </header>
                <section class=\"track track-yang active\">
                    <div class=\"spark-view depth-only-low\">
                        <p class=\"spark\">{spark_esc}</p>
                    </div>
                    <div class=\"full-view depth-block\" data-min-depth=\"3\">
                        <p class=\"essence\">{essence_esc}</p>
                    </div>
                    {example_block}
                    {question_block}
                </section>
                <section class=\"track track-genese\">
                    <div class=\"box box-genese\">
                        <div class=\"box-label\">&#9194; Piste Genèse (REW) — Racines &amp; Axiomes du Sanctuaire</div>
                        <p>Ce chapitre s'enracine dans : <strong>{roots_inline}</strong>.</p>
                        <p>Identifiant canonique : <code>{slug_esc}.kog</code> (Graine immuable KOG4.1-Turbo).</p>
                    </div>
                </section>
                <section class=\"track track-yin\">
                    <div class=\"box box-yin\">
                        <div class=\"box-label\">&#9775; Piste Ombre (YIN) — Contrepoint, Limites &amp; Vigilance</div>
                        <p>Toute synthèse choisit un angle. Quelles nuances historiques, exceptions ou silences restent à explorer autour de <strong>{title_esc}</strong> ?</p>
                    </div>
                </section>
                <section class=\"track track-horizon\">
                    <div class=\"box box-horizon\">
                        <div class=\"box-label\">&#9193; Piste Horizon (FF) — Laboratoire &amp; Prochaines Explorations</div>
                        <p>Pistes ouvertes pour prolonger <strong>{title_esc}</strong> vers le niveau 9 (Laboratoire) ou générer une variante <code>.kox</code>.</p>
                    </div>
                </section>
            </article>\n"
        ));
    }

    TEMPLATE_HTML
        .replace("{{STYLE}}", READER_CSS)
        .replace("{{SCRIPT}}", READER_JS)
        .replace("{{TITLE}}", &escape_html(&book.title))
        .replace("{{SUBTITLE}}", &escape_html(&book.subtitle))
        .replace("{{FAMILY}}", &escape_html(&book.family))
        .replace("{{COMMISSION}}", &escape_html(&book.commission))
        .replace("{{CHAPTER_COUNT}}", &chapters.len().to_string())
        .replace("{{TOC}}", &toc_html)
        .replace("{{CHAPTERS}}", &chapters_html)
}
