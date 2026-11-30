use crate::model::{KogBook, KogLesson, PrintProfile};

fn escape_typst(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '#' | '$' | '*' | '_' | '`' | '<' | '>' | '@' | '\\' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

impl KogLesson {
    /// Génère le corps Typst d'une leçon avec la couleur d'accent du profil.
    /// Génère le corps Typst d'une leçon avec la couleur d'accent du profil.
    pub fn to_typst_section(&self, chapter_num: Option<usize>, profile: &PrintProfile) -> String {
        let mut out = String::new();

        if let Some(num) = chapter_num {
            out.push_str(&format!(
                "= Chapitre {} — {}\n\n",
                num,
                escape_typst(&self.title)
            ));
        } else {
            out.push_str(&format!("= {}\n\n", escape_typst(&self.title)));
        }

        if !self.roots.is_empty() {
            let tag_size = (profile.font_size_pt * 0.8).max(7.5);
            let tags: Vec<String> = self
                .roots
                .iter()
                .map(|r| {
                    format!(
                        "#box(inset: (x: 6pt, y: 3pt), radius: 3pt, fill: luma(240))[#text(size: {tag_size}pt)[{}]]",
                        escape_typst(r)
                    )
                })
                .collect();
            out.push_str(&format!("{}\n\n", tags.join(" ")));
        }

        if !self.essence.is_empty() {
            out.push_str("== Essence\n\n");
            out.push_str(&escape_typst(&self.essence));
            out.push_str("\n\n");
        }

        if !self.example.is_empty() {
            let trimmed_hex = profile.accent_hex.trim();
            let accent = if trimmed_hex.starts_with('#') {
                trimmed_hex.to_string()
            } else {
                format!("#{trimmed_hex}")
            };

            out.push_str(&format!(
                "#block(width: 100%, inset: 12pt, radius: 4pt, fill: rgb(\"#F6F7F9\"), stroke: (left: 2.5pt + rgb(\"{}\")))[\n",
                accent
            ));
            out.push_str("  *Exemple concret* \\\n  ");
            out.push_str(&escape_typst(&self.example));
            out.push_str("\n]\n\n");
        }

        if !self.bridges.is_empty() {
            out.push_str("== Ponts avec le Sanctuaire\n\n");
            for b in &self.bridges {
                out.push_str(&format!(
                    "- *[{}]* : {}\n",
                    escape_typst(&b.target),
                    escape_typst(&b.note)
                ));
            }
            out.push('\n');
        }

        if !self.question.is_empty() {
            out.push_str("#block(width: 100%, inset: 12pt, radius: 4pt, fill: rgb(\"#FFFBEB\"), stroke: (left: 2.5pt + rgb(\"#D97706\")))[\n");
            out.push_str("  *Question pour la famille* \\\n  _");
            out.push_str(&escape_typst(&self.question));
            out.push_str("_\n]\n\n");
        }

        out
    }

    /// Génère un document Typst autonome selon le `PrintProfile` choisi.
    pub fn to_typst_document(&self, profile: &PrintProfile) -> String {
        let mut out = typst_preamble(&self.title, &self.family, profile);
        out.push_str(&self.to_typst_section(None, profile));
        out
    }

    /// Traduit la fiche `.kog` vers un Markdown propre (pour le terminal `klm man` ou le web).
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# {}\n\n", self.title));

        let mut meta = Vec::new();
        if !self.family.is_empty() {
            meta.push(format!("**Sanctuaire :** {}", self.family));
        }
        if !self.level.is_empty() {
            meta.push(format!("**Rythme :** {}", self.level));
        }
        if !self.roots.is_empty() {
            meta.push(format!("**Racines :** {}", self.roots.join(", ")));
        }
        if !meta.is_empty() {
            out.push_str(&meta.join(" · "));
            out.push_str("\n\n---\n\n");
        }

        if !self.essence.is_empty() {
            out.push_str("## Essence\n\n");
            out.push_str(&self.essence);
            out.push_str("\n\n");
        }

        if !self.example.is_empty() {
            out.push_str("## Exemple concret\n\n");
            out.push_str(&self.example);
            out.push_str("\n\n");
        }

        if !self.bridges.is_empty() {
            out.push_str("## Ponts dans l'Arbre de Connaissance\n\n");
            for b in &self.bridges {
                out.push_str(&format!("- **[{}]** : {}\n", b.target, b.note));
            }
            out.push('\n');
        }

        if !self.question.is_empty() {
            out.push_str("## Méditation & Question\n\n");
            out.push_str(&format!("> {}\n", self.question));
        }

        out
    }
}

impl KogBook {
    /// Assemble un livre complet Typst selon le `PrintProfile` choisi.
    pub fn to_typst_book(&self, lessons: &[KogLesson], profile: &PrintProfile) -> String {
        let mut out = typst_preamble(&self.title, &self.family, profile);
        let h1_size = profile.font_size_pt * 2.2;
        let sub_size = profile.font_size_pt * 1.25;

        out.push_str("#align(center + horizon)[\n");
        out.push_str(&format!(
            "  #text(size: 11pt, fill: luma(100))[{}]\n  #v(1.2em)\n",
            escape_typst(&self.family)
        ));
        out.push_str(&format!(
            "  #text(size: {h1_size}pt, weight: \"bold\")[{}]\n",
            escape_typst(&self.title)
        ));
        if !self.subtitle.is_empty() {
            out.push_str(&format!(
                "  #v(0.6em)\n  #text(size: {sub_size}pt, style: \"italic\", fill: luma(80))[{}]\n",
                escape_typst(&self.subtitle)
            ));
        }
        if !self.commission.is_empty() {
            out.push_str(&format!(
                "  #v(2em)\n  #block(width: 80%, inset: 10pt, stroke: 0.5pt + luma(180))[\n    #text(size: 9.5pt, fill: luma(90))[{}]\n  ]\n",
                escape_typst(&self.commission)
            ));
        }
        out.push_str("]\n#pagebreak()\n\n");

        out.push_str("#outline(indent: auto)\n#pagebreak()\n\n");

        for (idx, lesson) in lessons.iter().enumerate() {
            out.push_str(&lesson.to_typst_section(Some(idx + 1), profile));
            if idx + 1 < lessons.len() {
                out.push_str("#pagebreak()\n\n");
            }
        }

        out
    }
}

fn typst_preamble(title: &str, family: &str, profile: &PrintProfile) -> String {
    let lang_attr = if profile.lang.eq_ignore_ascii_case("auto") || profile.lang.trim().is_empty() {
        String::new()
    } else {
        format!(", lang: \"{}\"", escape_typst(profile.lang.trim()))
    };

    let h1_pt = profile.font_size_pt * 1.5;
    let h2_pt = profile.font_size_pt * 1.15;

    format!(
        r##"#set page(
  paper: "{}",
  margin: (inside: {}mm, outside: {}mm, top: {}mm, bottom: {}mm),
  header: context {{
    if counter(page).get().first() > 1 [
      #set text(size: 8pt, fill: luma(120))
      {} #h(1fr) {}
    ]
  }},
  footer: context {{
    set text(size: 8.5pt, fill: luma(110))
    align(center)[— #counter(page).display() —]
  }}
)
#set text(font: ("{}", "Libertinus Serif"), size: {}pt{})
#set par(justify: {}, leading: {}em)
#show heading.where(level: 1): set text(size: {}pt, weight: "bold")
#show heading.where(level: 2): set text(size: {}pt, weight: "semibold", fill: rgb("#1E293B"))

"##,
        escape_typst(&profile.paper),
        profile.margins.inside_mm,
        profile.margins.outside_mm,
        profile.margins.top_mm,
        profile.margins.bottom_mm,
        escape_typst(family),
        escape_typst(title),
        escape_typst(&profile.font_family),
        profile.font_size_pt,
        lang_attr,
        profile.justify,
        profile.line_leading_em,
        h1_pt,
        h2_pt,
    )
}
