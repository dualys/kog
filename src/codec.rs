use crate::model::{KogBook, KogBridge, KogLesson, ParseError};

use crate::model::{MarginConfig, PrintProfile};

impl PrintProfile {
    /// Sérialise le profil typographique vers un fichier `.kogstyle` lisible et éditable.
    pub fn to_kogstyle(&self) -> String {
        format!(
            "@style {}\n@paper {}\n@font {}\n@size {}\n@leading {}\n@lang {}\n@justify {}\n@accent {}\n@margins {}, {}, {}, {}\n",
            self.name.trim(),
            self.paper.trim(),
            self.font_family.trim(),
            self.font_size_pt,
            self.line_leading_em,
            self.lang.trim(),
            self.justify,
            self.accent_hex.trim(),
            self.margins.inside_mm,
            self.margins.outside_mm,
            self.margins.top_mm,
            self.margins.bottom_mm,
        )
    }

    /// Relit un fichier `.kogstyle` (utilise les valeurs par défaut pour tout champ absent).
    pub fn from_kogstyle(input: &str) -> Self {
        let mut profile = Self::default();

        for raw_line in input.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || !trimmed.starts_with('@') {
                continue;
            }
            let (key, val) = trimmed[1..]
                .split_once(char::is_whitespace)
                .unwrap_or((&trimmed[1..], ""));
            let val = val.trim();

            match key {
                "style" if !val.is_empty() => profile.name = val.to_string(),
                "paper" if !val.is_empty() => profile.paper = val.to_string(),
                "font" if !val.is_empty() => profile.font_family = val.to_string(),
                "size" => {
                    if let Ok(v) = val.parse::<f32>()
                        && v > 5.0
                    {
                        profile.font_size_pt = v;
                    }
                }
                "leading" => {
                    if let Ok(v) = val.parse::<f32>()
                        && v > 0.1
                    {
                        profile.line_leading_em = v;
                    }
                }
                "lang" if !val.is_empty() => profile.lang = val.to_string(),
                "justify" => profile.justify = val.eq_ignore_ascii_case("true"),
                "accent" if !val.is_empty() => profile.accent_hex = val.to_string(),
                "margins" => {
                    let nums: Vec<f32> = val
                        .split(',')
                        .filter_map(|s| s.trim().parse::<f32>().ok())
                        .collect();
                    if nums.len() == 4 {
                        profile.margins = MarginConfig {
                            inside_mm: nums[0],
                            outside_mm: nums[1],
                            top_mm: nums[2],
                            bottom_mm: nums[3],
                        };
                    }
                }
                _ => {}
            }
        }

        profile
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Section {
    None,
    Essence,
    Example,
    Bridge,
    Question,
}

impl KogLesson {
    /// Sérialise la leçon vers le format texte pur `.kog`.
    pub fn to_kog(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("@lesson {}\n", self.slug.trim()));
        out.push_str(&format!("@title {}\n", self.title.trim()));
        if !self.family.trim().is_empty() {
            out.push_str(&format!("@family {}\n", self.family.trim()));
        }
        if !self.level.trim().is_empty() {
            out.push_str(&format!("@level {}\n", self.level.trim()));
        }
        if !self.roots.is_empty() {
            out.push_str(&format!("@roots {}\n", self.roots.join(", ")));
        }

        if !self.essence.trim().is_empty() {
            out.push_str("\n:: ESSENCE\n");
            out.push_str(self.essence.trim());
            out.push('\n');
        }

        if !self.example.trim().is_empty() {
            out.push_str("\n:: EXEMPLE\n");
            out.push_str(self.example.trim());
            out.push('\n');
        }

        if !self.bridges.is_empty() {
            out.push_str("\n:: PONT\n");
            for b in &self.bridges {
                out.push_str(&format!("-> [{}] : {}\n", b.target.trim(), b.note.trim()));
            }
        }

        if !self.question.trim().is_empty() {
            out.push_str("\n:: QUESTION\n");
            out.push_str(self.question.trim());
            out.push('\n');
        }

        out
    }

    /// Analyse un texte `.kog` en une structure `KogLesson`.
    pub fn from_kog(input: &str) -> Result<Self, ParseError> {
        let mut slug = String::new();
        let mut title = String::new();
        let mut family = String::new();
        let mut level = String::new();
        let mut roots = Vec::new();

        let mut essence_lines = Vec::new();
        let mut example_lines = Vec::new();
        let mut bridges = Vec::new();
        let mut question_lines = Vec::new();

        let mut section = Section::None;

        for (idx, raw_line) in input.lines().enumerate() {
            let line_num = idx + 1;
            let trimmed = raw_line.trim();

            if trimmed.starts_with('#') {
                continue;
            }

            if section == Section::None && trimmed.starts_with('@') {
                let (key, val) = trimmed[1..]
                    .split_once(char::is_whitespace)
                    .unwrap_or((&trimmed[1..], ""));
                let val = val.trim();
                match key {
                    "lesson" => slug = val.to_string(),
                    "title" => title = val.to_string(),
                    "family" => family = val.to_string(),
                    "level" => level = val.to_string(),
                    "roots" => {
                        roots = val
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect();
                    }
                    _ => {}
                }
                continue;
            }

            if let Some(sec_name) = trimmed.strip_prefix("::") {
                section = match sec_name.trim().to_uppercase().as_str() {
                    "ESSENCE" => Section::Essence,
                    "EXEMPLE" | "EXAMPLE" => Section::Example,
                    "PONT" | "BRIDGE" | "PONTS" => Section::Bridge,
                    "QUESTION" => Section::Question,
                    _ => Section::None,
                };
                continue;
            }

            match section {
                Section::None => {}
                Section::Essence => essence_lines.push(raw_line.trim_end()),
                Section::Example => example_lines.push(raw_line.trim_end()),
                Section::Question => question_lines.push(raw_line.trim_end()),
                Section::Bridge => {
                    if trimmed.is_empty() {
                        continue;
                    }
                    let rest = trimmed
                        .strip_prefix("->")
                        .ok_or_else(|| ParseError::InvalidBridge {
                            line: line_num,
                            content: trimmed.to_string(),
                        })?
                        .trim();

                    let (target_part, note_part) =
                        rest.split_once(':')
                            .ok_or_else(|| ParseError::InvalidBridge {
                                line: line_num,
                                content: trimmed.to_string(),
                            })?;

                    let target = target_part
                        .trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .trim();

                    if target.is_empty() {
                        return Err(ParseError::InvalidBridge {
                            line: line_num,
                            content: trimmed.to_string(),
                        });
                    }

                    bridges.push(KogBridge {
                        target: target.to_string(),
                        note: note_part.trim().to_string(),
                    });
                }
            }
        }

        if slug.is_empty() {
            return Err(ParseError::MissingHeader("lesson"));
        }
        if title.is_empty() {
            return Err(ParseError::MissingHeader("title"));
        }

        Ok(Self {
            slug,
            title,
            family,
            level,
            roots,
            essence: essence_lines.join("\n").trim().to_string(),
            example: example_lines.join("\n").trim().to_string(),
            bridges,
            question: question_lines.join("\n").trim().to_string(),
        })
    }
}

impl KogBook {
    /// Sérialise le manifeste de livre vers `.kogbook`.
    pub fn to_kogbook(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("@book {}\n", self.slug.trim()));
        out.push_str(&format!("@title {}\n", self.title.trim()));
        if !self.subtitle.trim().is_empty() {
            out.push_str(&format!("@subtitle {}\n", self.subtitle.trim()));
        }
        if !self.family.trim().is_empty() {
            out.push_str(&format!("@family {}\n", self.family.trim()));
        }
        if !self.commission.trim().is_empty() {
            out.push_str(&format!("@commission {}\n", self.commission.trim()));
        }
        out.push_str("\n:: CHAPTERS\n");
        for ch in &self.chapters {
            out.push_str(&format!("- {}\n", ch.trim()));
        }
        out
    }

    /// Analyse un manifeste `.kogbook`.
    pub fn from_kogbook(input: &str) -> Result<Self, ParseError> {
        let mut slug = String::new();
        let mut title = String::new();
        let mut subtitle = String::new();
        let mut family = String::new();
        let mut commission = String::new();
        let mut chapters = Vec::new();
        let mut in_chapters = false;

        for raw_line in input.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with("::") {
                in_chapters = trimmed[2..].trim().eq_ignore_ascii_case("CHAPTERS");
                continue;
            }
            if !in_chapters && trimmed.starts_with('@') {
                let (key, val) = trimmed[1..]
                    .split_once(char::is_whitespace)
                    .unwrap_or((&trimmed[1..], ""));
                let val = val.trim();
                match key {
                    "book" => slug = val.to_string(),
                    "title" => title = val.to_string(),
                    "subtitle" => subtitle = val.to_string(),
                    "family" => family = val.to_string(),
                    "commission" => commission = val.to_string(),
                    _ => {}
                }
            } else if in_chapters {
                let item = trimmed.trim_start_matches('-').trim();
                if !item.is_empty() {
                    chapters.push(item.to_string());
                }
            }
        }

        if slug.is_empty() {
            return Err(ParseError::MissingHeader("book"));
        }
        if title.is_empty() {
            return Err(ParseError::MissingHeader("title"));
        }

        Ok(Self {
            slug,
            title,
            subtitle,
            family,
            commission,
            chapters,
        })
    }
}
