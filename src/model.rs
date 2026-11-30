use std::fmt;

/// Marges d'impression en millimètres (adaptées à la reliure intérieure/extérieure).
#[derive(Debug, Clone, PartialEq)]
pub struct MarginConfig {
    pub inside_mm: f32,
    pub outside_mm: f32,
    pub top_mm: f32,
    pub bottom_mm: f32,
}

impl Default for MarginConfig {
    fn default() -> Self {
        Self {
            inside_mm: 20.0,
            outside_mm: 16.0,
            top_mm: 18.0,
            bottom_mm: 18.0,
        }
    }
}

/// Profil typographique et éditorial sauvegardable (`.kogstyle`) pour l'impression.
#[derive(Debug, Clone, PartialEq)]
pub struct PrintProfile {
    pub name: String,
    pub paper: String,        // ex: "a5", "a4", "us-letter", "148mm x 210mm"
    pub font_family: String,  // ex: "Libertinus Serif", "New Computer Modern", "DejaVu Sans"
    pub font_size_pt: f32,    // ex: 10.5, 12.0 (grands caractères)
    pub line_leading_em: f32, // interlignage, ex: 0.65
    pub lang: String,         // ex: "fr", "en", "es", "auto"
    pub justify: bool,
    pub accent_hex: String, // couleur d'accent des encadrés, ex: "#4F46E5"
    pub margins: MarginConfig,
}

impl Default for PrintProfile {
    fn default() -> Self {
        Self {
            name: "Standard A5".to_string(),
            paper: "a5".to_string(),
            font_family: "Libertinus Serif".to_string(),
            font_size_pt: 10.5,
            line_leading_em: 0.65,
            lang: "en".to_string(),
            justify: true,
            accent_hex: "#4F46E5".to_string(),
            margins: MarginConfig::default(),
        }
    }
}

/// Un pont sémantique ou familial reliant cette leçon à un autre concept du Knowledge Tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KogBridge {
    /// Identifiant ou nom du concept cible (ex: "harmonie", "family")
    pub target: String,
    /// Explication courte du lien
    pub note: String,
}

/// Une fiche de connaissance autonome au format `.kog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KogLesson {
    pub slug: String,
    pub title: String,
    pub family: String,
    pub level: String,
    pub roots: Vec<String>,
    pub essence: String,
    pub example: String,
    pub bridges: Vec<KogBridge>,
    pub question: String,
}

impl KogLesson {
    pub fn new(slug: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            slug: slug.into(),
            title: title.into(),
            family: "Sanctuary of House Ki".to_string(),
            level: "Progressif (5 min)".to_string(),
            roots: Vec::new(),
            essence: String::new(),
            example: String::new(),
            bridges: Vec::new(),
            question: String::new(),
        }
    }
}

/// Un manifeste de livre familial au format `.kogbook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KogBook {
    pub slug: String,
    pub title: String,
    pub subtitle: String,
    pub family: String,
    pub commission: String,
    pub chapters: Vec<String>,
}

/// Erreurs de lecture d'un fichier `.kog` ou `.kogbook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    MissingHeader(&'static str),
    InvalidBridge { line: usize, content: String },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::MissingHeader(field) => {
                write!(f, "En-tête obligatoire manquant : @{field}")
            }
            ParseError::InvalidBridge { line, content } => {
                write!(
                    f,
                    "Pont invalide ligne {line} ('{content}'), attendu : -> [cible] : note"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}
