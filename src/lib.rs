pub mod codec;
pub mod container;
pub mod export;
pub mod model;
pub use model::{KogBook, KogBridge, KogLesson, MarginConfig, ParseError, PrintProfile};
pub mod binary;
pub mod html;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_lesson_kog() {
        let mut lesson = KogLesson::new("contrepoint", "L'Art du Contrepoint");
        lesson.family = "Sanctuary of House Ki".into();
        lesson.roots = vec!["harmonie".into(), "rythme".into()];
        lesson.essence = "Faire chanter plusieurs voix indépendantes ensemble.".into();
        lesson.example = "Deux marcheurs avançant à des pas différents mais accordés.".into();
        lesson.bridges.push(KogBridge {
            target: "family".into(),
            note: "Chacun parle avec sa propre voix sans couvrir l'autre.".into(),
        });
        lesson.question = "Comment ajouter une seconde voix sans imiter la première ?".into();

        let encoded = lesson.to_kog();
        let decoded = KogLesson::from_kog(&encoded).expect("valid .kog");
        assert_eq!(lesson, decoded);
    }

    #[test]
    fn roundtrip_book_kogbook() {
        let book = KogBook {
            slug: "bach-contrepoint".into(),
            title: "Harmonie et Contrepoint selon Bach".into(),
            subtitle: "Cahier d'étude du Sanctuaire".into(),
            family: "Sanctuary of House Ki".into(),
            commission: "Apprendre l'harmonie et le contrepoint vus par Bach".into(),
            chapters: vec!["01-tonalite.kog".into(), "02-contrepoint.kog".into()],
        };

        let encoded = book.to_kogbook();
        let decoded = KogBook::from_kogbook(&encoded).expect("valid .kogbook");
        assert_eq!(book, decoded);
    }
}
