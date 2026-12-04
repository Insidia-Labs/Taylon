//! tree-sitter parsing.

use crate::enums::Language;

pub fn parse(language: Language, source: &str) -> Result<tree_sitter::Tree, String> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&language.grammar())
        .map_err(|e| format!("loading {language:?} grammar: {e}"))?;
    parser
        .parse(source, None)
        .ok_or_else(|| "parser returned no tree".to_string())
}
