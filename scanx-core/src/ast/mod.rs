use std::path::Path;
use tree_sitter::{Language, Parser};

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub name: String,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone)]
pub struct StringLiteral {
    pub value: String,
    pub line: u32,
}

#[derive(Debug, Clone)]
pub struct AstSummary {
    pub language: String,
    pub total_nodes: usize,
    pub functions: Vec<FunctionInfo>,
    pub imports: Vec<String>,
    pub string_literals: Vec<StringLiteral>,
}

impl AstSummary {
    pub fn to_prompt_context(&self) -> String {
        let mut out = format!("Language: {}\n", self.language);
        if !self.functions.is_empty() {
            out.push_str("Functions:\n");
            for f in &self.functions {
                out.push_str(&format!(
                    "  - {} (lines {}-{})\n",
                    f.name, f.start_line, f.end_line
                ));
            }
        }
        if !self.imports.is_empty() {
            out.push_str("Imports:\n");
            for i in &self.imports {
                out.push_str(&format!("  - {i}\n"));
            }
        }
        out
    }
}

pub fn detect_language(path: &Path) -> Option<(&'static str, Language)> {
    match path.extension()?.to_str()? {
        "rs" => Some(("rust", tree_sitter_rust::LANGUAGE.into())),
        "py" => Some(("python", tree_sitter_python::LANGUAGE.into())),
        "js" | "mjs" => Some(("javascript", tree_sitter_javascript::LANGUAGE.into())),
        "ts" => Some((
            "typescript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        )),
        "tsx" => Some(("tsx", tree_sitter_typescript::LANGUAGE_TSX.into())),
        _ => None,
    }
}

pub fn parse_file(source: &str, language: Language) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    parser.parse(source, None)
}

pub fn summarize(path: &Path, source: &str) -> AstSummary {
    let Some((lang_name, language)) = detect_language(path) else {
        return AstSummary {
            language: "unknown".to_string(),
            total_nodes: 0,
            functions: vec![],
            imports: vec![],
            string_literals: vec![],
        };
    };

    let Some(tree) = parse_file(source, language) else {
        return AstSummary {
            language: lang_name.to_string(),
            total_nodes: 0,
            functions: vec![],
            imports: vec![],
            string_literals: vec![],
        };
    };

    let root = tree.root_node();
    let mut functions = vec![];
    let mut imports = vec![];
    let mut string_literals = vec![];

    walk_node(
        root,
        source,
        &mut functions,
        &mut imports,
        &mut string_literals,
    );

    AstSummary {
        language: lang_name.to_string(),
        total_nodes: root.descendant_count(),
        functions,
        imports,
        string_literals,
    }
}

fn walk_node(
    node: tree_sitter::Node,
    source: &str,
    functions: &mut Vec<FunctionInfo>,
    imports: &mut Vec<String>,
    string_literals: &mut Vec<StringLiteral>,
) {
    match node.kind() {
        // Rust: function definitions
        "function_item" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = name_node
                    .utf8_text(source.as_bytes())
                    .unwrap_or("?")
                    .to_string();
                functions.push(FunctionInfo {
                    name,
                    start_line: node.start_position().row as u32 + 1,
                    end_line: node.end_position().row as u32 + 1,
                });
            }
        }
        // Rust: use declarations
        "use_declaration" => {
            let text = node
                .utf8_text(source.as_bytes())
                .unwrap_or("")
                .trim()
                .to_string();
            imports.push(text);
        }
        // Python: function definitions
        "function_definition" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = name_node
                    .utf8_text(source.as_bytes())
                    .unwrap_or("?")
                    .to_string();
                functions.push(FunctionInfo {
                    name,
                    start_line: node.start_position().row as u32 + 1,
                    end_line: node.end_position().row as u32 + 1,
                });
            }
        }
        // Python: import statements | JavaScript: ES6 import statements
        "import_statement" | "import_from_statement" => {
            let text = node
                .utf8_text(source.as_bytes())
                .unwrap_or("")
                .trim()
                .to_string();
            if !imports.contains(&text) {
                imports.push(text);
            }
        }
        // JavaScript / TypeScript: function declarations and method definitions
        "function_declaration" | "method_definition" | "arrow_function" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = name_node
                    .utf8_text(source.as_bytes())
                    .unwrap_or("?")
                    .to_string();
                functions.push(FunctionInfo {
                    name,
                    start_line: node.start_position().row as u32 + 1,
                    end_line: node.end_position().row as u32 + 1,
                });
            }
        }
        // String literals (all languages)
        "string_literal" | "string" | "string_content" => {
            let text = node.utf8_text(source.as_bytes()).unwrap_or("").to_string();
            if text.len() > 3 {
                string_literals.push(StringLiteral {
                    value: text,
                    line: node.start_position().row as u32 + 1,
                });
            }
        }
        _ => {}
    }

    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            walk_node(child, source, functions, imports, string_literals);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn summarize_rust_detects_functions() {
        let source = r#"
fn main() {
    println!("hello");
}

fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#;
        let path = PathBuf::from("test.rs");
        let summary = summarize(&path, source);
        assert_eq!(summary.language, "rust");
        let names: Vec<_> = summary.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"main"), "expected 'main' in {:?}", names);
        assert!(names.contains(&"add"), "expected 'add' in {:?}", names);
    }

    #[test]
    fn summarize_unknown_extension_returns_empty() {
        let path = PathBuf::from("file.xyz");
        let summary = summarize(&path, "some content");
        assert_eq!(summary.language, "unknown");
        assert!(summary.functions.is_empty());
    }

    #[test]
    fn detect_language_typescript_uses_typescript_grammar() {
        let path = PathBuf::from("component.ts");
        let (lang_name, _) = detect_language(&path).unwrap();
        assert_eq!(lang_name, "typescript");
    }

    #[test]
    fn detect_language_tsx_uses_tsx_grammar() {
        let path = PathBuf::from("component.tsx");
        let (lang_name, _) = detect_language(&path).unwrap();
        assert_eq!(lang_name, "tsx");
    }

    #[test]
    fn ast_summary_to_prompt_context_includes_function_names() {
        let summary = AstSummary {
            language: "rust".to_string(),
            total_nodes: 10,
            functions: vec![FunctionInfo {
                name: "handle_request".into(),
                start_line: 1,
                end_line: 5,
            }],
            imports: vec!["use std::io".into()],
            string_literals: vec![],
        };
        let ctx = summary.to_prompt_context();
        assert!(ctx.contains("handle_request"));
        assert!(ctx.contains("use std::io"));
    }
}
