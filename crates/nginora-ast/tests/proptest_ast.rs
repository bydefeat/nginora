//! Property-based tests for `nginora-ast` panic freedom and format/re-parse idempotence.

use nginora_ast::{FileId, Lexer, Statement, format_config, parse_str};
use proptest::prelude::*;

/// Minimal semantic representation ignoring spans and whitespace trivia for round-trip equality.
#[derive(Debug, PartialEq, Eq)]
struct SemanticStmt {
    head: String,
    args: Vec<String>,
    block: Option<Vec<SemanticStmt>>,
}

fn to_semantic(stmts: &[Statement]) -> Vec<SemanticStmt> {
    stmts
        .iter()
        .map(|s| SemanticStmt {
            head: s.head.value.clone(),
            args: s.args.iter().map(|a| a.value.clone()).collect(),
            block: s.block.as_deref().map(to_semantic),
        })
        .collect()
}

fn ident_strategy() -> impl Strategy<Value = String> {
    "[a-z_][a-z0-9_]{0,10}".prop_map(|s| s)
}

fn arg_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9_./:-]{1,12}",
        ident_strategy().prop_map(|v| format!("${v}")),
        ident_strategy().prop_map(|v| format!("${{{v}}}")),
        "[a-zA-Z0-9 _./:-]{0,12}".prop_map(|s| format!("\"{s}\"")),
        "[a-zA-Z0-9 _./:-]{0,12}".prop_map(|s| format!("'{s}'")),
        (ident_strategy(), "[a-zA-Z0-9_-]{1,8}").prop_map(|(k, v)| format!("{k}=\"{v}\"")),
        ident_strategy().prop_map(|p| format!("/v1/{{{p}}}/items")),
    ]
}

fn simple_stmt_strategy() -> impl Strategy<Value = String> {
    (
        ident_strategy(),
        prop::collection::vec(arg_strategy(), 0..4),
    )
        .prop_map(|(head, args)| {
            if args.is_empty() {
                format!("{head};")
            } else {
                format!("{head} {};", args.join(" "))
            }
        })
}

fn config_strategy() -> impl Strategy<Value = String> {
    let leaf = simple_stmt_strategy();
    let stmt = leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            simple_stmt_strategy(),
            (
                ident_strategy(),
                prop::collection::vec(arg_strategy(), 0..2),
                prop::collection::vec(inner, 0..4),
            )
                .prop_map(|(head, args, children)| {
                    let header = if args.is_empty() {
                        head
                    } else {
                        format!("{head} {}", args.join(" "))
                    };
                    format!("{header} {{\n{}\n}}", children.join("\n"))
                }),
        ]
    });
    prop::collection::vec(stmt, 0..8).prop_map(|stmts| stmts.join("\n"))
}

proptest! {
    #[test]
    fn arbitrary_utf8_never_panics_lexer_or_parser(input in ".*") {
        let _ = Lexer::tokenize(FileId(0), &input);
        let _ = parse_str(FileId(0), &input);
    }

    #[test]
    fn valid_generated_configs_roundtrip_and_format_idempotently(src in config_strategy()) {
        let ast1 = parse_str(FileId(0), &src)
            .map_err(|e| TestCaseError::fail(format!("initial parse failed: {e}\nsrc:\n{src}")))?;
        let formatted1 = format_config(&ast1);
        let ast2 = parse_str(FileId(0), &formatted1)
            .map_err(|e| TestCaseError::fail(format!("re-parse failed: {e}\nformatted:\n{formatted1}")))?;
        let formatted2 = format_config(&ast2);

        prop_assert_eq!(to_semantic(&ast1.statements), to_semantic(&ast2.statements));
        prop_assert_eq!(formatted1, formatted2);
    }
}
