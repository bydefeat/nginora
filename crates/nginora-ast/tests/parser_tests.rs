//! Comprehensive unit and integration tests for `nginora-ast` lexer, parser, spans, and formatter.

use nginora_ast::{
    ArgKind, ArgToken, ConfigFormatter, FileId, FormatOptions, Lexer, MAX_BLOCK_DEPTH, ParseError,
    QuoteStyle, SourceSpan, Statement, format_config, format_str, parse_str,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn parse_ok(src: &str) -> Result<nginora_ast::ConfigFile, Box<dyn std::error::Error>> {
    Ok(parse_str(FileId(1), src)?)
}

fn stmt_at(stmts: &[Statement], idx: usize) -> Result<&Statement, String> {
    stmts
        .get(idx)
        .ok_or_else(|| format!("expected statement at index {idx}, got len {}", stmts.len()))
}

fn arg_at(stmt: &Statement, idx: usize) -> Result<&nginora_ast::Argument, String> {
    stmt.args.get(idx).ok_or_else(|| {
        format!(
            "expected arg at index {idx} on '{}', got len {}",
            stmt.name(),
            stmt.args.len()
        )
    })
}

fn block_of(stmt: &Statement) -> Result<&[Statement], String> {
    stmt.block
        .as_deref()
        .ok_or_else(|| format!("expected block on '{}'", stmt.name()))
}

#[test]
fn parses_empty_and_comment_only_files() -> TestResult {
    let empty = parse_ok("")?;
    assert!(empty.statements.is_empty());
    assert!(empty.trailing_trivia.is_empty());
    assert_eq!(format_config(&empty), "");

    let comments_only = parse_ok("# header comment\n# second line\n")?;
    assert!(comments_only.statements.is_empty());
    assert_eq!(comments_only.trailing_comments().count(), 2);
    assert_eq!(
        format_config(&comments_only),
        "# header comment\n# second line\n"
    );
    Ok(())
}

#[test]
fn parses_inline_brace_groups_and_tight_block_heads() -> TestResult {
    let src = r#"
http{
    server {
        location ~ ^/items/[0-9]{2,4}$ {
            return 200;
        }
        location ~matchit /v1/tenants/{tenant_id}/items/{item_id} {
            return 200;
        }
        location ~matchit /v1/users/{id}/orders/{*rest} {
            return 200;
        }
        location /tight{
            return 204;
        }
        waf{mode off;}
    }
}
"#;
    let ast = parse_ok(src)?;
    let http = stmt_at(&ast.statements, 0)?;
    assert_eq!(http.name(), "http");
    let server = stmt_at(block_of(http)?, 0)?;
    let locations = block_of(server)?;
    assert_eq!(locations.len(), 5);

    let loc_regex = stmt_at(locations, 0)?;
    assert_eq!(arg_at(loc_regex, 0)?.as_str(), "~");
    assert_eq!(arg_at(loc_regex, 1)?.as_str(), "^/items/[0-9]{2,4}$");
    assert!(!arg_at(loc_regex, 1)?.has_variables());

    let loc_matchit = stmt_at(locations, 1)?;
    assert_eq!(arg_at(loc_matchit, 0)?.as_str(), "~matchit");
    assert_eq!(
        arg_at(loc_matchit, 1)?.as_str(),
        "/v1/tenants/{tenant_id}/items/{item_id}"
    );

    let loc_rest = stmt_at(locations, 2)?;
    assert_eq!(
        arg_at(loc_rest, 1)?.as_str(),
        "/v1/users/{id}/orders/{*rest}"
    );

    let loc_tight = stmt_at(locations, 3)?;
    assert_eq!(arg_at(loc_tight, 0)?.as_str(), "/tight");
    assert_eq!(block_of(loc_tight)?.len(), 1);

    let waf = stmt_at(locations, 4)?;
    assert_eq!(waf.name(), "waf");
    let waf_mode = stmt_at(block_of(waf)?, 0)?;
    assert_eq!(waf_mode.name(), "mode");
    assert_eq!(arg_at(waf_mode, 0)?.as_str(), "off");
    Ok(())
}

#[test]
fn parses_non_identifier_heads_in_map_geo_types() -> TestResult {
    let src = r#"
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
    ~^/api/[0-9]{2,4}$ 1;
    *.example.com up;
}
geo $geo_zone {
    10.0.0.0/8 internal;
    default external;
}
types {
    text/html html htm;
    application/json json;
}
"#;
    let ast = parse_ok(src)?;
    assert_eq!(ast.statements.len(), 3);

    let map_block = block_of(stmt_at(&ast.statements, 0)?)?;
    assert_eq!(stmt_at(map_block, 0)?.name(), "default");
    assert_eq!(stmt_at(map_block, 1)?.name(), "");
    assert_eq!(stmt_at(map_block, 1)?.head.kind, ArgKind::SingleQuoted);
    assert_eq!(arg_at(stmt_at(map_block, 1)?, 0)?.as_str(), "close");
    assert_eq!(stmt_at(map_block, 2)?.name(), "~^/api/[0-9]{2,4}$");
    assert_eq!(stmt_at(map_block, 3)?.name(), "*.example.com");

    let geo_block = block_of(stmt_at(&ast.statements, 1)?)?;
    assert_eq!(stmt_at(geo_block, 0)?.name(), "10.0.0.0/8");

    let types_block = block_of(stmt_at(&ast.statements, 2)?)?;
    assert_eq!(stmt_at(types_block, 0)?.name(), "text/html");
    assert_eq!(arg_at(stmt_at(types_block, 0)?, 0)?.as_str(), "html");
    assert_eq!(arg_at(stmt_at(types_block, 0)?, 1)?.as_str(), "htm");
    Ok(())
}

#[test]
fn parses_kv_quoted_args_and_hash_in_args() -> TestResult {
    let src = r##"
health_check interval=5s expect_body="ok=true" expect_hdr='$http_x_id';
return 302 https://example.com/app#section;
add_header X-Color "#fff";
"##;
    let ast = parse_ok(src)?;
    let hc = stmt_at(&ast.statements, 0)?;
    assert_eq!(arg_at(hc, 0)?.kv_parts(), Some(("interval", "5s")));

    let expect_body = arg_at(hc, 1)?;
    assert_eq!(
        expect_body.kind,
        ArgKind::KvQuoted {
            key: "expect_body".to_owned(),
            quote: QuoteStyle::Double,
        }
    );
    assert_eq!(expect_body.as_str(), "expect_body=ok=true");
    assert_eq!(expect_body.raw, "expect_body=\"ok=true\"");
    assert_eq!(expect_body.kv_parts(), Some(("expect_body", "ok=true")));

    let expect_hdr = arg_at(hc, 2)?;
    assert_eq!(
        expect_hdr.kind,
        ArgKind::KvQuoted {
            key: "expect_hdr".to_owned(),
            quote: QuoteStyle::Single,
        }
    );
    assert_eq!(expect_hdr.kv_parts(), Some(("expect_hdr", "$http_x_id")));
    assert!(expect_hdr.has_variables());

    let ret = stmt_at(&ast.statements, 1)?;
    assert_eq!(arg_at(ret, 1)?.as_str(), "https://example.com/app#section");

    let hdr = stmt_at(&ast.statements, 2)?;
    assert_eq!(arg_at(hdr, 1)?.as_str(), "#fff");
    Ok(())
}

#[test]
fn parses_quotes_escapes_and_variable_tokens() -> TestResult {
    let src = r#"
return 200 "hello \"world\"\n\tprice: \$5 for $user and ${host} \d";
return 200 'single \'quote\' \n \$literal $remote_addr ${uri}';
proxy_pass http://$backend/$1$is_args${args};
location ~* \.(jpg|png)$ {
    return 200 foo\ bar\;baz\$notvar;
}
"#;
    let ast = parse_ok(src)?;

    // Double-quoted string
    let s0 = stmt_at(&ast.statements, 0)?;
    let dq = arg_at(s0, 1)?;
    assert_eq!(dq.kind, ArgKind::DoubleQuoted);
    assert_eq!(
        dq.as_str(),
        "hello \"world\"\n\tprice: $5 for $user and ${host} \\d"
    );
    assert!(dq.has_variables());
    let var_names: Vec<&str> = dq
        .tokens
        .iter()
        .filter_map(|t| match t {
            ArgToken::Var { name, .. } | ArgToken::BracedVar { name, .. } => Some(name.as_str()),
            ArgToken::Literal(_) => None,
        })
        .collect();
    assert_eq!(var_names, vec!["user", "host"]);

    // Single-quoted string (interpolates $var in Nginx, keeps \n literal)
    let s1 = stmt_at(&ast.statements, 1)?;
    let sq = arg_at(s1, 1)?;
    assert_eq!(sq.kind, ArgKind::SingleQuoted);
    assert_eq!(
        sq.as_str(),
        "single 'quote' \\n $literal $remote_addr ${uri}"
    );
    let sq_vars: Vec<&str> = sq
        .tokens
        .iter()
        .filter_map(|t| match t {
            ArgToken::Var { name, .. } | ArgToken::BracedVar { name, .. } => Some(name.as_str()),
            ArgToken::Literal(_) => None,
        })
        .collect();
    assert_eq!(sq_vars, vec!["remote_addr", "uri"]);

    // Unquoted variable interpolation with capture $1 and braced ${args}
    let s2 = stmt_at(&ast.statements, 2)?;
    let pp = arg_at(s2, 0)?;
    assert_eq!(pp.tokens.len(), 6);
    assert_eq!(
        pp.tokens.first(),
        Some(&ArgToken::Literal("http://".to_owned()))
    );
    assert!(matches!(
        pp.tokens.get(1),
        Some(ArgToken::Var { name, .. }) if name == "backend"
    ));
    assert!(matches!(
        pp.tokens.get(3),
        Some(ArgToken::Var { name, .. }) if name == "1"
    ));
    assert!(matches!(
        pp.tokens.get(5),
        Some(ArgToken::BracedVar { name, .. }) if name == "args"
    ));

    // Unquoted regex + unquoted escapes
    let s3 = stmt_at(&ast.statements, 3)?;
    let regex_arg = arg_at(s3, 1)?;
    assert_eq!(regex_arg.as_str(), r"\.(jpg|png)$");
    assert!(!regex_arg.has_variables());

    let inner_ret = stmt_at(block_of(s3)?, 0)?;
    let escaped_unquoted = arg_at(inner_ret, 1)?;
    assert_eq!(escaped_unquoted.as_str(), "foo bar;baz$notvar");
    assert!(!escaped_unquoted.has_variables());
    Ok(())
}

#[test]
fn tracks_exact_byte_line_col_spans_including_utf8_and_crlf() -> TestResult {
    let src = "# héllo\r\nworker_processes auto;\r\nhttp {\r\n    listen 80;\r\n}\r\n";
    let file_id = FileId(42);
    let ast = parse_str(file_id, src)?;

    let wp = stmt_at(&ast.statements, 0)?;
    // "# héllo\r\n" is 10 bytes ("#" 1 + " " 1 + "h" 1 + "é" 2 + "llo" 3 + "\r\n" 2 = 10).
    assert_eq!(wp.head.span, SourceSpan::new(file_id, 10, 16, 2, 1));
    assert_eq!(wp.head.span.byte_offset(), 10);
    assert_eq!(arg_at(wp, 0)?.span, SourceSpan::new(file_id, 27, 4, 2, 18));
    // Full statement spans "worker_processes auto;" (22 bytes).
    assert_eq!(wp.span, SourceSpan::new(file_id, 10, 22, 2, 1));
    assert_eq!(wp.span.to_miette_span().offset(), 10);
    assert_eq!(wp.span.to_miette_span().len(), 22);

    let http = stmt_at(&ast.statements, 1)?;
    assert_eq!(http.head.span.line, 3);
    assert_eq!(http.head.span.col, 1);
    let listen = stmt_at(block_of(http)?, 0)?;
    assert_eq!(listen.head.span.line, 4);
    assert_eq!(listen.head.span.col, 5);
    assert_eq!(arg_at(listen, 0)?.span.line, 4);
    assert_eq!(arg_at(listen, 0)?.span.col, 12);
    Ok(())
}

#[test]
fn reports_exact_malformed_syntax_spans_and_codes() -> TestResult {
    // 1. Unterminated double-quoted string (NGN-E0001)
    let err1 = parse_str(FileId(1), "return 200 \"unclosed;\n");
    assert!(matches!(
        err1,
        Err(ParseError::UnterminatedString { span })
        if span == SourceSpan::new(FileId(1), 11, 1, 1, 12)
    ));
    if let Err(e) = err1 {
        assert_eq!(e.code_str(), "NGN-E0001");
    }

    // 2. Unterminated single-quoted string (NGN-E0001)
    let err2 = parse_str(FileId(1), "server {\n    return 200 'oops\n}");
    assert!(matches!(
        err2,
        Err(ParseError::UnterminatedString { span })
        if span.line == 2 && span.col == 16
    ));

    // 3. Unterminated kv_quoted_arg (NGN-E0001)
    let err3 = parse_str(FileId(1), "health_check expect_body=\"ok\n");
    assert!(matches!(
        err3,
        Err(ParseError::UnterminatedString { span })
        if span.line == 1 && span.col == 26
    ));

    // 4. Trailing backslash at EOF inside quotes (NGN-E0001)
    let err4 = parse_str(FileId(1), "return 200 \"abc\\");
    assert!(matches!(err4, Err(ParseError::UnterminatedString { .. })));

    // 5. Missing semicolon at EOF (NGN-E0002)
    let err5 = parse_str(FileId(1), "worker_processes auto");
    assert!(matches!(
        err5,
        Err(ParseError::MissingSemicolon { span })
        if span.line == 1 && span.col == 22 && span.offset == 21
    ));
    if let Err(e) = err5 {
        assert_eq!(e.code_str(), "NGN-E0002");
    }

    // 6. Missing semicolon before '}' (NGN-E0002)
    let err6 = parse_str(FileId(1), "http {\n    sendfile on\n}");
    assert!(matches!(
        err6,
        Err(ParseError::MissingSemicolon { span })
        if span.line == 3 && span.col == 1
    ));

    // 7. Unclosed block (NGN-E0003)
    let err7 = parse_str(
        FileId(1),
        "http {\n    server {\n        listen 80;\n    }\n",
    );
    assert!(matches!(
        err7,
        Err(ParseError::UnclosedBlock { span })
        if span == SourceSpan::new(FileId(1), 5, 1, 1, 6)
    ));
    if let Err(e) = err7 {
        assert_eq!(e.code_str(), "NGN-E0003");
    }

    // 8. Stray closing brace at top level (NGN-E0002)
    let err8 = parse_str(FileId(1), "worker_processes auto;\n}");
    assert!(matches!(
        err8,
        Err(ParseError::UnexpectedToken { ref found, span })
        if found == "}" && span.line == 2 && span.col == 1
    ));

    // 9. Stray semicolon with no head (NGN-E0002)
    let err9 = parse_str(FileId(1), "http {\n    ;\n}");
    assert!(matches!(
        err9,
        Err(ParseError::UnexpectedToken { ref found, span })
        if found == ";" && span.line == 2 && span.col == 5
    ));

    // 10. Stray opening brace with no head (NGN-E0002)
    let err10 = parse_str(FileId(1), "{ listen 80; }");
    assert!(matches!(
        err10,
        Err(ParseError::UnexpectedToken { ref found, span })
        if found == "{" && span.line == 1 && span.col == 1
    ));

    // 11. Excessive nesting depth rejected safely without stack overflow
    let mut deep = String::new();
    for _ in 0..=(MAX_BLOCK_DEPTH + 2) {
        deep.push_str("a { ");
    }
    for _ in 0..=(MAX_BLOCK_DEPTH + 2) {
        deep.push_str("} ");
    }
    let err11 = parse_str(FileId(1), &deep);
    assert!(matches!(
        err11,
        Err(ParseError::UnexpectedToken { ref found, .. }) if found == "{"
    ));

    Ok(())
}

#[test]
fn preserves_comments_and_formats_idempotently_for_examples() -> TestResult {
    let nginora_conf = include_str!("../../../examples/nginora.conf");
    let dropin_conf = include_str!("../../../examples/nginx-dropin.conf");

    for (label, src) in [
        ("examples/nginora.conf", nginora_conf),
        ("examples/nginx-dropin.conf", dropin_conf),
    ] {
        let ast1 = parse_str(FileId(0), src)?;
        assert!(
            !ast1.statements.is_empty(),
            "{label} should parse non-empty statements"
        );

        let formatted1 = format_config(&ast1);
        let ast2 = parse_str(FileId(0), &formatted1)?;
        let formatted2 = format_config(&ast2);
        assert_eq!(
            formatted1, formatted2,
            "{label} formatter must be idempotent"
        );

        // Ensure semantic statement counts match after formatting round-trip.
        assert_eq!(
            ast1.statements.len(),
            ast2.statements.len(),
            "{label} top-level statement count mismatch after round-trip"
        );
    }

    Ok(())
}

#[test]
fn formatter_supports_custom_options_and_block_comments() -> TestResult {
    let src = r#"
# Top banner
server { # vhost start
    listen 80; # plain http


    # Section comment
    location /empty {} # empty block
    location /commented {
        # inside empty block
    }
} # vhost end
# eof comment
"#;
    let ast = parse_ok(src)?;
    let default_fmt = format_config(&ast);
    let reparsed = parse_ok(&default_fmt)?;
    assert_eq!(format_config(&reparsed), default_fmt);
    assert!(default_fmt.contains("# Top banner"));
    assert!(default_fmt.contains("server { # vhost start"));
    assert!(default_fmt.contains("listen 80; # plain http"));
    assert!(default_fmt.contains("location /empty {} # empty block"));
    assert!(default_fmt.contains("# inside empty block"));
    assert!(default_fmt.contains("} # vhost end"));
    assert!(default_fmt.contains("# eof comment"));
    // Collapses double blank lines into a single blank line.
    assert!(!default_fmt.contains("\n\n\n"));

    let stripped = ConfigFormatter::new(FormatOptions {
        indent_width: 2,
        use_tabs: false,
        preserve_comments: false,
        preserve_blank_lines: false,
    })
    .format(&ast);
    assert!(!stripped.contains('#'));
    assert!(stripped.contains("  listen 80;\n"));

    let tabbed = ConfigFormatter::new(FormatOptions {
        use_tabs: true,
        ..FormatOptions::default()
    })
    .format(&ast);
    assert!(tabbed.contains("\tlisten 80;"));

    assert_eq!(format_str(FileId(1), src)?, default_fmt);
    Ok(())
}

#[test]
fn lexer_tokenize_roundtrips_raw_source_losslessly() -> TestResult {
    let src = include_str!("../../../examples/nginora.conf");
    let tokens = Lexer::tokenize(FileId(7), src)?;
    let reconstructed: String = tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(reconstructed, src);
    Ok(())
}
