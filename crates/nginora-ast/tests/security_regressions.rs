//! Security regression tests for `NGN-SEC-048` (bounded iterative AST formatting/traversal)
//! and `NGN-SEC-053` (complete multi-arg secret redaction in AST formatting and span collection).

use nginora_ast::{
    ArgKind, ArgToken, Argument, ConfigFile, ConfigFormatter, FileId, FormatError, MAX_BLOCK_DEPTH,
    MAX_FORMAT_DEPTH, SourceSpan, Statement, collect_secret_arg_spans, format_config,
    format_config_redacted, parse_str, redact_url_userinfo, try_format_config,
    try_format_config_redacted,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Builds a programmatically nested AST of `depth` blocks around a leaf directive,
/// simulating merged `include` + block ASTs exceeding `MAX_BLOCK_DEPTH` (`NGN-SEC-048`).
fn build_deep_ast(depth: usize) -> ConfigFile {
    let make_arg = |text: &str, line: usize| Argument {
        value: text.to_owned(),
        raw: text.to_owned(),
        kind: ArgKind::Unquoted,
        span: SourceSpan::new(FileId(0), 0, text.len(), line, 1),
        tokens: vec![ArgToken::Literal(text.to_owned())],
    };

    let mut current = Statement {
        head: make_arg("return", depth + 1),
        args: vec![make_arg("200", depth + 1)],
        block: None,
        span: SourceSpan::new(FileId(0), 0, 11, depth + 1, 1),
        leading_trivia: Vec::new(),
        block_open_comment: None,
        trailing_comment: None,
        block_trailing_trivia: Vec::new(),
    };

    for level in (0..depth).rev() {
        current = Statement {
            head: make_arg("location", level + 1),
            args: vec![make_arg("/nested", level + 1)],
            block: Some(vec![current]),
            span: SourceSpan::new(FileId(0), 0, 16, level + 1, 1),
            leading_trivia: Vec::new(),
            block_open_comment: None,
            trailing_comment: None,
            block_trailing_trivia: Vec::new(),
        };
    }

    ConfigFile {
        file_id: FileId(0),
        statements: vec![current],
        trailing_trivia: Vec::new(),
    }
}

/// Iteratively tears down a deep AST so even extreme synthetic depths drop in O(1) stack space.
fn drop_iteratively(mut cfg: ConfigFile) {
    let mut stack = Vec::new();
    stack.append(&mut cfg.statements);
    while let Some(mut stmt) = stack.pop() {
        if let Some(mut children) = stmt.block.take() {
            stack.append(&mut children);
        }
    }
}

#[test]
fn ngn_sec_048_exact_boundary_depth_128_succeeds_and_129_fails_cleanly() -> TestResult {
    assert_eq!(MAX_FORMAT_DEPTH, 128);
    assert_eq!(MAX_FORMAT_DEPTH, MAX_BLOCK_DEPTH);

    // Exactly 128 nested blocks (depths 0..=127) with a leaf statement at depth 128 succeeds.
    let at_limit = build_deep_ast(MAX_FORMAT_DEPTH);
    let rendered = try_format_config(&at_limit)?;
    assert!(rendered.contains("return 200;"));
    assert!(!rendered.contains("exceeded max depth"));

    // Re-parsing the depth-128 output also succeeds cleanly.
    let reparsed = parse_str(FileId(0), &rendered)?;
    assert_eq!(try_format_config(&reparsed)?, rendered);

    // 129 nested blocks exceeds MAX_FORMAT_DEPTH and returns FormatError::MaxDepthExceeded.
    let over_limit = build_deep_ast(MAX_FORMAT_DEPTH + 1);
    let err = try_format_config(&over_limit);
    assert!(matches!(
        err,
        Err(FormatError::MaxDepthExceeded {
            max_depth: 128,
            span
        }) if span.line == MAX_FORMAT_DEPTH + 1
    ));
    if let Err(e) = err {
        assert_eq!(e.code_str(), "NGN-E0006");
    }

    // Redacted try_format and collect_secret_arg_spans also enforce the same bound.
    assert!(matches!(
        try_format_config_redacted(&over_limit),
        Err(FormatError::MaxDepthExceeded { max_depth: 128, .. })
    ));
    assert!(matches!(
        collect_secret_arg_spans(&over_limit),
        Err(FormatError::MaxDepthExceeded { max_depth: 128, .. })
    ));

    drop_iteratively(at_limit);
    drop_iteratively(over_limit);
    Ok(())
}

#[test]
fn ngn_sec_048_interleaved_merged_depth_2032_never_overflows_stack() -> TestResult {
    // Matches white-box finding NGN-SEC-048: 128 * 16 = 2,032 merged AST nesting depth.
    let deep_merged = build_deep_ast(2_032);

    // Strict API rejects cleanly with MaxDepthExceeded without recursing on the call stack.
    let strict_err = try_format_config(&deep_merged);
    assert!(matches!(
        strict_err,
        Err(FormatError::MaxDepthExceeded { max_depth: 128, .. })
    ));

    // Infallible `format_config` safely truncates at depth 128 and remains valid `.conf` syntax.
    let truncated = format_config(&deep_merged);
    assert!(truncated.contains("# [nginora: block nesting exceeded max depth 128]"));
    assert!(!truncated.contains("return 200;"));
    let reparsed = parse_str(FileId(0), &truncated)?;
    assert_eq!(reparsed.statements.len(), 1);

    // `with_max_depth` can never raise the ceiling above 128.
    let clamped = ConfigFormatter::default().with_max_depth(9_999);
    assert_eq!(clamped.max_depth(), MAX_FORMAT_DEPTH);
    assert!(matches!(
        clamped.try_format(&deep_merged),
        Err(FormatError::MaxDepthExceeded { max_depth: 128, .. })
    ));

    drop_iteratively(deep_merged);
    Ok(())
}

#[test]
fn ngn_sec_053_redacts_multi_arg_bearer_tokens_secret_files_and_urls() -> TestResult {
    let src = r#"
admin_api {
    bearer_token tok_alpha_111 tok_beta_222 "tok_gamma_333"; # trailing comment
    bearer_token "single_secret_tok"; # inline comment
}

tracing {
    otlp_endpoint https://otel_user:otel_pass@collector.internal:4317/v1/traces;
    service_name nginora-edge;
}

http {
    rate_limit_backend redis://rl_user:rl_secret@127.0.0.1:6379/0 prefix=nginora:rl: timeout=50ms;

    waf {
        js_challenge {
            difficulty 16;
            secret_file /etc/nginora/waf-hmac.key;
        }
    }

    server {
        listen 443 ssl;
        ssl_certificate /etc/nginora/server.crt;
        ssl_certificate_key /etc/nginora/server.key;
        location / {
            proxy_pass https://example.com/user@domain;
            proxy_ssl_certificate_key /etc/nginora/upstream.key;
            grpc_ssl_certificate_key /etc/nginora/grpc-client.key;
            auth_jwt_secret "jwt_hmac_super_secret";
            auth_hmac_secret "webhook_hmac_secret";
            auth_apikey_client "api_key_tok_999";
            health_check uri=/healthz token="hc_secret_tok" password='hc_password';
        }
    }
}
"#;
    let ast = parse_str(FileId(1), src)?;

    // Redacted formatting must scrub every single secret token/credential/path.
    let redacted = format_config_redacted(&ast);
    for forbidden in [
        "tok_alpha_111",
        "tok_beta_222",
        "tok_gamma_333",
        "single_secret_tok",
        "otel_user",
        "otel_pass",
        "rl_user",
        "rl_secret",
        "/etc/nginora/waf-hmac.key",
        "/etc/nginora/server.key",
        "/etc/nginora/upstream.key",
        "/etc/nginora/grpc-client.key",
        "jwt_hmac_super_secret",
        "webhook_hmac_secret",
        "api_key_tok_999",
        "hc_secret_tok",
        "hc_password",
    ] {
        assert!(
            !redacted.contains(forbidden),
            "redacted output leaked secret '{forbidden}':\n{redacted}"
        );
    }

    // All three args of multi-arg bearer_token are replaced with "[REDACTED]", keeping comments.
    assert!(
        redacted.contains(
            "bearer_token \"[REDACTED]\" \"[REDACTED]\" \"[REDACTED]\"; # trailing comment"
        ),
        "unexpected multi-arg bearer_token redaction:\n{redacted}"
    );
    assert!(
        redacted.contains("bearer_token \"[REDACTED]\"; # inline comment"),
        "unexpected inline-comment bearer_token redaction:\n{redacted}"
    );
    assert!(
        redacted.contains("otlp_endpoint https://[REDACTED]@collector.internal:4317/v1/traces;"),
        "unexpected URL userinfo redaction:\n{redacted}"
    );
    assert!(
        redacted.contains("secret_file \"[REDACTED]\";"),
        "unexpected secret_file redaction:\n{redacted}"
    );
    assert!(
        redacted.contains("token=\"[REDACTED]\""),
        "unexpected kv token redaction:\n{redacted}"
    );
    assert!(
        redacted.contains("password=\"[REDACTED]\""),
        "unexpected kv password redaction:\n{redacted}"
    );

    // Non-secret data (including '@' in URL path, public cert path, service_name) is preserved.
    assert!(redacted.contains("proxy_pass https://example.com/user@domain;"));
    assert!(redacted.contains("ssl_certificate /etc/nginora/server.crt;"));
    assert!(redacted.contains("service_name nginora-edge;"));

    // Span collection finds all secret arg spans (including all 3 args of multi-arg bearer_token).
    let spans = collect_secret_arg_spans(&ast)?;
    let spanned_slices: Vec<&str> = spans
        .iter()
        .filter_map(|s| src.get(s.offset..s.end_offset()))
        .collect();
    assert!(spanned_slices.contains(&"tok_alpha_111"));
    assert!(spanned_slices.contains(&"tok_beta_222"));
    assert!(spanned_slices.contains(&"\"tok_gamma_333\""));
    assert!(spanned_slices.contains(&"\"single_secret_tok\""));
    assert!(spanned_slices.contains(&"/etc/nginora/waf-hmac.key"));
    assert!(spanned_slices.contains(&"/etc/nginora/server.key"));
    assert!(spanned_slices.contains(&"/etc/nginora/upstream.key"));
    assert!(spanned_slices.contains(&"token=\"hc_secret_tok\""));
    assert!(spanned_slices.contains(&"password='hc_password'"));

    // Non-redacted `format_config` still preserves raw values verbatim for `nginora fmt`.
    let raw_fmt = format_config(&ast);
    assert!(raw_fmt.contains("tok_alpha_111"));
    assert!(raw_fmt.contains("/etc/nginora/server.key"));

    // Direct helper checks for URL userinfo redaction edge cases.
    assert_eq!(
        redact_url_userinfo("redis://:secret@127.0.0.1:6379/0"),
        Some("redis://[REDACTED]@127.0.0.1:6379/0".to_owned())
    );
    assert_eq!(redact_url_userinfo("https://example.com/user@domain"), None);
    Ok(())
}
