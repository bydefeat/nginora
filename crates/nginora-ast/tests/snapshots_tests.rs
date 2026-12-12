//! `insta` snapshot tests for `examples/*.conf` and tricky Nginx lexical edge cases.

use nginora_ast::{FileId, Statement, format_config, parse_str};
use serde::Serialize;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Compact structural projection of a [`Statement`] for stable human-readable YAML snapshots.
#[derive(Serialize)]
struct StmtSummary<'a> {
    head: &'a str,
    args: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block: Option<Vec<StmtSummary<'a>>>,
}

fn summarize(stmts: &[Statement]) -> Vec<StmtSummary<'_>> {
    stmts
        .iter()
        .map(|s| StmtSummary {
            head: s.name(),
            args: s.args.iter().map(nginora_ast::Argument::as_str).collect(),
            block: s.block.as_deref().map(summarize),
        })
        .collect()
}

#[test]
fn snapshot_examples_nginora_conf_structure() -> TestResult {
    let src = include_str!("../../../examples/nginora.conf");
    let ast = parse_str(FileId(0), src)?;
    insta::assert_yaml_snapshot!("nginora_conf_structure", summarize(&ast.statements));
    Ok(())
}

#[test]
fn snapshot_examples_nginx_dropin_conf_structure() -> TestResult {
    let src = include_str!("../../../examples/nginx-dropin.conf");
    let ast = parse_str(FileId(0), src)?;
    insta::assert_yaml_snapshot!("nginx_dropin_conf_structure", summarize(&ast.statements));
    Ok(())
}

#[test]
fn snapshot_examples_nginx_dropin_formatted() -> TestResult {
    let src = include_str!("../../../examples/nginx-dropin.conf");
    let ast = parse_str(FileId(0), src)?;
    let formatted = format_config(&ast);
    insta::assert_snapshot!("nginx_dropin_conf_formatted", formatted);
    Ok(())
}

#[test]
fn snapshot_edge_cases_full_ast() -> TestResult {
    let src = r#"# Edge-case snapshot
http {
    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' close;
        ~^/items/[0-9]{2,4}$ 1;
    }

    upstream api {
        server 10.0.0.1:8080;
        health_check interval=5s expect_body="ok" expect_hdr='$http_x_id';
    }

    server {
        listen 443 ssl http2;
        location ~matchit /v1/tenants/{tenant_id}/items/{*rest} {
            return 302 https://${host}/app#section;
        }
    }
}
"#;
    let ast = parse_str(FileId(1), src)?;
    insta::assert_yaml_snapshot!("edge_cases_full_ast", ast);
    Ok(())
}
