//! Self-tests of the shared source-scan lexer (`source_scan.rs`), kept apart
//! from it so that the library, which includes the lexer by `#[path]` for its
//! own censuses, does not run them a second time.

use super::source_scan::{is_test_only_cfg, production_lines, production_part};

/// The #3344 review's S1: a reach placed after a test-module declaration is
/// still production text, and an inline test module is removed exactly.
#[test]
fn a_reach_after_a_test_module_declaration_is_still_scanned() {
    let text = r#"use a::b;
#[cfg(test)]
mod declared_tests;
#[cfg(all(test, feature = "setup"))]
#[path = "x_tests.rs"]
mod other_tests;

fn after_declarations() { reach_one(); }

#[cfg(test)]
mod tests {
    fn inner() { let s = "}"; let c = '}'; /* } */ // }
        test_only(); }
}

fn after_inline() { reach_two(); }

#[cfg(not(test))]
mod production_only { fn f() { reach_three(); } }
"#;
    let kept = production_part(text);
    assert!(kept.contains("reach_one()"), "{kept}");
    assert!(kept.contains("reach_two()"), "{kept}");
    assert!(
        kept.contains("reach_three()"),
        "cfg(not(test)) is production: {kept}"
    );
    assert!(!kept.contains("test_only()"), "{kept}");
    assert!(!kept.contains("declared_tests"), "{kept}");
    assert!(!kept.contains("other_tests"), "{kept}");
    assert!(kept.contains("use a::b;"));
}

/// The #3344 review's L-M1: a `#[cfg(test)]` on a one-line function or `use`
/// applies to that item, not to a production `mod` on the next line.
#[test]
fn a_one_line_test_item_does_not_take_the_next_module_with_it() {
    let text = r#"#[cfg(test)] fn helper() {}
mod real { fn f() { reach_one(); } }
#[cfg(test)] use crate::fixtures::Thing;
pub(crate) mod also_real;
#[cfg(test)] const FIXTURE: &str = "{";
mod third { fn g() { reach_two(); } }
"#;
    let kept = production_part(text);
    assert!(kept.contains("reach_one()"), "{kept}");
    assert!(kept.contains("pub(crate) mod also_real;"), "{kept}");
    assert!(kept.contains("reach_two()"), "{kept}");
    // The test items themselves are kept: the lexer drops test modules only.
    assert!(kept.contains("fn helper()"), "{kept}");
}

/// The attribute applies to its item wherever that sits: on the same line, a
/// line or more below with other attributes and doc comments between, or
/// with the `cfg` itself spread over several lines.
#[test]
fn the_attribute_reaches_its_module_across_lines_and_on_one_line() {
    let text = r#"fn before() { reach_one(); }
#[cfg(test)] mod same_line { fn t() { gone_one(); } }
#[cfg(all(
    test,
    feature = "webs"
))]
/// A doc comment between the attributes and the item.
#[allow(clippy::unwrap_used)]
mod spread { fn t() { gone_two(); } }
#[cfg(test)] #[path = "y_tests.rs"] mod declared_on_one_line;
fn after() { reach_two(); }
"#;
    let kept = production_part(text);
    assert!(kept.contains("reach_one()"), "{kept}");
    assert!(kept.contains("reach_two()"), "{kept}");
    assert!(!kept.contains("gone_one()"), "{kept}");
    assert!(!kept.contains("gone_two()"), "{kept}");
    assert!(!kept.contains("declared_on_one_line"), "{kept}");
}

/// The #3344 review's L-M2: only `cfg(test)` and `cfg(all(test, …))` are
/// test-only. `any(test, …)`, `not(test)` and a feature whose name contains
/// the word `test` compile in production, so their modules are kept.
#[test]
fn only_test_and_all_test_cfgs_are_test_only() {
    for test_only in [
        "#[cfg(test)]",
        "#[cfg( test )]",
        "#[cfg(all(test, feature = \"webs\"))]",
        "#[cfg(all(feature = \"didcomm\", test))]",
        "#[cfg(all(test, not(feature = \"tee\")))]",
        "#[cfg(all(\n    test,\n    feature = \"x\"\n))]",
    ] {
        assert!(is_test_only_cfg(test_only), "{test_only}");
    }
    for production in [
        "#[cfg(any(test, feature = \"test-store\"))]",
        "#[cfg(feature = \"test-store\")]",
        "#[cfg(feature = \"test\")]",
        "#[cfg(not(test))]",
        "#[cfg(all(not(test), feature = \"x\"))]",
        "#[cfg(all(any(test, feature = \"x\"), unix))]",
        "#[cfg(feature = \"x\")]",
        "#[cfg_attr(test, derive(Debug))]",
        "#[test]",
    ] {
        assert!(!is_test_only_cfg(production), "{production}");
    }

    let text = r#"#[cfg(any(test, feature = "test-store"))]
mod store_fixture { fn f() { reach_one(); } }
#[cfg(feature = "test-store")]
mod hyphenated { fn f() { reach_two(); } }
#[cfg(all(test, feature = "test-store"))]
mod truly_test { fn f() { gone(); } }
"#;
    let kept = production_part(text);
    assert!(kept.contains("reach_one()"), "{kept}");
    assert!(kept.contains("reach_two()"), "{kept}");
    assert!(!kept.contains("gone()"), "{kept}");
}

/// The real crate: `trust_tasks/mod.rs` declares test modules near its top
/// and has its dispatcher thousands of lines below them. Its production text
/// must reach the end of the file.
#[test]
fn the_dispatcher_is_scanned_past_its_test_module_declarations() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust_tasks/mod.rs");
    let text = std::fs::read_to_string(path).unwrap();
    let kept = production_part(&text);
    let declared = text
        .find("\nmod audit_coverage;")
        .expect("a test-module declaration");
    assert!(
        kept.len() > declared * 4,
        "trust_tasks/mod.rs scanned only to byte {} of {}",
        kept.len(),
        text.len()
    );
    // Production items far below the declarations (line ~3000 of ~9000).
    assert!(
        kept.contains("fn vault_audit_outcome_label"),
        "{}",
        kept.len()
    );
    assert!(kept.contains("pub(crate) fn reject_trust_task"));
    // And the inline test modules after them are gone, `all(test, …)` too.
    assert!(!kept.contains("\nmod tests {"));
    assert!(!kept.contains("mod didcomm_sender_binding"));
}

/// #3350 review, N1: a line that starts with `#[` inside a string, raw string
/// or block comment is text, not an attribute — the module after it is kept.
#[test]
fn an_attribute_inside_a_literal_is_text() {
    let text = "const A: &str = \"\n#[cfg(test)]\n\";\nmod kept_one { fn f() { reach_one(); } }\n\
                const B: &str = r#\"\n#[cfg(test)]\n\"#;\nmod kept_two { fn f() { reach_two(); } }\n\
                /*\n#[cfg(test)]\n*/\nmod kept_three { fn f() { reach_three(); } }\n\
                #[cfg(test)]\nmod tests { fn f() { test_only(); } }\n";
    let kept = production_part(text);
    for reach in ["reach_one()", "reach_two()", "reach_three()"] {
        assert!(kept.contains(reach), "{reach}: {kept}");
    }
    assert!(!kept.contains("test_only()"), "{kept}");
}

/// #3350 review, N2: each kept piece carries the line it comes from, so two
/// identical lines are told apart and lines after a dropped module keep
/// their own numbers.
#[test]
fn kept_lines_carry_their_own_line_numbers() {
    let text = "reach();\n#[cfg(test)]\nmod tests {\n    reach();\n}\nreach();\nother();\n";
    let lines: Vec<(usize, &str)> = production_lines(text)
        .into_iter()
        .map(|(n, l)| (n, l.trim_end_matches('\n')))
        .collect();
    assert_eq!(
        lines,
        vec![(1, "reach();"), (6, "reach();"), (7, "other();")]
    );
    let text = "#[cfg(test)]\nmod tests { x(); } tail();\nnext();\n";
    let lines: Vec<(usize, &str)> = production_lines(text)
        .into_iter()
        .map(|(n, l)| (n, l.trim()))
        .collect();
    assert_eq!(lines, vec![(2, "tail();"), (3, "next();")]);
}
