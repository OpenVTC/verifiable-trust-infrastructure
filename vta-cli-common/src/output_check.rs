//! What reaches a terminal, checked in the source of every program here.
//!
//! The print macros mark a line break that a value brings ([`crate::render`]), so a new `println!`
//! needs no thought. What a value can still get past is a way around them. The tests here look for
//! each: the standard streams, a prompt, a log. One that is meant stands in [`AROUND`] with its
//! reason, so that a new one is a decision that a reader sees.

use std::path::{Path, PathBuf};

/// The crates whose output a person reads on a terminal.
const PRINTING: [&str; 10] = [
    "pnm-cli",
    "cnm-cli",
    "vta-cli-common",
    "vta-service",
    "vtc-service",
    "vta-support",
    "vti-witness",
    "vti-voting-service",
    "room-host",
    "vti-oidc-provider",
];

/// File, how many statements in it go around the macros, and what they write.
const AROUND: &[(&str, usize, &str)] = &[
    (
        "cnm-cli/src/access.rs",
        1,
        "a question in one of two wordings of its own",
    ),
    (
        "cnm-cli/src/git.rs",
        2,
        "the notice of a bind, with what was typed; a link, cleaned in `finish_link`",
    ),
    (
        "cnm-cli/src/main.rs",
        2,
        "the banner; the log, which `log` cleans",
    ),
    (
        "cnm-cli/src/setup.rs",
        4,
        "choices that are plain where they are put together, and defaults of its own",
    ),
    ("pnm-cli/src/cli.rs", 1, "the banner"),
    (
        "pnm-cli/src/commands/backup.rs",
        1,
        "a progress line of numbers, written over",
    ),
    (
        "pnm-cli/src/commands/health.rs",
        2,
        "a progress line, written over",
    ),
    (
        "pnm-cli/src/commands/messaging.rs",
        2,
        "switches the terminal mode for the console",
    ),
    ("pnm-cli/src/commands/vta.rs", 1, "a QR code"),
    (
        "pnm-cli/src/setup.rs",
        2,
        "fixed choices, and a name of its own as a default",
    ),
    (
        "vta-cli-common/src/commands/calendar.rs",
        1,
        "a calendar file, by `print_data`",
    ),
    (
        "vta-cli-common/src/commands/calendar_connect.rs",
        3,
        "defaults: an index, a name of its own, yes or no",
    ),
    (
        "vta-cli-common/src/commands/elections_0_5.rs",
        1,
        "its one question, made plain",
    ),
    (
        "vta-cli-common/src/commands/elections_confirm.rs",
        1,
        "its one fixed question",
    ),
    (
        "vta-cli-common/src/commands/hcp_governance.rs",
        2,
        "a progress line, written over",
    ),
    (
        "vta-cli-common/src/commands/keys.rs",
        1,
        "a signing request, by `print_data`",
    ),
    (
        "vta-cli-common/src/commands/policy.rs",
        1,
        "a policy module, by `print_data`",
    ),
    (
        "vta-cli-common/src/commands/webs.rs",
        1,
        "an event log, by `print_data`",
    ),
    (
        "vta-cli-common/src/commands/webvh.rs",
        1,
        "a DID log, by `print_data`",
    ),
    (
        "vta-cli-common/src/confirm.rs",
        2,
        "a question that `question` has made plain",
    ),
    (
        "vta-cli-common/src/render.rs",
        18,
        "the macros themselves, and what they are made of",
    ),
    ("vta-cli-common/src/startup.rs", 1, "shell completions"),
    (
        "vta-service/src/did_key.rs",
        1,
        "a default that was typed as an argument",
    ),
    (
        "vta-service/src/did_webvh.rs",
        3,
        "defaults: one typed as an argument, and a file name; fixed choices",
    ),
    ("vta-service/src/import_did.rs", 1, "fixed choices"),
    (
        "vta-service/src/lib.rs",
        1,
        "the log, which `init_tracing_with_writer` cleans",
    ),
    (
        "vta-service/src/setup.rs",
        1,
        "a line that setup made with `own_text!`",
    ),
    (
        "vta-service/src/setup_wizard/interactive.rs",
        3,
        "defaults of the setup's own",
    ),
    (
        "vta-service/src/webvh_cli.rs",
        1,
        "a DID log, by `print_data`",
    ),
    (
        "vtc-service/src/setup/phase1.rs",
        1,
        "the steps of a setup, with what was typed",
    ),
    (
        "vtc-service/src/setup/secrets_prompt.rs",
        3,
        "defaults of the setup's own",
    ),
    (
        "vtc-service/src/setup/wizard.rs",
        17,
        "fixed choices; servers and domains, plain where the choices are put together; defaults of the setup's own",
    ),
    (
        "vti-witness/src/setup.rs",
        1,
        "the SDK's setup steps, with a DID it minted and what was typed",
    ),
    (
        "vti-voting-service/src/setup.rs",
        1,
        "the SDK's setup steps, with a DID it minted and what was typed",
    ),
    (
        "vti-oidc-provider/src/setup.rs",
        1,
        "the SDK's setup steps, with a DID it minted and what was typed",
    ),
    (
        "room-host/src/main.rs",
        1,
        "the grant it asks for, with a DID it made and the VTA's, plain",
    ),
    (
        "vti-oidc-provider/src/main.rs",
        1,
        "the DID template it is built with",
    ),
];

/// A file with a log that is not cleaned, and why.
const LOGS: &[(&str, &str)] = &[
    (
        "vti-mcp-common/src/observability.rs",
        "started by another program, which reads its log",
    ),
    ("vta-mobile-core/src/api.rs", "the log of a phone's app"),
];

/// A file with a command of several lines that is not put together with `own_text!`, and why.
const GOES_ON: &[(&str, &str)] = &[
    (
        "vtc-service/src/emergency.rs",
        "for the SDK's setup steps, which it writes to stderr as they are",
    ),
    (
        "vti-witness/src/setup.rs",
        "for the SDK's setup steps, which it writes to stderr as they are",
    ),
    (
        "vti-voting-service/src/setup.rs",
        "for the SDK's setup steps, which it writes to stderr as they are",
    ),
    (
        "vti-oidc-provider/src/setup.rs",
        "for the SDK's setup steps, which it writes to stderr as they are",
    ),
    (
        "room-host/src/onboarding.rs",
        "put together for `print_own`, by the one who prints it",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Every program source under `dir`, which is inside the workspace at `root`.
fn sources(root: &Path, dir: &Path, found: &mut Vec<PathBuf>) {
    // Judged below `root`: the checkout itself may lie under a directory named `src`.
    let below = dir
        .strip_prefix(root)
        .expect("a directory of the workspace");
    let in_src = below.components().any(|part| part.as_os_str() == "src");
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let skipped = ["target", "tests", "examples", "benches", "node_modules"];
        if path.is_dir() {
            if in_src || !(name.starts_with('.') || skipped.contains(&name.as_str())) {
                sources(root, &path, found);
            }
        } else if name.ends_with(".rs") && name != "output_check.rs" {
            found.push(path);
        }
    }
}

/// `text` without its comments, and with every string literal left empty if `blank`.
fn code(text: &str, blank: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let named = out.ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let raw = rest
            .strip_prefix('r')
            .filter(|_| !named || out.ends_with('b') || out.ends_with('c'));
        let hashes = raw.map_or(0, |r| r.len() - r.trim_start_matches('#').len());
        let len = if rest.starts_with("//") {
            rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
            continue;
        } else if rest.starts_with("/*") {
            rest = &rest[rest.find("*/").map_or(rest.len(), |at| at + 2)..];
            continue;
        } else if raw.is_some_and(|r| r[hashes..].starts_with('"')) {
            let from = hashes + 2;
            let end = format!("\"{}", "#".repeat(hashes));
            from + rest[from..].find(&end).map_or(0, |at| at + end.len())
        } else if c == '"' {
            let mut chars = rest.char_indices().skip(1);
            loop {
                match chars.next() {
                    Some((_, '\\')) => _ = chars.next(),
                    Some((at, '"')) => break at + 1,
                    Some(_) => {}
                    None => break rest.len(),
                }
            }
        } else if rest.starts_with("'\"'") {
            3
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        };
        out.push_str(if blank { "\"\"" } else { &rest[..len] });
        rest = &rest[len..];
    }
    out
}

/// The program text of a file: no comment and no item that is compiled for tests alone. The files
/// of such modules go to `tests`.
fn program(path: &Path, text: &str, tests: &mut Vec<PathBuf>) -> String {
    if text.contains("#![cfg(test)]") {
        return String::new();
    }
    let mut out = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let start = line.trim_start();
        let for_tests = start.starts_with("#[cfg(")
            && !start.contains("not(test")
            && (start.contains("test)") || start.contains("test,") || start.contains("\"test-"));
        if !for_tests {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let indent = &line[..line.len() - start.len()];
        let ends = ["}", "};", "},", ");"].map(|end| format!("{indent}{end}"));
        let mut item = lines.next().unwrap_or_default();
        let mut named = None;
        while item.trim_start().starts_with("#[") {
            named = named.or(item.trim_start().strip_prefix("#[path = \""));
            item = lines.next().unwrap_or_default();
        }
        if let Some((file, _)) = named.and_then(|named| named.split_once('"')) {
            tests.push(path.with_file_name(file));
        }
        if let Some((_, name)) = item.trim_end_matches(';').split_once("mod ")
            && item.ends_with(';')
        {
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            let dir = path.parent().unwrap();
            let dir = if ["mod", "lib", "main"].contains(&stem.as_str()) {
                dir.to_path_buf()
            } else {
                dir.join(stem)
            };
            tests.push(dir.join(format!("{name}.rs")));
            tests.push(dir.join(name));
        }
        let whole = item.ends_with(';') || item.ends_with(',') || item.ends_with('}');
        while !whole && let Some(line) = lines.next() {
            if ends.iter().any(|end| line == end) {
                break;
            }
            let included = line.trim_start().strip_prefix("include!(\"");
            if let Some((file, _)) = included.and_then(|file| file.split_once('"')) {
                tests.push(path.with_file_name(file));
            }
        }
    }
    code(&out, false)
}

/// Each file with its program text.
fn programs(files: Vec<PathBuf>) -> Vec<(String, String)> {
    let mut tests = Vec::new();
    let mut found: Vec<_> = files
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).unwrap();
            let text = program(&path, &text, &mut tests);
            (path, text)
        })
        .collect();
    found.retain(|(path, _)| !tests.iter().any(|test| path.starts_with(test)));
    let root = root();
    found
        .into_iter()
        .map(|(path, text)| {
            let name = path.strip_prefix(&root).unwrap().to_string_lossy();
            (name.replace('\\', "/"), text)
        })
        .collect()
}

fn printing() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for name in PRINTING {
        sources(&root(), &root().join(name).join("src"), &mut files);
    }
    let all = programs(files);
    assert!(all.len() > 100, "{}", all.len());
    all
}

/// Every place in `text` where one of `ways` stands.
fn places<'a>(text: &'a str, ways: &'a [&str]) -> impl Iterator<Item = (usize, &'a str)> {
    ways.iter()
        .flat_map(move |way| text.match_indices(way).map(|(at, _)| (at, &text[at..])))
}

/// `text`, which begins with a call, up to where its parentheses close.
fn call(text: &str) -> &str {
    let mut depth = 0;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => {
                while let Some((_, c)) = chars.next() {
                    match c {
                        '\\' => _ = chars.next(),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..=at];
                }
            }
            _ => {}
        }
    }
    text
}

fn around(text: &str) -> usize {
    let bare = code(text, true);
    let named = |c: char| c.is_alphanumeric() || c == '_';
    let streams = places(&bare, &["stdout", "stderr"])
        .filter(|(at, rest)| {
            let (before, after) = (&bare[..*at], &rest["stdout".len()..]);
            let import = before
                .rfind("io::{")
                .is_some_and(|from| !before[from..].contains('}'));
            let stream = before.ends_with("io::") || after.starts_with("()") || import;
            // To ask what it is, to flush it, or for the log, which has a check of its own.
            let asked = after.starts_with("().is_terminal()")
                || after.starts_with("().flush()")
                || before.ends_with("flush(&mut std::io::")
                || before.ends_with("LogWriter::new(std::io::")
                || before.ends_with("LogWriter::json(std::io::");
            stream && !before.ends_with(named) && !after.starts_with(named) && !asked
        })
        .count();
    let others = places(
        &bare,
        &[
            "std::print!",
            "std::println!",
            "std::eprint!",
            "std::eprintln!",
            "dbg!(",
            "write_stdout(",
            "write_stderr(",
            "print_data(",
            "OwnText::of(",
            "Print(",
            ".error(ErrorKind",
            "::Error::raw(",
        ],
    )
    .filter(|(at, _)| !bare[..*at].ends_with("fn "))
    .count();
    // A prompt library shows a question, a choice and a default as they are.
    let asks = [
        ".with_prompt(",
        ".item(",
        ".items(",
        ".default(",
        ".with_initial_text(",
    ];
    let prompts = places(
        text,
        if text.contains(".with_prompt(") {
            &asks
        } else {
            &[]
        },
    )
    .map(|(_, rest)| call(rest))
    .filter(|call| {
        let what = call[call.find('(').unwrap() + 1..].trim_start();
        let what = what.trim_start_matches(['&', '[']).trim_start();
        let fixed = ["true", "false", "\"", "\n"];
        !(fixed.iter().any(|f| what.starts_with(f)) || what.starts_with(char::is_numeric))
    })
    .filter(|call| {
        let holes = (call.matches('{').count() - 2 * call.matches("{{").count()).max(1);
        call.matches("shown").count() < holes
    })
    .count();
    streams + others + prompts + text.matches("\"/dev/std").count()
}

#[test]
fn what_goes_around_the_macros_is_known() {
    let files = printing();
    let mut wrong = Vec::new();
    for (name, text) in &files {
        let known = AROUND.iter().find(|(file, ..)| file == name);
        let found = around(text);
        if found != known.map_or(0, |(_, count, _)| *count) {
            wrong.push(format!("{name}: {found}"));
        }
    }
    for (file, ..) in AROUND {
        assert!(files.iter().any(|(name, _)| name == file), "{file}");
    }
    assert!(
        wrong.is_empty(),
        "print with the macros of `render`, or make each value plain with `shown` and state the \
         number in AROUND:\n{}",
        wrong.join("\n")
    );
}

/// A command that goes on in the next line is of no use with a mark there.
#[test]
fn a_command_of_several_lines_is_text_of_our_own() {
    let mut seen = 0;
    for (name, text) in printing() {
        for (at, _) in text.match_indices("\\\\\\n") {
            let to = text[..at].rfind("!(").map_or("", |to| &text[..to]);
            let by = &to[to
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |n| n + 1)..];
            seen += 1;
            assert!(
                ["own_text", "println", "eprintln", "print", "eprint"].contains(&by)
                    || GOES_ON.iter().any(|(file, _)| *file == name),
                "{name}: put it together with `own_text!`, not `{by}!`"
            );
        }
    }
    assert!(seen > 1, "{seen}");
}

#[test]
fn every_crate_that_prints_has_the_macros() {
    for name in PRINTING {
        let src = root().join(name).join("src");
        for file in ["lib.rs", "main.rs", "print_macros.rs"] {
            let Ok(text) = std::fs::read_to_string(src.join(file)) else {
                continue;
            };
            let own = ["println", "print", "eprintln", "eprint"]
                .iter()
                .all(|m| text.contains(&format!("macro_rules! {m} {{")));
            let first = text.find("mod ").map_or("", |at| &text[at..]);
            assert!(
                own || first.starts_with("mod print_macros;"),
                "{name}/src/{file}"
            );
        }
    }
}

/// Whether the `main` in `text` hands its error to the runtime, which writes it as it is.
fn main_returns_its_error(text: &str) -> bool {
    let sign = text.split_once("fn main()").map_or("", |(_, rest)| rest);
    sign.split('{')
        .next()
        .unwrap_or_default()
        .contains("Result")
}

#[test]
fn no_main_returns_its_error() {
    let mut seen = 0;
    for (name, text) in printing() {
        seen += usize::from(text.contains("fn main()"));
        assert!(
            !main_returns_its_error(&text),
            "{name}: report the error, to the log or with `eprintln!`, and return an `ExitCode`"
        );
    }
    assert!(seen >= 7, "{seen}");
    for (text, returns) in [
        ("async fn main() -> anyhow::Result<()> {", true),
        (
            "fn main() -> Result<(), Box<dyn std::error::Error>> {",
            true,
        ),
        ("fn main() {\n    let x: Result<(), ()> = y;", false),
        ("fn main() -> ExitCode {", false),
    ] {
        assert_eq!(main_returns_its_error(text), returns, "{text}");
    }
}

/// How many logs `text` sets up without a [`LogWriter`](crate::render::LogWriter), or with one that
/// is given colours; and how many in all.
fn logs(text: &str) -> (usize, usize) {
    let bare = code(text, true);
    if !bare.contains("tracing_subscriber") {
        return (0, 0);
    }
    // Under its own name, or under one that an import gives it.
    let ways = [
        "tracing_subscriber::fmt",
        "fmt::layer(",
        "fmt::Layer",
        " fmt()",
        "(layer()",
    ];
    let (mut wrong, mut all) = (0, 0);
    for (at, rest) in places(&bare, &ways) {
        let line = bare[bare[..at].rfind('\n').map_or(0, |n| n + 1)..at].trim_start();
        let after = &rest["tracing_subscriber::fmt".len().min(rest.len())..];
        // Naming a type of it sets nothing up.
        if after.starts_with("::MakeWriter") || after.starts_with("::format") {
            continue;
        }
        all += 1;
        let end = rest.find("\n}\n").unwrap_or(rest.len());
        let clean = rest[..end].contains("CleanLog") || rest[..end].contains("LogWriter::");
        let import = line.starts_with("use ") || line.starts_with("pub use ");
        if import || !clean || !rest[..end].contains(".with_ansi(false)") {
            wrong += 1;
        }
    }
    (wrong, all)
}

#[test]
fn every_log_goes_through_the_writer() {
    let mut files = Vec::new();
    sources(&root(), &root(), &mut files);
    let mut seen = 0;
    for (name, text) in programs(files) {
        let (wrong, all) = logs(&text);
        seen += all;
        assert!(
            wrong == 0 || LOGS.iter().any(|(file, _)| *file == name),
            "{name}: set the log up with `tracing_subscriber::fmt()`, `.with_ansi(false)` and a \
             `LogWriter`"
        );
    }
    assert!(seen >= 8, "{seen}");
}

#[test]
fn the_check_sees_a_way_around() {
    for (text, count) in [
        ("println!(\"{x}\");", 0),
        ("std::println!(\"{x}\");", 1),
        ("writeln!(std::io::stdout(), \"{x}\")?;", 1),
        ("let o = std::io::stdout; writeln!(o(), \"{x}\")?;", 1),
        ("use std::io::{self, stdout};", 1),
        (
            "println!(\"goes to stdout() of it\"); // std::io::stdout()",
            0,
        ),
        ("Command::new(\"x\").stdout(Stdio::null())", 0),
        ("let t = std::io::stdout().is_terminal();", 0),
        ("std::fs::write(\"/dev/stderr\", x)?;", 1),
        ("write_stderr(&x);", 1),
        ("execute!(out, Print(x))", 1),
        (
            "Cli::command().error(ErrorKind::ValueValidation, x).exit()",
            1,
        ),
        ("Confirm::new().with_prompt(\"Go on?\").default(false)", 0),
        ("Confirm::new().with_prompt(x)", 1),
        ("Confirm::new().with_prompt(format!(\"Delete {x}?\"))", 1),
        ("Select::new().with_prompt(\"Which?\").items(&theirs)", 1),
        ("Input::new().with_prompt(\"Name\").default(theirs)", 1),
        (
            "Confirm::new().with_prompt(format!(\"Delete {}?\", shown(x)))",
            0,
        ),
    ] {
        assert_eq!(around(text), count, "{text}");
    }
    let clean = "tracing_subscriber::fmt().with_ansi(false).with_writer(|| LogWriter::new(x))";
    assert_eq!(logs(clean), (0, 1));
    for text in [
        "tracing_subscriber::fmt().with_writer(|| LogWriter::new(x)).init();",
        "tracing_subscriber::fmt::init();",
        "tracing_subscriber::fmt::fmt().init();",
        "tracing_subscriber::fmt::Subscriber::builder().init();",
        "use tracing_subscriber::fmt;",
        "tracing_subscriber::registry().with(fmt::Layer::default()).init();",
        "tracing_subscriber::registry().with(layer()).init();",
    ] {
        assert!(logs(text).0 > 0, "{text}");
    }
}

#[test]
fn a_checkout_under_a_src_directory_leaves_test_directories_out() {
    let temp = std::env::temp_dir().join(format!("output-check-{}", std::process::id()));
    let root = temp.join("src").join("checkout");
    let files = [
        "crate/src/lib.rs",
        "crate/src/tests/kept.rs",
        "crate/tests/it.rs",
    ];
    for file in files {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
    }
    let mut found = Vec::new();
    sources(&root, &root, &mut found);
    found.sort();
    std::fs::remove_dir_all(&temp).unwrap();
    // A `tests` module inside `src` is program source; the crate's own `tests/` is not.
    assert_eq!(found, [root.join(files[0]), root.join(files[1])]);
}

#[test]
fn the_check_leaves_out_tests_alone() {
    let text = "fn a() {}\n#[cfg(test)]\nmod tests {\n    include!(\"b.rs\");\n}\nfn c() {}\n#[cfg(test)]\nmod \
                some;\n#[cfg(not(test))]\nfn d() {}\n";
    let mut tests = Vec::new();
    let said = program(Path::new("src/x.rs"), text, &mut tests);
    assert_eq!(said, "fn a() {}\nfn c() {}\n#[cfg(not(test))]\nfn d() {}\n");
    assert_eq!(tests[0], Path::new("src/b.rs"));
    assert_eq!(tests[1], Path::new("src/x/some.rs"));
}
