//! Static stand-in for the two read-only systemd queries in the Linux QA sandbox.
use std::{env, fs};

fn main() {
    let args = env::args().collect::<Vec<_>>();
    let (marker, expected, output) = match args[0].as_str() {
        "/usr/bin/systemctl" => (
            "/reports/services.called",
            "--system --no-pager --no-ask-password --plain --full --all --type=service --output=json list-units",
            r#"[{"unit":"qa-private-worker.service","load":"loaded","active":"active",
                "sub":"running","description":"qa-discard-description"}]"#,
        ),
        "/usr/bin/systemd-analyze" => (
            "/reports/journal.called",
            "--no-pager --tldr cat-config systemd/journald.conf",
            "[Journal]\nStorage=volatile\nForwardToSyslog=no\nOther=qa-discard-field\n\
             # /etc/systemd/journald.conf.d/override.conf\n[Journal]\nStorage=persistent",
        ),
        _ => panic!("unexpected query path"),
    };
    fs::write(marker, b"called").unwrap();
    assert!(args[1..].iter().eq(expected.split_ascii_whitespace()));
    assert_eq!(
        env::vars().collect::<Vec<_>>(),
        [("LC_ALL".into(), "C".into())]
    );
    println!("{output}");
}
