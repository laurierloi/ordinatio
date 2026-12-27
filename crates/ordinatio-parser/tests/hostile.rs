//! Large hostile inputs must take roughly linear time.
mod common;
use std::time::Instant;

#[test]
fn hostile_input_stays_fast() {
    for unit in [
        "<!-- endif -->",
        "<!-- if: role=a -->",
        "<!-- else -->\n",
        "<!-- if: role=a -->x<!-- endif -->",
        "`",
        "`` ` ",
        "` a\n",
        "` ``\n`` `\n",
        "```\n",
        "- ",
        "> ",
        "[[",
        "[[a]]",
        "<!--",
        "<pre>\n",
        "# h\n",
        "\\`",
        "1. a\n",
        "\t",
    ] {
        let s = unit.repeat(1_000_000 / unit.len());
        let t = Instant::now();
        let _ = common::heal(&s, "a.md");
        let ms = t.elapsed().as_millis();
        println!("{ms:>6} ms {unit:?}");
        assert!(ms < 4_000, "{unit:?} took {ms} ms for 1 MB");
    }
    for fm in ["a: [", "- ", "a: \"", "k: 'x\n"] {
        let s = format!("---\n{}\n---\n", fm.repeat(20_000));
        let t = Instant::now();
        let _ = common::heal(&s, "a.md");
        assert!(t.elapsed().as_secs() < 4, "{fm:?}");
    }
}
