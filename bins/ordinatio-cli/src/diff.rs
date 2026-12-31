//! A line diff in the unified style.

/// Lines of `b` relative to `a`, with three lines of context. Empty when equal.
pub fn unified(a: &str, b: &str, name_a: &str, name_b: &str) -> String {
    unified_or(a, b, name_a, name_b, "Only line endings differ.")
}

/// `same_lines` is what to say if the texts differ, and none of their lines does.
pub fn unified_or(a: &str, b: &str, name_a: &str, name_b: &str, same_lines: &str) -> String {
    if a == b {
        return String::new();
    }
    let (x, y): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let pre = x.iter().zip(&y).take_while(|(p, q)| p == q).count();
    let post = x[pre..].iter().rev().zip(y[pre..].iter().rev()).take_while(|(p, q)| p == q).count();
    let (mx, my) = (&x[pre..x.len() - post], &y[pre..y.len() - post]);
    // (' ' | '-' | '+', line)
    let mut ops: Vec<(char, &str)> = x[..pre].iter().map(|l| (' ', *l)).collect();
    if mx.len().saturating_mul(my.len()) > 16_000_000 {
        ops.extend(mx.iter().map(|l| ('-', *l)));
        ops.extend(my.iter().map(|l| ('+', *l)));
    } else {
        // Longest common subsequence, from the end.
        let w = my.len() + 1;
        let mut t = vec![0u32; (mx.len() + 1) * w];
        for i in (0..mx.len()).rev() {
            for j in (0..my.len()).rev() {
                t[i * w + j] = if mx[i] == my[j] { t[(i + 1) * w + j + 1] + 1 } else { t[(i + 1) * w + j].max(t[i * w + j + 1]) };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < mx.len() || j < my.len() {
            if i < mx.len() && j < my.len() && mx[i] == my[j] {
                ops.push((' ', mx[i]));
                i += 1;
                j += 1;
            } else if i < mx.len() && (j == my.len() || t[(i + 1) * w + j] >= t[i * w + j + 1]) {
                ops.push(('-', mx[i]));
                i += 1;
            } else {
                ops.push(('+', my[j]));
                j += 1;
            }
        }
    }
    ops.extend(x[x.len() - post..].iter().map(|l| (' ', *l)));
    let mut out = format!("--- {name_a}\n+++ {name_b}\n");
    let near: Vec<bool> = {
        let hit: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| o.0 != ' ').map(|(i, _)| i).collect();
        let mut v = vec![false; ops.len()];
        for h in hit {
            for k in h.saturating_sub(3)..(h + 4).min(v.len()) {
                v[k] = true;
            }
        }
        v
    };
    let (mut la, mut lb, mut open) = (1, 1, false);
    for (i, (c, l)) in ops.iter().enumerate() {
        if near[i] {
            if !open {
                out.push_str(&format!("@@ -{la} +{lb} @@\n"));
            }
            out.push_str(&format!("{c}{l}\n"));
        }
        open = near[i];
        la += usize::from(*c != '+');
        lb += usize::from(*c != '-');
    }
    if ops.iter().all(|o| o.0 == ' ') {
        out.push_str(&format!("{same_lines}\n"));
    }
    out
}
