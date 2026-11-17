//! Build catalog entries from Kali's desktop menu so the whole toolset is covered.
use crate::catalog::CatalogEntry;
use std::fs;
use std::path::Path;

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

struct Desktop {
    name: String,
    exec: String,
    comment: String,
    categories: String,
    terminal: bool,
}

fn parse_desktop(txt: &str) -> Option<Desktop> {
    let (mut name, mut exec, mut comment, mut categories) = (None, None, None, None);
    let mut terminal = false;
    for line in txt.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        match k.trim() {
            "Name" if name.is_none() => name = Some(v.to_string()),
            "Exec" if exec.is_none() => exec = Some(v.to_string()),
            "Comment" if comment.is_none() => comment = Some(v.to_string()),
            "Categories" if categories.is_none() => categories = Some(v.to_string()),
            "Terminal" => terminal = v.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    Some(Desktop {
        name: name?,
        exec: exec?,
        comment: comment.unwrap_or_default(),
        categories: categories.unwrap_or_default(),
        terminal,
    })
}

const WRAPPERS: &[&str] = &[
    "pkexec", "env", "sh", "bash", "sudo", "exec", "exec-in-shell", "x-terminal-emulator",
    "python", "python3", "kali-autopilot", "kali-hidpi-mode", "kali-undercover", "kali-menu",
];

fn binary_from_exec(exec: &str) -> Option<String> {
    let mut cmd = exec.trim();
    if let Some(i) = cmd.find("exec-in-shell") {
        cmd = &cmd[i + "exec-in-shell".len()..];
    }
    let cmd = cmd.trim();
    let inner = cmd.strip_prefix('"').and_then(|s| s.split('"').next()).unwrap_or(cmd);
    for tok in inner.split_whitespace() {
        let t = tok.trim_matches(|c| c == '"' || c == '\'' || c == ';');
        if t.is_empty() || (t.contains('=') && !t.starts_with('-')) {
            continue;
        }
        if WRAPPERS.contains(&t) {
            continue;
        }
        let base = t.rsplit('/').next().unwrap_or(t);
        if base.is_empty() || WRAPPERS.contains(&base) {
            continue;
        }
        return Some(base.to_string());
    }
    None
}

fn any(c: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| c.contains(n))
}

fn classify(cats: &str) -> &'static str {
    let c = cats.to_ascii_lowercase();
    if any(&c, &["wireless", "wifi", "bluetooth", "802-11", "rfid", "sdr", "radio-frequency"]) {
        "wireless"
    } else if any(&c, &["forensic", "carving", "imaging", "pdf-forensic", "sleuth"]) {
        "forensics"
    } else if any(&c, &["password", "crack", "hash", "brute", "pass-the-hash", "kerberoasting", "credential"]) {
        "password"
    } else if any(&c, &["reverse-engineering", "debug", "resource-development"]) {
        "reverse-engineering"
    } else if any(&c, &["web", "ssl-tls", "sql", "xss", "cms", "proxy"]) {
        "web"
    } else if any(&c, &["vulnerab", "scan"]) {
        "vuln"
    } else if any(&c, &["sniff", "spoof", "mitm", "network-sniffing"]) {
        "recon"
    } else if any(&c, &["recon", "discovery", "identify", "information", "dns", "snmp", "smtp", "voip", "cisco"]) {
        "recon"
    } else if any(&c, &["exploit", "initial-access", "execution", "impact"]) {
        "exploit"
    } else if any(&c, &["post", "lateral", "privilege", "persistence", "exfil", "command-and-control", "collection", "defense-evasion", "account", "detect", "respond"]) {
        "post"
    } else {
        "misc"
    }
}

fn phase_of(category: &str) -> &'static str {
    match category {
        "recon" => "recon",
        "web" => "web-vuln",
        "vuln" => "vuln",
        "password" => "credential",
        "exploit" => "exploit",
        "post" => "post",
        "reverse-engineering" => "reverse-engineering",
        "forensics" => "forensics",
        _ => "misc",
    }
}

/// Enumerate `kali-*.desktop` in `dir` into catalog entries (unknowns sorted last).
pub fn entries_from_dir(dir: &Path) -> Vec<CatalogEntry> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut files: Vec<_> = rd
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("kali-") && n.ends_with(".desktop")
        })
        .collect();
    files.sort_by_key(|e| e.file_name());

    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for f in files {
        let Ok(txt) = fs::read_to_string(f.path()) else { continue };
        let Some(d) = parse_desktop(&txt) else { continue };
        let Some(bin) = binary_from_exec(&d.exec) else { continue };
        if !seen.insert(bin.clone()) {
            continue;
        }
        let category = classify(&d.categories);
        out.push(CatalogEntry {
            name: leak(d.name),
            binary: leak(bin),
            category: leak(category.to_string()),
            gui: !d.terminal,
            headless: None,
            phase: leak(phase_of(category).to_string()),
            safe: false,
            note: leak(d.comment),
            example: "",
        });
    }
    out
}
