#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read, Write};
use std::path::Path;

use skill_scanner_rs::{scan_content, scan_directory, Finding};

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn findings_to_json(files_scanned: &[String], findings: &[Finding]) -> String {
    let mut out = String::from("{\"ok\":true,\"files_scanned\":[");
    for (i, f) in files_scanned.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(f));
        out.push('"');
    }
    out.push_str("],\"findings\":[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"severity\":\"");
        out.push_str(f.severity);
        out.push_str("\",\"check\":\"");
        out.push_str(f.check);
        out.push_str("\",\"message\":\"");
        out.push_str(&json_escape(&f.message));
        out.push_str("\",\"file\":\"");
        out.push_str(&json_escape(&f.file));
        out.push_str("\",\"line\":");
        out.push_str(&f.line.to_string());
        if let Some(ref snip) = f.snippet {
            out.push_str(",\"snippet\":\"");
            out.push_str(&json_escape(snip));
            out.push('"');
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn handle_request(payload: &str) -> String {
    if let Some(rest) = payload.strip_prefix("SCAN_CONTENT\n") {
        if let Some((rel_path, content)) = rest.split_once('\n') {
            let findings = scan_content(content, rel_path);
            return findings_to_json(&[], &findings);
        }
    } else if let Some(dir_path) = payload.strip_prefix("SCAN_DIR\n") {
        let res = scan_directory(Path::new(dir_path.trim_end_matches('\n')));
        return findings_to_json(&res.files_scanned, &res.findings);
    }
    "{\"ok\":false,\"error\":\"Invalid command\"}".to_string()
}

fn run_worker() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    loop {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > 32 * 1024 * 1024 {
            let err_msg = b"{\"ok\":false,\"error\":\"Payload too large\"}";
            let out_len = (err_msg.len() as u32).to_be_bytes();
            writer.write_all(&out_len)?;
            writer.write_all(err_msg)?;
            writer.flush()?;
            continue;
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        let payload = String::from_utf8_lossy(&buf);
        let resp = handle_request(&payload);
        let resp_bytes = resp.as_bytes();
        let out_len = (resp_bytes.len() as u32).to_be_bytes();
        writer.write_all(&out_len)?;
        writer.write_all(resp_bytes)?;
        writer.flush()?;
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("skill-scanner-rs {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--worker") {
        if let Err(e) = run_worker() {
            eprintln!("worker error: {e}");
            std::process::exit(1);
        }
        return;
    }
    eprintln!("Usage: skill-scanner-rs [--version | --worker]");
    std::process::exit(2);
}
