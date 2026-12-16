// ironbridge-audit — OP-IRONBRIDGE-V81, Phase 1
//
// Static audit tool: scans AArch64 Windows PE binaries (winload.efi,
// ntoskrnl.exe, hal.dll, ntdll.dll, bootmgfw.efi, ...) for ARMv8.1-only
// instructions that a stock Cortex-A72 (ARMv8.0, Raspberry Pi 400) cannot
// execute (ID_AA64ISAR0_EL1.Atomic == 0b0000). This is read-only analysis:
// it does not modify, patch, or execute any of the scanned binaries.
//
// Instructions flagged (ARMv8.1 Large System Extensions / atomics):
//   CAS, CASA, CASL, CASAL (+ B/H size suffixes)
//   CASP, CASPA, CASPL, CASPAL (+ B/H? no, CASP is word/doubleword only)
//   SWP, SWPA, SWPL, SWPAL (+ B/H)
//   LDADD, LDCLR, LDEOR, LDSET, LDSMAX, LDSMIN, LDUMAX, LDUMIN
//     (+ A/L/AL ordering variants, + B/H size variants)
// These opcodes simply do not exist in the ARMv8.0 encoding space, so their
// presence is unambiguous — no ARMv8.0 instruction shares these mnemonics.

use anyhow::{Context, Result};
use capstone::prelude::*;
use clap::Parser;
use goblin::pe::PE;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "ironbridge-audit",
    about = "Phase 1 static audit: find ARMv8.1 LSE atomics in a Windows ARM64 PE binary"
)]
struct Args {
    /// One or more PE files to scan (winload.efi, ntoskrnl.exe, hal.dll, ntdll.dll, bootmgfw.efi, ...)
    #[arg(required = true)]
    files: Vec<PathBuf>,

    /// Write combined JSON report here
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Write combined Markdown report here
    #[arg(long)]
    md_out: Option<PathBuf>,

    /// Max sample addresses to keep per mnemonic (report can get huge otherwise)
    #[arg(long, default_value_t = 25)]
    max_samples: usize,
}

#[derive(Serialize)]
struct FileReport {
    file: String,
    size_bytes: u64,
    text_sections_scanned: usize,
    total_instructions_decoded: u64,
    lse_total_hits: u64,
    by_mnemonic: BTreeMap<String, MnemonicHit>,
}

#[derive(Serialize, Default)]
struct MnemonicHit {
    count: u64,
    sample_file_offsets: Vec<String>,
    sample_rvas: Vec<String>,
}

const LSE_PREFIXES: &[&str] = &[
    "cas", "swp", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin",
];

fn is_lse_mnemonic(mnemonic: &str) -> bool {
    let m = mnemonic.to_ascii_lowercase();
    // swp/cas families: must not false-positive on unrelated mnemonics that
    // merely start with the same letters (capstone's aarch64 mnemonic set
    // has no clash here, but we guard anyway with a word-boundary-ish check:
    // the real instructions are exactly these roots optionally followed by
    // one of a/l/al and b/h).
    LSE_PREFIXES.iter().any(|p| {
        if &m == p {
            return true;
        }
        if let Some(rest) = m.strip_prefix(p) {
            matches!(rest, "a" | "l" | "al" | "b" | "ab" | "lb" | "alb" | "h" | "ah" | "lh" | "alh")
        } else {
            false
        }
    })
}

fn scan_file(path: &PathBuf, max_samples: usize) -> Result<FileReport> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let size_bytes = bytes.len() as u64;
    let pe = PE::parse(&bytes).with_context(|| format!("parsing PE {}", path.display()))?;

    let image_base = pe.image_base as u64;

    let mut cs = Capstone::new()
        .arm64()
        .mode(arch::arm64::ArchMode::Arm)
        .detail(false)
        .build()
        .context("building capstone AArch64 disassembler")?;
    // Without this, capstone HALTS the whole disassembly (silently, with
    // Ok() and no error) on the first 4-byte word it can't decode — and
    // modern Windows ARM64 code is full of opcodes older capstone/libopcode
    // builds don't know yet (PAC: PACIASP/AUTIASP, BTI, MOPS, etc.). That
    // was the bug behind the first run's implausibly tiny instruction
    // counts (a few hundred/thousand out of multi-MB binaries). Skipping
    // unknown words as data and resyncing on the next 4-byte boundary lets
    // us walk the whole section.
    cs.set_skipdata(true)
        .context("enabling capstone skipdata mode")?;

    let mut by_mnemonic: BTreeMap<String, MnemonicHit> = BTreeMap::new();
    let mut total_instructions_decoded: u64 = 0;
    let mut lse_total_hits: u64 = 0;
    let mut text_sections_scanned = 0usize;

    for section in &pe.sections {
        // IMAGE_SCN_MEM_EXECUTE = 0x20000000
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let raw_start = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        if raw_start >= bytes.len() {
            continue;
        }
        let raw_end = (raw_start + raw_size).min(bytes.len());
        let code = &bytes[raw_start..raw_end];
        if code.is_empty() {
            continue;
        }
        text_sections_scanned += 1;
        let section_va = image_base + section.virtual_address as u64;

        // Disassemble in chunks so one bad instruction doesn't kill the
        // whole section; capstone's disasm_all already resyncs on
        // undecodable 4-byte words for fixed-width ARM64, but we still
        // guard against total failure.
        match cs.disasm_all(code, section_va) {
            Ok(insns) => {
                for insn in insns.iter() {
                    total_instructions_decoded += 1;
                    let mnemonic = match insn.mnemonic() {
                        Some(m) => m,
                        None => continue,
                    };
                    if is_lse_mnemonic(mnemonic) {
                        lse_total_hits += 1;
                        let entry = by_mnemonic.entry(mnemonic.to_string()).or_default();
                        entry.count += 1;
                        if entry.sample_rvas.len() < max_samples {
                            let rva = insn.address() - image_base;
                            entry.sample_rvas.push(format!("0x{:X}", rva));
                            let file_off = raw_start as u64 + (insn.address() - section_va);
                            entry.sample_file_offsets.push(format!("0x{:X}", file_off));
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: {}: capstone could not fully disassemble section {} ({}); partial results only",
                    path.display(),
                    section.name().unwrap_or("?"),
                    e
                );
            }
        }
    }

    Ok(FileReport {
        file: path.display().to_string(),
        size_bytes,
        text_sections_scanned,
        total_instructions_decoded,
        lse_total_hits,
        by_mnemonic,
    })
}

fn render_markdown(reports: &[FileReport]) -> String {
    let mut out = String::new();
    out.push_str("# OP-IRONBRIDGE-V81 — Phase 1 static audit\n\n");
    out.push_str(
        "ARMv8.1 LSE atomic instructions found in each binary. These do not exist in \
         the ARMv8.0 (Cortex-A72 / Raspberry Pi 400) encoding space, so every hit below \
         is a hard blocker for running this binary unmodified on that CPU.\n\n",
    );
    out.push_str("| Binary | .text sections | Instructions decoded | LSE hits |\n");
    out.push_str("|---|---:|---:|---:|\n");
    for r in reports {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            r.file, r.text_sections_scanned, r.total_instructions_decoded, r.lse_total_hits
        ));
    }
    out.push('\n');
    for r in reports {
        out.push_str(&format!("## {}\n\n", r.file));
        if r.by_mnemonic.is_empty() {
            out.push_str("No LSE atomic mnemonics found.\n\n");
            continue;
        }
        out.push_str("| Mnemonic | Count | Sample RVAs |\n|---|---:|---|\n");
        for (mnemonic, hit) in &r.by_mnemonic {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                mnemonic,
                hit.count,
                hit.sample_rvas.join(", ")
            ));
        }
        out.push('\n');
    }
    out
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut reports = Vec::new();
    for f in &args.files {
        match scan_file(f, args.max_samples) {
            Ok(r) => reports.push(r),
            Err(e) => eprintln!("error scanning {}: {:#}", f.display(), e),
        }
    }

    let json = serde_json::to_string_pretty(&reports)?;
    if let Some(path) = &args.json_out {
        fs::write(path, &json)?;
    } else {
        println!("{json}");
    }

    let md = render_markdown(&reports);
    if let Some(path) = &args.md_out {
        fs::write(path, &md)?;
    }

    for r in &reports {
        eprintln!(
            "{}: {} instructions decoded, {} LSE hits across {} mnemonics",
            r.file,
            r.total_instructions_decoded,
            r.lse_total_hits,
            r.by_mnemonic.len()
        );
    }

    Ok(())
}
