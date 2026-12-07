#![forbid(unsafe_code)]

use d3rmis::format::{DEFAULT_LANES, DEFAULT_MEMORY_MIB, DEFAULT_PASSES};
use d3rmis::output::SafeOutput;
use d3rmis::{Error, KdfParams, Result, SecretBuf, sys, tty};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::process::ExitCode;
use zeroize::Zeroizing;

const USAGE: &str = "\
d3rmis - paranoid cascade file encryption (SM4-GCM + AES-256-GCM + ChaCha20-Poly1305, Argon2id)

USAGE:
    d3rmis encrypt <INPUT> [-o OUTPUT] [-k KEYFILE] [--kdf-memory MiB] [--kdf-passes N]
    d3rmis decrypt <INPUT> [-o OUTPUT] [-k KEYFILE] [--kdf-memory MiB] [--kdf-passes N]
    d3rmis genpass [--bits N]          print a random passphrase (default 160 bits)
    d3rmis genkey <OUTPUT>             create a random 512-bit keyfile

OPTIONS:
    -o, --output PATH     output path (never overwritten)
                          default: INPUT.d3r / INPUT without .d3r
    -k, --keyfile PATH    also require this keyfile
    --kdf-memory MiB      Argon2id memory (default 1024, min 256)
    --kdf-passes N        Argon2id passes (default 8, min 3)
                          KDF settings are not stored: repeat them to decrypt.
";

struct CryptoArgs {
    input: PathBuf,
    output: Option<PathBuf>,
    keyfile: Option<PathBuf>,
    params: KdfParams,
}

fn value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString> {
    args.next().ok_or_else(|| Error::msg(format!("{flag} needs a value")))
}

fn number(v: OsString, flag: &str) -> Result<u32> {
    v.to_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::msg(format!("{flag} needs a positive integer")))
}

fn parse_crypto(mut args: impl Iterator<Item = OsString>) -> Result<CryptoArgs> {
    let mut input = None;
    let mut output = None;
    let mut keyfile = None;
    let mut params = KdfParams { memory_mib: DEFAULT_MEMORY_MIB, passes: DEFAULT_PASSES, lanes: DEFAULT_LANES };
    let mut positional_only = false;
    while let Some(a) = args.next() {
        let s = a.to_string_lossy();
        if !positional_only && s.starts_with('-') && s.len() > 1 {
            match &*s {
                "-o" | "--output" => output = Some(PathBuf::from(value(&mut args, &s)?)),
                "-k" | "--keyfile" => keyfile = Some(PathBuf::from(value(&mut args, &s)?)),
                "--kdf-memory" => params.memory_mib = number(value(&mut args, &s)?, &s)?,
                "--kdf-passes" => params.passes = number(value(&mut args, &s)?, &s)?,
                "--" => positional_only = true,
                _ => return Err(Error::msg(format!("unknown option {s}\n\n{USAGE}"))),
            }
        } else if input.is_none() {
            input = Some(PathBuf::from(a));
        } else {
            return Err(Error::msg(format!("unexpected argument {s}")));
        }
    }
    let input = input.ok_or_else(|| Error::msg(format!("missing input file\n\n{USAGE}")))?;
    Ok(CryptoArgs { input, output, keyfile, params })
}

fn default_output(input: &std::path::Path, encrypting: bool) -> Result<PathBuf> {
    let bytes = input.as_os_str().as_bytes();
    if encrypting {
        let mut v = bytes.to_vec();
        v.extend_from_slice(b".d3r");
        Ok(PathBuf::from(OsString::from_vec(v)))
    } else if let Some(stem) = bytes.strip_suffix(b".d3r").filter(|s| !s.is_empty()) {
        Ok(PathBuf::from(OsStr::from_bytes(stem)))
    } else {
        Err(Error::msg("input does not end in .d3r: specify --output"))
    }
}

fn crypt(args: impl Iterator<Item = OsString>, encrypting: bool) -> Result<()> {
    let a = parse_crypto(args)?;
    a.params.check(false)?;
    let out = match a.output {
        Some(o) => o,
        None => default_output(&a.input, encrypting)?,
    };
    let kf = a.keyfile.as_deref().map(d3rmis::keyfile_digest).transpose()?;
    let pass = tty::prompt_passphrase(encrypting)?;
    if !pass.is_locked() {
        eprintln!("d3rmis: warning: could not lock passphrase memory (RLIMIT_MEMLOCK)");
    }
    eprintln!("deriving key (Argon2id, {} MiB x {} passes)...", a.params.memory_mib, a.params.passes);
    if encrypting {
        d3rmis::encrypt_file(&a.input, &out, pass.as_ref(), &a.params, kf.as_ref(), false)?;
    } else {
        d3rmis::decrypt_file(&a.input, &out, pass.as_ref(), &a.params, kf.as_ref(), false)?;
    }
    eprintln!("wrote {}", out.display());
    Ok(())
}

/// Unambiguous alphabet (no 0/O/1/l/I): 57 symbols, ~5.83 bits each.
const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn generate_passphrase(bits: u32) -> Result<Zeroizing<String>> {
    let n = (bits as f64 / (ALPHABET.len() as f64).log2()).ceil() as usize;
    let mut s = Zeroizing::new(String::with_capacity(n + n / 6 + 1));
    let limit = (256 / ALPHABET.len() * ALPHABET.len()) as u8; // rejection sampling: no modulo bias
    let mut i = 0;
    while i < n {
        let mut rnd = Zeroizing::new([0u8; 64]);
        d3rmis::random_bytes(&mut rnd[..])?;
        for &b in rnd.iter().filter(|&&b| b < limit) {
            if i == n {
                break;
            }
            if i > 0 && i % 6 == 0 {
                s.push('-');
            }
            s.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            i += 1;
        }
    }
    Ok(s)
}

fn genpass(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let mut bits = 160;
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("--bits") => bits = number(value(&mut args, "--bits")?, "--bits")?,
            _ => return Err(Error::msg(format!("unexpected argument {}", a.to_string_lossy()))),
        }
    }
    if bits < 128 {
        return Err(Error::msg("refusing to generate fewer than 128 bits"));
    }
    if bits > 4096 {
        return Err(Error::msg("--bits must be at most 4096"));
    }
    let p = generate_passphrase(bits)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{}", p.as_str()).map_err(|e| Error::msg(format!("write failed: {e}")))
}

fn genkey(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let path = PathBuf::from(args.next().ok_or_else(|| Error::msg("genkey needs an output path"))?);
    if args.next().is_some() {
        return Err(Error::msg("genkey takes exactly one argument"));
    }
    let mut key = SecretBuf::zeroed(64);
    d3rmis::random_bytes(key.as_mut())?;
    let mut out = SafeOutput::create(&path)?;
    out.write(key.as_ref())?;
    out.commit()?;
    eprintln!("wrote keyfile {} (keep a backup: losing it means losing your data)", path.display());
    Ok(())
}

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let cmd = args.next().ok_or_else(|| Error::msg(USAGE.trim_end()))?;
    match cmd.to_str() {
        Some("encrypt" | "enc") => crypt(args, true),
        Some("decrypt" | "dec") => crypt(args, false),
        Some("genpass") => genpass(args),
        Some("genkey") => genkey(args),
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some("-V" | "--version") => {
            println!("d3rmis {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err(Error::msg(format!("unknown command {}\n\n{USAGE}", cmd.to_string_lossy()))),
    }
}

fn main() -> ExitCode {
    sys::harden_process();
    sys::install_signal_handlers();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Interrupted) => {
            eprintln!("\nd3rmis: interrupted, partial output removed");
            ExitCode::from(130)
        }
        Err(Error::Msg(m)) => {
            eprintln!("d3rmis: {m}");
            ExitCode::FAILURE
        }
    }
}
