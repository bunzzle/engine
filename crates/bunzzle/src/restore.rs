use std::fs::File;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use crypto::Code;
use node::backup::{Kind, Records};
use node::restore::{Contents, Settled, Target, read_records, settle};
use rt::{Native, Runtime};

use crate::keys::{harden, lock};

pub const USAGE: &str = "usage: bunzzle restore preview <backup dir> [without-records]
       bunzzle restore run <config> <size> <keys dir> <backup dir> [without-records]";

const TRIES: usize = 3;

#[derive(Debug, PartialEq, Eq)]
pub struct Place {
    config: PathBuf,
    size: String,
    keys: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    into: Option<Place>,
    from: PathBuf,
    without_records: bool,
}

impl Command {
    pub fn parse(args: &[String]) -> Option<Self> {
        let (args, without_records) = match args.split_last()? {
            (last, rest) if last == "without-records" => (rest, true),
            _ => (args, false),
        };
        let (into, from) = match args {
            [preview, from] if preview == "preview" => (None, from),
            [run, config, size, keys, from] if run == "run" => {
                let place = Place {
                    config: config.into(),
                    size: size.clone(),
                    keys: keys.into(),
                };
                (Some(place), from)
            }
            _ => return None,
        };
        Some(Self {
            into,
            from: from.into(),
            without_records,
        })
    }
}

fn open(dir: &Path, kind: Kind) -> Result<(File, u64), String> {
    let path = dir.join(kind.name());
    let fail = |e: io::Error| format!("{}: {e}", path.display());
    let file = File::open(&path).map_err(fail)?;
    let meta = file.metadata().map_err(fail)?;
    if !meta.is_file() {
        return Err(format!("{}: not a plain file", path.display()));
    }
    Ok((file, meta.len()))
}

fn ask(input: &mut impl BufRead, prompt: &mut impl Write) -> Result<Code, String> {
    for _ in 0..TRIES {
        let _ = write!(prompt, "Recovery code: ");
        let _ = prompt.flush();
        let mut line = String::new();
        let read = input
            .read_line(&mut line)
            .map_err(|e| format!("stdin: {e}"))?;
        let code = Code::parse(&line);
        let mut line = line.into_bytes();
        sys::mem::wipe(&mut line);
        if let Some(code) = code {
            return Ok(code);
        }
        if read == 0 {
            break;
        }
        let _ = writeln!(prompt, "That is not a recovery code. Check each character.");
    }
    Err("no recovery code; nothing changed".into())
}

fn confirm(input: &mut impl BufRead, prompt: &mut impl Write) -> Result<(), String> {
    let _ = write!(prompt, "Type `restore` to start: ");
    let _ = prompt.flush();
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| format!("stdin: {e}"))?;
    if line.trim() == "restore" {
        Ok(())
    } else {
        Err("not confirmed; nothing changed".into())
    }
}

fn choose(
    records: Result<(u64, Records), String>,
    without: bool,
) -> Result<Option<(u64, Records)>, String> {
    match (records, without) {
        (Ok(_), true) => {
            Err("the recovery records can be used, so leave out `without-records`".into())
        }
        (Ok(records), false) => Ok(Some(records)),
        (Err(_), true) => Ok(None),
        (Err(error), false) => Err(format!(
            "the recovery records cannot be used: {error}\n\
             They show which tenants were deleted and which access keys were revoked. Look for a \
             newer copy.\n\
             To restore without them, add `without-records`: a tenant that was deleted after the \
             backup then comes back suspended."
        )),
    }
}

pub fn run(command: &Command) -> Result<(), String> {
    harden()?;
    let mut input = io::stdin().lock();
    let mut prompt = io::stderr();
    let target = match &command.into {
        Some(place) => {
            let target = Target::new(&place.config, &place.size, &place.keys)?;
            let lock = lock(&place.keys)?;
            target.hand_over(&lock)?;
            Some((target, lock))
        }
        None => None,
    };
    let (file, len) = open(&command.from, Kind::Backup)?;
    let code = ask(&mut input, &mut prompt)?;
    let contents = Contents::read(file, len, &code)
        .map_err(|e| format!("{}: {e}", command.from.join("backup").display()))?;
    if let Some((target, _)) = &target {
        target.fits(&contents)?;
    }
    let records = open(&command.from, Kind::Records)
        .and_then(|(file, len)| read_records(file, len, &code, contents.head()));
    let records = choose(records, command.without_records)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX));
    let settled = settle(&contents, records.as_ref(), now);
    let mut out = io::stdout();
    out.write_all(settled.report.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout: {e}"))?;
    let Some((target, _lock)) = target else {
        return Ok(());
    };
    confirm(&mut input, &mut prompt)?;
    let bytes = start(target, contents, code, settled)?;
    println!("restored, {} MiB", bytes >> 20);
    Ok(())
}

fn start(
    target: Target,
    contents: Contents<File>,
    code: Code,
    settled: Settled,
) -> Result<u64, String> {
    let driver = Native::new().map_err(|e| format!("cannot start the runtime: {e}"))?;
    Runtime::new(Rc::new(driver))
        .block_on(async move { target.restore(contents, &code, &settled).await })
}

#[cfg(test)]
mod tests {
    use crypto::Code;
    use node::backup::Records;

    use super::{Command, ask, choose, confirm};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_preview_and_run() {
        let parse = |list: &[&str]| Command::parse(&args(list));
        let preview = parse(&["preview", "/b"]).expect("preview");
        assert!(preview.into.is_none() && !preview.without_records);
        let run = parse(&["run", "/c", "10GiB", "/k", "/b", "without-records"]).expect("run");
        assert!(run.without_records);
        let place = run.into.expect("place");
        assert_eq!(
            (place.size.as_str(), run.from.to_str()),
            ("10GiB", Some("/b"))
        );
        for bad in [
            &[][..],
            &["preview"],
            &["run", "/c", "10GiB", "/k"],
            &["preview", "/b", "keep-access-keys"],
            &["run", "/c", "10GiB", "/k", "/b", "keep-access-keys"],
            &["start", "/b"],
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_wrong_code_can_be_typed_again_twice() {
        let code = Code::random().expect("code");
        let text = String::from_utf8(code.text().to_vec()).expect("text");
        let typed = |input: String| ask(&mut input.as_bytes(), &mut Vec::new());
        assert!(typed(format!("\nno\n{text}\n")).is_ok());
        assert!(typed(format!("\nno\n\n{text}\n")).is_err());
        assert!(typed(String::new()).is_err());
    }

    #[test]
    fn a_restore_starts_only_after_the_right_words() {
        let typed = |input: &str| confirm(&mut input.as_bytes(), &mut Vec::new());
        assert!(typed("restore\n").is_ok());
        for wrong in ["", "\n", "yes\n", "Restore\n"] {
            assert!(typed(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn missing_records_need_the_extra_word_and_good_ones_refuse_it() {
        let good = || Ok((5, Records::default()));
        let bad = || Err("gone".to_owned());
        assert!(choose(good(), false).expect("records").is_some());
        assert!(choose(good(), true).is_err());
        assert!(choose(bad(), true).expect("none").is_none());
        let error = choose(bad(), false).expect_err("refused");
        assert!(error.contains("gone") && error.contains("`without-records`"));
    }
}
