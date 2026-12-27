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

pub const USAGE: &str = "usage: bunzzle restore preview <backup dir> [keep-access-keys | without-records]
       bunzzle restore run <config> <size> <keys dir> <backup dir> [keep-access-keys | without-records]";

const TRIES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Disable,
    KeepAccessKeys,
    WithoutRecords,
}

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
    choice: Choice,
}

impl Command {
    pub fn parse(args: &[String]) -> Option<Self> {
        let (args, choice) = match args.split_last()? {
            (last, rest) if last == "keep-access-keys" => (rest, Choice::KeepAccessKeys),
            (last, rest) if last == "without-records" => (rest, Choice::WithoutRecords),
            _ => (args, Choice::Disable),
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
            choice,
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

fn confirm(
    records: Option<u64>,
    input: &mut impl BufRead,
    prompt: &mut impl Write,
) -> Result<(), String> {
    let expected = match records {
        Some(time) => {
            let time = http::rfc3339(time);
            let _ = writeln!(
                prompt,
                "An access key that was revoked after {time} would work again. \
                 Go on only if no key was revoked and no tenant was deleted after that."
            );
            format!("nothing changed after {time}")
        }
        None => String::from("restore"),
    };
    let _ = write!(prompt, "Type `{expected}` to start: ");
    let _ = prompt.flush();
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| format!("stdin: {e}"))?;
    if line.trim() == expected {
        Ok(())
    } else {
        Err("not confirmed; nothing changed".into())
    }
}

fn choose(
    records: Result<(u64, Records), String>,
    choice: Choice,
) -> Result<Option<(u64, Records)>, String> {
    match (records, choice) {
        (Ok(_), Choice::WithoutRecords) => {
            Err("the recovery records can be used, so leave out `without-records`".into())
        }
        (Ok(records), _) => Ok(Some(records)),
        (Err(_), Choice::WithoutRecords) => Ok(None),
        (Err(error), _) => Err(format!(
            "the recovery records cannot be used: {error}\n\
             They show which tenants were deleted and which access keys were revoked. Look for a \
             newer copy.\n\
             To restore without them, add `without-records`: every access key is then disabled, \
             and a tenant that was deleted after the backup comes back suspended."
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
    let records = choose(records, command.choice)?;
    let keep = command.choice == Choice::KeepAccessKeys;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX));
    let settled = settle(&contents, records.as_ref(), keep, now);
    let mut out = io::stdout();
    out.write_all(settled.report.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout: {e}"))?;
    let Some((target, _lock)) = target else {
        return Ok(());
    };
    let time = records.filter(|_| keep).map(|(time, _)| time);
    confirm(time, &mut input, &mut prompt)?;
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

    use super::{Choice, Command, ask, choose, confirm};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_preview_and_run() {
        let parse = |list: &[&str]| Command::parse(&args(list));
        let preview = parse(&["preview", "/b"]).expect("preview");
        assert!(preview.into.is_none() && preview.choice == Choice::Disable);
        let kept = parse(&["preview", "/b", "keep-access-keys"]).expect("preview");
        assert_eq!(kept.choice, Choice::KeepAccessKeys);
        let run = parse(&["run", "/c", "10GiB", "/k", "/b", "without-records"]).expect("run");
        assert_eq!(run.choice, Choice::WithoutRecords);
        let place = run.into.expect("place");
        assert_eq!(
            (place.size.as_str(), run.from.to_str()),
            ("10GiB", Some("/b"))
        );
        for bad in [
            &[][..],
            &["preview"],
            &["run", "/c", "10GiB", "/k"],
            &["run", "/c", "10GiB", "/k", "/b", "keep"],
            &[
                "run",
                "/c",
                "10GiB",
                "/k",
                "/b",
                "keep-access-keys",
                "without-records",
            ],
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
        let typed = |records, input: &str| {
            let mut shown = Vec::new();
            let result = confirm(records, &mut input.as_bytes(), &mut shown);
            (result.is_ok(), String::from_utf8(shown).expect("text"))
        };
        assert!(typed(None, "restore\n").0);
        for wrong in ["", "\n", "yes\n", "Restore\n"] {
            assert!(!typed(None, wrong).0, "{wrong}");
        }
        let words = "nothing changed after 2027-01-15T08:00:00.000Z";
        let (started, shown) = typed(Some(1_800_000_000_000), &format!("{words}\n"));
        assert!(started && shown.contains(words), "{shown}");
        assert!(!typed(Some(1_800_000_000_000), "restore\n").0);
        assert!(!typed(Some(1_800_000_000_001), words).0);
    }

    #[test]
    fn missing_records_need_the_extra_word_and_good_ones_refuse_it() {
        let good = || Ok((5, Records::default()));
        let bad = || Err("gone".to_owned());
        assert!(choose(good(), Choice::Disable).expect("records").is_some());
        assert!(
            choose(good(), Choice::KeepAccessKeys)
                .expect("records")
                .is_some()
        );
        assert!(choose(good(), Choice::WithoutRecords).is_err());
        assert!(
            choose(bad(), Choice::WithoutRecords)
                .expect("none")
                .is_none()
        );
        for choice in [Choice::Disable, Choice::KeepAccessKeys] {
            let error = choose(bad(), choice).expect_err("refused");
            assert!(error.contains("gone") && error.contains("`without-records`"));
        }
    }
}
