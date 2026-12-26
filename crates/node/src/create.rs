use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rt::{Native, Runtime};
use store::{DataFile, MAX_SHARDS, Options, Setup, ZONE_SIZE};

use crate::check::read_config;

const MIB: u64 = 1 << 20;
const REGION: u64 = 64 * MIB;
const JOURNAL: u64 = 64 * MIB;
const SHARDS: u32 = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    pub path: PathBuf,
    pub bytes: u64,
    pub shards: u32,
}

pub fn create(config: &Path, size: &str) -> Result<Created, String> {
    let size = config::size(size)
        .ok_or_else(|| format!("`{size}` must be a size such as 100GiB or 4096MiB"))?;
    let config = read_config(config)?;
    let setup = Setup {
        cores: config.cores,
        credits: config.store.credits,
        reserve: config.store.reserve,
        flush: config.store.flush,
    };
    let options = layout(&setup, size)?;
    sys::process::private_umask();
    let path = config.store.path;
    let bytes = write(&path, options)?;
    Ok(Created {
        path,
        bytes,
        shards: options.shards,
    })
}

fn layout(setup: &Setup, size: u64) -> Result<Options, String> {
    const { assert!(SHARDS <= MAX_SHARDS) };
    let cores = setup.cores;
    if u32::from(cores) > SHARDS {
        return Err(format!("`cores` is {cores}, but at most {SHARDS} can run"));
    }
    let fixed = ZONE_SIZE + 2 * JOURNAL;
    let least = setup
        .kept()
        .and_then(|kept| u64::from(kept).checked_mul(2 * REGION))
        .and_then(|regions| regions.checked_add(fixed))
        .ok_or("`reserve` and `flush` are too large")?;
    if size < least {
        return Err(format!(
            "the size must be at least {}MiB with `cores = {cores}`",
            least.div_ceil(MIB)
        ));
    }
    let region_count = u32::try_from((size - fixed) / REGION)
        .map_err(|_| String::from("the size is too large"))?;
    Ok(Options {
        journal_size: JOURNAL,
        region_size: REGION,
        region_count,
        shards: SHARDS,
    })
}

fn write(path: &Path, options: Options) -> Result<u64, String> {
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(fail(&"already exists and was not changed")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(&e)),
    }
    let driver = Native::new().map_err(|e| format!("cannot start the runtime: {e}"))?;
    let target = path.to_path_buf();
    let created = Runtime::new(Rc::new(driver)).block_on(async move {
        DataFile::create(&target, &options)
            .await
            .map(|data| data.superblock().file_size())
    });
    created.map_err(|e| {
        let taken = matches!(&e, store::Error::Io(e) if e.kind() == io::ErrorKind::AlreadyExists);
        if !taken {
            let _ = fs::remove_file(path);
        }
        fail(&e)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use store::{Options, SLOT_SIZE, Setup, ZONE_SIZE};

    use super::{JOURNAL, MIB, REGION, SHARDS, layout, write};

    const SMALL: Options = Options {
        journal_size: SLOT_SIZE,
        region_size: SLOT_SIZE,
        region_count: 4,
        shards: 8,
    };

    fn setup(cores: u16) -> Setup {
        Setup {
            cores,
            credits: 4,
            reserve: 4,
            flush: 1,
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("node-create-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn the_layout_fits_the_size() {
        for cores in [1, 2, 8, 64, 256] {
            let options = layout(&setup(cores), 100 << 30).expect("layout");
            let end = ZONE_SIZE + 2 * JOURNAL + u64::from(options.region_count) * REGION;
            assert!(end <= 100 << 30 && end + REGION > 100 << 30);
            assert_eq!(options.shards, SHARDS);
        }
    }

    #[test]
    fn the_least_size_named_in_the_error_is_accepted() {
        for cores in [1, 8, 256] {
            let error = layout(&setup(cores), 0).expect_err("too small");
            let least: u64 = error
                .split("MiB")
                .next()
                .and_then(|text| text.rsplit(' ').next())
                .and_then(|number| number.parse().ok())
                .expect("a size");
            let options = layout(&setup(cores), least * MIB).expect("layout");
            assert!(options.region_count >= 2 * setup(cores).kept().expect("kept"));
            assert!(layout(&setup(cores), (least - 1) * MIB).is_err());
        }
    }

    #[test]
    fn a_layout_that_cannot_start_is_refused() {
        assert!(layout(&setup(257), u64::MAX).is_err());
        assert!(layout(&setup(1), u64::MAX).is_err());
        let flush = Setup {
            flush: u32::MAX,
            ..setup(1)
        };
        assert!(layout(&flush, u64::MAX).is_err());
    }

    #[test]
    fn an_existing_path_is_never_changed() {
        let dir = scratch("exists");
        let file = dir.join("store");
        fs::write(&file, b"mail").expect("write");
        assert!(write(&file, SMALL).is_err());
        assert_eq!(fs::read(&file).expect("read"), b"mail");
        let link = dir.join("link");
        symlink(dir.join("missing"), &link).expect("symlink");
        assert!(write(&link, SMALL).is_err());
        assert!(fs::symlink_metadata(&link).is_ok());
        assert!(!dir.join("missing").exists());
        fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn a_failed_create_leaves_no_file() {
        let dir = scratch("failed");
        let path = dir.join("store");
        let huge = Options {
            region_size: 3 << 30,
            region_count: u32::MAX,
            ..SMALL
        };
        assert!(write(&path, huge).is_err());
        assert!(fs::symlink_metadata(&path).is_err());
        let bytes = write(&path, SMALL).expect("create");
        let meta = fs::metadata(&path).expect("meta");
        assert_eq!(meta.len(), bytes);
        assert_eq!(meta.permissions().mode() & 0o111, 0);
        fs::remove_dir_all(&dir).expect("clean");
    }
}
