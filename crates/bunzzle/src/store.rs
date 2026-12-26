use std::path::Path;

pub const USAGE: &str = "usage: bunzzle store create <config> <size>";

pub fn parse(args: &[String]) -> Option<(&Path, &str)> {
    match args {
        [create, config, size] if create == "create" => Some((Path::new(config), size)),
        _ => None,
    }
}

pub fn run(config: &Path, size: &str) -> Result<String, String> {
    let created = node::create(config, size)?;
    Ok(format!(
        "{}: created, {} MiB, {} shards, for `cores = {}`",
        created.path.display(),
        created.bytes >> 20,
        created.shards,
        created.cores
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::parse;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_create_only() {
        let create = args(&["create", "/c", "10GiB"]);
        assert_eq!(parse(&create), Some((Path::new("/c"), "10GiB")));
        for bad in [
            &["create", "/c"][..],
            &["create", "/c", "10GiB", "x"],
            &["open", "/c", "10GiB"],
            &[],
        ] {
            assert_eq!(parse(&args(bad)), None);
        }
    }
}
