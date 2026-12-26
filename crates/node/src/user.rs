use std::fs;

const USERS: &str = "/etc/passwd";

pub fn user_id(user: &str) -> Result<u32, String> {
    if let Ok(id) = user.parse() {
        return Ok(id);
    }
    let users = fs::read(USERS).map_err(|e| format!("{USERS}: {e}"))?;
    find(&String::from_utf8_lossy(&users), user)
        .ok_or_else(|| format!("user `{user}` is not in {USERS}"))
}

fn find(users: &str, name: &str) -> Option<u32> {
    users
        .lines()
        .map(|line| line.split(':'))
        .find_map(|mut fields| (fields.next()? == name).then_some(fields))?
        .nth(1)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::{find, user_id};

    const USERS: &str = "root:x:0:0:root:/root:/bin/sh\n\
        # comment\n\
        \n\
        bunzzle-keys:x:998:997::/:/usr/sbin/nologin\n\
        bunzzle:x:997:996::/:/usr/sbin/nologin\n\
        broken:x\n\
        odd:x:-5:1::/:/bin/sh\n\
        bunzzle:x:5:5::/:/bin/sh\n";

    #[test]
    fn a_name_is_matched_whole_and_the_first_entry_counts() {
        assert_eq!(find(USERS, "bunzzle"), Some(997));
        assert_eq!(find(USERS, "bunzzle-keys"), Some(998));
        for name in ["bunz", "Bunzzle", "broken", "odd", "x", "", "bunzzle:x"] {
            assert_eq!(find(USERS, name), None, "{name}");
        }
    }

    #[test]
    fn numbers_need_no_lookup_and_unknown_names_are_errors() {
        assert_eq!(user_id("4000000000"), Ok(4_000_000_000));
        assert_eq!(user_id("root"), Ok(0));
        let error = user_id("no-such-user").expect_err("unknown");
        assert_eq!(error, "user `no-such-user` is not in /etc/passwd");
        assert!(user_id("4294967296").is_err());
    }
}
