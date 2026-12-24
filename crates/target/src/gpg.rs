//! The adapter deploys the exact same wrapper that the controller checks.
pub const ENV: &str = include_str!("gpg-env.sh");
pub const WRAPPER: &str = concat!(include_str!("gpg-env.sh"), include_str!("git-gpg.sh"));
