//! Wire format for the existing signing environment, separate from temporary tests.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

macro_rules! states {
    ($name:ident { $($state:ident),+ }) => {
        #[derive(Debug, Copy, Clone, Eq, PartialEq, Deserialize, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($state),+ }
    };
}

states!(Wrapper { Current, Outdated });
states!(GitConfig { Verified, Mismatch });
states!(Home { Isolated, Invalid });
states!(Source {
    External,
    Session,
    Ambiguous
});
states!(Socket {
    Present,
    Missing,
    Invalid
});
states!(Mapping {
    Linked,
    Missing,
    Conflict,
    Unsafe,
    Skipped
});
states!(Check {
    Verified,
    Failed,
    Skipped
});
states!(Keyboxd {
    Enabled,
    Undetected
});
states!(Failure {
    None,
    Missing,
    Timeout,
    Dependency,
    Command,
    Rejected,
    Unreachable,
    Protocol
});

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SigningDiagnostic {
    pub wrapper: Wrapper,
    pub git_config: GitConfig,
    pub home: Home,
    pub source: Source,
    pub socket: Socket,
    pub mapping: Mapping,
    pub agent: Check,
    pub public_key: Check,
    pub signing_key: Check,
    pub client_version: String,
    pub agent_version: String,
    pub default_keyboxd: Keyboxd,
    pub agent_error: Failure,
    pub public_key_error: Failure,
    pub signing_key_error: Failure,
}

impl SigningDiagnostic {
    pub(crate) fn parse<'a>(fields: impl Iterator<Item = &'a str>) -> Result<Self> {
        let mut data = Map::new();
        for field in fields {
            let (key, value) = field.split_once('=').context("invalid signing field")?;
            ensure!(
                data.insert(key.into(), value.into()).is_none(),
                "duplicate signing field"
            );
        }
        let result: Self =
            serde_json::from_value(Value::Object(data)).context("invalid signing probe")?;
        for (check, reason) in [
            (result.agent, result.agent_error),
            (result.public_key, result.public_key_error),
            (result.signing_key, result.signing_key_error),
        ] {
            ensure!(
                (check == Check::Failed) == (reason != Failure::None),
                "inconsistent signing result"
            );
        }
        Ok(result)
    }
}
