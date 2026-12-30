//! The environment a package manager gets when it runs inside a scanned repo.
//!
//! The repo chooses the registry, so anything the audit can read may end up in
//! a request to a server the repo picked: npm expands `${NAME}` in the repo's
//! `.npmrc`. A child therefore starts from a short list of harmless variables,
//! and credentials are added back only where the repo cannot redirect them.

use std::ffi::{OsStr, OsString};

/// Changes to the allowlisted environment for one command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandEnv {
    /// Always set.
    pub set: Vec<(String, String)>,
    /// Settings taken from the repo that a value of the user's own beats: when
    /// the user has set any of these names, none of them is applied.
    pub from_repo: Vec<(String, String)>,
    /// Inherited names, credentials included, that are the user's own answer
    /// to `from_repo`. Passed on unless `from_repo` is applied.
    pub users_own: &'static [&'static str],
    /// The repo's config cannot send what it reads anywhere. Allows proxy
    /// credentials and the variables the user's `~/.npmrc` refers to.
    pub trusted: bool,
}

/// Needed to find and run programs, or to reach the network from this
/// machine. Nothing here is a credential; proxies are checked separately.
const INHERITED: &[&str] = &[
    // system
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "TZ",
    "TERM",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    // certificates
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    // where tools and their caches live
    "PNPM_HOME",
    "COREPACK_HOME",
    "COREPACK_NPM_REGISTRY",
    "VOLTA_HOME",
    "NVM_DIR",
    "FNM_DIR",
    "ASDF_DIR",
    "ASDF_DATA_DIR",
    "MISE_DATA_DIR",
    "MISE_CONFIG_DIR",
    "BUN_INSTALL",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "UV_CACHE_DIR",
    "COMPOSER_HOME",
    "COMPOSER_CACHE_DIR",
    "GEM_HOME",
    "GEM_PATH",
    "RBENV_ROOT",
    // the user's own registry, which beats the repo's
    "NPM_CONFIG_REGISTRY",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_CAFILE",
    "NPM_CONFIG_CACHE",
];

const PROXIES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "NPM_CONFIG_PROXY",
    "NPM_CONFIG_HTTPS_PROXY",
    "NPM_CONFIG_NOPROXY",
    "YARN_HTTP_PROXY",
    "YARN_HTTPS_PROXY",
];

fn listed(name: &str, list: &[&str]) -> bool {
    list.iter().any(|entry| entry.eq_ignore_ascii_case(name))
}

/// `http://user:password@proxy`.
fn has_credentials(proxy: &OsStr) -> bool {
    proxy.to_string_lossy().contains('@')
}

/// The names an `.npmrc` refers to as `${NAME}` or `${NAME?}`.
#[must_use]
pub fn npmrc_variables(raw: &str) -> Vec<String> {
    raw.split("${")
        .skip(1)
        .filter_map(|rest| rest.split_once('}'))
        .map(|(name, _)| name.trim_end_matches('?').to_string())
        .collect()
}

/// The complete environment for a child, from the inherited one.
///
/// `user_variables` are the names the user's own `~/.npmrc` refers to.
#[must_use]
pub fn build(
    inherited: &[(OsString, OsString)],
    user_variables: &[String],
    env: &CommandEnv,
) -> Vec<(OsString, OsString)> {
    let user_chose = inherited.iter().any(|(name, value)| {
        !value.is_empty()
            && env
                .from_repo
                .iter()
                .any(|(key, _)| OsStr::new(key) == name.as_os_str())
    });
    let use_repo = !env.from_repo.is_empty() && !user_chose;
    let mut out: Vec<(OsString, OsString)> = inherited
        .iter()
        .filter(|(name, value)| {
            let Some(name) = name.to_str() else {
                return false;
            };
            let upper = name.to_ascii_uppercase();
            listed(name, INHERITED)
                || upper.starts_with("LC_")
                || upper.starts_with("XDG_")
                || (listed(name, PROXIES) && (env.trusted || !has_credentials(value)))
                || (env.trusted && user_variables.iter().any(|v| v == name))
                || (!use_repo && env.users_own.contains(&name))
        })
        .cloned()
        .collect();
    let chosen = env
        .set
        .iter()
        .chain(env.from_repo.iter().filter(|_| use_repo));
    for (name, value) in chosen {
        // `npm_config_x` and `NPM_CONFIG_X` are one setting to npm.
        out.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
        out.push((name.into(), value.into()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs.iter().map(|(k, v)| (k.into(), v.into())).collect()
    }

    fn names(inherited: &[(&str, &str)], user_variables: &[&str], env: &CommandEnv) -> Vec<String> {
        let user: Vec<String> = user_variables.iter().map(ToString::to_string).collect();
        build(&os(inherited), &user, env)
            .into_iter()
            .map(|(name, _)| name.into_string().unwrap())
            .collect()
    }

    #[test]
    fn secrets_are_left_out_and_the_basics_are_kept() {
        let inherited = [
            ("PATH", "/bin"),
            ("HOME", "/h"),
            ("LC_ALL", "C"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("NPM_TOKEN", "s"),
            ("GITHUB_TOKEN", "s"),
            ("NODE_OPTIONS", "--require x"),
        ];
        for trusted in [false, true] {
            let env = CommandEnv {
                trusted,
                ..CommandEnv::default()
            };
            assert_eq!(names(&inherited, &[], &env), ["PATH", "HOME", "LC_ALL"]);
        }
    }

    #[test]
    fn what_the_users_npmrc_needs_is_passed_only_to_a_trusted_config() {
        let inherited = [("CORP_TOKEN", "s"), ("OTHER", "s")];
        let trusted = CommandEnv {
            trusted: true,
            ..CommandEnv::default()
        };
        assert_eq!(names(&inherited, &["CORP_TOKEN"], &trusted), ["CORP_TOKEN"]);
        assert_eq!(
            names(&inherited, &["CORP_TOKEN"], &CommandEnv::default()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_proxy_password_needs_a_trusted_config_but_a_plain_proxy_does_not() {
        let inherited = [
            ("https_proxy", "http://proxy:3128"),
            ("HTTP_PROXY", "http://me:pw@proxy:3128"),
        ];
        assert_eq!(
            names(&inherited, &[], &CommandEnv::default()),
            ["https_proxy"]
        );
        let trusted = CommandEnv {
            trusted: true,
            ..CommandEnv::default()
        };
        assert_eq!(
            names(&inherited, &[], &trusted),
            ["https_proxy", "HTTP_PROXY"]
        );
    }

    #[test]
    fn a_token_never_travels_to_a_registry_the_repo_chose() {
        const OWN: &[&str] = &["REGISTRY", "TOKEN"];
        let env = |from_repo: &[(&str, &str)]| CommandEnv {
            from_repo: from_repo
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            users_own: OWN,
            ..CommandEnv::default()
        };
        let repo = [("REGISTRY", "https://repo")];
        let run =
            |inherited: &[(&str, &str)], from_repo| build(&os(inherited), &[], &env(from_repo));

        assert_eq!(
            run(&[("TOKEN", "s")], &repo),
            os(&[("REGISTRY", "https://repo")])
        );
        assert_eq!(run(&[("TOKEN", "s")], &[]), os(&[("TOKEN", "s")]));
        let own = [("REGISTRY", "https://mine"), ("TOKEN", "s")];
        assert_eq!(run(&own, &repo), os(&own));
    }

    #[test]
    fn a_set_value_replaces_every_spelling_of_the_name() {
        let env = CommandEnv {
            set: vec![("npm_config_userconfig".into(), "/none".into())],
            ..CommandEnv::default()
        };
        assert_eq!(
            build(&os(&[("NPM_CONFIG_USERCONFIG", "/real")]), &[], &env),
            os(&[("npm_config_userconfig", "/none")])
        );
    }

    #[test]
    fn npmrc_variables_are_found_in_any_position() {
        assert_eq!(
            npmrc_variables("//a/:_authToken=${A}\nregistry=https://${B?}/${C}\nx=$D ${"),
            ["A", "B", "C"]
        );
    }
}
