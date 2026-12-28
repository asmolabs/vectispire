//! The forms and the forges' answers, case by case — Java's `ForgeAddressTest`, `ForgeCredentialTest`,
//! `ForgeVersionTest` and `ForgeConnectionServiceTest`'s form refusals.

use super::*;

fn address(kind: ForgeKind, typed: &str) -> Result<(ForgeEdition, String, String), String> {
    ForgeAddress::of(kind, Some(typed))
        .map(|a| (a.edition, a.base_url, a.api_root))
        .map_err(|e| e.0)
}

#[test]
fn an_address_is_the_web_address_and_its_api_is_derived() {
    assert_eq!(
        address(ForgeKind::Github, ""),
        Ok((
            ForgeEdition::GithubCom,
            "https://github.com".into(),
            "https://api.github.com".into()
        ))
    );
    assert_eq!(
        address(ForgeKind::Github, "https://API.github.com/"),
        Ok((
            ForgeEdition::GithubCom,
            "https://github.com".into(),
            "https://api.github.com".into()
        ))
    );
    assert_eq!(
        address(ForgeKind::Github, "https://acme.ghe.com"),
        Ok((
            ForgeEdition::GithubDataResidency,
            "https://acme.ghe.com".into(),
            "https://api.acme.ghe.com".into()
        ))
    );
    assert_eq!(
        address(ForgeKind::Github, "https://Git.Corp.example:8443/ghes//"),
        Ok((
            ForgeEdition::GithubEnterpriseServer,
            "https://git.corp.example:8443/ghes".into(),
            "https://git.corp.example:8443/ghes/api/v3".into()
        ))
    );
    assert_eq!(
        address(ForgeKind::Gitlab, "https://tools.example.org/gitlab"),
        Ok((
            ForgeEdition::GitlabSelfManaged,
            "https://tools.example.org/gitlab".into(),
            "https://tools.example.org/gitlab/api/v4".into()
        ))
    );
    assert_eq!(
        address(ForgeKind::Gitlab, "http://gitlab.corp"),
        Err("The address must start with https:// — the token would otherwise cross the network in the clear.".into())
    );
    assert_eq!(
        address(ForgeKind::Gitlab, "https://oauth2:glpat-x@gitlab.corp"),
        Err("The address carries a user name or a token: type the address alone, the token has a field of its own.".into())
    );
    assert_eq!(
        address(ForgeKind::Gitlab, "https://gitlab.corp/?x=1"),
        Err(
            "The address carries a query or a fragment: type the forge's web address alone.".into()
        )
    );
    assert_eq!(
        address(ForgeKind::Gitlab, "https://gitlab.corp/api/v4"),
        Err("Type the forge's web address — what the browser shows — not its API's: the API path is added here.".into())
    );
}

#[test]
fn a_token_broader_than_read_only_is_refused_as_a_security_event() {
    let refused = ForgeCredential::gitlab(["read_api", "api"], false).unwrap_err();
    assert_eq!(refused.reason, RefusalReason::ScopeRefused);
    assert!(refused.reason.signalled());
    let missing = ForgeCredential::gitlab(["read_repository"], false).unwrap_err();
    assert_eq!(missing.reason, RefusalReason::ScopeMissing);
    assert!(!missing.reason.signalled());
    let bot = ForgeCredential::gitlab([" READ_API ", "read_user"], true).expect("accepted");
    assert_eq!(bot.kind, CredentialKind::GitlabBot);
    assert_eq!(
        bot.scopes,
        Some(vec!["read_api".into(), "read_user".into()])
    );
    // GitHub: a fine-grained token says nothing; a classic one is refused on the cloud.
    let fine = ForgeCredential::github(ForgeEdition::GithubCom, None).expect("accepted");
    assert_eq!((fine.scopes, fine.can_write), (None, None));
    assert!(ForgeCredential::github(ForgeEdition::GithubCom, Some("repo")).is_err());
    let classic =
        ForgeCredential::github(ForgeEdition::GithubEnterpriseServer, Some("repo, read:org"))
            .expect("accepted");
    assert_eq!(classic.can_write, Some(true));
    assert!(
        ForgeCredential::github(
            ForgeEdition::GithubEnterpriseServer,
            Some("repo, delete_repo")
        )
        .is_err()
    );
}

#[test]
fn an_old_server_is_refused_and_an_unreadable_version_is_not() {
    assert_eq!(
        too_old(ForgeEdition::GitlabSelfManaged, "15.11.2-ee"),
        Some(true)
    );
    assert_eq!(
        too_old(ForgeEdition::GitlabSelfManaged, "16.0.0"),
        Some(false)
    );
    assert_eq!(
        too_old(ForgeEdition::GithubEnterpriseServer, "3.11.4"),
        Some(true)
    );
    assert_eq!(
        too_old(ForgeEdition::GithubEnterpriseServer, "v3.12.0"),
        Some(false)
    );
    assert_eq!(too_old(ForgeEdition::GitlabSelfManaged, "latest"), None);
}

#[test]
fn the_forms_refuse_in_javas_words() {
    assert_eq!(ForgeKind::parse(Some(" GitLab ")), Ok(ForgeKind::Gitlab));
    assert_eq!(
        ForgeKind::parse(Some("bitbucket")).map_err(|e| e.0),
        Err("The forge must be one of github, gitlab.".into())
    );
    assert!(owner_of(ForgeKind::Github, Some("")).is_err());
    assert!(owner_of(ForgeKind::Github, Some("acme/x")).is_err());
    assert_eq!(
        owner_of(ForgeKind::Github, Some(" acme ")),
        Ok(Some("acme".into()))
    );
    assert!(owner_of(ForgeKind::Gitlab, Some("acme")).is_err());
    assert!(ForgeToken::parse(Some("Bearer abc")).is_err());
    assert!(ForgeToken::parse(Some("  ")).is_err());
    assert_eq!(
        ForgeToken::parse(Some(" glpat-x ")).map(|t| t.expose().to_owned()),
        Ok("glpat-x".into())
    );
    assert!(refuse_for_cloud(ForgeEdition::GitlabCom, true, false).is_err());
    assert!(refuse_for_cloud(ForgeEdition::GitlabSelfManaged, true, true).is_ok());
}
