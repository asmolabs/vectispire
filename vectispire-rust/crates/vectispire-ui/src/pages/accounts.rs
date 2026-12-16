//! The accounts' administration — administrators. What the Angular screen let one do: list the accounts
//! a page at a time, create one with an initial password, change a role, deactivate and re-enable, reset
//! a password, change an address, lift the password-change requirement of an account that signs in
//! through its provider, reset a lost second factor, delete, and say which targets an account sees.
//!
//! **The server decides; the screen only does not offer what it would refuse** — one's own account, and
//! a platform governor's to anyone who is not one, through the domain's own rule
//! ([`account_admin::refuse_governor_administration`]), never a list of role names here.
//!
//! **Four-eyes is shown, not hidden.** A change that makes an approver, while four-eyes holds it, is filed
//! for a second administrator (202): the screen says so — nothing has changed yet — and lists the changes
//! waiting above the accounts, to approve, reject or withdraw ([`super::account_requests`]).

use super::account_requests::PendingRequests;
use super::admin::{Confirm, Dialog, Grantee, GrantsPanel, role_label};
use super::failure_text;
use super::words::day;
use super::{Loaded, use_api};
use crate::api::{AccountOutcome, Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::account_admin::{
    self, AccountListing, AccountSummary, CreateAccountRequest, UpdateAccountRequest,
};
use vectispire_contracts::role::Role;

const PAGE: u32 = 50;

/// What a row's control asks of the page, with the account as it was listed.
#[derive(Debug, Clone, PartialEq)]
pub enum AccountAction {
    SetRole(AccountSummary, Role),
    SetActive(AccountSummary, bool),
    ResetPassword(AccountSummary),
    EditEmail(AccountSummary),
    Grants(AccountSummary),
    LiftRequirement(AccountSummary),
    ResetSecondFactor(AccountSummary),
    Delete(AccountSummary),
}

/// May `caller` act on this account at all: not their own, and a governor's only by a governor.
fn administrable(caller: Option<Role>, own_id: i64, account: &AccountSummary) -> bool {
    account.id != own_id
        && caller.is_some_and(|caller| {
            account_admin::refuse_governor_administration(caller, Some(account.role), None).is_ok()
        })
}

/// The roles `caller` may hand out: the governor's only by a governor — the same rule, asked of each.
fn grantable_roles(caller: Option<Role>) -> Vec<Role> {
    Role::ALL
        .iter()
        .copied()
        .filter(|role| {
            caller.is_some_and(|caller| {
                account_admin::refuse_governor_administration(caller, None, Some(*role)).is_ok()
            })
        })
        .collect()
}

/// One page of accounts — a pure component, rendered in the tests without a server.
#[component]
pub fn AccountTable(
    lang: Lang,
    listing: AccountListing,
    caller: Option<Role>,
    on_action: EventHandler<AccountAction>,
) -> Element {
    let l = lang;
    let own = listing.current_account_id;
    let roles = grantable_roles(caller);
    rsx! {
        if listing.accounts.is_empty() {
            p { {Text::UsersEmpty.get(l)} }
        } else {
            div { class: "table-scroll card flush with-menus",
            table { class: "accounts",
                thead { tr {
                    th { {Text::UsersUsername.get(l)} }
                    th { {Text::UsersEmail.get(l)} }
                    th { {Text::UsersRole.get(l)} }
                    th { {Text::UsersColState.get(l)} }
                    th { {Text::UsersColSessions.get(l)} }
                    th { {Text::UsersColCreated.get(l)} }
                    th { class: "row-actions", span { class: "visually-hidden", {Text::CommonActions.get(l)} } }
                } }
                tbody {
                    for account in listing.accounts.iter().cloned() {
                        {
                            let may = administrable(caller, own, &account);
                            let name = account.username.clone();
                            let a = account.clone();
                            // The account's own role is always listed, even one the caller may not grant.
                            let mut options = roles.clone();
                            if !options.contains(&account.role) {
                                options.push(account.role);
                            }
                            rsx! {
                                tr { key: "{account.id}",
                                    td {
                                        strong { "{account.username}" }
                                        if account.id == own { " " span { class: "tag verdict-passing", "(" {Text::UsersYou.get(l)} ")" } }
                                        if let Some(d) = &account.display_name { br {} small { "{d}" } }
                                    }
                                    td {
                                        {account.email.clone().unwrap_or_else(|| "—".to_owned())}
                                        if account.scim_managed { br {} span { class: "tag", {Text::AdminScimManaged.get(l)} } }
                                    }
                                    td {
                                        select {
                                            aria_label: format!("{} — {name}", Text::UsersRole.get(l)),
                                            disabled: !may,
                                            value: account.role.wire_name(),
                                            onchange: {
                                                let a = a.clone();
                                                move |e: FormEvent| {
                                                    if let Some(role) = Role::from_wire(&e.value()) {
                                                        on_action.call(AccountAction::SetRole(a.clone(), role));
                                                    }
                                                }
                                            },
                                            for role in options {
                                                option { value: role.wire_name(), selected: role == account.role, {role_label(l, role)} }
                                            }
                                        }
                                    }
                                    td { class: "account-state",
                                        span { class: if account.active { "tag verdict-passing" } else { "tag" }, {if account.active { Text::CommonActive.get(l) } else { Text::CommonDisabled.get(l) }} }
                                        if account.must_change_password { " " span { class: "tag severity-medium", {Text::UsersMustChangeItsPassword.get(l)} } }
                                        if account.federated { " " span { class: "tag", {Text::AdminFederated.get(l)} } }
                                        if account.mfa_enabled { " " span { class: "tag severity-low", {Text::AdminSecondFactorEnrolled.get(l)} } }
                                    }
                                    td { class: "num", "{account.active_sessions}" }
                                    td { {day(account.created_at)} }
                                    // One menu per row: six glyphs (@, ◎, ⏸, ⚿, 2FA ⟲, ✕) read as nothing to whoever
                                    // had not learnt them; each gesture keeps its sentence for a screen reader.
                                    td { class: "row-actions",
                                        details { class: "row-menu",
                                            summary { aria_label: fill(AccessWords::UsersMenuAria.get(l), &[("name", &name)]), "\u{22ef}" }
                                            div { class: "menu-list",
                                                button { r#type: "button", class: "menu-item",
                                                    aria_label: fill(Text::UsersAriaEditEmail.get(l), &[("name", &name)]),
                                                    disabled: account.scim_managed,
                                                    title: if account.scim_managed { Text::UsersEmailManagedByDirectory.get(l) } else { "" },
                                                    onclick: { let a = a.clone(); move |_| on_action.call(AccountAction::EditEmail(a.clone())) },
                                                    {AccessWords::UsersMenuEmail.get(l)}
                                                }
                                                button { r#type: "button", class: "menu-item",
                                                    aria_label: format!("{} {name}", Text::UsersAccessFor.get(l)),
                                                    onclick: { let a = a.clone(); move |_| on_action.call(AccountAction::Grants(a.clone())) },
                                                    {AccessWords::UsersMenuVisibility.get(l)}
                                                }
                                                if may {
                                                    hr {}
                                                    button { r#type: "button", class: "menu-item",
                                                        aria_label: fill(if account.active { Text::UsersAriaDisable.get(l) } else { Text::UsersAriaReenable.get(l) }, &[("name", &name)]),
                                                        onclick: { let a = a.clone(); let on = !account.active; move |_| on_action.call(AccountAction::SetActive(a.clone(), on)) },
                                                        {if account.active { AccessWords::UsersMenuDisable.get(l) } else { AccessWords::UsersMenuEnable.get(l) }}
                                                    }
                                                    button { r#type: "button", class: "menu-item",
                                                        aria_label: fill(Text::UsersAriaResetPassword.get(l), &[("name", &name)]),
                                                        onclick: { let a = a.clone(); move |_| on_action.call(AccountAction::ResetPassword(a.clone())) },
                                                        {AccessWords::UsersMenuPassword.get(l)}
                                                    }
                                                    if account.must_change_password && account.federated {
                                                        button { r#type: "button", class: "menu-item",
                                                            aria_label: fill(Text::UsersAriaLiftRequirement.get(l), &[("name", &name)]),
                                                            onclick: { let a = a.clone(); move |_| on_action.call(AccountAction::LiftRequirement(a.clone())) },
                                                            {AccessWords::UsersMenuLift.get(l)}
                                                        }
                                                    }
                                                    if account.mfa_enabled {
                                                        button { r#type: "button", class: "menu-item",
                                                            aria_label: fill(Text::UsersAriaResetSecondFactor.get(l), &[("name", &name)]),
                                                            onclick: { let a = a.clone(); move |_| on_action.call(AccountAction::ResetSecondFactor(a.clone())) },
                                                            {AccessWords::UsersMenuSecondFactor.get(l)}
                                                        }
                                                    }
                                                    hr {}
                                                    button { r#type: "button", class: "menu-item danger",
                                                        aria_label: fill(Text::UsersAriaDelete.get(l), &[("name", &name)]),
                                                        onclick: { let a = a.clone(); move |_| on_action.call(AccountAction::Delete(a.clone())) },
                                                        {AccessWords::UsersMenuDelete.get(l)}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            }
        }
    }
}

/// A gesture that is asked once more before it is sent.
#[derive(Debug, Clone, PartialEq)]
enum Pending {
    Delete(AccountSummary),
    Lift(AccountSummary),
    ResetSecondFactor(AccountSummary),
}

/// A panel open beside the list.
#[derive(Debug, Clone, PartialEq)]
enum Panel {
    Password(AccountSummary),
    Email(AccountSummary),
    Grants(AccountSummary),
}

/// The outcome's sentence: the action's own failure, then the server's reason in the reader's language.
fn refused(l: Lang, what: Text, failure: &ApiFailure) -> String {
    format!("{} {}", what.get(l), failure_text(l, failure))
}

#[component]
pub fn Accounts() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let caller = session().map(|s| s.role());
    let mut offset = use_signal(|| 0_u32);
    let listing = use_api(move |api, token| {
        let at = offset();
        async move { api.accounts(&token, PAGE, at).await }
    });
    let error = use_signal(|| None::<String>);
    // Said when a gesture was filed rather than applied: nothing changed yet.
    let notice = use_signal(|| None::<&'static str>);
    // Bumped when a request is filed, so the requests' panel reads them again.
    let filed = use_signal(|| 0_u32);
    let mut pending = use_signal(|| None::<Pending>);
    let mut panel = use_signal(|| None::<Panel>);

    let mut username = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut role = use_signal(|| Role::User);
    let mut email = use_signal(String::new);
    let mut display_name = use_signal(String::new);
    let mut creating = use_signal(|| false);
    let mut typed = use_signal(String::new);

    // Every outcome reads the list again: a refused role change must show the role the server kept.
    let settle = move |outcome: Result<(), String>| {
        let (mut error, mut listing, mut notice) = (error, listing, notice);
        error.set(outcome.err());
        notice.set(None);
        listing.restart();
    };
    // A gesture's answer: applied, or filed for a second administrator — said, and the panel reloaded.
    let answered = move |outcome: AccountOutcome| {
        let (mut notice, mut filed) = (notice, filed);
        if let AccountOutcome::Filed(_) = outcome {
            notice.set(Some(AccessWords::RequestFiled.get(l)));
            filed.set(filed() + 1);
        }
    };

    let create = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let request = CreateAccountRequest {
                username: Some(username()),
                password: Some(password().into()),
                role: Some(role().wire_name().to_owned()),
                email: Some(email()).filter(|e| !e.trim().is_empty()),
                display_name: Some(display_name()).filter(|d| !d.trim().is_empty()),
            };
            spawn(async move {
                match api.create_account(&token(), &request).await {
                    Ok(outcome) => {
                        creating.set(false);
                        username.set(String::new());
                        password.set(String::new());
                        email.set(String::new());
                        display_name.set(String::new());
                        settle(Ok(()));
                        answered(outcome);
                    }
                    Err(failure) => settle(Err(refused(l, Text::UsersErrorCreate, &failure))),
                }
            });
        }
    };

    let update = {
        let api = api.clone();
        move |id: i64, request: UpdateAccountRequest, what: Text| {
            let api = api.clone();
            spawn(async move {
                match api.update_account(&token(), id, &request).await {
                    Ok(outcome) => {
                        panel.set(None);
                        typed.set(String::new());
                        settle(Ok(()));
                        answered(outcome);
                    }
                    Err(failure) => settle(Err(refused(l, what, &failure))),
                }
            });
        }
    };

    let act = {
        let update = update.clone();
        move |action: AccountAction| match action {
            AccountAction::SetRole(account, next) => update(
                account.id,
                UpdateAccountRequest {
                    role: Some(next.wire_name().to_owned()),
                    ..Default::default()
                },
                Text::UsersErrorOperation,
            ),
            AccountAction::SetActive(account, on) => update(
                account.id,
                UpdateAccountRequest {
                    active: Some(on),
                    ..Default::default()
                },
                Text::UsersErrorOperation,
            ),
            AccountAction::ResetPassword(account) => {
                typed.set(String::new());
                panel.set(Some(Panel::Password(account)));
            }
            AccountAction::EditEmail(account) => {
                typed.set(account.email.clone().unwrap_or_default());
                panel.set(Some(Panel::Email(account)));
            }
            AccountAction::Grants(account) => panel.set(Some(Panel::Grants(account))),
            AccountAction::LiftRequirement(account) => {
                pending.set(Some(Pending::Lift(account)));
            }
            AccountAction::ResetSecondFactor(account) => {
                pending.set(Some(Pending::ResetSecondFactor(account)));
            }
            AccountAction::Delete(account) => pending.set(Some(Pending::Delete(account))),
        }
    };

    let confirm = {
        let api = api.clone();
        move |()| {
            let Some(gesture) = pending() else { return };
            pending.set(None);
            let api = api.clone();
            spawn(async move {
                let outcome = match gesture {
                    Pending::Delete(account) => api
                        .delete_account(&token(), account.id)
                        .await
                        .map_err(|f| refused(l, Text::UsersErrorDelete, &f)),
                    Pending::Lift(account) => api
                        .lift_password_requirement(&token(), account.id)
                        .await
                        .map(|_| ())
                        .map_err(|f| refused(l, Text::UsersErrorLift, &f)),
                    Pending::ResetSecondFactor(account) => api
                        .reset_second_factor(&token(), account.id)
                        .await
                        .map(|_| ())
                        .map_err(|f| refused(l, Text::UsersErrorSecondFactor, &f)),
                };
                settle(outcome);
            });
        }
    };

    let confirmation = pending().map(|gesture| {
        let (question, consequence, action) = match &gesture {
            Pending::Delete(a) => (
                Text::UsersDeleteHeader.get(l).to_owned(),
                format!("{} {}", a.username, Text::UsersDeleteConsequence.get(l)),
                Text::CommonDelete.get(l),
            ),
            Pending::Lift(a) => (
                Text::UsersLiftHeader.get(l).to_owned(),
                fill(Text::UsersLiftConsequence.get(l), &[("name", &a.username)]),
                Text::UsersLift.get(l),
            ),
            Pending::ResetSecondFactor(a) => (
                Text::UsersSecondFactorHeader.get(l).to_owned(),
                fill(
                    Text::UsersSecondFactorConsequence.get(l),
                    &[("name", &a.username)],
                ),
                Text::UsersSecondFactorReset.get(l),
            ),
        };
        rsx! {
            Confirm { lang: l, question, consequence, action: action.to_owned(),
                on_confirm: confirm.clone(), on_cancel: move |()| pending.set(None) }
        }
    });

    let side = panel().map(|open| match open {
        Panel::Password(account) => {
            let update = update.clone();
            let id = account.id;
            rsx! {
                form { class: "panel",
                    onsubmit: move |e: FormEvent| {
                        e.prevent_default();
                        update(id, UpdateAccountRequest { password: Some(typed().into()), ..Default::default() }, Text::UsersErrorReset);
                    },
                    h2 { {Text::UsersResetHeader.get(l)} }
                    label { {Text::UsersResetNewPasswordFor.get(l)} " " strong { "{account.username}" }
                        input { r#type: "password", autocomplete: "new-password", minlength: "12", value: "{typed}", oninput: move |e| typed.set(e.value()) } }
                    p { class: "hint", {Text::UsersResetHint.get(l)} }
                    button { r#type: "submit", {Text::UsersReset.get(l)} }
                    button { r#type: "button", onclick: move |_| panel.set(None), {Text::CommonCancel.get(l)} }
                }
            }
        }
        Panel::Email(account) => {
            let update = update.clone();
            let id = account.id;
            rsx! {
                form { class: "panel",
                    onsubmit: move |e: FormEvent| {
                        e.prevent_default();
                        // Empty clears the address: the server reads `""` so.
                        update(id, UpdateAccountRequest { email: Some(typed()), ..Default::default() }, Text::UsersErrorEmail);
                    },
                    h2 { {Text::UsersEmailHeader.get(l)} " — " "{account.username}" }
                    label { {Text::UsersEmail.get(l)}
                        input { r#type: "email", autocomplete: "off", value: "{typed}", oninput: move |e| typed.set(e.value()) } }
                    p { class: "hint", {Text::UsersEmailChangeHint.get(l)} }
                    button { r#type: "submit", {Text::CommonSave.get(l)} }
                    button { r#type: "button", onclick: move |_| panel.set(None), {Text::CommonCancel.get(l)} }
                }
            }
        }
        Panel::Grants(account) => {
            let mut hints = vec![Text::UsersAccessHelp.get(l)];
            if account.role.has_global_security_scope() {
                hints.push(Text::UsersAccessRoleGlobal.get(l));
            }
            if account.role.is_confined_to_audit_log() {
                hints.push(Text::UsersAccessRoleConfined.get(l));
            }
            rsx! {
                GrantsPanel { key: "{account.id}", lang: l, grantee: Grantee::Account(account.id),
                    title: format!("{} {}", Text::UsersAccessFor.get(l), account.username),
                    hints,
                    on_close: move |()| panel.set(None),
                    on_saved: move |()| { panel.set(None); settle(Ok(())); } }
            }
        }
    });

    rsx! {
        section { class: "accounts-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Text::UsersTitle.get(l)} }
                    p { class: "subtitle", {Text::UsersSubtitle.get(l)} }
                }
                div { class: "head-actions",
                    button { r#type: "button", onclick: move |_| creating.set(true), {Text::UsersCreateHeader.get(l)} }
                }
            }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            if let Some(message) = notice() {
                p { class: "notice", role: "status", "{message}" }
            }
            {confirmation}
            {side}
            {Loaded::of(l, listing).worded(|failure| refused(l, Text::UsersErrorLoad, failure)).show(|page| {
                    let from = offset() + 1;
                    let to = offset() + page.accounts.len() as u32;
                    let more = u64::from(to) < page.total;
                    rsx! {
                        PendingRequests { lang: l, own_id: page.current_account_id, generation: filed(),
                            on_decided: move |()| settle(Ok(())) }
                        AccountTable { lang: l, listing: page.clone(), caller, on_action: act.clone() }
                        if page.total > u64::from(PAGE) {
                            nav { class: "pager",
                                button { r#type: "button", disabled: offset() == 0,
                                    onclick: move |_| offset.set(offset().saturating_sub(PAGE)), {Text::CommonPrevious.get(l)} }
                                span { {fill(Text::CommonPageRange.get(l), &[("from", &from.to_string()), ("to", &to.to_string()), ("total", &page.total.to_string())])} }
                                button { r#type: "button", disabled: !more,
                                    onclick: move |_| offset.set(offset() + PAGE), {Text::CommonNext.get(l)} }
                            }
                        }
                    }
                })}
            if creating() {
            Dialog { label: Text::UsersCreateHeader.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| creating.set(false),
            h2 { {Text::UsersCreateHeader.get(l)} }
            // Shown here too: the page's own line sits behind the dialog.
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            form { class: "stacked", onsubmit: create,
                label { {Text::UsersUsername.get(l)}
                    input { value: "{username}", autocomplete: "off", required: true, oninput: move |e| username.set(e.value()) } }
                label { {Text::UsersInitialPassword.get(l)}
                    input { r#type: "password", autocomplete: "new-password", minlength: "12", required: true, value: "{password}", oninput: move |e| password.set(e.value()) }
                    small { {Text::UsersInitialPasswordHint.get(l)} } }
                label { {Text::UsersRole.get(l)}
                    select { value: role().wire_name(), onchange: move |e| { if let Some(r) = Role::from_wire(&e.value()) { role.set(r); } },
                        for r in grantable_roles(caller) {
                            option { value: r.wire_name(), selected: r == role(), {role_label(l, r)} }
                        }
                    } }
                label { {Text::UsersEmail.get(l)} " (" {Text::CommonOptional.get(l)} ")"
                    input { r#type: "email", value: "{email}", oninput: move |e| email.set(e.value()) }
                    small { {Text::UsersEmailHint.get(l)} } }
                label { {Text::UsersDisplayName.get(l)} " (" {Text::CommonOptional.get(l)} ")"
                    input { value: "{display_name}", oninput: move |e| display_name.set(e.value()) } }
                div { class: "actions",
                    button { r#type: "button", class: "secondary", onclick: move |_| creating.set(false), {Text::CommonCancel.get(l)} }
                    button { r#type: "submit", {Text::UsersAddUser.get(l)} }
                }
            }
            }
            }
        }
    }
}
