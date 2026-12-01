//! The tamper-evident audit log — governance readers. The menu hides it from others, and the
//! server refuses them whatever the menu shows.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::{Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;

const PAGE: u32 = 50;

#[component]
pub fn AuditLog() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let mut offset = use_signal(|| 0_u32);
    let page_api = api.clone();
    let page = use_resource(move || {
        let api = page_api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        let at = offset();
        async move { api.audit_log(&token, PAGE, at).await }
    });
    let verification = use_resource(move || {
        let api = api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        async move { api.verify_audit(&token).await }
    });

    rsx! {
        section {
            h1 { {Text::AuditLogTitle.get(l)} }
            match &*verification.read() {
                None => rsx! { p { {Text::AuditLogVerifying.get(l)} } },
                Some(Ok(v)) if v.intact => rsx! {
                    p { class: "ok",
                        {fill(if v.verified == 1 { Text::AuditLogChainIntactOne.get(l) } else { Text::AuditLogChainIntactOther.get(l) },
                              &[("count", &v.verified.to_string())])}
                    }
                },
                Some(Ok(v)) => rsx! {
                    p { class: "error", role: "alert", {Text::AuditLogChainBroken.get(l)} " " {v.broken.clone().unwrap_or_default()} }
                },
                Some(Err(failure)) => rsx! { p { class: "error", "{failure_text(l, failure)}" } },
            }
            match &*page.read() {
                None => rsx! { p { {Text::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! {
                    p { class: "error", role: "alert", {Text::AuditLogErrorLoad.get(l)} " " "{failure_text(l, failure)}" }
                },
                Some(Ok(entries)) if entries.items.is_empty() => rsx! { p { {Text::AuditLogEmpty.get(l)} } },
                Some(Ok(entries)) => {
                    let (from, to, total) = (entries.offset + 1, entries.offset + entries.items.len() as u32, entries.total);
                    let more = u64::from(to) < total;
                    rsx! {
                        table {
                            thead { tr {
                                th { {Text::AuditLogColTimestamp.get(l)} }
                                th { {Text::AuditLogOperation.get(l)} }
                                th { {Text::AuditLogUser.get(l)} }
                                th { {Text::CommonDescription.get(l)} }
                                th { {Text::AuditLogColIp.get(l)} }
                            } }
                            tbody {
                                for entry in entries.items.iter() {
                                    tr { key: "{entry.id}",
                                        td { {entry.timestamp.format("%Y-%m-%d %H:%M:%S").to_string()} }
                                        td { "{entry.operation_type}" }
                                        td { {entry.user_id.clone().unwrap_or_default()} }
                                        td { "{entry.description}" }
                                        td { {entry.ip_address.clone().unwrap_or_default()} }
                                    }
                                }
                            }
                        }
                        nav { class: "pager",
                            button { r#type: "button", disabled: offset() == 0,
                                onclick: move |_| offset.set(offset().saturating_sub(PAGE)), {Text::CommonPrevious.get(l)} }
                            span { {fill(Text::CommonPageRange.get(l), &[("from", &from.to_string()), ("to", &to.to_string()), ("total", &total.to_string())])} }
                            button { r#type: "button", disabled: !more,
                                onclick: move |_| offset.set(offset() + PAGE), {Text::CommonNext.get(l)} }
                        }
                    }
                }
            }
        }
    }
}
