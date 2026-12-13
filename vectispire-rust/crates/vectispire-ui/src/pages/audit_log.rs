//! The tamper-evident audit log — governance readers. The menu hides it from others, and the
//! server refuses them whatever the menu shows.

use super::{Loaded, use_api};
use crate::app::use_lang;
use crate::i18n::{Text, fill};
use dioxus::prelude::*;

const PAGE: u32 = 50;

#[component]
pub fn AuditLog() -> Element {
    let l = use_lang()();
    let mut offset = use_signal(|| 0_u32);
    let page = use_api(move |api, token| {
        let at = offset();
        async move { api.audit_log(&token, PAGE, at).await }
    });
    let verification = use_api(|api, token| async move { api.verify_audit(&token).await });

    rsx! {
        section {
            h1 { {Text::AuditLogTitle.get(l)} }
            {Loaded::of(l, verification).pending(rsx! { p { role: "status", {Text::AuditLogVerifying.get(l)} } }).show(|v| if v.intact {
                rsx! {
                    p { class: "ok",
                        {fill(if v.verified == 1 { Text::AuditLogChainIntactOne.get(l) } else { Text::AuditLogChainIntactOther.get(l) },
                              &[("count", &v.verified.to_string())])}
                    }
                }
            } else {
                rsx! {
                    p { class: "error", role: "alert", {Text::AuditLogChainBroken.get(l)} " " {v.broken.clone().unwrap_or_default()} }
                }
            })}
            {Loaded::of(l, page).lead(Text::AuditLogErrorLoad.get(l)).show(|entries| {
                    if entries.items.is_empty() {
                        return rsx! { p { {Text::AuditLogEmpty.get(l)} } };
                    }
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
                                        td { class: "when", {entry.timestamp.display_seconds()} }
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
                })}
        }
    }
}
