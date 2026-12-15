//! The answers, as Jackson serialises `ScimUserDto`, `ScimGroupDto`, `ScimListResponse` and
//! `ScimErrorResponse`: members in the records' order, a `null` member left out (`NON_NULL`) — an empty list
//! kept — and every instant as `Instant.toString()` writes it.

use super::groups::ProvisionedGroup;
use super::provisioning::ProvisionedAccount;
use super::{GROUPS_PATH, USERS_PATH};
use serde::Serialize;

pub const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// `meta`, the same four members on both resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub resource_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Name {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Email {
    pub value: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleEntry {
    pub value: String,
    pub primary: bool,
}

/// A user: `name` always present (`{}` without a display name), the address only when it is not blank, the
/// role always.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub schemas: [&'static str; 1],
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub user_name: String,
    pub name: Name,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub emails: Vec<Email>,
    pub roles: Vec<RoleEntry>,
    pub active: bool,
    pub meta: Meta,
}

impl From<&ProvisionedAccount> for User {
    fn from(account: &ProvisionedAccount) -> Self {
        let emails = account
            .email
            .as_deref()
            .filter(|email| !vectispire_kernel::text::java_strip(email).is_empty())
            .map(|email| Email {
                value: email.to_owned(),
                kind: "work",
                primary: true,
            })
            .into_iter()
            .collect();
        Self {
            schemas: [SCHEMA_USER],
            id: account.id.to_string(),
            external_id: account.external_id.clone(),
            user_name: account.username.clone(),
            name: Name {
                formatted: account.display_name.clone(),
            },
            display_name: account.display_name.clone(),
            emails,
            roles: vec![RoleEntry {
                value: account.role.wire_name().to_owned(),
                primary: true,
            }],
            active: account.active,
            meta: Meta {
                resource_type: "User",
                created: Some(account.created_at.java_string()),
                last_modified: Some(account.updated_at.java_string()),
                location: format!("{USERS_PATH}/{}", account.id),
            },
        }
    }
}

/// A member of a group: its account id, its username (the id again when the account is gone) and its
/// address — under `ref`, the record component's own name, not RFC 7643's `$ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Member {
    pub value: String,
    pub display: String,
    #[serde(rename = "ref")]
    pub reference: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub schemas: [&'static str; 1],
    pub id: String,
    pub display_name: String,
    pub members: Vec<Member>,
    pub meta: Meta,
}

impl From<&ProvisionedGroup> for Group {
    fn from(group: &ProvisionedGroup) -> Self {
        Self {
            schemas: [SCHEMA_GROUP],
            id: group.id.to_string(),
            display_name: group.name.clone(),
            members: group
                .members
                .iter()
                .map(|member| Member {
                    value: member.user_id.to_string(),
                    display: member
                        .username
                        .clone()
                        .unwrap_or_else(|| member.user_id.to_string()),
                    reference: format!("{USERS_PATH}/{}", member.user_id),
                })
                .collect(),
            meta: Meta {
                resource_type: "Group",
                created: Some(group.created_at.java_string()),
                last_modified: None,
                location: format!("{GROUPS_PATH}/{}", group.id),
            },
        }
    }
}

/// `ListResponse`: `itemsPerPage` the resources it holds, `totalResults` every resource the request
/// matched — the figure a client pages against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(rename = "ListResponse_{T}"))]
pub struct ListResponse<T> {
    pub schemas: [&'static str; 1],
    pub total_results: usize,
    pub start_index: i32,
    pub items_per_page: usize,
    #[serde(rename = "Resources")]
    pub resources: Vec<T>,
}

impl<T> ListResponse<T> {
    #[must_use]
    pub fn page(resources: Vec<T>, total_results: usize, start_index: i32) -> Self {
        Self {
            schemas: [SCHEMA_LIST],
            total_results,
            start_index,
            items_per_page: resources.len(),
            resources,
        }
    }
}

/// RFC 7644 §3.12's error: `status` a **string**, `scimType` only where the RFC names one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Error {
    pub schemas: [&'static str; 1],
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scim_type: Option<&'static str>,
    pub detail: String,
}

/// RFC 7644 §3.12: the filter syntax was invalid, or the filter is not supported.
pub const INVALID_FILTER: &str = "invalidFilter";
/// RFC 7644 §3.12: a unique attribute's value is already in use — how a directory tells "already
/// provisioned, link it" from a failure.
pub const UNIQUENESS: &str = "uniqueness";

impl Error {
    #[must_use]
    pub fn of(status: u16, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self {
            schemas: [SCHEMA_ERROR],
            status: status.to_string(),
            scim_type,
            detail: detail.into(),
        }
    }
}
