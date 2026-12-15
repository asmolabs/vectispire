//! What the directory does to a team: its name, the accounts a member value names, and a PATCH read into
//! the steps it takes, in its order.

use super::ScimRefusal;
use super::document::{PatchOperation, node_text};
use crate::account::Username;
use crate::team::MAX_NAME_LENGTH;
use serde_json::Value;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_equals_ignore_case, java_strip, java_trim};

/// A team's name as the directory gives it: trimmed (`String.trim`), present, within the column — a name
/// past it was the insert's 500, the directory's mistake reported as the server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupName(String);

impl TryFrom<Option<&str>> for GroupName {
    type Error = ScimRefusal;

    fn try_from(display_name: Option<&str>) -> Result<Self, Self::Error> {
        let name = java_trim(display_name.unwrap_or_default());
        if name.is_empty() {
            Err(ScimRefusal::GroupNameBlank)
        } else if name.encode_utf16().count() > MAX_NAME_LENGTH {
            Err(ScimRefusal::TooLong {
                attribute: "displayName",
                max: MAX_NAME_LENGTH,
            })
        } else {
            Ok(Self(name.to_owned()))
        }
    }
}

impl GroupName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A replacement's name: absent or blank (`isBlank`) leaves the team's as it is — a document that omits it
/// is not a rename.
pub fn replacement_name(display_name: Option<&str>) -> Result<Option<GroupName>, ScimRefusal> {
    match display_name {
        Some(name) if !java_strip(name).is_empty() => GroupName::try_from(Some(name)).map(Some),
        _ => Ok(None),
    }
}

/// The account a member's SCIM `value` names: an id (`Long.parseLong` of the trimmed value), or a username
/// (trimmed, lower-cased). Blank names nobody; so does a name no account can hold — the grammar is the
/// sign-in's, and what MySQL's collation reads past must open no account here either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberRef {
    Id(i64),
    Name(Username),
}

impl MemberRef {
    #[must_use]
    pub fn parse(value: Option<&str>) -> Option<Self> {
        let value = value.filter(|v| !java_strip(v).is_empty())?;
        let trimmed = java_trim(value);
        match trimmed.parse::<i64>() {
            Ok(id) => Some(Self::Id(id)),
            Err(_) => Username::try_from(trimmed.to_lowercase().as_str())
                .ok()
                .map(Self::Name),
        }
    }

    /// Each value of a list, the ones naming nobody left out.
    #[must_use]
    pub fn all(values: &[Option<String>]) -> Vec<Self> {
        values
            .iter()
            .filter_map(|value| Self::parse(value.as_deref()))
            .collect()
    }
}

/// A member of a team as SCIM answers it: its account, and its username when the account is still there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub user_id: i64,
    pub username: Option<String>,
}

/// A team as SCIM reads it: the row's properties and its members, by account id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedGroup {
    pub id: i64,
    pub name: String,
    pub created_at: Instant,
    pub members: Vec<GroupMember>,
}

/// One thing a PATCH does to a team, in the order its operations say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupStep {
    /// A name another team holds is refused, whatever its case, and everything before it rolled back.
    Rename(GroupName),
    /// RFC 7644 §3.5.2.3: the members become exactly these — the others' rows removed whatever set them, a
    /// listed member keeping its row and the channel that set it, a newcomer joining as SCIM's.
    ReplaceMembers(Vec<MemberRef>),
    /// Joined as SCIM's; a member already there is marked SCIM's.
    AddMembers(Vec<MemberRef>),
    RemoveMember(MemberRef),
    RemoveEvery,
}

/// `patchGroup`'s reading of its operations: each step, or the refusal that stops the patch where it
/// stands. **Lazy on purpose**: a name another team holds is found by the storage at its step, before a
/// later operation's malformed value — the order of the refusals is Java's.
#[must_use]
pub fn group_steps(operations: &[PatchOperation]) -> Vec<Result<GroupStep, ScimRefusal>> {
    let mut steps = Vec::new();
    for operation in operations {
        let op = operation.op.as_deref().unwrap_or_default().to_lowercase();
        match op.as_str() {
            "add" | "replace" => {
                match rename(operation) {
                    Ok(Some(name)) => steps.push(Ok(GroupStep::Rename(name))),
                    Ok(None) => {}
                    Err(refusal) => {
                        steps.push(Err(refusal));
                        return steps;
                    }
                }
                let replacement = if op == "replace" {
                    member_replacement(operation)
                } else {
                    Ok(None)
                };
                match replacement {
                    Ok(Some(members)) => steps.push(Ok(GroupStep::ReplaceMembers(members))),
                    Ok(None) => {
                        if let Some(members) = added_members(operation.value.as_ref()) {
                            steps.push(Ok(GroupStep::AddMembers(members)));
                        }
                    }
                    Err(refusal) => {
                        steps.push(Err(refusal));
                        return steps;
                    }
                }
            }
            "remove" => steps.extend(removal(operation.path.as_deref()).map(Ok)),
            _ => {}
        }
    }
    steps
}

/// A non-blank `path`, trimmed and lower-cased.
fn named_path(operation: &PatchOperation) -> Option<String> {
    operation
        .path
        .as_deref()
        .filter(|path| !java_strip(path).is_empty())
        .map(|path| java_trim(path).to_lowercase())
}

/// `renameOf`: the name a `displayName` path or a value's `displayName` sets — refused when it is not a text.
fn rename(operation: &PatchOperation) -> Result<Option<GroupName>, ScimRefusal> {
    let value = operation.value.as_ref();
    if let Some(path) = named_path(operation) {
        if path != "displayname" {
            return Ok(None);
        }
        return match value {
            Some(Value::String(name)) => GroupName::try_from(Some(name.as_str())).map(Some),
            _ => Err(ScimRefusal::GroupNameNotText),
        };
    }
    match value {
        Some(Value::Object(members)) => match members.get("displayName") {
            None => Ok(None),
            Some(Value::String(name)) => GroupName::try_from(Some(name.as_str())).map(Some),
            Some(_) => Err(ScimRefusal::GroupNameNotText),
        },
        _ => Ok(None),
    }
}

/// `memberReplacementOf`: the list a `replace` sets — the value of the path `members`, or a pathless value's
/// `members`. Not a list is refused, rather than read as nobody: an empty list is a statement, an unreadable
/// one is not.
fn member_replacement(operation: &PatchOperation) -> Result<Option<Vec<MemberRef>>, ScimRefusal> {
    let list = if let Some(path) = named_path(operation) {
        if path != "members" {
            return Ok(None);
        }
        operation.value.as_ref()
    } else {
        match &operation.value {
            Some(Value::Object(members)) if members.contains_key("members") => {
                members.get("members")
            }
            _ => return Ok(None),
        }
    };
    match list {
        Some(Value::Array(items)) => Ok(Some(member_values(items))),
        _ => Err(ScimRefusal::MembersNotList),
    }
}

/// `handleAddMembers`: a list, or a value's `members` list — anything else adds nobody.
fn added_members(value: Option<&Value>) -> Option<Vec<MemberRef>> {
    match value? {
        Value::Array(items) => Some(member_values(items)),
        Value::Object(members) => match members.get("members") {
            Some(Value::Array(items)) => Some(member_values(items)),
            _ => None,
        },
        _ => None,
    }
}

/// Each item's `value` (`asString(null)`): an object or an array names nobody, and neither does an item
/// without one.
fn member_values(items: &[Value]) -> Vec<MemberRef> {
    items
        .iter()
        .filter_map(|item| match item {
            Value::Object(members) => MemberRef::parse(node_text(members.get("value")).as_deref()),
            _ => None,
        })
        .collect()
}

/// `handleRemoveMembers`: `members[value eq …]` names one member, `members` (any case) all of them.
fn removal(path: Option<&str>) -> Option<GroupStep> {
    const ONE: &str = "members[value eq ";
    let path = path.unwrap_or_default();
    if path.starts_with(ONE) {
        let value = path.replace(ONE, "").replace(']', "");
        MemberRef::parse(Some(unquoted(&value).as_str())).map(GroupStep::RemoveMember)
    } else if java_equals_ignore_case(path, "members") {
        Some(GroupStep::RemoveEvery)
    } else {
        None
    }
}

/// `replaceAll("^\"|\"$", "")`: one leading quote, and one trailing quote — Java's `$` also matching before a
/// line terminator that ends the text.
pub(super) fn unquoted(value: &str) -> String {
    let value = value.strip_prefix('"').unwrap_or(value);
    let terminator = ["\r\n", "\n", "\r", "\u{85}", "\u{2028}", "\u{2029}"]
        .into_iter()
        .find(|end| value.ends_with(end))
        .unwrap_or("");
    let body = &value[..value.len() - terminator.len()];
    match body.strip_suffix('"') {
        Some(stripped) => format!("{stripped}{terminator}"),
        None => match value.strip_suffix('"') {
            Some(stripped) => stripped.to_owned(),
            None => value.to_owned(),
        },
    }
}
