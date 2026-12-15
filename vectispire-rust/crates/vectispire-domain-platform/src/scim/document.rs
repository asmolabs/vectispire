//! The request bodies, read as Spring Boot 4.1's Jackson 3 mapper reads `ScimUserDto`, `ScimGroupDto` and
//! `ScimPatchOp` — unknown members ignored (Boot disables `FAIL_ON_UNKNOWN_PROPERTIES`), every declared
//! member still type-checked, names compared exactly (`operations` is not `Operations`), the last of a
//! duplicated member kept, nothing after the document (`FAIL_ON_TRAILING_TOKENS` is on in Jackson 3).
//!
//! **Jackson's scalar coercions, as measured on Jackson 3.1.5** (cases in `tests.rs`): a text member takes a
//! number or a boolean as its text (`"userName": 42` is `"42"`); a `Boolean` takes `true`/`false`, the texts
//! `"true"`/`"false"` in any case and trimmed, an integer (0 is false, any other true), and reads `null`,
//! `""`, a blank text and the text `"null"` as absent — `"yes"`, `"1"` and a fraction are refused. An object
//! or an array where a scalar is declared, and a scalar where a list or an object is, are refused.
//!
//! What fails is answered as Spring answers an unreadable body: a 400 problem, never SCIM's error schema.

use serde_json::{Map, Value};

/// The body is not JSON, or not the shape this route reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The request body could not be read: it is not JSON, or not the shape this route expects.")]
pub struct Unreadable;

type Read<T> = Result<T, Unreadable>;

/// The top-level object. `null` is "Required request body is missing", which Spring answers as unreadable.
fn document(body: &[u8]) -> Read<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body).map_err(|_| Unreadable)? {
        Value::Object(members) => Ok(members),
        _ => Err(Unreadable),
    }
}

/// A `String` member: absent and `null` are `None`; a number or a boolean is its text.
fn text(value: Option<&Value>) -> Read<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(Value::Bool(flag)) => Ok(Some(flag.to_string())),
        Some(Value::Number(number)) => Ok(Some(number.to_string())),
        Some(Value::Array(_) | Value::Object(_)) => Err(Unreadable),
    }
}

/// A `Boolean` member.
fn boolean(value: Option<&Value>) -> Read<Option<bool>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(Value::Number(number)) => match (number.as_i64(), number.as_u64()) {
            (Some(integer), _) => Ok(Some(integer != 0)),
            (None, Some(integer)) => Ok(Some(integer != 0)),
            (None, None) => Err(Unreadable),
        },
        Some(Value::String(text)) => {
            // Jackson trims as `String.trim` does, then folds the case of the two words only.
            let trimmed = vectispire_kernel::text::java_trim(text);
            if trimmed.is_empty() || trimmed == "null" {
                Ok(None)
            } else if trimmed.eq_ignore_ascii_case("true") {
                Ok(Some(true))
            } else if trimmed.eq_ignore_ascii_case("false") {
                Ok(Some(false))
            } else {
                Err(Unreadable)
            }
        }
        Some(Value::Array(_) | Value::Object(_)) => Err(Unreadable),
    }
}

/// A nested record: absent and `null` are `None`.
fn record(value: Option<&Value>) -> Read<Option<&Map<String, Value>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(members)) => Ok(Some(members)),
        Some(_) => Err(Unreadable),
    }
}

/// A `List` member, each element read by `element`; a `null` element is `None`.
fn list<'a, T>(
    value: Option<&'a Value>,
    element: impl Fn(&'a Value) -> Read<T>,
) -> Read<Option<Vec<Option<T>>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::Null => Ok(None),
                other => element(other).map(Some),
            })
            .collect::<Read<Vec<_>>>()
            .map(Some),
        Some(_) => Err(Unreadable),
    }
}

/// A record whose members are all texts — `meta`, `name`'s parts, `Member`'s.
fn texts(value: &Value, names: &[&str]) -> Read<Vec<Option<String>>> {
    let members = record(Some(value))?.ok_or(Unreadable)?;
    names.iter().map(|name| text(members.get(*name))).collect()
}

/// `meta`, declared on both resources with four text members.
fn meta(members: &Map<String, Value>) -> Read<()> {
    if let Some(meta) = record(members.get("meta"))? {
        for name in ["resourceType", "created", "lastModified", "location"] {
            text(meta.get(name))?;
        }
    }
    Ok(())
}

/// `schemas`, a list of texts.
fn schemas(members: &Map<String, Value>) -> Read<()> {
    list(members.get("schemas"), |item| text(Some(item))).map(drop)
}

/// The first element of a list the controller dereferences: `get(0).value()`. A `null` there is a
/// `NullPointerException` in Java, answered 500; it is the body's fault, and answered as unreadable here.
fn first<T>(items: Option<Vec<Option<T>>>) -> Read<Option<T>> {
    match items {
        None => Ok(None),
        Some(items) => match items.into_iter().next() {
            None => Ok(None),
            Some(None) => Err(Unreadable),
            Some(Some(item)) => Ok(Some(item)),
        },
    }
}

/// `ScimUserDto`, as `ScimUsersController.attributesOf` reads it: the flat `displayName` and
/// `name.formatted`, the first address and the first role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserDocument {
    pub user_name: Option<String>,
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    pub formatted_name: Option<String>,
    pub first_email: Option<String>,
    pub active: Option<bool>,
    pub first_role: Option<String>,
}

impl UserDocument {
    pub fn read(body: &[u8]) -> Read<Self> {
        let members = document(body)?;
        schemas(&members)?;
        text(members.get("id"))?;
        meta(&members)?;
        let formatted_name = match record(members.get("name"))? {
            Some(name) => {
                text(name.get("familyName"))?;
                text(name.get("givenName"))?;
                text(name.get("formatted"))?
            }
            None => None,
        };
        let emails = list(members.get("emails"), |item| {
            let value = texts(item, &["value", "type"])?
                .into_iter()
                .next()
                .flatten();
            boolean(record(Some(item))?.and_then(|email| email.get("primary")))?;
            Ok(value)
        })?;
        let roles = list(members.get("roles"), |item| {
            let value = texts(item, &["value"])?.into_iter().next().flatten();
            boolean(record(Some(item))?.and_then(|role| role.get("primary")))?;
            Ok(value)
        })?;
        Ok(Self {
            user_name: text(members.get("userName"))?,
            external_id: text(members.get("externalId"))?,
            display_name: text(members.get("displayName"))?,
            formatted_name,
            first_email: first(emails)?.flatten(),
            active: boolean(members.get("active"))?,
            first_role: first(roles)?.flatten(),
        })
    }
}

/// `ScimGroupDto`, as `ScimGroupsController.memberValuesOf` reads it: each member's `value`. A `null`
/// member is Java's `NullPointerException` (a 500), answered as unreadable here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupDocument {
    pub display_name: Option<String>,
    /// `None`: no `members` member, or `null` — which a replacement reads as nobody all the same.
    pub member_values: Option<Vec<Option<String>>>,
}

impl GroupDocument {
    pub fn read(body: &[u8]) -> Read<Self> {
        let members = document(body)?;
        schemas(&members)?;
        text(members.get("id"))?;
        text(members.get("externalId"))?;
        meta(&members)?;
        let member_values = list(members.get("members"), |item| {
            Ok(texts(item, &["value", "display", "ref"])?
                .into_iter()
                .next()
                .flatten())
        })?
        .map(|values| values.into_iter().collect::<Option<Vec<_>>>())
        .map(|values| values.ok_or(Unreadable))
        .transpose()?;
        Ok(Self {
            display_name: text(members.get("displayName"))?,
            member_values,
        })
    }
}

/// One operation of a PATCH, its `value` the tree the request carried — Jackson's `JsonNode`, where a
/// `null` is a `NullNode` and absent is Java's `null`; every rule reading it treats the two alike.
#[derive(Debug, Clone, PartialEq)]
pub struct PatchOperation {
    pub op: Option<String>,
    pub path: Option<String>,
    pub value: Option<Value>,
}

/// `ScimPatchOp`: `Operations`, exactly so spelled — `operations` is an unknown member, ignored, and the
/// patch then changes nothing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PatchDocument {
    pub operations: Vec<PatchOperation>,
}

impl PatchDocument {
    pub fn read(body: &[u8]) -> Read<Self> {
        let members = document(body)?;
        schemas(&members)?;
        let operations = list(members.get("Operations"), |item| {
            let operation = record(Some(item))?.ok_or(Unreadable)?;
            Ok(PatchOperation {
                op: text(operation.get("op"))?,
                path: text(operation.get("path"))?,
                value: operation.get("value").filter(|v| !v.is_null()).cloned(),
            })
        })?;
        // A `null` operation is a `NullPointerException` in `operationsOf`: unreadable here.
        let operations = operations
            .map(|all| {
                all.into_iter()
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Unreadable)
            })
            .transpose()?
            .unwrap_or_default();
        Ok(Self { operations })
    }
}

/// `JsonNode.asString(null)`: a text, a number's or a boolean's text; `None` for `null`, absent, an object or
/// an array.
pub(super) fn node_text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}
