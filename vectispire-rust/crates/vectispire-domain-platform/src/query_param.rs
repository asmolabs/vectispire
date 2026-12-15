//! Query-string values read as Spring MVC converts a `@RequestParam` — for the external routes, whose
//! clients send what Java accepted and branch on what it refused.
//!
//! Spring trims a number and a boolean before converting, reads an empty value as absent, and answers
//! anything else with a 400 whose detail is `Failed to convert '<name>' with value: '<value>'`
//! (`ResponseEntityExceptionHandler.handleTypeMismatch`). A screen route reads its input its own way.

/// A value Spring could not convert to the parameter's type.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Failed to convert '{name}' with value: '{value}'")]
pub struct Unconvertible {
    pub name: &'static str,
    pub value: String,
}

fn refused(name: &'static str, value: &str) -> Unconvertible {
    Unconvertible {
        name,
        // Cut, so a client cannot make the answer as large as its request.
        value: value.chars().take(256).collect(),
    }
}

/// The text Spring hands a converter: trimmed of every whitespace (`StringUtils.trimAllWhitespace`
/// for numbers), `None` when that leaves nothing.
fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

/// A `Long` parameter: decimal, an optional sign. (Spring also reads `0x…` and `#…`; no client of
/// these routes sends an id in hexadecimal, and refusing one is a 400 either way.)
pub fn long(name: &'static str, value: Option<&str>) -> Result<Option<i64>, Unconvertible> {
    present(value)
        .map(|text| {
            text.parse::<i64>()
                .map_err(|_| refused(name, value.unwrap_or_default()))
        })
        .transpose()
}

/// A `long` path variable named `id` — never absent, since the route would not match without it.
pub fn path_id(value: &str) -> Result<i64, Unconvertible> {
    long("id", Some(value))?.ok_or_else(|| refused("id", value))
}

/// An `int` parameter, `default` when absent or empty.
pub fn int(name: &'static str, value: Option<&str>, default: i32) -> Result<i32, Unconvertible> {
    present(value).map_or(Ok(default), |text| {
        text.parse::<i32>()
            .map_err(|_| refused(name, value.unwrap_or_default()))
    })
}

/// An `Integer` parameter, `None` when absent or empty.
pub fn integer(name: &'static str, value: Option<&str>) -> Result<Option<i32>, Unconvertible> {
    present(value)
        .map(|text| {
            text.parse::<i32>()
                .map_err(|_| refused(name, value.unwrap_or_default()))
        })
        .transpose()
}

/// A `boolean` parameter, `false` when absent or empty: `true`, `on`, `yes`, `1` and their opposites,
/// case aside (`StringToBooleanConverter`).
pub fn boolean(name: &'static str, value: Option<&str>) -> Result<bool, Unconvertible> {
    let Some(text) = present(value) else {
        return Ok(false);
    };
    match text.to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" | "1" => Ok(true),
        "false" | "off" | "no" | "0" => Ok(false),
        _ => Err(refused(name, value.unwrap_or_default())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_booleans_as_spring_converts_them() {
        assert_eq!(long("id", Some(" 42 ")), Ok(Some(42)));
        assert_eq!(long("id", Some("")), Ok(None));
        assert_eq!(long("id", None), Ok(None));
        assert_eq!(
            long("repository_id", Some("abc")).map_err(|e| e.to_string()),
            Err("Failed to convert 'repository_id' with value: 'abc'".to_owned())
        );
        assert_eq!(path_id("7"), Ok(7));
        assert_eq!(
            path_id("seven").map_err(|e| e.to_string()),
            Err("Failed to convert 'id' with value: 'seven'".to_owned())
        );
        assert_eq!(int("limit", None, 50), Ok(50));
        assert!(int("limit", Some("9999999999"), 50).is_err());
        assert_eq!(boolean("is_kev", Some("YES")), Ok(true));
        assert_eq!(boolean("is_kev", Some("0")), Ok(false));
        assert_eq!(boolean("is_kev", Some("")), Ok(false));
        assert!(boolean("is_kev", Some("maybe")).is_err());
    }
}
