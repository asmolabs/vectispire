//! The installation's name, as a document, a password rule and a mail state it.

/// The name a document states for this installation — `vectispire.branding.name`: trimmed as Java's
/// `String.trim` trims, and `Vectispire` when absent or blank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brand(String);

impl Brand {
    pub const DEFAULT: &'static str = "Vectispire";

    #[must_use]
    pub fn new(configured: Option<&str>) -> Self {
        let name = configured
            .map(vectispire_kernel::text::java_trim)
            .filter(|name| !vectispire_kernel::text::is_java_blank(name))
            .unwrap_or(Self::DEFAULT);
        Self(name.to_owned())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for Brand {
    fn default() -> Self {
        Self::new(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_brand_is_trimmed_and_blank_is_the_product() {
        assert_eq!(Brand::new(None).as_str(), "Vectispire");
        assert_eq!(Brand::new(Some(" \t")).as_str(), "Vectispire");
        assert_eq!(Brand::new(Some(" Acme ")).as_str(), "Acme");
        // `String.trim` keeps a no-break space; `isBlank` does not count it as blank either.
        assert_eq!(Brand::new(Some("\u{a0}")).as_str(), "\u{a0}");
    }
}
