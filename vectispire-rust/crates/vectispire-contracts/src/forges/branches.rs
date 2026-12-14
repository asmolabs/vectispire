//! The wire side of the domain's `forges::branches`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::forges::branches`.

/// How an import names the default branch whatever it is called; never a tracked name.
pub const DEFAULT_WORD: &str = "default";
