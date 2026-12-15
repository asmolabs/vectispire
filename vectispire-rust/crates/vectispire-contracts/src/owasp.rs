//! The wire side of the domain's `owasp`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::owasp`.

pub mod coverage;
pub mod markdown;
pub mod review;
pub mod weekly;
pub mod words;

pub use crate::owasp::coverage::State;
pub use crate::owasp::words::reason;
