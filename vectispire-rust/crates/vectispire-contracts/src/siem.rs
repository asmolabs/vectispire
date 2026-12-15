//! The wire side of the domain's `siem`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::siem`.

pub mod config;
pub mod endpoint;

pub use crate::siem::config::SiemConfigRequest;
pub use crate::siem::config::SiemConfigView;
pub use crate::siem::config::SiemTestRequest;
pub use crate::siem::config::TestResult;
