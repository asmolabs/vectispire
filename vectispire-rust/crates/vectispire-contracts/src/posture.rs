//! The wire side of the domain's `posture`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture`.

pub mod analytics;
pub mod dashboard;
pub mod quality;
pub mod release;
pub mod remediation;
pub mod security;
pub mod trends;
