//! The wire side of the domain's `imports`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::imports`.

pub mod source;
pub mod views;
