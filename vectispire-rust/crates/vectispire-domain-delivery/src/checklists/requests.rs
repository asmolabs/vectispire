//! A project checklist's request bodies and the one-act answer's view — the screen's routes' wire types,
//! here rather than in the server so that the interface sends exactly what the routes read: a renamed
//! field fails the interface's build, not a click.
//!
//! Every field is optional on the wire: the routes refuse an absent one in their own words, which a
//! deserialisation error would not say.

use serde::{Deserialize, Serialize};

pub use vectispire_contracts::checklists::requests::LeftAlone;
pub use vectispire_contracts::checklists::requests::{
    AnswerRequest, AsMeasuredRequest, AsMeasuredView, ContactRequest, EditionRequest,
    ExcerptsRequest, ExcerptsView, FileQuery, LinkRequest, OpenRequest, ReturnRequest,
    ShownMeasurement, SuggestRequest,
};

/// `?exchanges=`: a bundle with the model exchanges behind its accepted suggestions — source code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleQuery {
    pub exchanges: Option<bool>,
}

pub use vectispire_contracts::checklists::requests::{MeasuredAnswered, MeasuredSkipped};
