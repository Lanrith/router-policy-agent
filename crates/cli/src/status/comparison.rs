//! Bound the work of one comparison request. Only owner-supplied test
//! cases can assert an independent decision, never a packet observation.
use super::{Health, page};
use policy::timing::Clock;
use reconcile::{config::Mode, engine::Engine, preview::Case};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Comparison {
    schema: u8,
    owner_revision: String,
    cases: Vec<Case>,
}

impl Health {
    pub(super) fn compare(
        &self,
        mode: Mode,
        engine: &Engine,
        input: Comparison,
        cursor: Option<String>,
        now: Clock,
    ) -> Value {
        if input.schema != 1 || input.owner_revision != self.owner_revision {
            return json!({"error":"owner_revision","restart":true});
        }
        let names: BTreeSet<_> = input.cases.iter().map(|c| &c.name).collect();
        if !(1..=256).contains(&input.cases.len())
            || names.len() != input.cases.len()
            || input.cases.iter().any(|c| !c.valid())
        {
            return json!({"error":"invalid_case"});
        }
        let Ok(encoded) = serde_json::to_vec(&input) else {
            return json!({"error":"input"});
        };
        let version = self.pin(("compare", self.grants_version, encoded));
        let mut result = page(
            version,
            cursor,
            input.cases.len(),
            input.cases.iter().map(|case| {
                let mut view = case.explain(engine.current(), now);
                let matches = view["matching_contributions"]
                    .as_array()
                    .map_or(0, Vec::len);
                let mut warnings = BTreeSet::new();
                for grant in engine
                    .current()
                    .iter()
                    .filter(|c| c.permits(&case.flow, now))
                {
                    warnings.extend(grant.rule.warnings());
                }
                if let Some(object) = view.as_object_mut() {
                    object.retain(|field, _| {
                        matches!(
                            field.as_str(),
                            "case"
                                | "predicted_allowed"
                                | "before_allowed"
                                | "newly_reachable"
                                | "basis"
                                | "path_verified"
                                | "packet_observation"
                        )
                    });
                }
                view["risks"] = json!(warnings);
                view["static_overlap"] = json!(matches > 0 && view["basis"] == "static");
                view["blocked_subset"] = json!(matches > 0 && view["basis"] == "veto");
                view
            }),
        );
        result["mode"] = json!(mode);
        result["owner_revision"] = json!(self.owner_revision);
        result["observation_age_ms"] = json!(
            self.generation_at_ms
                .map(|ms| now.utc_ms.saturating_sub(ms))
        );
        result["basis_input"] = json!("operator_supplied");
        result["evidence_available"] =
            json!(engine.batch().is_some() && engine.snapshot().is_some() && self.clock_trusted);
        result["report"] = json!(self.report);
        result
    }
}
