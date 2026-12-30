use std::fs;
use std::path::Path;

use anyhow::Result;
use hostforge::advisory::{Inventory, Snapshot};
use hostforge::export::{AiContext, Manifest, json_bytes};
use hostforge::graph::Graph;
use hostforge::model::{
    Coverage, Evidence, Finding, Report, Scope, SystemReport, ValidationResult,
};
use hostforge_binary::{BinaryReport, Comparison, lab};
use schemars::{Schema, schema_for};

fn main() -> Result<()> {
    let path = Path::new("docs/schemas/v1");
    fs::create_dir_all(path)?;
    for (name, schema) in [
        ("scope", schema_for!(Scope)),
        ("inventory", schema_for!(Inventory)),
        ("advisories", schema_for!(Snapshot)),
        ("report", schema_for!(Report)),
        ("manifest", schema_for!(Manifest)),
        ("system", schema_for!(SystemReport)),
        ("coverage", schema_for!(Vec<Coverage>)),
        ("findings", schema_for!(Vec<Finding>)),
        ("finding", schema_for!(Finding)),
        ("observations", schema_for!(Vec<Evidence>)),
        ("validation-results", schema_for!(Vec<ValidationResult>)),
        ("exposure-graph", schema_for!(Graph)),
        ("ai-context", schema_for!(AiContext)),
        ("binary-report", schema_for!(BinaryReport)),
        ("binary-comparison", schema_for!(Comparison<'static>)),
        ("lab-report", schema_for!(lab::Report)),
    ] {
        let mut schema: Schema = schema;
        schema.insert(
            "$id".into(),
            format!("urn:hostforge:schema:v1:{name}").into(),
        );
        if let Some(version) = schema
            .as_object_mut()
            .and_then(|root| root.get_mut("properties"))
            .and_then(|properties| properties.get_mut("schema_version"))
            .and_then(serde_json::Value::as_object_mut)
        {
            version.insert("const".into(), 1.into());
        }
        fs::write(
            path.join(format!("{name}.schema.json")),
            json_bytes(&schema)?,
        )?;
    }
    Ok(())
}
