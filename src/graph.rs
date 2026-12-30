use std::collections::BTreeMap;
use std::fmt::Write;

use schemars::JsonSchema;
use serde::Serialize;

use crate::model::{Classification, Observation, Report, SCHEMA_VERSION, Status};

#[derive(Debug, JsonSchema, Serialize)]
pub struct Graph {
    pub schema_version: u32,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, JsonSchema, Serialize)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
}

#[derive(Clone, Copy, Debug, JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    System,
    Component,
    Finding,
    Advisory,
    SecurityMitigation,
    Evidence,
    PotentialImpact,
    Remediation,
    CoverageGap,
    BinaryArtifact,
    Validation,
}

#[derive(Debug, JsonSchema, Serialize)]
pub struct Edge {
    pub source: String,
    pub target: String,
    pub relationship: Relationship,
    pub basis: Basis,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Copy, Debug, JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relationship {
    ObservedOn,
    InputFor,
    Concerns,
    SupportedBy,
    References,
    Assesses,
    MayLeadTo,
    AddressedBy,
    LacksEvidence,
}

#[derive(Clone, Copy, Debug, JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    DirectlyObserved,
    InferredAssociation,
    PotentialImpact,
    UnverifiedAssumption,
}

impl Graph {
    pub fn from_report(report: &Report) -> Self {
        let mut graph = Self {
            schema_version: SCHEMA_VERSION,
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        let system = graph.node(NodeKind::System, &report.system.scope.asset_id);
        for row in &report.coverage {
            if matches!(
                row.status,
                Status::Blocked
                    | Status::BudgetSkipped
                    | Status::Cancelled
                    | Status::Inconclusive
                    | Status::Unsupported
            ) {
                let gap = graph.node(
                    NodeKind::CoverageGap,
                    &format!("{} ({})", row.check_id, enum_name(&row.status)),
                );
                graph.edge(
                    &system,
                    &gap,
                    Relationship::LacksEvidence,
                    Basis::DirectlyObserved,
                    &[],
                );
            }
        }
        let mut evidence = BTreeMap::new();
        let mut binaries = BTreeMap::new();
        for item in &report.evidence {
            let node = graph.node(NodeKind::Evidence, &item.id);
            evidence.insert(item.id.as_str(), node.clone());
            let (relationship, basis) = match item.observation {
                Observation::AdvisorySnapshot { .. }
                | Observation::BinaryInspection { .. }
                | Observation::SyntheticParserLab { .. } => {
                    (Relationship::InputFor, Basis::DirectlyObserved)
                }
                Observation::PackageAssessment { .. } => {
                    (Relationship::InputFor, Basis::InferredAssociation)
                }
                _ => (Relationship::ObservedOn, Basis::DirectlyObserved),
            };
            graph.edge(
                &node,
                &system,
                relationship,
                basis,
                std::slice::from_ref(&item.id),
            );
            if let Observation::KernelPolicy { control, .. } = &item.observation {
                let mitigation = graph.node(NodeKind::SecurityMitigation, control);
                graph.edge(
                    &node,
                    &mitigation,
                    Relationship::Assesses,
                    Basis::DirectlyObserved,
                    std::slice::from_ref(&item.id),
                );
            } else if let Observation::BinaryInspection {
                sha256,
                format,
                images,
                ..
            } = &item.observation
            {
                let binary = graph.node(
                    NodeKind::BinaryArtifact,
                    &format!("{} sha256:{sha256}", enum_name(format)),
                );
                let refs = std::slice::from_ref(&item.id);
                graph.edge(
                    &node,
                    &binary,
                    Relationship::Assesses,
                    Basis::DirectlyObserved,
                    refs,
                );
                for image in images {
                    for (id, status) in &image.mitigations {
                        let mitigation = graph.node(
                            NodeKind::SecurityMitigation,
                            &format!(
                                "{} image at {}: {id} ({})",
                                image.architecture,
                                image.file_offset,
                                enum_name(status)
                            ),
                        );
                        graph.edge(
                            &node,
                            &mitigation,
                            Relationship::Assesses,
                            Basis::DirectlyObserved,
                            refs,
                        );
                        graph.edge(
                            &mitigation,
                            &binary,
                            Relationship::ObservedOn,
                            Basis::DirectlyObserved,
                            refs,
                        );
                    }
                }
                binaries.insert(item.id.as_str(), binary);
            }
        }
        for result in &report.validation_results {
            if let Some(observation) = evidence.get(result.evidence_ref.as_str()) {
                let label = format!(
                    "{} ({})",
                    enum_name(&result.method),
                    enum_name(&result.status)
                );
                let validation = graph.node(NodeKind::Validation, &label);
                graph.edge(
                    &validation,
                    observation,
                    Relationship::SupportedBy,
                    Basis::DirectlyObserved,
                    std::slice::from_ref(&result.evidence_ref),
                );
            }
        }

        let mut components = BTreeMap::new();
        let mut advisories = BTreeMap::new();
        for finding in &report.findings {
            let node = graph.node(NodeKind::Finding, &finding.id);
            let component = finding
                .evidence_refs
                .iter()
                .find_map(|reference| binaries.get(reference.as_str()))
                .unwrap_or_else(|| {
                    components
                        .entry(&finding.affected_component)
                        .or_insert_with(|| {
                            graph.node(NodeKind::Component, &finding.affected_component)
                        })
                });
            let basis = match finding.classification {
                Classification::ConfirmedConfigurationWeakness => Basis::DirectlyObserved,
                Classification::InsufficientEvidence => Basis::UnverifiedAssumption,
                _ => Basis::InferredAssociation,
            };
            graph.edge(
                &node,
                component,
                Relationship::Concerns,
                basis,
                &finding.evidence_refs,
            );
            for reference in &finding.evidence_refs {
                if let Some(evidence_node) = evidence.get(reference.as_str()) {
                    graph.edge(
                        &node,
                        evidence_node,
                        Relationship::SupportedBy,
                        basis,
                        std::slice::from_ref(reference),
                    );
                }
            }
            if let Some(advisory) = &finding.advisory_id {
                let advisory = advisories
                    .entry(advisory)
                    .or_insert_with(|| graph.node(NodeKind::Advisory, advisory));
                graph.edge(
                    &node,
                    advisory,
                    Relationship::References,
                    Basis::InferredAssociation,
                    &finding.evidence_refs,
                );
            }
            let impact = graph.node(NodeKind::PotentialImpact, &finding.potential_impact);
            let remediation = graph.node(NodeKind::Remediation, &finding.remediation);
            graph.edge(
                &node,
                &impact,
                Relationship::MayLeadTo,
                Basis::PotentialImpact,
                &finding.evidence_refs,
            );
            graph.edge(
                &node,
                &remediation,
                Relationship::AddressedBy,
                Basis::InferredAssociation,
                &finding.evidence_refs,
            );
        }
        graph
    }

    fn node(&mut self, kind: NodeKind, label: &str) -> String {
        let id = format!("n{}", self.nodes.len() + 1);
        self.nodes.push(Node {
            id: id.clone(),
            kind,
            label: label.into(),
        });
        id
    }

    fn edge(
        &mut self,
        source: &str,
        target: &str,
        relationship: Relationship,
        basis: Basis,
        evidence_refs: &[String],
    ) {
        self.edges.push(Edge {
            source: source.into(),
            target: target.into(),
            relationship,
            basis,
            evidence_refs: evidence_refs.into(),
        });
    }

    pub fn graphml(&self) -> String {
        let mut output = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n",
        );
        for (key, target) in [
            ("kind", "node"),
            ("label", "node"),
            ("relationship", "edge"),
            ("basis", "edge"),
            ("evidence_refs", "edge"),
        ] {
            writeln!(
                output,
                "<key id=\"{key}\" for=\"{target}\" attr.name=\"{key}\" attr.type=\"string\"/>"
            )
            .unwrap();
        }
        output.push_str("<graph id=\"hostforge\" edgedefault=\"directed\">\n");
        for node in &self.nodes {
            write!(output, "<node id=\"{}\">", node.id).unwrap();
            data(&mut output, "kind", &enum_name(&node.kind));
            data(&mut output, "label", &node.label);
            output.push_str("</node>\n");
        }
        for edge in &self.edges {
            write!(
                output,
                "<edge source=\"{}\" target=\"{}\">",
                edge.source, edge.target
            )
            .unwrap();
            data(&mut output, "relationship", &enum_name(&edge.relationship));
            data(&mut output, "basis", &enum_name(&edge.basis));
            data(&mut output, "evidence_refs", &edge.evidence_refs.join(","));
            output.push_str("</edge>\n");
        }
        output.push_str("</graph>\n</graphml>\n");
        output
    }
}

pub(crate) fn enum_name(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .expect("enum serialization")
        .as_str()
        .expect("unit enum")
        .into()
}

fn data(output: &mut String, key: &str, value: &str) {
    write!(output, "<data key=\"{key}\">").unwrap();
    for c in value.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\u{9}'
            | '\u{A}'
            | '\u{D}'
            | '\u{20}'..='\u{D7FF}'
            | '\u{E000}'..='\u{FFFD}'
            | '\u{10000}'..='\u{10FFFF}' => output.push(c),
            _ => output.push('\u{FFFD}'),
        }
    }
    output.push_str("</data>");
}
