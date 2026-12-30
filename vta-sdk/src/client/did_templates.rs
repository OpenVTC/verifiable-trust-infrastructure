//! DID-template management methods on [`VtaClient`] (global + context scope).
//!
//! **Transport model.** On the REST transport these hit the dedicated
//! `/did-templates` (and `/contexts/{id}/did-templates`) routes. On the
//! DIDComm transport there is no raw protocol surface — the VTA exposes
//! template management only through its Trust-Task dispatcher, so the DIDComm
//! leg dispatches the `trusttasks.org/spec/vta/did-templates/*/2.0` Trust
//! Tasks via the binding envelope. One URI per operation; the payload's
//! optional `contextId` selects global vs context scope. Both legs are wired
//! through [`VtaClient::rpc_tt`] / [`VtaClient::rpc_tt_void`].

use std::collections::HashMap;

use serde_json::Value;

use super::VtaClient;
use crate::did_templates::{DidTemplate, DidTemplateRecord, SCHEMA_VERSION_KEY_ROLES};
use crate::error::VtaError;
use crate::protocols::did_template_management as proto;
use crate::trust_tasks;

/// Whether `template` needs a task version after 3.1: key roles (3.2),
/// `mldsa87` (3.3) or `mlkem1024` (3.4). Any other template goes on 3.1, which
/// a VTA without the later versions serves too; one that needs them could not
/// be minted there either.
fn needs_newest(template: &DidTemplate) -> bool {
    template.schema_version >= SCHEMA_VERSION_KEY_ROLES
        || template
            .keys
            .iter()
            .flat_map(|slots| slots.values())
            .flat_map(|slot| &slot.algorithms)
            .any(|alg| alg == "mldsa87" || alg == "mlkem1024")
}

/// The task version that carries `template` when it is created.
fn create_uri(template: &DidTemplate) -> &'static str {
    if needs_newest(template) {
        trust_tasks::TASK_DID_TEMPLATES_CREATE_3_4
    } else {
        trust_tasks::TASK_DID_TEMPLATES_CREATE_3_1
    }
}

/// As [`create_uri`], for a replacement.
fn update_uri(template: &DidTemplate) -> &'static str {
    if needs_newest(template) {
        trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_4
    } else {
        trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_1
    }
}

impl VtaClient {
    /// Read templates on `newest`, which returns every template, or on `older`
    /// from a VTA that does not serve it (`unsupportedType`: it did nothing).
    /// An older version refuses a read that would return a template it cannot
    /// express, a list included.
    async fn read_template_tt<T: serde::de::DeserializeOwned>(
        &self,
        newest: &str,
        older: &str,
        payload: Value,
        timeout: u64,
    ) -> Result<T, VtaError> {
        match self.rpc_tt(newest, payload.clone(), timeout).await {
            Err(VtaError::UnsupportedTaskType { .. }) => self.rpc_tt(older, payload, timeout).await,
            other => other,
        }
    }

    // ── DID templates — global scope ─────────────────────────────────────

    /// List all global templates.
    ///
    /// REST: `GET /did-templates`. DIDComm: `vta/did-templates/list/3.4`
    /// without `contextId`.
    pub async fn list_did_templates(&self) -> Result<Vec<DidTemplateRecord>, VtaError> {
        let resp: proto::list::ListDidTemplatesResultBody = self
            .read_template_tt(
                trust_tasks::TASK_DID_TEMPLATES_LIST_3_4,
                trust_tasks::TASK_DID_TEMPLATES_LIST_3_1,
                serde_json::to_value(proto::list::ListDidTemplatesBody { context_id: None })?,
                30,
            )
            .await?;
        Ok(resp.templates)
    }

    /// Fetch one global template by name.
    ///
    /// REST: `GET /did-templates/{name}`. DIDComm:
    /// `vta/did-templates/get/3.4` without `contextId`.
    pub async fn get_did_template(&self, name: &str) -> Result<DidTemplateRecord, VtaError> {
        self.read_template_tt(
            trust_tasks::TASK_DID_TEMPLATES_GET_3_4,
            trust_tasks::TASK_DID_TEMPLATES_GET_3_1,
            serde_json::to_value(proto::get::GetDidTemplateBody {
                context_id: None,
                name: name.to_string(),
            })?,
            30,
        )
        .await
    }

    /// Create a global template. Super admin only.
    ///
    /// REST: `POST /did-templates`. DIDComm:
    /// `vta/did-templates/create/3.4` or 3.1 without `contextId`.
    pub async fn create_did_template(
        &self,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = create_uri(&template);
        let payload = serde_json::to_value(proto::create::CreateDidTemplateBody {
            context_id: None,
            template,
        })?;
        self.rpc_tt(uri, payload, 30).await
    }

    /// Replace a global template. Super admin only.
    ///
    /// REST: `PUT /did-templates/{name}`. DIDComm:
    /// `vta/did-templates/update/3.4` or 3.1 without `contextId`.
    pub async fn update_did_template(
        &self,
        name: &str,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = update_uri(&template);
        let payload = serde_json::to_value(proto::update::UpdateDidTemplateBody {
            context_id: None,
            name: name.to_string(),
            template,
        })?;
        self.rpc_tt(uri, payload, 30).await
    }

    /// Delete a global template. Super admin only.
    ///
    /// REST: `DELETE /did-templates/{name}`. DIDComm:
    /// `vta/did-templates/delete/2.0` without `contextId`.
    pub async fn delete_did_template(&self, name: &str) -> Result<(), VtaError> {
        self.rpc_tt_void(
            trust_tasks::TASK_DID_TEMPLATES_DELETE_2_0,
            serde_json::to_value(proto::delete::DeleteDidTemplateBody {
                context_id: None,
                name: name.to_string(),
            })?,
            30,
        )
        .await
    }

    /// Render a stored global template with caller variables.
    ///
    /// Server injects ambient variables (`VTA_DID`, `VTA_URL`, `NOW`);
    /// `vars` provides everything else.
    ///
    /// REST: `POST /did-templates/{name}/render`. DIDComm:
    /// `vta/did-templates/render/2.0` without `contextId`.
    pub async fn render_did_template(
        &self,
        name: &str,
        vars: HashMap<String, Value>,
    ) -> Result<Value, VtaError> {
        let payload = serde_json::to_value(proto::render::RenderDidTemplateBody {
            context_id: None,
            name: name.to_string(),
            vars: vars.clone(),
        })?;
        let resp: proto::render::RenderDidTemplateResultBody = self
            .rpc_tt(trust_tasks::TASK_DID_TEMPLATES_RENDER_2_0, payload, 30)
            .await?;
        Ok(resp.document)
    }

    // ── DID templates — context scope ────────────────────────────────────

    /// List context-scoped templates.
    ///
    /// REST: `GET /contexts/{id}/did-templates`. DIDComm:
    /// `vta/did-templates/list/3.4` with `contextId` set.
    pub async fn list_context_did_templates(
        &self,
        context_id: &str,
    ) -> Result<Vec<DidTemplateRecord>, VtaError> {
        let resp: proto::list::ListDidTemplatesResultBody = self
            .read_template_tt(
                trust_tasks::TASK_DID_TEMPLATES_LIST_3_4,
                trust_tasks::TASK_DID_TEMPLATES_LIST_3_1,
                serde_json::to_value(proto::list::ListDidTemplatesBody {
                    context_id: Some(context_id.to_string()),
                })?,
                30,
            )
            .await?;
        Ok(resp.templates)
    }

    /// Fetch one context-scoped template.
    ///
    /// REST: `GET /contexts/{id}/did-templates/{name}`. DIDComm:
    /// `vta/did-templates/get/3.4` with `contextId` set.
    pub async fn get_context_did_template(
        &self,
        context_id: &str,
        name: &str,
    ) -> Result<DidTemplateRecord, VtaError> {
        self.read_template_tt(
            trust_tasks::TASK_DID_TEMPLATES_GET_3_4,
            trust_tasks::TASK_DID_TEMPLATES_GET_3_1,
            serde_json::to_value(proto::get::GetDidTemplateBody {
                context_id: Some(context_id.to_string()),
                name: name.to_string(),
            })?,
            30,
        )
        .await
    }

    /// Create a context-scoped template. Context admin or super admin.
    ///
    /// REST: `POST /contexts/{id}/did-templates`. DIDComm:
    /// `vta/did-templates/create/3.4` or 3.1 with `contextId` set.
    pub async fn create_context_did_template(
        &self,
        context_id: &str,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = create_uri(&template);
        let payload = serde_json::to_value(proto::create::CreateDidTemplateBody {
            context_id: Some(context_id.to_string()),
            template,
        })?;
        self.rpc_tt(uri, payload, 30).await
    }

    /// Replace a context-scoped template.
    ///
    /// REST: `PUT /contexts/{id}/did-templates/{name}`. DIDComm:
    /// `vta/did-templates/update/3.4` or 3.1 with `contextId` set.
    pub async fn update_context_did_template(
        &self,
        context_id: &str,
        name: &str,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = update_uri(&template);
        let payload = serde_json::to_value(proto::update::UpdateDidTemplateBody {
            context_id: Some(context_id.to_string()),
            name: name.to_string(),
            template,
        })?;
        self.rpc_tt(uri, payload, 30).await
    }

    /// Delete a context-scoped template.
    ///
    /// REST: `DELETE /contexts/{id}/did-templates/{name}`. DIDComm:
    /// `vta/did-templates/delete/2.0` with `contextId` set.
    pub async fn delete_context_did_template(
        &self,
        context_id: &str,
        name: &str,
    ) -> Result<(), VtaError> {
        self.rpc_tt_void(
            trust_tasks::TASK_DID_TEMPLATES_DELETE_2_0,
            serde_json::to_value(proto::delete::DeleteDidTemplateBody {
                context_id: Some(context_id.to_string()),
                name: name.to_string(),
            })?,
            30,
        )
        .await
    }

    /// Render a context-scoped template.
    ///
    /// Server injects ambient variables: `VTA_DID`, `VTA_URL`, `NOW`,
    /// `CONTEXT_ID`, and (if set on the context) `CONTEXT_DID`.
    ///
    /// REST: `POST /contexts/{id}/did-templates/{name}/render`. DIDComm:
    /// `vta/did-templates/render/2.0` with `contextId` set.
    pub async fn render_context_did_template(
        &self,
        context_id: &str,
        name: &str,
        vars: HashMap<String, Value>,
    ) -> Result<Value, VtaError> {
        let payload = serde_json::to_value(proto::render::RenderDidTemplateBody {
            context_id: Some(context_id.to_string()),
            name: name.to_string(),
            vars: vars.clone(),
        })?;
        let resp: proto::render::RenderDidTemplateResultBody = self
            .rpc_tt(trust_tasks::TASK_DID_TEMPLATES_RENDER_2_0, payload, 30)
            .await?;
        Ok(resp.document)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn template(body: Value) -> DidTemplate {
        let mut t = json!({
            "name": "t",
            "kind": "generic",
            "methods": ["webvh"],
            "document": { "id": "{DID}" },
        });
        t.as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        serde_json::from_value(t).unwrap()
    }

    /// The task version follows what the template holds, so an older VTA is
    /// still given what it can serve.
    #[test]
    fn a_template_travels_on_the_version_that_can_hold_it() {
        let plain = template(json!({ "schemaVersion": 1 }));
        assert!(create_uri(&plain).ends_with("/create/3.1"));
        assert!(update_uri(&plain).ends_with("/update/3.1"));
        let slot = |alg: &str| json!({ "signing": { "purpose": "signing", "algorithms": [alg] } });
        let v2 = template(json!({ "schemaVersion": 2, "keys": slot("mldsa65") }));
        assert!(create_uri(&v2).ends_with("/create/3.1"));
        for alg in ["mldsa87", "mlkem1024"] {
            let t = template(json!({ "schemaVersion": 2, "keys": slot(alg) }));
            assert!(create_uri(&t).ends_with("/create/3.4"), "{alg}");
        }
        let roles = template(json!({ "schemaVersion": 3, "keyRoles": [] }));
        assert!(create_uri(&roles).ends_with("/create/3.4"));
        assert!(update_uri(&roles).ends_with("/update/3.4"));
    }
}
