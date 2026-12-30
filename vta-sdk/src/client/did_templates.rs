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

/// The versions of the `vta/did-templates` tasks this client uses, newest
/// first, each with the templates it is the first to carry: `mlkem1024` keys,
/// `mldsa87` keys, key roles, and every other. A VTA serves the versions its
/// release knows, so 3.2 and 3.3 are met without 3.4 (vta-service 0.101 to
/// 0.103), and 3.1 without any later one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V3_4,
    V3_3,
    V3_2,
    V3_1,
}

impl Version {
    const NEWEST_FIRST: [Self; 4] = [Self::V3_4, Self::V3_3, Self::V3_2, Self::V3_1];

    /// The oldest version that can hold `template`: every VTA that could mint
    /// from it serves that one.
    fn of(template: &DidTemplate) -> Self {
        let names = |alg: &str| {
            let slots = template.keys.iter().flat_map(|slots| slots.values());
            let mut layouts = template.key_roles.iter().flatten();
            slots.flat_map(|s| &s.algorithms).any(|a| a == alg)
                || layouts.any(|l| l.algorithms.iter().any(|a| a.to_string() == alg))
        };
        if names("mlkem1024") {
            Self::V3_4
        } else if names("mldsa87") {
            Self::V3_3
        } else if template.schema_version >= SCHEMA_VERSION_KEY_ROLES {
            Self::V3_2
        } else {
            Self::V3_1
        }
    }

    fn create(self) -> &'static str {
        match self {
            Self::V3_4 => trust_tasks::TASK_DID_TEMPLATES_CREATE_3_4,
            Self::V3_3 => trust_tasks::TASK_DID_TEMPLATES_CREATE_3_3,
            Self::V3_2 => trust_tasks::TASK_DID_TEMPLATES_CREATE_3_2,
            Self::V3_1 => trust_tasks::TASK_DID_TEMPLATES_CREATE_3_1,
        }
    }

    fn update(self) -> &'static str {
        match self {
            Self::V3_4 => trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_4,
            Self::V3_3 => trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_3,
            Self::V3_2 => trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_2,
            Self::V3_1 => trust_tasks::TASK_DID_TEMPLATES_UPDATE_3_1,
        }
    }

    fn list(self) -> &'static str {
        match self {
            Self::V3_4 => trust_tasks::TASK_DID_TEMPLATES_LIST_3_4,
            Self::V3_3 => trust_tasks::TASK_DID_TEMPLATES_LIST_3_3,
            Self::V3_2 => trust_tasks::TASK_DID_TEMPLATES_LIST_3_2,
            Self::V3_1 => trust_tasks::TASK_DID_TEMPLATES_LIST_3_1,
        }
    }

    fn get(self) -> &'static str {
        match self {
            Self::V3_4 => trust_tasks::TASK_DID_TEMPLATES_GET_3_4,
            Self::V3_3 => trust_tasks::TASK_DID_TEMPLATES_GET_3_3,
            Self::V3_2 => trust_tasks::TASK_DID_TEMPLATES_GET_3_2,
            Self::V3_1 => trust_tasks::TASK_DID_TEMPLATES_GET_3_1,
        }
    }
}

impl VtaClient {
    /// Read templates on the newest version of `task` the VTA serves; one it
    /// does not serve is refused `unsupportedType`, having done nothing. A
    /// version refuses a read that would return a template it cannot express,
    /// a list included, so the newest served is the one that returns them all.
    async fn read_template_tt<T: serde::de::DeserializeOwned>(
        &self,
        task: fn(Version) -> &'static str,
        payload: Value,
        timeout: u64,
    ) -> Result<T, VtaError> {
        let [newer @ .., oldest] = Version::NEWEST_FIRST;
        for version in newer {
            match self.rpc_tt(task(version), payload.clone(), timeout).await {
                Err(VtaError::UnsupportedTaskType { .. }) => {}
                other => return other,
            }
        }
        self.rpc_tt(task(oldest), payload, timeout).await
    }

    // ── DID templates — global scope ─────────────────────────────────────

    /// List all global templates.
    ///
    /// REST: `GET /did-templates`. DIDComm: `vta/did-templates/list/3.4` (or older)
    /// without `contextId`.
    pub async fn list_did_templates(&self) -> Result<Vec<DidTemplateRecord>, VtaError> {
        let resp: proto::list::ListDidTemplatesResultBody = self
            .read_template_tt(
                Version::list,
                serde_json::to_value(proto::list::ListDidTemplatesBody { context_id: None })?,
                30,
            )
            .await?;
        Ok(resp.templates)
    }

    /// Fetch one global template by name.
    ///
    /// REST: `GET /did-templates/{name}`. DIDComm:
    /// `vta/did-templates/get/3.4` (or older) without `contextId`.
    pub async fn get_did_template(&self, name: &str) -> Result<DidTemplateRecord, VtaError> {
        self.read_template_tt(
            Version::get,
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
    /// `vta/did-templates/create/3.1` to 3.4 without `contextId`.
    pub async fn create_did_template(
        &self,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = Version::of(&template).create();
        let payload = serde_json::to_value(proto::create::CreateDidTemplateBody {
            context_id: None,
            template,
        })?;
        self.rpc_tt(uri, payload, 30).await
    }

    /// Replace a global template. Super admin only.
    ///
    /// REST: `PUT /did-templates/{name}`. DIDComm:
    /// `vta/did-templates/update/3.1` to 3.4 without `contextId`.
    pub async fn update_did_template(
        &self,
        name: &str,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = Version::of(&template).update();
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
    /// `vta/did-templates/list/3.4` (or older) with `contextId` set.
    pub async fn list_context_did_templates(
        &self,
        context_id: &str,
    ) -> Result<Vec<DidTemplateRecord>, VtaError> {
        let resp: proto::list::ListDidTemplatesResultBody = self
            .read_template_tt(
                Version::list,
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
    /// `vta/did-templates/get/3.4` (or older) with `contextId` set.
    pub async fn get_context_did_template(
        &self,
        context_id: &str,
        name: &str,
    ) -> Result<DidTemplateRecord, VtaError> {
        self.read_template_tt(
            Version::get,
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
    /// `vta/did-templates/create/3.1` to 3.4 with `contextId` set.
    pub async fn create_context_did_template(
        &self,
        context_id: &str,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = Version::of(&template).create();
        let payload = serde_json::to_value(proto::create::CreateDidTemplateBody {
            context_id: Some(context_id.to_string()),
            template,
        })?;
        self.rpc_tt(uri, payload, 30).await
    }

    /// Replace a context-scoped template.
    ///
    /// REST: `PUT /contexts/{id}/did-templates/{name}`. DIDComm:
    /// `vta/did-templates/update/3.1` to 3.4 with `contextId` set.
    pub async fn update_context_did_template(
        &self,
        context_id: &str,
        name: &str,
        template: DidTemplate,
    ) -> Result<DidTemplateRecord, VtaError> {
        let uri = Version::of(&template).update();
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
        let on = |body: Value| Version::of(&template(body));
        assert_eq!(on(json!({ "schemaVersion": 1 })), Version::V3_1);
        let slot = |alg: &str| json!({ "signing": { "purpose": "signing", "algorithms": [alg] } });
        for (alg, version) in [
            ("mldsa65", Version::V3_1),
            ("mldsa87", Version::V3_3),
            ("mlkem1024", Version::V3_4),
        ] {
            let body = json!({ "schemaVersion": 2, "keys": slot(alg) });
            assert_eq!(on(body), version, "{alg}");
        }
        for (alg, version) in [
            ("ed25519", Version::V3_2),
            ("mldsa87", Version::V3_3),
            ("mlkem1024", Version::V3_4),
        ] {
            let role = if alg == "mlkem1024" {
                "messaging"
            } else {
                "operational"
            };
            let roles = json!([{ "role": role, "algorithms": [alg] }]);
            let body = json!({ "schemaVersion": 3, "keyRoles": roles });
            assert_eq!(on(body), version, "{alg}");
        }
        for v in Version::NEWEST_FIRST {
            let number = format!("{v:?}").replace('V', "/").replace('_', ".");
            for uri in [v.create(), v.update(), v.list(), v.get()] {
                assert!(uri.ends_with(&number), "{uri}");
            }
        }
    }
}
