//! Attribute and claim mapping engine shared across OIDC, Azure AD / Entra ID, and SAML 2.0 `IdP`s.

use std::collections::BTreeMap;

use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vaelx_auth_core::Id;

use crate::ext_store::{decode_id_cell, exec_insert_ignore, fetch_all, id_param, text_param};

const MAX_LIST_LEN: usize = 32;
const MAX_VALUE_LEN: usize = 256;

fn default_email_verified_claim() -> String {
    "email_verified".to_owned()
}

/// Configurable claim / attribute extraction rules and group-to-role mappings for an upstream `IdP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AttributeMapping {
    /// Ordered candidate claim / attribute names for primary email address.
    #[serde(default)]
    pub email: Vec<String>,
    /// Ordered candidate claim / attribute names for stable external user identifier.
    #[serde(default)]
    pub external_id: Vec<String>,
    /// Ordered candidate claim / attribute names for display name.
    #[serde(default)]
    pub display_name: Vec<String>,
    /// Ordered candidate claim / attribute names for given/first name.
    #[serde(default)]
    pub given_name: Vec<String>,
    /// Ordered candidate claim / attribute names for family/last name.
    #[serde(default)]
    pub family_name: Vec<String>,
    /// Ordered candidate claim / attribute names for upstream group memberships.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Ordered candidate claim / attribute names for upstream role assertions.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Claim name indicating whether email ownership is verified by the `IdP`.
    #[serde(default = "default_email_verified_claim")]
    pub email_verified_claim: String,
    /// Trust signed `IdP` email assertions without requiring a boolean `email_verified` claim.
    #[serde(default)]
    pub trust_idp_email_verified: bool,
    /// Fall back to SAML `NameID` as the user email when `NameID` looks like an email address.
    #[serde(default)]
    pub use_name_id_as_email_fallback: bool,
    /// Maps upstream group or role values to Vaelspire RBAC role names in `vs_app_role`.
    #[serde(default)]
    pub group_role_map: BTreeMap<String, String>,
    /// Extracts additional custom profile attributes (`target_key -> upstream_claim_or_attr`).
    #[serde(default)]
    pub custom_attributes: BTreeMap<String, String>,
    /// When `true`, also assigns mapped RBAC roles on subsequent logins, not only JIT signup.
    #[serde(default)]
    pub sync_roles_on_login: bool,
}

impl Default for AttributeMapping {
    fn default() -> Self {
        Self::for_protocol("oidc")
    }
}

fn owned_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

impl AttributeMapping {
    /// Returns protocol-appropriate default attribute/claim mappings (`"oidc"`, `"azure_ad"`, `"saml"`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn for_protocol(protocol: &str) -> Self {
        match protocol.trim().to_ascii_lowercase().as_str() {
            "azure_ad" => Self {
                email: owned_vec(&["email", "preferred_username", "upn", "unique_name"]),
                external_id: owned_vec(&["oid", "sub"]),
                display_name: owned_vec(&["name"]),
                given_name: owned_vec(&["given_name"]),
                family_name: owned_vec(&["family_name"]),
                groups: owned_vec(&["groups"]),
                roles: owned_vec(&["roles"]),
                email_verified_claim: "xms_edov".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "saml" => Self {
                email: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                    "email",
                    "mail",
                    "urn:oid:0.9.2342.19200300.100.1.3",
                ]),
                external_id: owned_vec(&[
                    "http://schemas.microsoft.com/identity/claims/objectidentifier",
                    "uid",
                    "user_id",
                    "urn:oid:0.9.2342.19200300.100.1.1",
                ]),
                display_name: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                    "displayName",
                    "name",
                    "cn",
                ]),
                given_name: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
                    "givenName",
                    "firstName",
                ]),
                family_name: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
                    "sn",
                    "lastName",
                ]),
                groups: owned_vec(&[
                    "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                    "groups",
                    "memberOf",
                    "Groups",
                ]),
                roles: owned_vec(&[
                    "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
                    "roles",
                    "Role",
                ]),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: true,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "ldap" => Self {
                email: owned_vec(&["mail", "userPrincipalName", "email"]),
                external_id: owned_vec(&["entryUUID", "objectGUID", "uid", "sAMAccountName", "dn"]),
                display_name: owned_vec(&["displayName", "cn"]),
                given_name: owned_vec(&["givenName"]),
                family_name: owned_vec(&["sn"]),
                groups: owned_vec(&["memberOf", "groups"]),
                roles: owned_vec(&["roles"]),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "wsfed" => Self {
                email: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
                    "email",
                    "upn",
                ]),
                external_id: owned_vec(&[
                    "http://schemas.microsoft.com/identity/claims/objectidentifier",
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier",
                    "uid",
                ]),
                display_name: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                    "name",
                ]),
                given_name: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
                ]),
                family_name: owned_vec(&[
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
                ]),
                groups: owned_vec(&[
                    "http://schemas.xmlsoap.org/claims/Group",
                    "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                    "Group",
                    "groups",
                ]),
                roles: owned_vec(&[
                    "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
                    "roles",
                ]),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: true,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "jwt" => Self {
                email: owned_vec(&["email", "preferred_username", "upn"]),
                external_id: owned_vec(&["sub", "uid", "user_id"]),
                display_name: owned_vec(&["name", "display_name"]),
                given_name: owned_vec(&["given_name"]),
                family_name: owned_vec(&["family_name"]),
                groups: owned_vec(&["groups"]),
                roles: owned_vec(&["roles"]),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "github" => Self {
                email: owned_vec(&["email"]),
                external_id: owned_vec(&["id", "node_id"]),
                display_name: owned_vec(&["name", "login"]),
                given_name: Vec::new(),
                family_name: Vec::new(),
                groups: Vec::new(),
                roles: Vec::new(),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: false,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "x" => Self {
                email: owned_vec(&["data.confirmed_email", "confirmed_email", "email"]),
                external_id: owned_vec(&["data.id", "id"]),
                display_name: owned_vec(&["data.name", "data.username", "name", "username"]),
                given_name: Vec::new(),
                family_name: Vec::new(),
                groups: Vec::new(),
                roles: Vec::new(),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            "oauth2" => Self {
                email: owned_vec(&["email", "mail"]),
                external_id: owned_vec(&["sub", "id", "user_id"]),
                display_name: owned_vec(&["name", "username", "login"]),
                given_name: owned_vec(&["given_name"]),
                family_name: owned_vec(&["family_name"]),
                groups: owned_vec(&["groups"]),
                roles: owned_vec(&["roles"]),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: true,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
            _ => Self {
                email: owned_vec(&["email"]),
                external_id: owned_vec(&["sub"]),
                display_name: owned_vec(&["name"]),
                given_name: owned_vec(&["given_name"]),
                family_name: owned_vec(&["family_name"]),
                groups: owned_vec(&["groups"]),
                roles: owned_vec(&["roles"]),
                email_verified_claim: "email_verified".to_owned(),
                trust_idp_email_verified: false,
                use_name_id_as_email_fallback: false,
                group_role_map: BTreeMap::new(),
                custom_attributes: BTreeMap::new(),
                sync_roles_on_login: false,
            },
        }
    }

    /// Fills any empty candidate claim lists from the protocol's defaults without overwriting
    /// explicitly supplied entries.
    #[must_use]
    pub fn fill_empty_with_protocol(mut self, protocol: &str) -> Self {
        let def = Self::for_protocol(protocol);
        if self.email.is_empty() {
            self.email = def.email;
        }
        if self.external_id.is_empty() {
            self.external_id = def.external_id;
        }
        if self.display_name.is_empty() {
            self.display_name = def.display_name;
        }
        if self.given_name.is_empty() {
            self.given_name = def.given_name;
        }
        if self.family_name.is_empty() {
            self.family_name = def.family_name;
        }
        if self.groups.is_empty() {
            self.groups = def.groups;
        }
        if self.roles.is_empty() {
            self.roles = def.roles;
        }
        if self.email_verified_claim.trim().is_empty() {
            self.email_verified_claim = def.email_verified_claim;
        }
        self
    }

    /// Merges a partial JSON patch over `self`, preserving protocol defaults for omitted boolean
    /// and string fields, then validates the resulting mapping.
    ///
    /// # Errors
    /// Returns an error string if the JSON patch is malformed or fails validation.
    pub fn merge_json_patch(&self, protocol: &str, patch: &Value) -> Result<Self, String> {
        let Some(patch_obj) = patch.as_object() else {
            return Err("attribute_mapping must be a JSON object".to_owned());
        };
        let mut base_val = serde_json::to_value(self)
            .map_err(|e| format!("failed to serialize base attribute_mapping: {e}"))?;
        if let Some(base_obj) = base_val.as_object_mut() {
            for (k, v) in patch_obj {
                base_obj.insert(k.clone(), v.clone());
            }
        }
        let parsed: Self = serde_json::from_value(base_val)
            .map_err(|e| format!("invalid attribute_mapping: {e}"))?;
        parsed.fill_empty_with_protocol(protocol).validate()
    }

    /// Validates bounds, character safety, and privilege-escalation rules.
    ///
    /// # Errors
    /// Returns an error description if any list, key, or mapped role violates validation rules.
    pub fn validate(&self) -> Result<Self, String> {
        let mut out = self.clone();
        out.email = validate_candidate_list("email", &self.email)?;
        out.external_id = validate_candidate_list("external_id", &self.external_id)?;
        out.display_name = validate_candidate_list("display_name", &self.display_name)?;
        out.given_name = validate_candidate_list("given_name", &self.given_name)?;
        out.family_name = validate_candidate_list("family_name", &self.family_name)?;
        out.groups = validate_candidate_list("groups", &self.groups)?;
        out.roles = validate_candidate_list("roles", &self.roles)?;
        out.email_verified_claim =
            validate_clean_string("email_verified_claim", &self.email_verified_claim)?;

        if self.group_role_map.len() > MAX_LIST_LEN {
            return Err(format!(
                "group_role_map exceeds maximum of {MAX_LIST_LEN} entries"
            ));
        }
        let mut clean_roles = BTreeMap::new();
        for (src, dst) in &self.group_role_map {
            let src_clean = validate_clean_string("group_role_map key", src)?;
            let dst_clean = validate_clean_string("group_role_map value", dst)?;
            if src_clean.is_empty() || dst_clean.is_empty() {
                return Err("group_role_map entries must have non-empty key and role".to_owned());
            }
            if dst_clean.eq_ignore_ascii_case("super_admin") {
                return Err("group_role_map cannot target protected role 'super_admin'".to_owned());
            }
            clean_roles.insert(src_clean, dst_clean);
        }
        out.group_role_map = clean_roles;

        if self.custom_attributes.len() > MAX_LIST_LEN {
            return Err(format!(
                "custom_attributes exceeds maximum of {MAX_LIST_LEN} entries"
            ));
        }
        let mut clean_custom = BTreeMap::new();
        for (k, v) in &self.custom_attributes {
            let k_clean = validate_clean_string("custom_attributes key", k)?;
            let v_clean = validate_clean_string("custom_attributes value", v)?;
            if k_clean.is_empty() || v_clean.is_empty() {
                return Err("custom_attributes entries must have non-empty key and path".to_owned());
            }
            clean_custom.insert(k_clean, v_clean);
        }
        out.custom_attributes = clean_custom;

        Ok(out)
    }
}

fn validate_clean_string(field: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_VALUE_LEN {
        return Err(format!("{field} exceeds {MAX_VALUE_LEN} characters"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} contains invalid control characters"));
    }
    Ok(trimmed.to_owned())
}

fn validate_candidate_list(field: &str, items: &[String]) -> Result<Vec<String>, String> {
    if items.len() > MAX_LIST_LEN {
        return Err(format!(
            "{field} exceeds maximum of {MAX_LIST_LEN} candidates"
        ));
    }
    let mut cleaned = Vec::with_capacity(items.len());
    for item in items {
        let s = validate_clean_string(field, item)?;
        if !s.is_empty() && !cleaned.contains(&s) {
            cleaned.push(s);
        }
    }
    Ok(cleaned)
}

/// Normalized identity attributes resolved from an upstream OIDC, Azure AD, or SAML response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedIdentity {
    /// Stable external subject / object ID.
    pub external_id: Option<String>,
    /// Lowercased email address resolved from claims or fallback `NameID`.
    pub email: Option<String>,
    /// Whether the email address is considered verified per policy & claims.
    pub email_verified: bool,
    /// User display name if present.
    pub display_name: Option<String>,
    /// Given / first name if present.
    pub given_name: Option<String>,
    /// Family / last name if present.
    pub family_name: Option<String>,
    /// Extracted upstream group strings.
    pub groups: Vec<String>,
    /// Extracted upstream role strings.
    pub roles: Vec<String>,
    /// Vaelspire RBAC role names derived via `group_role_map`.
    pub mapped_vaelspire_roles: Vec<String>,
    /// Custom attribute values mapped per `custom_attributes`.
    pub custom_attributes: BTreeMap<String, String>,
}

fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    if let Some(direct) = root.as_object().and_then(|obj| obj.get(path)) {
        return Some(direct);
    }
    let mut cur = root;
    for seg in path.split('.') {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn json_value_strings(val: &Value) -> Vec<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_owned()]
            }
        }
        Value::Number(n) => vec![n.to_string()],
        Value::Bool(b) => vec![b.to_string()],
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => {
                    let trimmed = s.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                }
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn json_first_string(
    candidates: &[String],
    primary: &Value,
    secondary: Option<&Value>,
) -> Option<String> {
    for key in candidates {
        for source in [Some(primary), secondary].into_iter().flatten() {
            if let Some(val) = lookup_json_path(source, key)
                && let Some(first) = json_value_strings(val).into_iter().next()
            {
                return Some(first);
            }
        }
    }
    None
}

fn json_collect_all(
    candidates: &[String],
    primary: &Value,
    secondary: Option<&Value>,
) -> Vec<String> {
    let mut out = Vec::new();
    for key in candidates {
        for source in [Some(primary), secondary].into_iter().flatten() {
            if let Some(val) = lookup_json_path(source, key) {
                for item in json_value_strings(val) {
                    if !out.contains(&item) {
                        out.push(item);
                    }
                }
            }
        }
    }
    out
}

fn json_truthy(val: &Value) -> bool {
    match val {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64() == Some(1) || n.as_u64() == Some(1),
        Value::String(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        }
        _ => false,
    }
}

fn compute_mapped_roles(
    mapping: &AttributeMapping,
    groups: &[String],
    roles: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    for upstream in groups.iter().chain(roles.iter()) {
        if let Some(target) = mapping.group_role_map.get(upstream)
            && !target.eq_ignore_ascii_case("super_admin")
            && !out.contains(target)
        {
            out.push(target.clone());
        }
    }
    out
}

/// Resolves a normalized [`ResolvedIdentity`] from JSON JWT/OIDC claims (`primary` and optional `userinfo`).
#[must_use]
pub fn resolve_from_json_claims(
    mapping: &AttributeMapping,
    primary: &Value,
    secondary: Option<&Value>,
) -> ResolvedIdentity {
    let external_id = json_first_string(&mapping.external_id, primary, secondary);
    let email =
        json_first_string(&mapping.email, primary, secondary).map(|s| s.to_ascii_lowercase());
    let display_name = json_first_string(&mapping.display_name, primary, secondary);
    let given_name = json_first_string(&mapping.given_name, primary, secondary);
    let family_name = json_first_string(&mapping.family_name, primary, secondary);
    let groups = json_collect_all(&mapping.groups, primary, secondary);
    let roles = json_collect_all(&mapping.roles, primary, secondary);

    let claim_verified = if mapping.email_verified_claim.trim().is_empty() {
        false
    } else {
        lookup_json_path(primary, &mapping.email_verified_claim).is_some_and(json_truthy)
            || secondary
                .and_then(|s| lookup_json_path(s, &mapping.email_verified_claim))
                .is_some_and(json_truthy)
    };
    let email_verified = claim_verified || mapping.trust_idp_email_verified;

    let mut custom_attributes = BTreeMap::new();
    for (target, path) in &mapping.custom_attributes {
        if let Some(v) = json_first_string(std::slice::from_ref(path), primary, secondary) {
            custom_attributes.insert(target.clone(), v);
        }
    }

    let mapped_vaelspire_roles = compute_mapped_roles(mapping, &groups, &roles);

    ResolvedIdentity {
        external_id,
        email,
        email_verified,
        display_name,
        given_name,
        family_name,
        groups,
        roles,
        mapped_vaelspire_roles,
        custom_attributes,
    }
}

fn lookup_attr_values<'a>(
    attrs: &'a BTreeMap<String, Vec<String>>,
    candidate: &str,
) -> Option<&'a [String]> {
    if let Some(exact) = attrs.get(candidate) {
        return Some(exact.as_slice());
    }
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(candidate))
        .map(|(_, v)| v.as_slice())
}

fn attr_first_string(
    candidates: &[String],
    attrs: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    for key in candidates {
        if let Some(vals) = lookup_attr_values(attrs, key)
            && let Some(first) = vals.iter().map(|s| s.trim()).find(|s| !s.is_empty())
        {
            return Some(first.to_owned());
        }
    }
    None
}

fn attr_collect_all(candidates: &[String], attrs: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut out = Vec::new();
    for key in candidates {
        if let Some(vals) = lookup_attr_values(attrs, key) {
            for raw in vals {
                let s = raw.trim();
                if !s.is_empty() && !out.contains(&s.to_owned()) {
                    out.push(s.to_owned());
                }
            }
        }
    }
    out
}

/// Resolves a normalized [`ResolvedIdentity`] from SAML `<Attribute>` values and optional `NameID`.
#[must_use]
pub fn resolve_from_attributes(
    mapping: &AttributeMapping,
    attrs: &BTreeMap<String, Vec<String>>,
    name_id: Option<&str>,
) -> ResolvedIdentity {
    let clean_name_id = name_id.map(str::trim).filter(|s| !s.is_empty());
    let external_id = attr_first_string(&mapping.external_id, attrs)
        .or_else(|| clean_name_id.map(ToOwned::to_owned));

    let mut email = attr_first_string(&mapping.email, attrs).map(|s| s.to_ascii_lowercase());
    if email.is_none()
        && mapping.use_name_id_as_email_fallback
        && let Some(nid) = clean_name_id
        && nid.contains('@')
        && !nid.chars().any(char::is_whitespace)
    {
        email = Some(nid.to_ascii_lowercase());
    }

    let display_name = attr_first_string(&mapping.display_name, attrs);
    let given_name = attr_first_string(&mapping.given_name, attrs);
    let family_name = attr_first_string(&mapping.family_name, attrs);
    let groups = attr_collect_all(&mapping.groups, attrs);
    let roles = attr_collect_all(&mapping.roles, attrs);

    let claim_verified = !mapping.email_verified_claim.trim().is_empty()
        && lookup_attr_values(attrs, &mapping.email_verified_claim).is_some_and(|vals| {
            vals.iter()
                .any(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
        });
    let email_verified = claim_verified || mapping.trust_idp_email_verified;

    let mut custom_attributes = BTreeMap::new();
    for (target, attr_name) in &mapping.custom_attributes {
        if let Some(v) = attr_first_string(std::slice::from_ref(attr_name), attrs) {
            custom_attributes.insert(target.clone(), v);
        }
    }

    let mapped_vaelspire_roles = compute_mapped_roles(mapping, &groups, &roles);

    ResolvedIdentity {
        external_id,
        email,
        email_verified,
        display_name,
        given_name,
        family_name,
        groups,
        roles,
        mapped_vaelspire_roles,
        custom_attributes,
    }
}

/// Assigns `mapped_vaelspire_roles` (and on JIT provisioning, `default_role` if non-empty)
/// in `vs_user_role` for existing tenant roles in `vs_app_role`. Never assigns `"super_admin"`.
pub async fn apply_mapped_roles(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    default_role: &str,
    is_jit: bool,
    mapping: &AttributeMapping,
    resolved: &ResolvedIdentity,
) {
    let mut role_names: Vec<String> = Vec::new();
    if is_jit || mapping.sync_roles_on_login {
        for r in &resolved.mapped_vaelspire_roles {
            if !r.is_empty() && !r.eq_ignore_ascii_case("super_admin") && !role_names.contains(r) {
                role_names.push(r.clone());
            }
        }
    }
    if is_jit {
        let def = default_role.trim();
        if !def.is_empty()
            && !def.eq_ignore_ascii_case("super_admin")
            && !role_names.iter().any(|r| r == def)
        {
            role_names.push(def.to_owned());
        }
    }
    if role_names.is_empty() {
        return;
    }

    let (Ok(tid), Ok(uid)) = (id_param(tenant_id), id_param(user_id)) else {
        return;
    };

    for role_name in role_names {
        let Ok(name_p) = text_param(&role_name) else {
            continue;
        };
        let Ok(rows) = fetch_all(
            pool,
            "SELECT id FROM vs_app_role WHERE tenant_id = ? AND name = ? LIMIT 1",
            &[tid.clone(), name_p],
        )
        .await
        else {
            continue;
        };
        let Some(row) = rows.first() else {
            continue;
        };
        let Ok(rid) = decode_id_cell(row, "id") else {
            continue;
        };
        let Ok(rp) = id_param(rid) else {
            continue;
        };
        let _ = exec_insert_ignore(
            pool,
            "vs_user_role",
            &["tenant_id", "user_id", "role_id"],
            &["tenant_id", "user_id", "role_id"],
            &[tid.clone(), uid.clone(), rp],
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validation_blocks_super_admin_escalation() {
        let mut mapping = AttributeMapping::for_protocol("azure_ad");
        mapping
            .group_role_map
            .insert("Admins".to_owned(), "super_admin".to_owned());
        let err = mapping.validate().expect_err("must reject super_admin");
        assert!(err.contains("super_admin"));

        mapping
            .group_role_map
            .insert("Admins".to_owned(), "Super_Admin".to_owned());
        mapping.validate().expect_err("case-insensitive check");
    }

    #[test]
    fn json_mapping_supports_nested_paths_arrays_and_role_mapping() {
        let mut mapping = AttributeMapping::for_protocol("azure_ad");
        mapping.email = vec!["profile.primary_email".to_owned(), "upn".to_owned()];
        mapping
            .group_role_map
            .insert("grp-eng".to_owned(), "engineer".to_owned());
        mapping
            .custom_attributes
            .insert("dept".to_owned(), "profile.department".to_owned());

        let id_tok = json!({
            "oid": "entra-obj-123",
            "upn": "Alice@Acme.test",
            "xms_edov": "1",
            "groups": ["grp-eng", "grp-other"]
        });
        let userinfo = json!({
            "profile": {
                "primary_email": "Alice.Smith@Acme.test",
                "department": "Platform"
            }
        });
        let res = resolve_from_json_claims(&mapping, &id_tok, Some(&userinfo));
        assert_eq!(res.external_id.as_deref(), Some("entra-obj-123"));
        assert_eq!(res.email.as_deref(), Some("alice.smith@acme.test"));
        assert!(res.email_verified);
        assert_eq!(res.mapped_vaelspire_roles, vec!["engineer"]);
        assert_eq!(
            res.custom_attributes.get("dept").map(String::as_str),
            Some("Platform")
        );
    }

    #[test]
    fn attribute_mapping_uses_name_id_fallback_when_enabled() {
        let mut mapping = AttributeMapping::for_protocol("saml");
        mapping
            .group_role_map
            .insert("Ops".to_owned(), "operator".to_owned());
        let mut attrs = BTreeMap::new();
        attrs.insert("memberof".to_owned(), vec!["Ops".to_owned()]);
        attrs.insert("displayName".to_owned(), vec!["Bob Ops".to_owned()]);

        let res = resolve_from_attributes(&mapping, &attrs, Some("Bob@Acme.test"));
        assert_eq!(res.external_id.as_deref(), Some("Bob@Acme.test"));
        assert_eq!(res.email.as_deref(), Some("bob@acme.test"));
        assert_eq!(res.display_name.as_deref(), Some("Bob Ops"));
        assert_eq!(res.mapped_vaelspire_roles, vec!["operator"]);
    }
}
