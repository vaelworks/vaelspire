//! Versioned, conditional [`neotales_migration`] modules for Vaelspire's `vs_*` tables
//! (`vaelspire_oidc`, `vaelspire_rbac`, `vaelspire_org`, `vaelspire_proxy`, `vaelspire_saml`,
//! `vaelspire_bots`) defined with the Laravel-style [`neotales_dbapi::schema`] Rust builder and
//! registered inside [`vaelx_laravel_dbapi::MigrationRegistry`] across SQLite, libSQL, PostgreSQL,
//! MySQL, MariaDB, and MSSQL.

use neotales_dbapi::Dialect;
use neotales_dbapi::schema::prelude::*;
#[cfg(test)]
use neotales_migration::Migrations;
use neotales_migration::schema::{SchemaMigration, SchemaMigrations};
use vaelx_laravel_dbapi::{
    DEFAULT_MIGRATION_LEDGER, DbapiManager, MigrationModule, MigrationRegistry,
    MigrationRegistryError, MigrationReport,
};

use crate::config::VaelspireBootstrapConfig;

const ALL_DIALECTS: [Dialect; 6] = [
    Dialect::Sqlite,
    Dialect::LibSql,
    Dialect::Postgres,
    Dialect::MySql,
    Dialect::MariaDb,
    Dialect::Mssql,
];

const BOTS_V2_DOWN_SQLITE: &str = "\
DROP TABLE IF EXISTS \"vs_revoked_token\";
ALTER TABLE \"vs_oidc_client_meta\" DROP COLUMN \"jwks_uri\";
ALTER TABLE \"vs_oidc_client_meta\" DROP COLUMN \"jwks_json\";
ALTER TABLE \"vs_oidc_client_meta\" DROP COLUMN \"dcr_expires_at\";
ALTER TABLE \"vs_oidc_client_meta\" DROP COLUMN \"dcr_registered\";
ALTER TABLE \"vs_bot_policy\" DROP COLUMN \"bot_forbidden_scopes_json\";
ALTER TABLE \"vs_bot_policy\" DROP COLUMN \"bot_max_token_ttl_secs\";";

const BOTS_V2_DOWN_MSSQL: &str = "\
IF OBJECT_ID(N'dbo.vs_revoked_token', N'U') IS NOT NULL DROP TABLE [dbo].[vs_revoked_token];
DECLARE @sql NVARCHAR(MAX) = N'';
SELECT @sql += N'ALTER TABLE ' + QUOTENAME(OBJECT_SCHEMA_NAME(parent_object_id)) + N'.' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';'
FROM sys.default_constraints
WHERE (parent_object_id = OBJECT_ID(N'dbo.vs_oidc_client_meta') AND COL_NAME(parent_object_id, parent_column_id) IN (N'dcr_registered', N'jwks_json', N'jwks_uri'))
   OR (parent_object_id = OBJECT_ID(N'dbo.vs_bot_policy') AND COL_NAME(parent_object_id, parent_column_id) IN (N'bot_max_token_ttl_secs', N'bot_forbidden_scopes_json'));
IF LEN(@sql) > 0 EXEC sp_executesql @sql;
ALTER TABLE [dbo].[vs_oidc_client_meta] DROP COLUMN [jwks_uri], [jwks_json], [dcr_expires_at], [dcr_registered];
ALTER TABLE [dbo].[vs_bot_policy] DROP COLUMN [bot_forbidden_scopes_json], [bot_max_token_ttl_secs];";

const PROXY_V3_DOWN_SQLITE: &str = "ALTER TABLE \"vs_proxy_app\" DROP COLUMN \"allow_bots\";";

const PROXY_V3_DOWN_MSSQL: &str = "\
DECLARE @sql NVARCHAR(MAX) = N'';
SELECT @sql += N'ALTER TABLE ' + QUOTENAME(OBJECT_SCHEMA_NAME(parent_object_id)) + N'.' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';'
FROM sys.default_constraints
WHERE parent_object_id = OBJECT_ID(N'dbo.vs_proxy_app') AND COL_NAME(parent_object_id, parent_column_id) = N'allow_bots';
IF LEN(@sql) > 0 EXEC sp_executesql @sql;
ALTER TABLE [dbo].[vs_proxy_app] DROP COLUMN [allow_bots];";

const OIDC_V2_DOWN_SQLITE: &str =
    "ALTER TABLE \"vs_oidc_client\" DROP COLUMN \"backchannel_logout_uri\";";

const OIDC_V2_DOWN_MSSQL: &str = "\
DECLARE @sql NVARCHAR(MAX) = N'';
SELECT @sql += N'ALTER TABLE ' + QUOTENAME(OBJECT_SCHEMA_NAME(parent_object_id)) + N'.' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';'
FROM sys.default_constraints
WHERE parent_object_id = OBJECT_ID(N'dbo.vs_oidc_client') AND COL_NAME(parent_object_id, parent_column_id) = N'backchannel_logout_uri';
IF LEN(@sql) > 0 EXEC sp_executesql @sql;
ALTER TABLE [dbo].[vs_oidc_client] DROP COLUMN [backchannel_logout_uri];";

const RBAC_V3_DOWN_SQLITE: &str = "\
DROP TABLE IF EXISTS \"vs_app_registry\";
ALTER TABLE \"vs_app_role\" DROP COLUMN \"managed_by_app\";
ALTER TABLE \"vs_app_permission\" DROP COLUMN \"managed_by_app\";";

const RBAC_V3_DOWN_MSSQL: &str = "\
IF OBJECT_ID(N'dbo.vs_app_registry', N'U') IS NOT NULL DROP TABLE [dbo].[vs_app_registry];
DECLARE @sql NVARCHAR(MAX) = N'';
SELECT @sql += N'ALTER TABLE ' + QUOTENAME(OBJECT_SCHEMA_NAME(parent_object_id)) + N'.' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';'
FROM sys.default_constraints
WHERE (parent_object_id = OBJECT_ID(N'dbo.vs_app_role') AND COL_NAME(parent_object_id, parent_column_id) = N'managed_by_app')
   OR (parent_object_id = OBJECT_ID(N'dbo.vs_app_permission') AND COL_NAME(parent_object_id, parent_column_id) = N'managed_by_app');
IF LEN(@sql) > 0 EXEC sp_executesql @sql;
ALTER TABLE [dbo].[vs_app_role] DROP COLUMN [managed_by_app];
ALTER TABLE [dbo].[vs_app_permission] DROP COLUMN [managed_by_app];";

fn tbl(dialect: Dialect, name: &str) -> String {
    match dialect {
        Dialect::Postgres => format!("public.{name}"),
        Dialect::Mssql => format!("dbo.{name}"),
        _ => name.to_owned(),
    }
}

fn id_col<'a>(t: &'a mut Blueprint, name: &str) -> &'a mut ColumnDefinition {
    t.binary(name).length(16)
}

fn digest_col<'a>(t: &'a mut Blueprint, name: &str) -> &'a mut ColumnDefinition {
    t.binary(name).length(64)
}

fn ts_col<'a>(t: &'a mut Blueprint, name: &str) -> &'a mut ColumnDefinition {
    t.string(name).length(64)
}

fn index_opts(idx: &mut IndexDefinition, dialect: Dialect, if_not_exists: bool) {
    if if_not_exists && dialect != Dialect::Mssql {
        idx.if_not_exists();
    }
}

fn add_table(
    b: SchemaBuilder,
    dialect: Dialect,
    name: &str,
    if_not_exists: bool,
    define: impl FnOnce(&mut Blueprint),
) -> SchemaBuilder {
    let table_name = tbl(dialect, name);
    if if_not_exists {
        b.create_if_not_exists(table_name, define)
    } else {
        b.create(table_name, define)
    }
}

fn define_oidc_client(t: &mut Blueprint) {
    t.string("client_id").primary();
    id_col(t, "tenant_id");
    t.text("name");
    t.big_integer("confidential").default(1);
    digest_col(t, "secret_digest").nullable();
    t.text("redirect_uris_json");
    t.text("allowed_scopes_json");
    t.text("grant_types_json");
    t.big_integer("require_pkce").default(1);
    ts_col(t, "created_at");
}

fn define_app_registry(t: &mut Blueprint) {
    id_col(t, "tenant_id");
    t.string("app_id");
    t.string("display_name").default("");
    t.string("description").length(1024).default("");
    t.string("launch_url").length(512).default("");
    t.big_integer("permissions_managed_by_app").default(0);
    t.big_integer("roles_managed_by_app").default(0);
    ts_col(t, "last_synced_at").nullable();
    ts_col(t, "updated_at");
    t.primary(["tenant_id", "app_id"]);
}

fn add_rbac_tables(
    b: SchemaBuilder,
    dialect: Dialect,
    if_not_exists: bool,
    include_v3: bool,
) -> SchemaBuilder {
    let role_ref = tbl(dialect, "vs_app_role");
    let perm_ref = tbl(dialect, "vs_app_permission");
    let group_ref = tbl(dialect, "vs_group");

    let b = add_table(b, dialect, "vs_app_role", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "tenant_id");
        t.string("app_id").nullable();
        t.string("name");
        t.string("description").length(1024).default("");
        if include_v3 {
            t.big_integer("managed_by_app").default(0);
        }
        ts_col(t, "created_at");
        index_opts(
            t.unique(["tenant_id", "app_id", "name"])
                .name("vs_app_role_uniq"),
            dialect,
            if_not_exists,
        );
    });
    let b = add_table(b, dialect, "vs_app_permission", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "tenant_id");
        t.string("app_id").nullable();
        t.string("name");
        t.string("description").length(1024).default("");
        if include_v3 {
            t.big_integer("managed_by_app").default(0);
        }
        ts_col(t, "created_at");
        index_opts(
            t.unique(["tenant_id", "app_id", "name"])
                .name("vs_app_permission_uniq"),
            dialect,
            if_not_exists,
        );
    });
    let b = add_table(b, dialect, "vs_app_role_permission", if_not_exists, |t| {
        id_col(t, "role_id")
            .references(role_ref.clone())
            .cascade_on_delete();
        id_col(t, "permission_id")
            .references(perm_ref)
            .cascade_on_delete();
        t.primary(["role_id", "permission_id"]);
    });
    let b = add_table(b, dialect, "vs_user_role", if_not_exists, |t| {
        id_col(t, "tenant_id");
        id_col(t, "user_id");
        id_col(t, "role_id")
            .references(role_ref.clone())
            .cascade_on_delete();
        t.primary(["tenant_id", "user_id", "role_id"]);
    });
    let b = add_table(b, dialect, "vs_group", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "tenant_id");
        t.string("name");
        t.string("external_id").nullable();
        ts_col(t, "created_at");
        index_opts(
            t.unique(["tenant_id", "name"]).name("vs_group_uniq"),
            dialect,
            if_not_exists,
        );
    });
    let b = add_table(b, dialect, "vs_group_member", if_not_exists, |t| {
        id_col(t, "group_id")
            .references(group_ref.clone())
            .cascade_on_delete();
        id_col(t, "user_id");
        t.primary(["group_id", "user_id"]);
    });
    let b = add_table(b, dialect, "vs_group_role", if_not_exists, |t| {
        id_col(t, "group_id")
            .references(group_ref)
            .cascade_on_delete();
        id_col(t, "role_id")
            .references(role_ref)
            .cascade_on_delete();
        t.primary(["group_id", "role_id"]);
    });
    if include_v3 {
        add_table(
            b,
            dialect,
            "vs_app_registry",
            if_not_exists,
            define_app_registry,
        )
    } else {
        b
    }
}

fn add_rbac_v2_indexes(b: SchemaBuilder, dialect: Dialect) -> SchemaBuilder {
    b.table(tbl(dialect, "vs_group_member"), |t| {
        t.index(["user_id", "group_id"])
            .name("idx_vs_group_member_user");
    })
    .table(tbl(dialect, "vs_group_role"), |t| {
        t.index(["role_id", "group_id"])
            .name("idx_vs_group_role_role");
    })
    .table(tbl(dialect, "vs_app_role_permission"), |t| {
        t.index("permission_id").name("idx_vs_app_role_perm_perm");
    })
    .table(tbl(dialect, "vs_user_role"), |t| {
        t.index("role_id").name("idx_vs_user_role_role");
    })
}

fn add_org_v1_tables(b: SchemaBuilder, dialect: Dialect, if_not_exists: bool) -> SchemaBuilder {
    let b = add_table(b, dialect, "vs_org_policy", if_not_exists, |t| {
        id_col(t, "tenant_id").primary();
        t.string("email_policy").length(64).default("allow_public");
        t.big_integer("session_sliding").default(1);
        t.big_integer("session_idle_secs").default(86_400);
        t.big_integer("session_absolute_secs").default(604_800);
        t.big_integer("break_glass_enabled").default(1);
        ts_col(t, "updated_at");
    });
    let b = add_table(b, dialect, "vs_org_domain", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "tenant_id");
        t.string("domain");
        t.string("verification_token");
        ts_col(t, "verified_at").nullable();
        ts_col(t, "created_at");
        index_opts(t.unique("domain"), dialect, if_not_exists);
    });
    let b = add_table(b, dialect, "vs_org_idp", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "tenant_id");
        t.string("name");
        t.string("protocol").length(32);
        t.string("issuer_url").length(512).default("");
        t.string("client_id").default("");
        t.string("client_secret").length(512).default("");
        t.text("metadata_xml").default("");
        t.big_integer("jit_provisioning").default(1);
        t.string("default_role").length(128).default("member");
        t.string("group_claim").length(128).default("groups");
        t.big_integer("enabled").default(0);
        ts_col(t, "created_at");
    });
    add_table(b, dialect, "vs_scim_token", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "tenant_id");
        t.string("name");
        digest_col(t, "token_digest");
        ts_col(t, "created_at");
        ts_col(t, "revoked_at").nullable();
        index_opts(t.unique("token_digest"), dialect, if_not_exists);
    })
}

fn define_user_identity(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    id_col(t, "idp_id");
    t.string("external_sub");
    id_col(t, "user_id");
    ts_col(t, "created_at");
    index_opts(
        t.unique(["tenant_id", "idp_id", "external_sub"])
            .name("vs_user_identity_uniq"),
        dialect,
        if_not_exists,
    );
    index_opts(
        t.index(["tenant_id", "user_id"])
            .name("idx_vs_user_identity_user"),
        dialect,
        if_not_exists,
    );
}

fn add_org_v2_changes(b: SchemaBuilder, dialect: Dialect) -> SchemaBuilder {
    b.table(tbl(dialect, "vs_org_domain"), |t| {
        t.index(["tenant_id", "verified_at"])
            .name("idx_vs_org_domain_tenant");
    })
    .table(tbl(dialect, "vs_org_idp"), |t| {
        t.index(["tenant_id", "enabled"])
            .name("idx_vs_org_idp_tenant");
    })
    .create(tbl(dialect, "vs_user_identity"), |t| {
        define_user_identity(t, dialect, false);
    })
}

fn define_org_branding(t: &mut Blueprint) {
    id_col(t, "tenant_id").primary();
    t.string("brand_name").length(128).default("");
    t.string("tagline").length(256).default("");
    t.string("logo_url").length(512).default("");
    t.string("favicon_url").length(512).default("");
    t.string("background_color").length(32).default("");
    t.string("surface_color").length(32).default("");
    t.string("accent_color").length(32).default("");
    t.string("button_color").length(32).default("");
    t.string("button_text_color").length(32).default("");
    t.string("text_color").length(32).default("");
    t.string("layout").length(32).default("centered");
    t.string("welcome_banner").length(512).default("");
    t.string("footer_text").length(256).default("");
    t.string("privacy_url").length(512).default("");
    t.string("terms_url").length(512).default("");
    t.string("support_url").length(512).default("");
    t.text("custom_css_vars_json").default("{}");
    t.text("login_methods_json").default("{}");
    ts_col(t, "updated_at");
}

fn define_mail_provider(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    t.string("name").length(128);
    t.string("kind").length(32);
    t.string("from_email").length(255);
    t.string("from_name").length(128).default("");
    t.string("reply_to").length(255).default("");
    t.text("config_json").default("{}");
    t.text("secret_enc").default("");
    t.big_integer("is_default").default(0);
    t.big_integer("enabled").default(1);
    t.string("last_test_status").length(32).default("");
    ts_col(t, "last_test_at").nullable();
    ts_col(t, "created_at");
    ts_col(t, "updated_at");
    index_opts(
        t.index(["tenant_id", "is_default", "enabled"])
            .name("idx_vs_mail_provider_tenant"),
        dialect,
        if_not_exists,
    );
}

/// Conditional migration module fingerprint for SAML X.509 certificates, `IdP` federation profiles,
/// and flexible attribute/claim mappings.
pub const FEDERATION_MODULE: &str = "vaelspire/federation/v1";

fn define_saml_cert(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    t.string("name").length(128);
    t.string("algorithm").length(32);
    t.text("cert_pem");
    t.text("private_key_enc").default("");
    t.string("fingerprint_sha256").length(128);
    t.string("subject").length(512).default("");
    ts_col(t, "not_before");
    ts_col(t, "not_after");
    t.big_integer("is_active").default(0);
    ts_col(t, "created_at");
    index_opts(
        t.index(["tenant_id", "is_active"])
            .name("idx_vs_saml_cert_tenant"),
        dialect,
        if_not_exists,
    );
}

fn define_idp_federation(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "idp_id").primary();
    id_col(t, "tenant_id");
    t.text("attribute_mapping_json").default("{}");
    t.text("protocol_config_json").default("{}");
    t.text("idp_cert_pem").default("");
    ts_col(t, "updated_at");
    index_opts(
        t.index(["tenant_id"]).name("idx_vs_idp_federation_tenant"),
        dialect,
        if_not_exists,
    );
}

fn define_saml_sp_profile(t: &mut Blueprint) {
    id_col(t, "sp_id").primary();
    id_col(t, "tenant_id");
    t.string("name_id_format")
        .length(255)
        .default("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
    t.text("attribute_mapping_json").default("{}");
    t.text("cert_pem").default("");
    ts_col(t, "updated_at");
}

fn add_federation_tables(b: SchemaBuilder, dialect: Dialect, if_not_exists: bool) -> SchemaBuilder {
    let b = add_table(b, dialect, "vs_saml_cert", if_not_exists, |t| {
        define_saml_cert(t, dialect, if_not_exists);
    });
    let b = add_table(b, dialect, "vs_idp_federation", if_not_exists, |t| {
        define_idp_federation(t, dialect, if_not_exists);
    });
    add_table(b, dialect, "vs_saml_sp_profile", if_not_exists, |t| {
        define_saml_sp_profile(t);
    })
}

fn define_proxy_app(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool, include_v3: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    t.string("slug");
    t.string("name");
    t.string("external_host").length(512).default("");
    t.string("path_prefix").length(512).default("/");
    t.string("app_id").nullable();
    t.string("required_roles_json").length(1024).default("[]");
    t.string("required_groups_json").length(1024).default("[]");
    t.string("skip_paths_json").length(1024).default("[]");
    t.string("upstream_url").length(1024).default("");
    t.big_integer("enabled").default(1);
    if include_v3 {
        t.big_integer("allow_bots").default(1);
    }
    ts_col(t, "created_at");
    index_opts(t.unique("slug"), dialect, if_not_exists);
}

fn define_saml_sp(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    t.string("audience");
    t.string("acs_url").length(480);
    t.string("name").default("");
    ts_col(t, "created_at");
    index_opts(
        t.unique(["tenant_id", "audience", "acs_url"])
            .name("vs_saml_sp_uniq"),
        dialect,
        if_not_exists,
    );
    index_opts(
        t.index(["tenant_id", "audience"])
            .name("idx_vs_saml_sp_tenant"),
        dialect,
        if_not_exists,
    );
}

fn define_email_rule(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    t.string("rule_kind").length(64);
    t.string("pattern");
    t.string("note").length(1024).default("");
    id_col(t, "created_by").nullable();
    ts_col(t, "created_at");
    index_opts(
        t.unique(["tenant_id", "rule_kind", "pattern"])
            .name("vs_email_rule_uniq"),
        dialect,
        if_not_exists,
    );
}

fn define_bot_policy_v1(t: &mut Blueprint, include_v2: bool) {
    id_col(t, "tenant_id").primary();
    t.big_integer("block_known_bot_domains").default(0);
    t.big_integer("block_existing_on_login").default(0);
    t.big_integer("restrict_bot_sensitive_actions").default(0);
    t.big_integer("bot_rate_limit_per_min").default(0);
    t.big_integer("require_client_owner").default(0);
    if include_v2 {
        t.big_integer("bot_max_token_ttl_secs").default(0);
        t.text("bot_forbidden_scopes_json").default("[]");
    }
    ts_col(t, "updated_at");
}

fn define_user_account_meta(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "user_id").primary();
    id_col(t, "tenant_id");
    t.string("account_kind").length(64).default("human");
    t.string("bot_signal").length(64).default("none");
    t.string("matched_domain").default("");
    t.big_integer("manual_override").default(0);
    ts_col(t, "updated_at");
    index_opts(
        t.index(["tenant_id", "account_kind"])
            .name("idx_vs_user_account_meta_kind"),
        dialect,
        if_not_exists,
    );
}

fn define_oidc_client_meta_v1(
    t: &mut Blueprint,
    dialect: Dialect,
    if_not_exists: bool,
    include_v2: bool,
) {
    t.string("client_id").primary();
    id_col(t, "tenant_id");
    id_col(t, "owner_user_id").nullable();
    t.string("client_kind").length(64).default("app");
    t.big_integer("suspended").default(0);
    t.string("suspended_reason").length(512).default("");
    t.text("allowed_resources_json").default("[]");
    t.big_integer("allow_token_exchange").default(0);
    t.big_integer("allow_device_flow").default(0);
    t.big_integer("max_session_grant_secs").default(3600);
    if include_v2 {
        t.big_integer("dcr_registered").default(0);
        ts_col(t, "dcr_expires_at").nullable();
        t.text("jwks_json").default("");
        t.string("jwks_uri").length(512).default("");
    }
    ts_col(t, "updated_at");
    index_opts(
        t.index(["tenant_id", "owner_user_id"])
            .name("idx_vs_oidc_client_meta_owner"),
        dialect,
        if_not_exists,
    );
}

fn define_device_code(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    digest_col(t, "device_code_digest").primary();
    t.string("user_code").length(64);
    id_col(t, "tenant_id");
    t.string("client_id");
    t.string("scope").length(1024).default("openid");
    t.string("resource").length(512).default("");
    t.string("status").length(32).default("pending");
    id_col(t, "approved_user_id").nullable();
    id_col(t, "session_grant_id").nullable();
    t.big_integer("interval_secs").default(5);
    t.big_integer("last_polled_at").default(0);
    ts_col(t, "expires_at");
    ts_col(t, "created_at");
    index_opts(t.unique("user_code"), dialect, if_not_exists);
}

fn define_agent_session_grant(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    id_col(t, "id").primary();
    id_col(t, "tenant_id");
    id_col(t, "user_id");
    t.string("client_id");
    t.string("scope").length(1024).default("openid");
    t.string("resource").length(512).default("");
    t.string("label").default("");
    ts_col(t, "expires_at");
    ts_col(t, "revoked_at").nullable();
    ts_col(t, "created_at");
    index_opts(
        t.index(["tenant_id", "user_id", "revoked_at"])
            .name("idx_vs_agent_session_grant_user"),
        dialect,
        if_not_exists,
    );
}

fn define_revoked_token(t: &mut Blueprint, dialect: Dialect, if_not_exists: bool) {
    digest_col(t, "jti_digest").primary();
    id_col(t, "tenant_id");
    ts_col(t, "expires_at");
    ts_col(t, "revoked_at");
    index_opts(
        t.index("expires_at").name("idx_vs_revoked_token_expires"),
        dialect,
        if_not_exists,
    );
}

fn add_bots_v1_tables(
    b: SchemaBuilder,
    dialect: Dialect,
    if_not_exists: bool,
    include_v2: bool,
) -> SchemaBuilder {
    let b = add_table(b, dialect, "vs_email_rule", if_not_exists, |t| {
        define_email_rule(t, dialect, if_not_exists);
    });
    let b = add_table(b, dialect, "vs_bot_policy", if_not_exists, |t| {
        define_bot_policy_v1(t, include_v2);
    });
    let b = add_table(b, dialect, "vs_user_account_meta", if_not_exists, |t| {
        define_user_account_meta(t, dialect, if_not_exists);
    });
    let b = add_table(b, dialect, "vs_oidc_client_meta", if_not_exists, |t| {
        define_oidc_client_meta_v1(t, dialect, if_not_exists, include_v2);
    });
    let b = add_table(b, dialect, "vs_device_code", if_not_exists, |t| {
        define_device_code(t, dialect, if_not_exists);
    });
    add_table(b, dialect, "vs_agent_session_grant", if_not_exists, |t| {
        define_agent_session_grant(t, dialect, if_not_exists);
    })
}

fn add_bots_v2_changes(b: SchemaBuilder, dialect: Dialect) -> SchemaBuilder {
    b.table(tbl(dialect, "vs_bot_policy"), |t| {
        t.big_integer("bot_max_token_ttl_secs").default(0);
        t.text("bot_forbidden_scopes_json").default("[]");
    })
    .table(tbl(dialect, "vs_oidc_client_meta"), |t| {
        t.big_integer("dcr_registered").default(0);
        ts_col(t, "dcr_expires_at").nullable();
        t.text("jwks_json").default("");
        t.string("jwks_uri").length(512).default("");
    })
    .create(tbl(dialect, "vs_revoked_token"), |t| {
        define_revoked_token(t, dialect, false);
    })
}

fn compile_module(
    name: &str,
    fingerprint: &str,
    enabled: bool,
    managed_objects: &[&str],
    mut build_for_dialect: impl FnMut(Dialect) -> SchemaMigrations,
) -> Result<MigrationModule, MigrationRegistryError> {
    let mut module = MigrationModule::new(name, fingerprint)?
        .enabled(enabled)
        .managed_objects(managed_objects.iter().copied());
    for dialect in ALL_DIALECTS {
        let compiled = build_for_dialect(dialect)
            .compile(dialect)
            .map_err(|_| MigrationRegistryError::InvalidModule(name.to_owned()))?;
        module = module.dialect(dialect, compiled);
    }
    Ok(module)
}

fn oidc_schema_migrations(dialect: Dialect) -> SchemaMigrations {
    let v2 = SchemaMigration::new(2, "vaelspire_oidc_backchannel_logout", |b| {
        b.table(tbl(dialect, "vs_oidc_client"), |t| {
            t.string("backchannel_logout_uri").length(1024).default("");
        })
    });
    let v2 = match dialect {
        Dialect::Sqlite | Dialect::LibSql => v2.with_down_sql(OIDC_V2_DOWN_SQLITE),
        Dialect::Mssql => v2.with_down_sql(OIDC_V2_DOWN_MSSQL),
        _ => v2,
    };
    SchemaMigrations::new()
        .migration(1, "vaelspire_oidc", |b| {
            add_table(b, dialect, "vs_oidc_client", false, define_oidc_client)
        })
        .push(v2)
}

fn oidc_module(cfg: &VaelspireBootstrapConfig) -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_oidc",
        "vaelspire/oidc/v1",
        cfg.enable_oidc,
        &["vs_oidc_client"],
        oidc_schema_migrations,
    )
}

fn add_rbac_v3_changes(b: SchemaBuilder, dialect: Dialect) -> SchemaBuilder {
    b.table(tbl(dialect, "vs_app_role"), |t| {
        t.big_integer("managed_by_app").default(0);
    })
    .table(tbl(dialect, "vs_app_permission"), |t| {
        t.big_integer("managed_by_app").default(0);
    })
    .create(tbl(dialect, "vs_app_registry"), define_app_registry)
}

fn rbac_schema_migrations(dialect: Dialect) -> SchemaMigrations {
    let v3 = SchemaMigration::new(3, "vaelspire_rbac_app_sync", |b| {
        add_rbac_v3_changes(b, dialect)
    });
    let v3 = match dialect {
        Dialect::Sqlite | Dialect::LibSql => v3.with_down_sql(RBAC_V3_DOWN_SQLITE),
        Dialect::Mssql => v3.with_down_sql(RBAC_V3_DOWN_MSSQL),
        _ => v3,
    };
    SchemaMigrations::new()
        .migration(1, "vaelspire_rbac", |b| {
            add_rbac_tables(b, dialect, false, false)
        })
        .migration(2, "vaelspire_rbac_indexes", |b| {
            add_rbac_v2_indexes(b, dialect)
        })
        .push(v3)
}

fn rbac_module(cfg: &VaelspireBootstrapConfig) -> Result<MigrationModule, MigrationRegistryError> {
    // `neotales-migration-*` requires the module binding fingerprint to remain immutable
    // (`history.binding_fingerprint == fp`), so additive migrations (e.g., v3 app RBAC sync)
    // keep `"vaelspire/rbac/v2"` so existing databases apply v3 cleanly without mismatch errors.
    compile_module(
        "vaelspire_rbac",
        "vaelspire/rbac/v2",
        cfg.enable_roles,
        &[
            "vs_app_role",
            "vs_app_permission",
            "vs_app_role_permission",
            "vs_user_role",
            "vs_group",
            "vs_group_member",
            "vs_group_role",
            "vs_app_registry",
        ],
        rbac_schema_migrations,
    )
}

fn org_module(cfg: &VaelspireBootstrapConfig) -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_org",
        "vaelspire/org/v2",
        cfg.enable_org_portal,
        &[
            "vs_org_policy",
            "vs_org_domain",
            "vs_org_idp",
            "vs_scim_token",
            "vs_user_identity",
        ],
        |dialect| {
            SchemaMigrations::new()
                .migration(1, "vaelspire_org", |b| add_org_v1_tables(b, dialect, false))
                .migration(2, "vaelspire_org_indexes_identities", |b| {
                    add_org_v2_changes(b, dialect)
                })
        },
    )
}

fn proxy_schema_migrations(dialect: Dialect) -> SchemaMigrations {
    let v3 = SchemaMigration::new(3, "vaelspire_proxy_bot_policy", |b| {
        b.table(tbl(dialect, "vs_proxy_app"), |t| {
            t.big_integer("allow_bots").default(1);
        })
    });
    let v3 = match dialect {
        Dialect::Sqlite | Dialect::LibSql => v3.with_down_sql(PROXY_V3_DOWN_SQLITE),
        Dialect::Mssql => v3.with_down_sql(PROXY_V3_DOWN_MSSQL),
        _ => v3,
    };
    SchemaMigrations::new()
        .migration(1, "vaelspire_proxy", |b| {
            add_table(b, dialect, "vs_proxy_app", false, |t| {
                define_proxy_app(t, dialect, false, false);
            })
        })
        .migration(2, "vaelspire_proxy_indexes", |b| {
            b.table(tbl(dialect, "vs_proxy_app"), |t| {
                t.index(["tenant_id", "enabled", "name"])
                    .name("idx_vs_proxy_app_tenant");
            })
        })
        .push(v3)
}

fn proxy_module(cfg: &VaelspireBootstrapConfig) -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_proxy",
        "vaelspire/proxy/v3",
        cfg.enable_proxy_apps,
        &["vs_proxy_app"],
        proxy_schema_migrations,
    )
}

fn saml_module(cfg: &VaelspireBootstrapConfig) -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_saml",
        "vaelspire/saml/v1",
        cfg.enable_saml,
        &["vs_saml_sp"],
        |dialect| {
            SchemaMigrations::new().migration(1, "vaelspire_saml", |b| {
                add_table(b, dialect, "vs_saml_sp", false, |t| {
                    define_saml_sp(t, dialect, false);
                })
            })
        },
    )
}

fn bots_module(cfg: &VaelspireBootstrapConfig) -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_bots",
        "vaelspire/bots/v2",
        cfg.enable_bots,
        &[
            "vs_email_rule",
            "vs_bot_policy",
            "vs_user_account_meta",
            "vs_oidc_client_meta",
            "vs_device_code",
            "vs_agent_session_grant",
            "vs_revoked_token",
        ],
        |dialect| {
            let v2 = SchemaMigration::new(2, "vaelspire_bots_core_v2", |b| {
                add_bots_v2_changes(b, dialect)
            });
            let v2 = match dialect {
                Dialect::Sqlite | Dialect::LibSql => v2.with_down_sql(BOTS_V2_DOWN_SQLITE),
                Dialect::Mssql => v2.with_down_sql(BOTS_V2_DOWN_MSSQL),
                _ => v2,
            };
            SchemaMigrations::new()
                .migration(1, "vaelspire_bots", |b| {
                    add_bots_v1_tables(b, dialect, false, false)
                })
                .push(v2)
        },
    )
}

fn branding_module() -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_branding",
        "vaelspire/branding/v1",
        true,
        &["vs_org_branding"],
        |dialect| {
            SchemaMigrations::new().migration(1, "vaelspire_branding", |b| {
                add_table(b, dialect, "vs_org_branding", false, define_org_branding)
            })
        },
    )
}

fn mail_module() -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_mail",
        "vaelspire/mail/v1",
        true,
        &["vs_mail_provider"],
        |dialect| {
            SchemaMigrations::new().migration(1, "vaelspire_mail", |b| {
                add_table(b, dialect, "vs_mail_provider", false, |t| {
                    define_mail_provider(t, dialect, false);
                })
            })
        },
    )
}

fn federation_module(
    cfg: &VaelspireBootstrapConfig,
) -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_federation",
        FEDERATION_MODULE,
        cfg.enable_org_portal || cfg.enable_saml,
        &["vs_saml_cert", "vs_idp_federation", "vs_saml_sp_profile"],
        |dialect| {
            SchemaMigrations::new().migration(1, "vaelspire_federation", |b| {
                add_federation_tables(b, dialect, false)
            })
        },
    )
}

#[allow(clippy::too_many_lines)]
fn add_profile_tables(b: SchemaBuilder, dialect: Dialect, if_not_exists: bool) -> SchemaBuilder {
    let b = add_table(b, dialect, "vs_tenant_profile_policy", if_not_exists, |t| {
        id_col(t, "tenant_id").primary();
        t.big_integer("require_name").default(0);
        t.big_integer("require_dob").default(0);
        t.big_integer("require_phone").default(0);
        t.big_integer("require_address").default(0);
        t.big_integer("require_country").default(0);
        t.big_integer("require_pseudonym").default(0);
        t.big_integer("allow_pseudonym_login").default(1);
        t.big_integer("allow_gravatar").default(1);
        t.big_integer("inactivity_disable_days").default(0);
        t.string("default_delete_mode").length(16).default("soft");
        ts_col(t, "updated_at");
    });

    let b = add_table(b, dialect, "vs_user_profile", if_not_exists, |t| {
        id_col(t, "user_id").primary();
        id_col(t, "tenant_id");
        t.string("first_name").length(128).default("");
        t.string("middle_name").length(128).default("");
        t.string("last_name").length(128).default("");
        t.string("pseudonym").length(64).nullable();
        t.string("pseudonym_normalized").length(64).nullable();
        t.string("date_of_birth").length(16).nullable();
        t.string("country").length(8).nullable();
        t.string("avatar_mode").length(16).default("none");
        t.long_text("avatar_png_b64").nullable();
        t.string("avatar_sha256").length(64).nullable();
        t.text("social_links_json").default("[]");
        t.string("lifecycle_status").length(24).default("active");
        t.string("status_reason").length(512).default("");
        ts_col(t, "locked_until").nullable();
        ts_col(t, "deleted_at").nullable();
        t.string("deletion_mode").length(16).nullable();
        ts_col(t, "last_activity_at").nullable();
        ts_col(t, "updated_at");
        index_opts(
            t.index(["tenant_id", "pseudonym_normalized"])
                .name("idx_vs_user_profile_pseudonym"),
            dialect,
            if_not_exists,
        );
        index_opts(
            t.index(["tenant_id", "lifecycle_status"])
                .name("idx_vs_user_profile_lifecycle"),
            dialect,
            if_not_exists,
        );
    });

    let b = add_table(b, dialect, "vs_user_email", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "user_id");
        id_col(t, "tenant_id");
        t.string("email").length(320);
        t.string("email_normalized").length(255);
        t.big_integer("is_primary").default(0);
        ts_col(t, "verified_at").nullable();
        t.string("verify_token_hash").length(64).nullable();
        ts_col(t, "verify_expires_at").nullable();
        ts_col(t, "created_at");
        ts_col(t, "updated_at");
        index_opts(
            t.index(["tenant_id", "user_id"])
                .name("idx_vs_user_email_user"),
            dialect,
            if_not_exists,
        );
        index_opts(
            t.unique(["tenant_id", "email_normalized"])
                .name("vs_user_email_uniq"),
            dialect,
            if_not_exists,
        );
    });

    let b = add_table(b, dialect, "vs_user_phone", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "user_id");
        id_col(t, "tenant_id");
        t.string("phone_e164").length(32);
        t.string("label").length(32).default("mobile");
        t.big_integer("is_primary").default(0);
        ts_col(t, "verified_at").nullable();
        ts_col(t, "created_at");
        ts_col(t, "updated_at");
        index_opts(
            t.index(["tenant_id", "user_id"])
                .name("idx_vs_user_phone_user"),
            dialect,
            if_not_exists,
        );
        index_opts(
            t.index(["tenant_id", "phone_e164"])
                .name("idx_vs_user_phone_e164"),
            dialect,
            if_not_exists,
        );
    });

    let b = add_table(b, dialect, "vs_user_address", if_not_exists, |t| {
        id_col(t, "id").primary();
        id_col(t, "user_id");
        id_col(t, "tenant_id");
        t.string("label").length(64).default("");
        t.text("tags_json").default("[]");
        t.string("recipient_name").length(160).default("");
        t.string("line1").length(256);
        t.string("line2").length(256).default("");
        t.string("city").length(128);
        t.string("region").length(128).default("");
        t.string("postal_code").length(32).default("");
        t.string("country").length(8);
        t.big_integer("is_default").default(0);
        ts_col(t, "created_at");
        ts_col(t, "updated_at");
        index_opts(
            t.index(["tenant_id", "user_id"])
                .name("idx_vs_user_address_user"),
            dialect,
            if_not_exists,
        );
    });

    let b = add_table(b, dialect, "vs_app_icon", if_not_exists, |t| {
        id_col(t, "tenant_id");
        t.string("app_id").length(255);
        t.long_text("icon_png_b64");
        t.string("icon_sha256").length(64);
        ts_col(t, "updated_at");
        t.primary(["tenant_id", "app_id"]);
    });

    add_table(
        b,
        dialect,
        "vs_forensic_identity_hash",
        if_not_exists,
        |t| {
            id_col(t, "id").primary();
            id_col(t, "tenant_id");
            id_col(t, "user_id");
            t.string("identity_kind").length(16);
            t.string("identity_hash").length(64);
            t.string("deletion_mode").length(16);
            t.string("reason").length(256).default("");
            ts_col(t, "recorded_at");
            index_opts(
                t.index(["tenant_id", "identity_kind", "identity_hash"])
                    .name("idx_vs_forensic_hash_lookup"),
                dialect,
                if_not_exists,
            );
            index_opts(
                t.index(["tenant_id", "user_id"])
                    .name("idx_vs_forensic_hash_user"),
                dialect,
                if_not_exists,
            );
        },
    )
}

fn profiles_module() -> Result<MigrationModule, MigrationRegistryError> {
    compile_module(
        "vaelspire_profiles",
        "vaelspire/profiles/v1",
        true,
        &[
            "vs_tenant_profile_policy",
            "vs_user_profile",
            "vs_user_email",
            "vs_user_phone",
            "vs_user_address",
            "vs_app_icon",
            "vs_forensic_identity_hash",
        ],
        |dialect| {
            SchemaMigrations::new().migration(1, "vaelspire_profiles", |b| {
                add_profile_tables(b, dialect, false)
            })
        },
    )
}

#[cfg(test)]
fn module_compiled_migrations(
    cfg: &VaelspireBootstrapConfig,
    dialect: Dialect,
) -> Vec<(&'static str, Migrations)> {
    let mut specs: Vec<(&'static str, SchemaMigrations)> = Vec::new();
    if cfg.enable_oidc {
        specs.push(("vaelspire_oidc", oidc_schema_migrations(dialect)));
    }
    if cfg.enable_roles {
        specs.push(("vaelspire_rbac", rbac_schema_migrations(dialect)));
    }
    if cfg.enable_org_portal {
        specs.push((
            "vaelspire_org",
            SchemaMigrations::new()
                .migration(1, "vaelspire_org", |b| add_org_v1_tables(b, dialect, false))
                .migration(2, "vaelspire_org_indexes_identities", |b| {
                    add_org_v2_changes(b, dialect)
                }),
        ));
    }
    if cfg.enable_proxy_apps {
        specs.push(("vaelspire_proxy", proxy_schema_migrations(dialect)));
    }
    if cfg.enable_saml {
        specs.push((
            "vaelspire_saml",
            SchemaMigrations::new().migration(1, "vaelspire_saml", |b| {
                add_table(b, dialect, "vs_saml_sp", false, |t| {
                    define_saml_sp(t, dialect, false);
                })
            }),
        ));
    }
    if cfg.enable_bots {
        let v2 = SchemaMigration::new(2, "vaelspire_bots_core_v2", |b| {
            add_bots_v2_changes(b, dialect)
        });
        let v2 = match dialect {
            Dialect::Sqlite | Dialect::LibSql => v2.with_down_sql(BOTS_V2_DOWN_SQLITE),
            Dialect::Mssql => v2.with_down_sql(BOTS_V2_DOWN_MSSQL),
            _ => v2,
        };
        specs.push((
            "vaelspire_bots",
            SchemaMigrations::new()
                .migration(1, "vaelspire_bots", |b| {
                    add_bots_v1_tables(b, dialect, false, false)
                })
                .push(v2),
        ));
    }
    specs.push((
        "vaelspire_branding",
        SchemaMigrations::new().migration(1, "vaelspire_branding", |b| {
            add_table(b, dialect, "vs_org_branding", false, define_org_branding)
        }),
    ));
    specs.push((
        "vaelspire_mail",
        SchemaMigrations::new().migration(1, "vaelspire_mail", |b| {
            add_table(b, dialect, "vs_mail_provider", false, |t| {
                define_mail_provider(t, dialect, false);
            })
        }),
    ));
    if cfg.enable_org_portal || cfg.enable_saml {
        specs.push((
            "vaelspire_federation",
            SchemaMigrations::new().migration(1, "vaelspire_federation", |b| {
                add_federation_tables(b, dialect, false)
            }),
        ));
    }
    specs.push((
        "vaelspire_profiles",
        SchemaMigrations::new().migration(1, "vaelspire_profiles", |b| {
            add_profile_tables(b, dialect, false)
        }),
    ));
    specs
        .into_iter()
        .map(|(name, sm)| (name, sm.compile(dialect).expect("compile schema")))
        .collect()
}

/// Builds the conditional `vaelspire_*` [`MigrationModule`] list from `cfg`.
///
/// # Errors
/// Returns [`MigrationRegistryError`] if module definitions fail validation.
pub fn vaelspire_migration_modules(
    cfg: &VaelspireBootstrapConfig,
) -> Result<Vec<MigrationModule>, MigrationRegistryError> {
    Ok(vec![
        oidc_module(cfg)?,
        rbac_module(cfg)?,
        org_module(cfg)?,
        proxy_module(cfg)?,
        saml_module(cfg)?,
        bots_module(cfg)?,
        branding_module()?,
        mail_module()?,
        federation_module(cfg)?,
        profiles_module()?,
    ])
}

/// Registers Vaelspire's conditional `vaelspire_*` modules onto `registry`.
///
/// # Errors
/// Returns [`MigrationRegistryError`] if any module overlaps or fails validation.
pub fn register_vaelspire_migrations(
    registry: &mut MigrationRegistry,
    cfg: &VaelspireBootstrapConfig,
) -> Result<(), MigrationRegistryError> {
    for module in vaelspire_migration_modules(cfg)? {
        registry.register_mut(module)?;
    }
    Ok(())
}

/// Builds a [`MigrationRegistry`] seeded with `vaelspire_*` modules using the shared ledger.
///
/// # Errors
/// Returns [`MigrationRegistryError`] on invalid ledger or module definitions.
pub fn build_vaelspire_migration_registry(
    cfg: &VaelspireBootstrapConfig,
) -> Result<MigrationRegistry, MigrationRegistryError> {
    let mut registry = MigrationRegistry::new(DEFAULT_MIGRATION_LEDGER)?;
    register_vaelspire_migrations(&mut registry, cfg)?;
    Ok(registry)
}

/// Applies all enabled versioned `vaelspire_*` migrations onto `manager`'s default connection
/// and configures SQLite safety PRAGMAs (`journal_mode=WAL`, `busy_timeout`, `synchronous=NORMAL`).
///
/// # Errors
/// Returns [`MigrationRegistryError`] if planning or applying migrations fails.
pub async fn apply_vaelspire_migrations(
    manager: &DbapiManager,
    cfg: &VaelspireBootstrapConfig,
) -> Result<MigrationReport, MigrationRegistryError> {
    if let Ok(pool) = manager.default_pool()
        && pool.dialect() == Some(Dialect::Sqlite)
    {
        let busy_ms = cfg.sqlite_busy_timeout_ms.clamp(500, 60_000);
        // `journal_mode` and `busy_timeout` return a result row in SQLite; using `exec` triggers
        // `ExecuteReturnedResults` and quarantines the pooled worker in `neotales-dbapi-sqlite` 0.1+.
        let _ = crate::ext_store::fetch_all(&*pool, "PRAGMA journal_mode = WAL", &[]).await;
        let _ =
            crate::ext_store::fetch_all(&*pool, &format!("PRAGMA busy_timeout = {busy_ms}"), &[])
                .await;
        let _ = crate::ext_store::exec(&*pool, "PRAGMA synchronous = NORMAL", &[]).await;
    }
    let registry = build_vaelspire_migration_registry(cfg)?;
    registry.migrate_up(manager, None).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelx_laravel_dbapi::{DbapiConfig, DbapiManager, ModulePlanStatus};

    #[tokio::test]
    async fn conditional_vaelspire_migrations_plan_apply_and_rollback() {
        let mut cfg = VaelspireBootstrapConfig::for_testing();
        cfg.enable_oidc = true;
        cfg.enable_roles = true;
        cfg.enable_org_portal = false;
        cfg.enable_proxy_apps = true;
        cfg.enable_saml = false;
        cfg.enable_bots = true;

        let manager = DbapiManager::connect(&DbapiConfig::sqlite_memory())
            .await
            .expect("sqlite connection");

        let registry = build_vaelspire_migration_registry(&cfg).expect("build registry");
        let plan_before = registry.plan(&manager, None).await.expect("plan before");
        assert!(
            plan_before
                .modules
                .contains(&("vaelspire_oidc".to_owned(), ModulePlanStatus::Pending))
        );
        assert!(plan_before.modules.contains(&(
            "vaelspire_org".to_owned(),
            ModulePlanStatus::DisabledNotApplied
        )));

        let report = apply_vaelspire_migrations(&manager, &cfg)
            .await
            .expect("apply up");
        assert_eq!(
            report.applied_modules,
            vec![
                "vaelspire_bots",
                "vaelspire_branding",
                "vaelspire_mail",
                "vaelspire_oidc",
                "vaelspire_profiles",
                "vaelspire_proxy",
                "vaelspire_rbac",
            ]
        );
        assert_eq!(
            report.skipped_disabled,
            vec!["vaelspire_federation", "vaelspire_org", "vaelspire_saml"]
        );

        let plan_after = registry.plan(&manager, None).await.expect("plan after");
        assert!(
            plan_after
                .modules
                .contains(&("vaelspire_proxy".to_owned(), ModulePlanStatus::UpToDate))
        );

        registry
            .migrate_down(&manager, None, "vaelspire_proxy", 1)
            .await
            .expect("rollback vaelspire_proxy");
        let plan_after_down = registry
            .plan(&manager, None)
            .await
            .expect("plan after down");
        assert!(
            plan_after_down
                .modules
                .contains(&("vaelspire_proxy".to_owned(), ModulePlanStatus::Pending))
        );

        registry
            .migrate_down(&manager, None, "vaelspire_bots", 1)
            .await
            .expect("rollback vaelspire_bots v2");
        let bots_after_down = registry
            .plan(&manager, None)
            .await
            .expect("plan bots after down");
        assert!(
            bots_after_down
                .modules
                .contains(&("vaelspire_bots".to_owned(), ModulePlanStatus::Pending))
        );
        let bots_reapply = registry
            .migrate_up(&manager, None)
            .await
            .expect("reapply vaelspire_bots v2");
        assert!(
            bots_reapply
                .applied_modules
                .iter()
                .any(|m| m == "vaelspire_bots")
        );
        let plan_bots_up = registry
            .plan(&manager, None)
            .await
            .expect("plan bots after reapply");
        assert!(
            plan_bots_up
                .modules
                .contains(&("vaelspire_bots".to_owned(), ModulePlanStatus::UpToDate))
        );
    }

    #[tokio::test]
    async fn all_vaelspire_modules_compile_with_reversible_down_for_all_six_dialects() {
        let mut cfg = VaelspireBootstrapConfig::for_testing();
        cfg.enable_oidc = true;
        cfg.enable_roles = true;
        cfg.enable_org_portal = true;
        cfg.enable_proxy_apps = true;
        cfg.enable_saml = true;
        cfg.enable_bots = true;

        let modules = vaelspire_migration_modules(&cfg).expect("compile all 10 modules");
        assert_eq!(modules.len(), 10);
        for dialect in ALL_DIALECTS {
            for module in &modules {
                assert!(
                    module.supports_dialect(dialect),
                    "module {} missing dialect {:?}",
                    module.name(),
                    dialect
                );
            }
            for (name, migs) in module_compiled_migrations(&cfg, dialect) {
                assert_ne!(migs.as_slice().len(), 0);
                for m in migs.as_slice() {
                    assert_ne!(m.up().trim(), "");
                    assert!(
                        m.down().is_some_and(|d| !d.trim().is_empty()),
                        "missing reversible down SQL for {name} v{} on {:?}",
                        m.version(),
                        dialect
                    );
                    if dialect == Dialect::Postgres {
                        assert!(
                            m.up().contains("\"public\"."),
                            "expected Postgres public schema qualification in {name} v{}: {}",
                            m.version(),
                            m.up()
                        );
                    }
                    if dialect == Dialect::Mssql {
                        assert!(
                            m.up().contains("[dbo]."),
                            "expected MSSQL dbo schema qualification in {name} v{}: {}",
                            m.version(),
                            m.up()
                        );
                    }
                }
            }
        }

        let manager = DbapiManager::connect(&DbapiConfig::sqlite_memory())
            .await
            .expect("sqlite connection");
        let report = apply_vaelspire_migrations(&manager, &cfg)
            .await
            .expect("apply all 10 modules up");
        assert_eq!(report.applied_modules.len(), 10);
        assert_eq!(report.skipped_disabled, Vec::<String>::new());

        let registry = build_vaelspire_migration_registry(&cfg).expect("build registry");
        for (name, migs) in module_compiled_migrations(&cfg, Dialect::Sqlite) {
            let count = migs.as_slice().len();
            registry
                .migrate_down(&manager, None, name, count)
                .await
                .unwrap_or_else(|e| panic!("rollback {name} ({count} steps): {e}"));
        }

        let plan_after_full_down = registry
            .plan(&manager, None)
            .await
            .expect("plan after down");
        for (name, status) in plan_after_full_down.modules {
            assert_eq!(
                status,
                ModulePlanStatus::Pending,
                "module {name} should be Pending after full rollback"
            );
        }
    }

    #[tokio::test]
    async fn rbac_v2_database_upgrades_cleanly_to_v3_with_preserved_checksums() {
        let compiled_v3 = rbac_schema_migrations(Dialect::Sqlite)
            .compile(Dialect::Sqlite)
            .expect("compile sqlite rbac migrations");
        let steps = compiled_v3.as_slice();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].version(), 1);
        assert_eq!(
            steps[0].checksum(),
            "552c2a08d8b395a3f209ffb85a68f6216332dc3583ac069c43a3dd02eaddbee2"
        );
        assert_eq!(steps[1].version(), 2);
        assert_eq!(
            steps[1].checksum(),
            "ef3375f440dbcd47a28c53cafa2f999bb1b7bbaeb12d53796cd38c0ef6d648d9"
        );

        let manager = DbapiManager::connect(&DbapiConfig::sqlite_memory())
            .await
            .expect("sqlite memory connection");

        let v2_module = compile_module(
            "vaelspire_rbac",
            "vaelspire/rbac/v2",
            true,
            &[
                "vs_app_role",
                "vs_app_permission",
                "vs_app_role_permission",
                "vs_user_role",
                "vs_group",
                "vs_group_member",
                "vs_group_role",
            ],
            |dialect| {
                SchemaMigrations::new()
                    .migration(1, "vaelspire_rbac", |b| {
                        add_rbac_tables(b, dialect, false, false)
                    })
                    .migration(2, "vaelspire_rbac_indexes", |b| {
                        add_rbac_v2_indexes(b, dialect)
                    })
            },
        )
        .expect("compile v2-only rbac module");

        let v2_registry = MigrationRegistry::new(DEFAULT_MIGRATION_LEDGER)
            .expect("v2 registry")
            .register(v2_module)
            .expect("register v2 module");
        v2_registry
            .migrate_up(&manager, None)
            .await
            .expect("apply legacy rbac v1+v2 baseline");

        let mut cfg = VaelspireBootstrapConfig::for_testing();
        cfg.enable_oidc = true;
        cfg.enable_roles = true;
        cfg.enable_org_portal = true;
        cfg.enable_proxy_apps = true;
        cfg.enable_saml = true;
        cfg.enable_bots = true;

        let report = apply_vaelspire_migrations(&manager, &cfg)
            .await
            .expect("upgrade existing v2 db to v3 seamlessly");
        assert!(report.applied_modules.iter().any(|m| m == "vaelspire_rbac"));

        let pool = manager.default_pool().expect("sqlite pool");
        let registry_count =
            crate::ext_store::fetch_all(&*pool, "SELECT app_id FROM vs_app_registry", &[])
                .await
                .expect("vs_app_registry exists after v3 upgrade");
        assert_eq!(registry_count.len(), 0);

        let managed_col = crate::ext_store::fetch_all(
            &*pool,
            "SELECT managed_by_app FROM vs_app_role WHERE 0 = 1",
            &[],
        )
        .await
        .expect("managed_by_app column exists on vs_app_role");
        assert_eq!(managed_col.len(), 0);
    }
}
