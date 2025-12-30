-- OAuth Providers table - links social accounts to user accounts
CREATE TABLE IF NOT EXISTS oauth_providers (
    id SERIAL PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    provider VARCHAR(20) NOT NULL,
    provider_identifier VARCHAR(255) NOT NULL,
    email VARCHAR(255),
    access_token TEXT,
    refresh_token TEXT,
    token_expires_at TIMESTAMP,
    raw_data JSONB,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE(provider, provider_identifier),
    UNIQUE(account_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_oauth_providers_account_id ON oauth_providers(account_id);
CREATE INDEX IF NOT EXISTS idx_oauth_providers_provider ON oauth_providers(provider);
CREATE INDEX IF NOT EXISTS idx_oauth_providers_provider_user_id ON oauth_providers(provider, provider_identifier);

ALTER TABLE accounts
    ALTER COLUMN password DROP NOT NULL,
    ALTER COLUMN phone DROP NOT NULL,
    ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(20) DEFAULT 'local';

CREATE TRIGGER set_oauth_providers_timestamp
    BEFORE UPDATE ON oauth_providers
    FOR EACH ROW
    EXECUTE FUNCTION trigger_set_timestamp();