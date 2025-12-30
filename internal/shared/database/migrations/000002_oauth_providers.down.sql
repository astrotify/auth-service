-- Drop trigger first
DROP TRIGGER IF EXISTS set_oauth_providers_timestamp ON oauth_providers;

-- Drop indexes
DROP INDEX IF EXISTS idx_oauth_providers_account_id;
DROP INDEX IF EXISTS idx_oauth_providers_provider;
DROP INDEX IF EXISTS idx_oauth_providers_provider_user_id;

-- Drop oauth_providers table
DROP TABLE IF EXISTS oauth_providers;

-- Revert accounts table changes
ALTER TABLE accounts 
    ALTER COLUMN password SET NOT NULL,
    ALTER COLUMN phone SET NOT NULL,
    DROP COLUMN IF EXISTS auth_provider;