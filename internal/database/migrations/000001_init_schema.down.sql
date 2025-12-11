DROP TABLE IF EXISTS password_reset_tokens;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS accounts;

DROP TRIGGER IF EXISTS set_timestamp ON accounts;
DROP FUNCTION IF EXISTS trigger_set_timestamp();