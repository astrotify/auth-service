-- name: CreateAccount :one
INSERT INTO accounts (
    email,
    password,
    full_name,
    phone,
    username
) VALUES (
    $1, $2, $3, $4, $5
) RETURNING *;

-- name: GetAccountByID :one
SELECT * FROM accounts WHERE id = $1;

-- name: GetAccountByEmailOrPhoneOrUsername :one
SELECT * FROM accounts WHERE
    email = $1
    OR phone = $2
    OR username = $3;

-- name: CheckIfAccountExists :one
SELECT COUNT(*) > 0 AS exists FROM accounts WHERE
    email = $1
    OR phone = $2
    OR username = $3;

-- name: UpdateAccount :one
UPDATE accounts SET
    email = COALESCE(sqlc.narg('email'), email),
    password = COALESCE(sqlc.narg('password'), password),
    full_name = COALESCE(sqlc.narg('full_name'), full_name),
    phone = COALESCE(sqlc.narg('phone'), phone),
    username = COALESCE(sqlc.narg('username'), username),
    avatar_url = COALESCE(sqlc.narg('avatar_url'), avatar_url),
    status = COALESCE(sqlc.narg('status'), status),
    is_verified = COALESCE(sqlc.narg('is_verified'), is_verified),
    updated_at = NOW()
WHERE id = sqlc.arg('id')
RETURNING *;

-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (
    account_id,
    token_hash,
    expires_at
) VALUES (
    $1, $2, $3
) RETURNING *;

-- name: GetRefreshTokenByTokenHash :one
SELECT * FROM refresh_tokens WHERE token_hash = $1;

-- name: GetActiveRefreshTokenByTokenHash :one
SELECT * FROM refresh_tokens WHERE token_hash = $1 AND expires_at > NOW() AND revoked_at IS NULL;

-- name: RevokeRefreshToken :one
UPDATE refresh_tokens SET
    revoked_at = NOW()
WHERE token_hash = $1
RETURNING *;

-- name: RevokeAllRefreshTokens :exec
UPDATE refresh_tokens SET
    revoked_at = NOW()
WHERE account_id = $1;

-- name: CreatePasswordResetToken :one
INSERT INTO password_reset_tokens (
    account_id,
    token_hash,
    expires_at
) VALUES (
    $1, $2, $3
) RETURNING *;

-- name: GetActivePasswordResetToken :one
SELECT * FROM password_reset_tokens 
WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW();

-- name: MarkPasswordResetTokenUsed :exec
UPDATE password_reset_tokens SET
    used_at = NOW()
WHERE token_hash = $1;