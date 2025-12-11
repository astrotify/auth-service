package errors

// Error codes for the auth service
type ErrorCode string

const (
	CodeUnknown            ErrorCode = "AST_UNKNOWN"
	CodeUserExists         ErrorCode = "AST_USER_EXISTS"
	CodeUserNotFound       ErrorCode = "AST_USER_NOT_FOUND"
	CodeInvalidPassword    ErrorCode = "AST_INVALID_PASSWORD"
	CodeInvalidToken       ErrorCode = "AST_INVALID_TOKEN"
	CodeTokenExpired       ErrorCode = "AST_TOKEN_EXPIRED"
	CodeInvalidCredentials ErrorCode = "AST_INVALID_CREDENTIALS"
	CodeUnauthorized       ErrorCode = "AST_UNAUTHORIZED"
	CodeInvalidInput       ErrorCode = "AST_INVALID_INPUT"
	CodeInternalError      ErrorCode = "AST_INTERNAL_ERROR"
)

// AuthError represents a custom error with an error code
type AuthError struct {
	Code    ErrorCode
	Message string
}

func (e *AuthError) Error() string {
	return e.Message
}

// Predefined errors
var (
	ErrUserExists         = &AuthError{Code: CodeUserExists, Message: "user already exists"}
	ErrUserNotFound       = &AuthError{Code: CodeUserNotFound, Message: "user not found"}
	ErrInvalidPassword    = &AuthError{Code: CodeInvalidPassword, Message: "invalid password"}
	ErrInvalidToken       = &AuthError{Code: CodeInvalidToken, Message: "invalid token"}
	ErrTokenExpired       = &AuthError{Code: CodeTokenExpired, Message: "token expired"}
	ErrInvalidCredentials = &AuthError{Code: CodeInvalidCredentials, Message: "invalid credentials"}
	ErrUnauthorized       = &AuthError{Code: CodeUnauthorized, Message: "unauthorized"}
	ErrInvalidInput       = &AuthError{Code: CodeInvalidInput, Message: "invalid input"}
	ErrInternalError      = &AuthError{Code: CodeInternalError, Message: "internal server error"}
)

// NewAuthError creates a new AuthError with a custom message
func NewAuthError(code ErrorCode, message string) *AuthError {
	return &AuthError{
		Code:    code,
		Message: message,
	}
}

// IsAuthError checks if an error is an AuthError
func IsAuthError(err error) bool {
	_, ok := err.(*AuthError)
	return ok
}

// GetErrorCode extracts the error code from an error
func GetErrorCode(err error) ErrorCode {
	if authErr, ok := err.(*AuthError); ok {
		return authErr.Code
	}
	return CodeUnknown
}

const DefaultErrorMessage = "an unexpected error occurred"

// ParseError extracts the error code and message from any error.
// If the error is not an AuthError, returns CodeUnknown and default message.
func ParseError(err error) (ErrorCode, string) {
	if err == nil {
		return CodeUnknown, DefaultErrorMessage
	}

	if authErr, ok := err.(*AuthError); ok {
		return authErr.Code, authErr.Message
	}

	return CodeUnknown, DefaultErrorMessage
}

func GetError(err error) *AuthError {
	if err == nil {
		return nil
	}

	if authErr, ok := err.(*AuthError); ok {
		return authErr
	}

	return &AuthError{
		Code:    CodeUnknown,
		Message: DefaultErrorMessage,
	}
}
