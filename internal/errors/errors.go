package errors

// Error codes for the auth service

const (
	CodeUnknown            string = "AST_UNKNOWN"
	CodeUserExists         string = "AST_USER_EXISTS"
	CodeUserNotFound       string = "AST_USER_NOT_FOUND"
	CodeInvalidPassword    string = "AST_INVALID_PASSWORD"
	CodeInvalidToken       string = "AST_INVALID_TOKEN"
	CodeTokenExpired       string = "AST_TOKEN_EXPIRED"
	CodeInvalidCredentials string = "AST_INVALID_CREDENTIALS"
	CodeUnauthorized       string = "AST_UNAUTHORIZED"
	CodeInvalidInput       string = "AST_INVALID_INPUT"
	CodeInternalError      string = "AST_INTERNAL_ERROR"
)

// AuthError represents a custom error with an error code
type AuthError struct {
	ErrorCode string
	Message   string
}

func (e *AuthError) Error() string {
	return e.Message
}

// Predefined errors
var (
	ErrUserExists         = &AuthError{ErrorCode: CodeUserExists, Message: "user already exists"}
	ErrUserNotFound       = &AuthError{ErrorCode: CodeUserNotFound, Message: "user not found"}
	ErrInvalidPassword    = &AuthError{ErrorCode: CodeInvalidPassword, Message: "invalid password"}
	ErrInvalidToken       = &AuthError{ErrorCode: CodeInvalidToken, Message: "invalid token"}
	ErrTokenExpired       = &AuthError{ErrorCode: CodeTokenExpired, Message: "token expired"}
	ErrInvalidCredentials = &AuthError{ErrorCode: CodeInvalidCredentials, Message: "invalid credentials"}
	ErrUnauthorized       = &AuthError{ErrorCode: CodeUnauthorized, Message: "unauthorized"}
	ErrInvalidInput       = &AuthError{ErrorCode: CodeInvalidInput, Message: "invalid input"}
	ErrInternalError      = &AuthError{ErrorCode: CodeInternalError, Message: "internal server error"}
)

// NewAuthError creates a new AuthError with a custom message
func NewAuthError(code string, message string) *AuthError {
	return &AuthError{
		ErrorCode: code,
		Message:   message,
	}
}

// IsAuthError checks if an error is an AuthError
func IsAuthError(err error) bool {
	_, ok := err.(*AuthError)
	return ok
}

// GetErrorCode extracts the error code from an error
func GetErrorCode(err error) string {
	if authErr, ok := err.(*AuthError); ok {
		return authErr.ErrorCode
	}
	return CodeUnknown
}

const DefaultErrorMessage = "an unexpected error occurred"

// ParseError extracts the error code and message from any error.
// If the error is not an AuthError, returns CodeUnknown and default message.
func ParseError(err error) (string, string) {
	if err == nil {
		return CodeUnknown, DefaultErrorMessage
	}

	if authErr, ok := err.(*AuthError); ok {
		return authErr.ErrorCode, authErr.Message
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
		ErrorCode: CodeUnknown,
		Message:   DefaultErrorMessage,
	}
}
