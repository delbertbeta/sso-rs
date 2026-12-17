package errx

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type AppError struct {
	HTTPStatus int
	Code       int
	Message    string
	Cause      error
}

func (e *AppError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	}
	return e.Message
}

func (e *AppError) Unwrap() error { return e.Cause }

var (
	ErrDuplicatedUsername       = &AppError{HTTPStatus: http.StatusBadRequest, Code: 100, Message: "Username has been registered"}
	ErrInvalidRsaToken          = &AppError{HTTPStatus: http.StatusBadRequest, Code: 101, Message: "Invalid Rsa token"}
	ErrDecryptPasswordError     = &AppError{HTTPStatus: http.StatusBadRequest, Code: 102, Message: "Failed to decrypt password"}
	ErrInvalidPasswordLength    = &AppError{HTTPStatus: http.StatusBadRequest, Code: 103, Message: "Password format is invalid"}
	ErrLoginFailed              = &AppError{HTTPStatus: http.StatusBadRequest, Code: 104, Message: "Login failed"}
	ErrLoginRequired            = &AppError{HTTPStatus: http.StatusUnauthorized, Code: 106, Message: "Login required"}
	ErrNotFound                 = &AppError{HTTPStatus: http.StatusNotFound, Code: 107, Message: "Record not found"}
	ErrImageNotFound            = &AppError{HTTPStatus: http.StatusBadRequest, Code: 108, Message: "Image not found"}
	ErrInvalidGrant             = &AppError{HTTPStatus: http.StatusBadRequest, Code: 109, Message: "Invalid grant"}
	ErrInvalidClient            = &AppError{HTTPStatus: http.StatusBadRequest, Code: 110, Message: "Invalid client"}
	ErrInvalidToken             = &AppError{HTTPStatus: http.StatusUnauthorized, Code: 111, Message: "Invalid token"}
	ErrUserRegistrationDisabled = &AppError{HTTPStatus: http.StatusForbidden, Code: 112, Message: "User registration is disabled"}
	ErrInvalidMFAToken          = &AppError{HTTPStatus: http.StatusBadRequest, Code: 113, Message: "Invalid or expired 2FA token"}
	ErrInvalidMFACode           = &AppError{HTTPStatus: http.StatusBadRequest, Code: 114, Message: "Invalid 2FA verification code"}
	ErrMFAAlreadyEnabled        = &AppError{HTTPStatus: http.StatusBadRequest, Code: 115, Message: "2FA is already enabled"}
	ErrMFANotEnabled            = &AppError{HTTPStatus: http.StatusBadRequest, Code: 116, Message: "2FA is not enabled"}
	ErrPasskeyFailed            = &AppError{HTTPStatus: http.StatusBadRequest, Code: 117, Message: "Passkey verification failed"}
	ErrInvalidPassword          = &AppError{HTTPStatus: http.StatusBadRequest, Code: 118, Message: "Current password is incorrect"}
	ErrInvalidAPIKey            = &AppError{HTTPStatus: http.StatusUnauthorized, Code: 119, Message: "Invalid or expired API key"}
	ErrInsufficientScope        = &AppError{HTTPStatus: http.StatusForbidden, Code: 120, Message: "Insufficient API key scope"}
	ErrPermissionDenied         = &AppError{HTTPStatus: http.StatusForbidden, Code: 403, Message: "Permission Denied"}
)

func ValidationError(msg string) *AppError {
	return &AppError{
		HTTPStatus: http.StatusBadRequest,
		Code:       105,
		Message:    fmt.Sprintf("Input validation error: [%s]", strings.ReplaceAll(msg, "\n", ", ")),
	}
}

func JSONError(err error) *AppError {
	return &AppError{HTTPStatus: http.StatusBadRequest, Code: 503, Message: "Invalid input", Cause: err}
}

func DatabaseError(err error) *AppError {
	return &AppError{HTTPStatus: http.StatusInternalServerError, Code: 501, Message: "Database error", Cause: err}
}

func PasswordError(err error) *AppError {
	return &AppError{HTTPStatus: http.StatusInternalServerError, Code: 502, Message: "Internal error", Cause: err}
}

func RsaError(err error) *AppError {
	return &AppError{HTTPStatus: http.StatusInternalServerError, Code: 503, Message: "Crypto error", Cause: err}
}

func JwtError(err error) *AppError {
	return &AppError{HTTPStatus: http.StatusInternalServerError, Code: 504, Message: "JWT error", Cause: err}
}

func UnexpectedError(err error) *AppError {
	return &AppError{HTTPStatus: http.StatusInternalServerError, Code: 500, Message: "Internal error", Cause: err}
}

type OkResponse struct {
	Code int `json:"code"`
	Data any `json:"data"`
}

type ErrorResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

func OK(c *gin.Context, data any) {
	c.JSON(http.StatusOK, OkResponse{Code: 0, Data: data})
}

func Fail(c *gin.Context, err *AppError) {
	if err.Cause != nil {
		if err.HTTPStatus >= 500 {
			slog.Error("request error", "code", err.Code, "msg", err.Message, "cause", err.Cause)
		} else {
			slog.Warn("request error", "code", err.Code, "msg", err.Message, "cause", err.Cause)
		}
	} else {
		slog.Warn("response error", "code", err.Code, "msg", err.Message)
	}
	c.JSON(err.HTTPStatus, ErrorResponse{Code: err.Code, Msg: err.Message})
}

func ToGRPCStatus(err *AppError) error {
	return status.Error(codes.Internal, err.Message)
}
