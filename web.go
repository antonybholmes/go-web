package web

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/antonybholmes/go-users/client"
	"github.com/gin-gonic/gin"
	"github.com/vmihailenco/msgpack/v5"
)

type (
	UrlReq struct {
		Url string `json:"url"`
	}

	RedirectUrlReq struct {
		// the url that should form the email link in any emails that are sent
		//Url string `json:"url"`
		// The url the callback url should redirect to once it completes
		RedirectUrl string `json:"redirectUrl" binding:"omitempty,http_url,max=2048"`
	}

	ConnectionError struct {
		Message string
	}

	HTTPError struct {
		Message string `json:"error"`
		Code    int    `json:"-"`
	}

	// AboutResp struct {
	// 	Updated   time.Time `json:"updated"`
	// 	Name      string    `json:"name"`
	// 	Copyright string    `json:"copyright"`
	// 	Version   string    `json:"version"`
	// 	Hash      string    `json:"hash"`
	// 	Build     int       `json:"build"`
	// }

	InfoResp struct {
		*client.ClientInfo
		Arch string `json:"arch"`
	}

	// LowerString automatically normalizes bound values to lowercase.
	LowerString string

	// Represents a URL with an optional expiration time and display text
	// to support signed urls.
	SignedURL struct {
		ExpiresAt time.Time `json:"expires,omitzero"`
		URL       string    `json:"url"`
		Filename  string    `json:"filename,omitempty"`
	}

	StatusResp struct {
		Status int `json:"status" msgpack:"status"`
	}

	StatusMessageResp struct {
		Message string `json:"message,omitempty" msgpack:"message"`
		Status  int    `json:"status,omitzero,omitempty" msgpack:"status"`
	}

	DataResp[T any] struct {
		Data T `json:"data,omitzero,omitempty" msgpack:"data"`
		StatusMessageResp
	}

	SuccessResp struct {
		Success bool `json:"success"`
	}

	ValidResp struct {
		Valid bool `json:"valid"`
	}

	JwtResp struct {
		Jwt string `json:"jwt"`
	}

	RefreshTokenResp struct {
		RefreshToken string `json:"refreshToken"`
	}

	AccessTokenResp struct {
		AccessToken string `json:"accessToken"`
	}

	TokenResp struct {
		Token string `json:"token"`
	}

	SignInResp struct {
		RefreshToken string `json:"refreshToken"`
		AccessToken  string `json:"accessToken"`
	}
)

const (
	//SESSION_PUBLICID   string = "publicId"
	//SESSION_ROLES      string = "roles"

	//CsrfMaxAgeMins   time.Duration = time.Minute * 10
	HeaderXCsrfToken = "X-CSRF-Token"

	// Default separator for concatenating multiple values in a single string, such as in cookies or keys.
	// Using a constant ensures consistency across the codebase and makes it easy to change if needed.
	Sep = "|"

	MimeTypeZip = "application/zip"

	HeaderContent            = "Content-Type"
	HeaderContentDisposition = "Content-Disposition"
)

var (
	ErrInvalidEmail     = fmt.Errorf("invalid email address")
	ErrInvalidBody      = fmt.Errorf("invalid body")
	ErrInvalidUsername  = fmt.Errorf("invalid username")
	ErrPasswordMismatch = fmt.Errorf("passwords do not match")
)

func (s SignedURL) IsExpired() bool {
	return time.Now().After(s.ExpiresAt)
}

func (s SignedURL) IsValid() bool {
	return s.URL != "" && !s.IsExpired()
}

func (s SignedURL) IsEmpty() bool {
	return s.URL == ""
}

func (s SignedURL) FormattedExpiresAt() string {
	return s.ExpiresAt.Local().Format("Jan 01, 2006 3:04:05 PM")
}

// FormattedExpires24 returns the expiration time formatted in 24-hour format.
func (s SignedURL) FormattedExpires24H() string {
	return s.ExpiresAt.Local().Format("Jan 01, 2006 15:04:05")
}

func (l *LowerString) UnmarshalText(text []byte) error {
	*l = LowerString(strings.ToLower(strings.TrimSpace(string(text))))
	return nil
}

func (l LowerString) String() string {
	return string(l)
}

// BindQueryAndJSON binds both query parameters and JSON body to the given object.
func BindQueryAndJSON(c *gin.Context, obj any) error {
	if err := c.ShouldBindQuery(obj); err != nil {
		return err
	}

	if err := c.ShouldBindJSON(obj); err != nil && err != io.EOF {
		return err
	}

	return nil
}

func (e HTTPError) Error() string {
	return e.Message
}

func (e *ConnectionError) Error() string {
	return fmt.Sprintf("connection error: %s", e.Message)
}

func NewConnectionError(message string) *ConnectionError {
	return &ConnectionError{Message: message}
}

func IsConnectionError(err error) bool {
	_, ok := err.(*ConnectionError)
	return ok
}

func InvalidEmailReq(c *gin.Context) {
	UnauthorizedResp(c, ErrInvalidEmail)
}

func EmailNotVerifiedReq(c *gin.Context) {
	ForbiddenResp(c, fmt.Errorf("email address not verified"))
}

func UserDoesNotExistResp(c *gin.Context) {
	UnauthorizedResp(c, fmt.Errorf("user does not exist"))
}

func UserNotAllowedToSignInErrorResp(c *gin.Context) {
	ForbiddenResp(c, fmt.Errorf("user not allowed to sign in"))
}

func InvalidUsernameReq(c *gin.Context) {
	UnauthorizedResp(c, ErrInvalidUsername)
}

func PasswordsDoNotMatchReq(c *gin.Context) {
	UnauthorizedResp(c, ErrPasswordMismatch)
}

func ForbiddenResp(c *gin.Context, err error) {
	ErrorResp(c, http.StatusForbidden, err)
}

func UnauthorizedResp(c *gin.Context, err error) {
	ErrorResp(c, http.StatusUnauthorized, err)
}

func InternalErrorResp(c *gin.Context, err error) {
	ErrorResp(c, http.StatusInternalServerError, err)
}

func BadReqResp(c *gin.Context, err error) {
	ErrorResp(c, http.StatusBadRequest, err)
}

func TooManyRequestsResp(c *gin.Context, err error) {
	ErrorResp(c, http.StatusTooManyRequests, err)
}

func ErrorResp(c *gin.Context, status int, err error) {
	c.Error(HTTPError{
		Code:    status,
		Message: err.Error(),
	})
}

// parses an "n" query param as an unsigned int returning
// a default if the param is not present
func ParseN(c *gin.Context, defaultN int) int {
	return ParseNumParam(c, "n", defaultN)
}

func ParseNumParam(c *gin.Context, name string, defaultN int) int {
	v := c.Query(name)

	if v == "" {
		return defaultN
	}

	n, err := strconv.Atoi(v)

	if err != nil {
		return defaultN
	}

	return n
}

func ParseBoolParam(c *gin.Context, name string, defaultState bool) bool {
	v := c.Query(name)

	if v == "" {
		return defaultState
	}

	v = strings.ToLower(strings.TrimSpace(v))

	ret, err := strconv.ParseBool(v)

	if err != nil {
		return defaultState
	}

	return ret
}

func ParseOutput(c *gin.Context) string {
	v := strings.ToLower(strings.TrimSpace(c.Query("output")))

	if v == "text" {
		return "text"
	}

	return "json" // default
}

func MakeBasicDataResp[T any](c *gin.Context, data T) {
	c.JSON(http.StatusOK,
		DataResp[T]{
			Status: http.StatusOK,
			Data:   data,
		})
}

func MakeDataResp[T any](c *gin.Context, message string, data T) {
	c.JSON(http.StatusOK,
		DataResp[T]{
			Status:  http.StatusOK,
			Message: message,
			Data:    data,
		})
}

func MakeAcceptedResp[T any](c *gin.Context, message string, data T) {
	c.JSON(http.StatusAccepted,
		DataResp[T]{
			Status:  http.StatusAccepted,
			Message: message,
			Data:    data,
		})
}

func MakeMsgpackResp[T any](c *gin.Context, message string, data T) {
	resp := DataResp[T]{
		Status:  http.StatusOK,
		Message: message,
		Data:    data,
	}

	encoded, err := msgpack.Marshal(resp)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to encode response",
		})
		return
	}

	c.Data(http.StatusOK, "application/msgpack", encoded)
}

func MakeOkResp(c *gin.Context, message string) {
	MakeSuccessResp(c, message, true)
}

func MakeSuccessResp(c *gin.Context, message string, success bool) {
	MakeDataResp(c, message, &SuccessResp{Success: success})
}

// Get retrieves a value of T from the Gin context by key.
// It returns the value and true if found and successfully cast, otherwise zero value and false.
func Get[T any](c *gin.Context, key string) (T, bool) {
	var v T

	val, exists := c.Get(key)
	if !exists || val == nil {
		return v, false
	}

	tv, ok := val.(T)
	if !ok {
		return v, false
	}

	return tv, true
}
