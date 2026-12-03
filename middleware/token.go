package middleware

import (
	"errors"
	"fmt"

	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
)

type (
	TokenError struct {
		s string
	}
)

var (
	ErrInvalidTokenType = NewTokenError("invalid token type")
	ErrWrongTokenType   = NewTokenError("wrong token type")
)

func NewTokenError(s string) *TokenError {
	return &TokenError{s}
}

func (e *TokenError) Error() string {
	return fmt.Sprintf("token error: %s", e.s)
}

func WrongTokenTypeReq(c *gin.Context) {
	web.ForbiddenResp(c, ErrWrongTokenType)
}

func TokenErrorResp(c *gin.Context) {
	web.ForbiddenResp(c, errors.New("token not generated"))
}
