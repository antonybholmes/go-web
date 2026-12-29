package middleware

import (
	"crypto/subtle"
	"errors"

	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
)

// VerifyOrigin ensures the request came through CloudFront/API Gateway
// by checking the custom X-Origin-Verify secret header.
// If verify is false, the middleware will skip the origin check which
// can be used in development or testing environments where origin verification is not required.
func VerifyOriginMiddleware(secret string, verify bool) gin.HandlerFunc {
	secretBytes := []byte(secret)

	return func(c *gin.Context) {
		// Skip origin verification in non-production environments or if verify is false
		if !verify {
			c.Next()
			return
		}

		headerVal := c.GetHeader(web.HeaderXOriginVerify)

		// ConstantTimeCompare prevents timing attacks and handles empty/mismatched lengths safely
		if subtle.ConstantTimeCompare([]byte(headerVal), secretBytes) != 1 {
			web.ForbiddenResp(c, errors.New("invalid origin"))
			return
		}

		c.Next()
	}
}
