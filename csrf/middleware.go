package csrf

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/csrf"
)

// Wraps a Gin handler with CSRF protection middleware.
// key is the CSRF authentication key.
// trustedOrigins is a list of trusted origins for CSRF protection.
// Returns a Gin handler function that enforces CSRF protection.
func CSRFMiddleware(key string, secure bool, trustedOrigins []string) gin.HandlerFunc {

	protect := csrf.Protect(
		[]byte(key),
		csrf.Secure(secure),
		csrf.TrustedOrigins(trustedOrigins), // Development only
	)

	return func(c *gin.Context) {
		called := false

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			c.Request = r
			c.Next()
		})

		protect(next).ServeHTTP(c.Writer, c.Request)

		if !called {
			c.Abort()
		}
	}
}
