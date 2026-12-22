package csrf

import (
	"net/http"

	"github.com/antonybholmes/go-sys/env"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/csrf"
)

func CSRFMiddleware(key string, trustedOrigins []string) gin.HandlerFunc {

	protect := csrf.Protect(
		[]byte(key),
		csrf.Secure(env.IsProduction()),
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
