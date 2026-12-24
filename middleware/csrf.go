package middleware

import (
	"fmt"
	"net/http"

	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/csrf"
)

type (
	CsrfTokenResp struct {
		CsrfToken string `json:"csrf"`
	}
)

const (
	HeaderXCsrfToken = "X-CSRF-Token"
)

// For GET requests, returns the CSRF token and sets it in the response header.
// c is the Gin context for the current request.
// Returns the CSRF token as a string.
func CSRFTokenResp(c *gin.Context) string {
	token := csrf.Token(c.Request)

	c.Header(HeaderXCsrfToken, token)

	web.MakeDataResp(c, "", &CsrfTokenResp{
		CsrfToken: token,
	})

	return token
}

// Wraps a Gin handler with CSRF protection middleware.
// key is the CSRF authentication key.
// trustedOrigins is a list of trusted origins for CSRF protection.
// Returns a Gin handler function that enforces CSRF protection.
func CSRFMiddleware(key string, secure bool, trustedOrigins []string) gin.HandlerFunc {

	errorHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reason := csrf.FailureReason(r)
		headerToken := r.Header.Get("X-CSRF-Token")
		cookie, cookieErr := r.Cookie("_gorilla_csrf")

		cookieVal := ""
		if cookieErr == nil {
			cookieVal = cookie.Value
		}

		log.Debug().
			Err(reason).
			Str("origin", r.Header.Get("Origin")).
			Str("referer", r.Header.Get("Referer")).
			Str("header_token", headerToken).
			Int("header_token_len", len(headerToken)).
			Bool("has_csrf_cookie", cookieErr == nil).
			Int("cookie_len", len(cookieVal)).
			Str("raw_cookies", r.Header.Get("Cookie")).
			Msg("CSRF validation failed")

		http.Error(w, fmt.Sprintf("CSRF Failed: %v", reason), http.StatusForbidden)
	})

	protect := csrf.Protect(
		[]byte(key),
		csrf.Secure(secure),
		// SameSite=None for cross-site requests
		//csrf.SameSite(csrf.SameSiteNoneMode),
		csrf.TrustedOrigins(trustedOrigins), // Development only
		csrf.ErrorHandler(errorHandler),
		csrf.Path("/"),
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
			log.Debug().Msg("CSRF protection failed")
			c.Abort()
		}
	}
}

// import (
// 	"crypto/rand"
// 	"encoding/base64"
// 	"fmt"
// 	"net/http"
// 	"strings"
// 	"time"

// 	"github.com/antonybholmes/go-sys/log"
// 	"github.com/antonybholmes/go-web"
// 	"github.com/antonybholmes/go-web/auth"
// 	"github.com/antonybholmes/go-web/csrf"

// 	"github.com/gin-gonic/gin"
// )

// const (
// 	CsrfCookieName         = "csrf-token"
// 	CsrfTokenValidDuration = auth.Ttl10Mins
// )

// var (
// 	ErrCSRFTokenMissing = NewTokenError("token missing")
// 	ErrCSRFTokenInvalid = NewTokenError("token invalid")
// )

// // func (e *CSRFError) Error() string {
// // 	return fmt.Sprintf("csrf error: %s", e.s)
// // }

// // func NewCSRFError(s string) error {
// // 	return &CSRFError{s}
// // }

// func CreateCSRFTokenCookie(c *gin.Context) (string, error) {
// 	token, err := GenerateCSRFToken()

// 	if err != nil {
// 		c.AbortWithStatus(http.StatusInternalServerError)
// 		return "", fmt.Errorf("failed to generate CSRF token: %w", err)
// 	}

// 	http.SetCookie(c.Writer, &http.Cookie{
// 		Name:  CsrfCookieName,
// 		Value: token,
// 		Path:  "/",
// 		//Domain:   "ed.site.com", // or leave empty if called via ed.site.com
// 		MaxAge:   auth.MaxAge30DaysSecs, // 0 means until browser closes
// 		Secure:   true,
// 		HttpOnly: false, // must be readable from JS!
// 		SameSite: http.SameSiteNoneMode,
// 	})

// 	log.Debug().Msgf("CSRF token set in cookie: %s", token)

// 	return token, nil
// }

// func CSRFCookieMiddleware() gin.HandlerFunc {
// 	return func(c *gin.Context) {
// 		_, err := c.Cookie(CsrfCookieName)

// 		if err == nil {
// 			// Cookie exists, do nothing
// 			c.Next()
// 			return
// 		}

// 		log.Debug().Msgf("CSRF cookie not found, creating a new one")

// 		_, err = CreateCSRFTokenCookie(c)
// 		if err != nil {
// 			c.AbortWithStatus(http.StatusInternalServerError)
// 			return
// 		}

// 		c.Next()
// 	}
// }

// func CSRFValidateMiddleware() gin.HandlerFunc {
// 	return func(c *gin.Context) {
// 		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodOptions {
// 			c.Next()
// 			return
// 		}

// 		cookieToken, err := c.Cookie(CsrfCookieName)

// 		if err != nil {
// 			web.ForbiddenResp(c, ErrCSRFTokenMissing)
// 			return
// 		}

// 		parts := strings.Split(cookieToken, web.Sep)

// 		if len(parts) < 2 {
// 			web.ForbiddenResp(c, ErrCSRFTokenInvalid)
// 			return
// 		}

// 		csrfToken := parts[0]

// 		if csrfToken == "" {
// 			web.ForbiddenResp(c, ErrCSRFTokenInvalid)
// 			return
// 		}

// 		headerToken := c.GetHeader(csrf.HeaderXCsrfToken)

// 		if headerToken == "" || headerToken != csrfToken {
// 			web.ForbiddenResp(c, ErrCSRFTokenInvalid)

// 			// Optionally, you can also log the error
// 			log.Error().Msgf("CSRF token mismatch: cookie=%s, header=%s", csrfToken, headerToken)
// 			return
// 		}

// 		c.Next()
// 	}
// }

// // GenerateCSRFToken creates a new random CSRF token for use in cookies and headers.
// // It returns a URL-safe base64 encoded string.
// func GenerateCSRFToken() (string, error) {
// 	b := make([]byte, 32)
// 	_, err := rand.Read(b)

// 	if err != nil {
// 		return "", err
// 	}

// 	// make safe for URL and cookie, and remove padding
// 	return base64.RawURLEncoding.EncodeToString(b), nil
// }

// func MakeNewCSRFTokenResp(c *gin.Context) (string, error) {
// 	var csrfToken string
// 	needNewToken := true

// 	cookie, err := c.Cookie(CsrfCookieName)

// 	//log.Debug().Msgf("Existing CSRF cookie: %s, err: %v", cookie, err)

// 	if err == nil {
// 		parts := strings.Split(cookie, web.Sep)

// 		if len(parts) > 1 {
// 			csrfToken = parts[0]
// 			timestampStr := parts[1]

// 			timestamp, err := time.Parse(time.RFC3339, timestampStr)

// 			if err == nil {
// 				if time.Since(timestamp) < CsrfTokenValidDuration {
// 					needNewToken = false
// 				}
// 			}
// 		}
// 	}

// 	//log.Debug().Msgf("need CSRF cookie: %t, err: %v", needNewToken, err)

// 	if needNewToken {
// 		csrfToken, err = GenerateCSRFToken()

// 		if err != nil {
// 			web.InternalErrorResp(c, fmt.Errorf("error generating CSRF token: %v", err))
// 			return "", err
// 		}

// 		now := time.Now().UTC()

// 		// Set the CSRF token in a session cookie
// 		http.SetCookie(c.Writer, &http.Cookie{
// 			Name: CsrfCookieName,
// 			// include timestamp in cookie so we can check age. Since cookie
// 			// has expire time, even if user tries to modify timestamp part of the cookie,
// 			// the cookie will eventually expire.
// 			Value:    csrfToken + web.Sep + now.Format(time.RFC3339),
// 			Path:     "/",
// 			MaxAge:   int(CsrfTokenValidDuration.Seconds()),
// 			Secure:   true,
// 			HttpOnly: false, // must be readable from JS!
// 			SameSite: http.SameSiteNoneMode,
// 			//Expires:  now.Add(DurationCsrfTokenValid),
// 		})
// 	}

// 	//log.Debug().Msgf("Returning CSRF token: %s", csrfToken)

// 	web.MakeDataResp(c, "", &csrf.CsrfTokenResp{
// 		CsrfToken: csrfToken,
// 	})

// 	return csrfToken, nil
// }
