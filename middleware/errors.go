package middleware

import (
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"

	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
)

type (
	// HttpError represents an HTTP error with a status code and message
	HttpError struct {
		Code    int
		Message string
	}
)

// NewHttpError creates a new HttpError with the given message and code
func NewHttpError(code int, message string) error {
	return &HttpError{
		Code:    code,
		Message: message,
	}
}

func (e *HttpError) Error() string {
	return fmt.Sprintf("http error: (%d) %s", e.Code, e.Message)
}

func ErrorHandlerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Error().Msgf("request panic: %v\n%s", recovered, debug.Stack())
				c.Abort()

				if !c.Writer.Written() {
					c.JSON(http.StatusInternalServerError,
						NewHttpError(http.StatusInternalServerError, "internal server error"))
				}
			}
		}()

		// Continue processing the request
		c.Next()

		if len(c.Errors) == 0 {
			return
		}

		// Check if there are any errors

		// Get the last error (or you can choose how to handle multiple errors)
		err := c.Errors.Last().Err

		// If the response has already been written,
		// we cannot modify it, so we log the error and abort further processing.
		if c.Writer.Written() {
			log.Error().Msgf("request error after response started: %v", err)
			c.Abort()
			return
		}

		status := http.StatusInternalServerError
		message := "internal server error"

		var httpErr web.HTTPError

		// for handling both value and pointer types of HttpError
		var httpErrPtr *web.HTTPError

		switch {
		case errors.As(err, &httpErr):
			status, message = httpErr.Code, httpErr.Message
		case errors.As(err, &httpErrPtr) && httpErrPtr != nil:
			status, message = httpErrPtr.Code, httpErrPtr.Message
		default:
			log.Error().Msgf("unhandled request error: %v", err)
		}

		if status < 400 || status > 599 {
			log.Error().Msgf("invalid HTTP error status %d: %v", status, err)
			status = http.StatusInternalServerError
			message = "internal server error"
		}

		c.Abort()
		c.JSON(status, NewHttpError(status, message))

	}
}
