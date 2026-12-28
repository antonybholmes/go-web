package middleware

import (
	"time"

	"github.com/antonybholmes/go-sys/env"
	"github.com/gin-gonic/gin"
)

// func LoggingMiddleware(logger zerolog.Logger) gin.HandlerFunc {
func LoggingMiddleware() gin.HandlerFunc {

	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path // Capture before handlers can mutate it

		c.Next()

		status := c.Writer.Status()
		event := env.Info()
		if status >= 500 {
			event = env.Error()
		}

		event.
			Str("method", c.Request.Method).
			Str("path", path).
			Int("status", status).
			Dur("latency", time.Since(start)).
			Str("ip", c.ClientIP()).
			Msg("HTTP request")
	}
}
