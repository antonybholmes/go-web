package middleware

import (
	"errors"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	TimezoneHeader     = "Timezone"
	TimezoneContextKey = "timezone"
)

func TimezoneMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tzHeader := c.GetHeader(TimezoneHeader)

		// Default to UTC if header is missing or invalid
		loc := time.UTC
		if tzHeader != "" {
			if parsedLoc, err := time.LoadLocation(tzHeader); err == nil {
				loc = parsedLoc
			}
		}

		// Store *time.Location in Gin context
		c.Set(TimezoneContextKey, loc)
		c.Next()
	}
}

func GetTimezone(c *gin.Context) (*time.Location, error) {
	tz, exists := c.Get(TimezoneContextKey)

	if !exists {
		return nil, errors.New("timezone not found in context")
	}

	if loc, ok := tz.(*time.Location); ok {
		return loc, nil
	}

	return nil, errors.New("invalid timezone in context")
}
