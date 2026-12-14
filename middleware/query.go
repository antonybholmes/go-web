package middleware

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
)

const (
	maxKeyLength   = 64
	maxValueLength = 512
)

var (
	// keys must be lowercase alphanumeric with underscores or hyphens
	validKeyRegex = regexp.MustCompile(`^[a-z0-9\_\-]+$`)

	// values can contain alphanumeric characters, @, ., _, -, and spaces
	validValueRegex = regexp.MustCompile(`^[a-zA-Z0-9@\._\- ]+$`)
)

// ValidateQueryMiddleware validates query parameter keys and values.
func ValidateQueryMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		rawQuery := c.Request.URL.RawQuery
		if rawQuery == "" {
			c.Next()
			return
		}

		for k, values := range c.Request.URL.Query() {
			if err := ValidateKey(k); err != nil {
				web.BadReqResp(c, fmt.Errorf("invalid query parameter: %s: %w", k, err))
				c.Abort()
				return
			}

			for _, v := range values {
				if err := ValidateValue(v); err != nil {
					web.BadReqResp(c, fmt.Errorf("invalid query value: %s: %w", v, err))
					c.Abort()
					return
				}

			}
		}

		c.Next()
	}
}

func ValidateKey(key string) error {
	if len(key) == 0 || len(key) > maxKeyLength {
		return errors.New("query parameter key length out of bounds")
	}
	if !validKeyRegex.MatchString(key) {
		return errors.New("invalid query parameter key: must be lowercase alphanumeric")
	}
	return nil
}

func ValidateValue(value string) error {
	if len(value) == 0 || len(value) > maxValueLength {
		return errors.New("query parameter value length out of bounds")
	}
	if !validValueRegex.MatchString(value) {
		return errors.New("invalid query parameter value: must be alphanumeric or one of @._- ")
	}
	return nil
}
