package middleware

import (
	"fmt"

	"github.com/antonybholmes/go-web"
	webquery "github.com/antonybholmes/go-web/query"
	"github.com/gin-gonic/gin"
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
			if _, err := webquery.ValidateKey(k); err != nil {
				web.BadReqResp(c, fmt.Errorf("invalid query parameter: %s: %w", k, err))
				c.Abort()
				return
			}

			for _, v := range values {
				if _, err := webquery.ValidateValue(v); err != nil {
					web.BadReqResp(c, fmt.Errorf("invalid query value: %s: %w", v, err))
					c.Abort()
					return
				}

			}
		}

		c.Next()
	}
}
