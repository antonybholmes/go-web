package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"golang.org/x/sync/semaphore"
)

// ConcurrencyLimitMiddleware limits the number of concurrent requests to the specified maximum.
// If the limit is reached, it responds with HTTP 503 Service Unavailable.
func ConcurrencyLimitMiddleware(maxConcurrent int64) gin.HandlerFunc {
	sem := semaphore.NewWeighted(maxConcurrent)

	return func(c *gin.Context) {
		// 1. Try to grab 1 slot. Automatically stops waiting if the user cancels the request.
		err := sem.Acquire(c.Request.Context(), 1)

		// The default behavior is to just wait until a slot becomes available, but if
		// there is an error acquiring a slot (e.g., the request was canceled), we respond with 503.
		if err != nil {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}

		// 2. Always give the 1 slot back when the route handler finishes
		defer sem.Release(1)

		// 3. Run the actual route handler
		c.Next()
	}
}
