package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"golang.org/x/sync/semaphore"
)

func ConcurrencyLimitMiddleware(maxConcurrent int64) gin.HandlerFunc {
	sem := semaphore.NewWeighted(maxConcurrent)

	return func(c *gin.Context) {
		// 1. Try to grab 1 slot. Automatically stops waiting if the user cancels the request.
		err := sem.Acquire(c.Request.Context(), 1)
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
