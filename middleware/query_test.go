package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSanitizeQueryMiddlewareLowercasesKeysAndPreservesValues(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(SanitizeQueryMiddleware())
	router.GET("/", func(c *gin.Context) {
		c.String(http.StatusOK, "%s|%s", c.Query("tag"), c.Query("upper"))
	})

	req := httptest.NewRequest(http.MethodGet, "/?Tag=New+York&UPPER=MiXeD", nil)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if got, want := recorder.Body.String(), "New York|MiXeD"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestSanitizeQueryMiddlewareRejectsWhitespaceInKeys(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(ErrorHandlerMiddleware(), SanitizeQueryMiddleware())
	router.GET("/", func(c *gin.Context) {
		t.Fatal("handler should not run for a query key with whitespace")
	})

	req := httptest.NewRequest(http.MethodGet, "/?User+Name=Antony", nil)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
}
