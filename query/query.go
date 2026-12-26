package query

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"uuid"

	"github.com/gin-gonic/gin"
)

type (
	UUIDSRequest struct {
		IDs []uuid.UUID `json:"ids" binding:"required"`
	}

	PageQueryParams struct {
		Page     int `form:"page,default=1" binding:"min=1"`
		PageSize int `form:"page_size,default=20" binding:"min=1,max=100"`
	}
)

const (
	maxKeyLength   = 64
	maxValueLength = 512
)

var (
	// keys must be lowercase alphanumeric with underscores or hyphens
	validKeyRegex = regexp.MustCompile(`^[a-z0-9\_\-]+$`)

	// values can contain alphanumeric characters, @, ., _, -, and spaces
	validValueRegex = regexp.MustCompile(`^[a-zA-Z0-9@\.\:\_\- ]+$`)

	// We can also enforce lowercase values when needed.
	validLowerCaseValueRegex = regexp.MustCompile(`^[a-z0-9@\.\:\_\- ]+$`)
)

func ValidateKey(key string) (string, error) {
	key = strings.TrimSpace(strings.ToLower(key))

	if len(key) == 0 || len(key) > maxKeyLength {
		return "", errors.New("ValidateKey query parameter key length out of bounds")
	}

	if !validKeyRegex.MatchString(key) {
		return "", errors.New("invalid query parameter key: must be lowercase alphanumeric")
	}

	return key, nil
}

func ValidateValue(value string) (string, error) {
	// Param can never have whitespace at the beginning or end so we'll trim it.
	value = strings.TrimSpace(value)

	if len(value) == 0 {
		return "", nil
	}

	if len(value) > maxValueLength {
		return "", errors.New("ValidateValue query parameter value length out of bounds")
	}

	if !validValueRegex.MatchString(value) {
		return "", errors.New("invalid query parameter value: must be alphanumeric or one of @.:_- ")
	}

	return value, nil
}

func ValidateLowerCaseValue(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))

	if len(value) == 0 {
		return "", nil
	}

	if len(value) > maxValueLength {
		return "", errors.New("ValidateLowerCaseValue query parameter value length out of bounds")
	}

	if !validLowerCaseValueRegex.MatchString(value) {
		return "", errors.New("invalid query parameter value: must be lowercase alphanumeric or one of @.:_- ")
	}

	return value, nil
}

func ValidateUUID(value string) (uuid.UUID, error) {
	value = strings.TrimSpace(value)

	if len(value) == 0 || len(value) > maxValueLength {
		return uuid.Nil(), errors.New("ValidateUUID query parameter value length out of bounds")
	}

	id, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil(), fmt.Errorf("invalid UUID: %s", value)
	}

	return id, nil
}

// Validates a param value and converts into a list of strings
// Assuming values are comma separated. Will trim whitespace,
// but users would be wise to correctly format url params.
func StringListValues(v string) ([]string, error) {

	var err error
	if v, err = ValidateValue(v); err != nil {
		return nil, err
	}

	if v == "" {
		return []string{}, nil
	}

	parts := strings.Split(v, ",")
	values := make([]string, len(parts))
	for i, part := range parts {
		part = strings.TrimSpace(part)

		values[i] = part
	}

	return values, nil
}

func IntValue(v string) (int, error) {

	var err error
	if v, err = ValidateValue(v); err != nil {
		return 0, err
	}

	num, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid number: %s", v)
	}

	return num, nil
}

func FloatValue(v string) (float64, error) {

	var err error
	if v, err = ValidateValue(v); err != nil {
		return 0, err
	}

	num, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid number: %s", v)
	}

	return num, nil
}

func StringQuery(c *gin.Context, key string) (string, error) {
	return ValidateValue(c.Query(key))
}

func LowerCaseQuery(c *gin.Context, key string) (string, error) {
	return ValidateLowerCaseValue(c.Query(key))
}

func StringParam(c *gin.Context, key string) (string, error) {
	return ValidateValue(c.Param(key))
}

func LowerCaseParam(c *gin.Context, key string) (string, error) {
	return ValidateLowerCaseValue(c.Param(key))
}

// Returns values of comma-separated parameters after formatting each one.
func StringListQuery(c *gin.Context, key string) ([]string, error) {
	return StringListValues(c.Query(key))
}

// Returns values of comma-separated parameters after formatting each one.
func UUIDListQuery(c *gin.Context, key string) ([]uuid.UUID, error) {
	parts, err := StringListValues(c.Query(key))
	if err != nil {
		return nil, err
	}

	if len(parts) == 0 {
		return []uuid.UUID{}, nil
	}

	uuids := make([]uuid.UUID, len(parts))
	for i, part := range parts {
		uuids[i], err = uuid.Parse(part)
		if err != nil {
			return nil, fmt.Errorf("invalid UUID: %s", part)
		}
	}

	return uuids, nil
}

// Returns a single UUID query parameter after validating and parsing it.
func UUIDQuery(c *gin.Context, key string) (uuid.UUID, error) {
	v, err := ValidateUUID(c.Query(key))
	if err != nil {
		return uuid.Nil(), err
	}

	return v, nil
}

// UUIDParam returns a single UUID path parameter after validating and parsing it.
// e.g. /jobs/:id
func UUIDParam(c *gin.Context, key string) (uuid.UUID, error) {
	v, err := ValidateUUID(c.Param(key))
	if err != nil {
		return uuid.Nil(), err
	}

	return v, nil
}

// Returns the list of UUIDs from the JSON request body. Ids
// must be in the "ids" field of the JSON request body.
func UUIDListFromBody(c *gin.Context) ([]uuid.UUID, error) {
	var req UUIDSRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return nil, err
	}

	return req.IDs, nil
}

func IntQuery(c *gin.Context, key string) (int, error) {
	return IntValue(c.Query(key))
}

func FloatQuery(c *gin.Context, key string) (float64, error) {
	return FloatValue(c.Query(key))
}

func BoolQuery(c *gin.Context, key string) bool {
	param := strings.ToLower(strings.TrimSpace(c.Query(key)))

	return param == "t" || param == "true" || param == "1"
}

func SplitIntQuery(c *gin.Context, key string) ([]int, error) {
	param := strings.TrimSpace(c.Query(key))

	if param == "" {
		return []int{}, nil
	}

	parts := strings.Split(param, ",")
	ints := make([]int, len(parts))

	for i, part := range parts {
		num, err := IntValue(part)
		if err != nil {
			return nil, err
		}

		ints[i] = num
	}

	return ints, nil
}
