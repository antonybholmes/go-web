package sqlite

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/antonybholmes/go-sys/collections"
	"github.com/antonybholmes/go-web"
	webquery "github.com/antonybholmes/go-web/query"
)

const (
	MaxPermissions = 10
)

// Creates the IN clause for permissions and appends named args
// for use in sql query so it can be done in a safe way
func MakePermissionsInClause(permissions []string, isAdmin bool, namedArgs *[]any) string {
	*namedArgs = append(*namedArgs, sql.Named("is_admin", isAdmin))

	inPlaceholders := make([]string, len(permissions))

	for i, perm := range permissions {
		ph := fmt.Sprintf("perm%d", i+1)
		inPlaceholders[i] = ":" + ph
		*namedArgs = append(*namedArgs, sql.Named(ph, perm))
	}

	return strings.Join(inPlaceholders, ",")
}

// Replaces <<PERMISSIONS>> in query with the appropriate IN clause
// and appends named args for use in sql query so it can be done in a safe way
func MakePermissionsSql(query string, isAdmin bool, permissions []web.Permission, namedArgs *[]any) (string, error) {
	//inClause := MakePermissionsInClause(permissions, isAdmin, namedArgs)

	// (:is_admin = 1 OR p.name IN (<<PERMISSIONS>>))

	// limit permissions to MAX_PERMISSIONS
	permissions = collections.TruncateSlice(permissions, MaxPermissions)

	// add is_admin named to shortcircuit permissions check
	if isAdmin {
		*namedArgs = append(*namedArgs, sql.Named("is_admin", isAdmin))

		// we must have a clause to check since this is combined with AND/OR
		// so just return a true clause
		return strings.Replace(query, "<<PERMISSIONS>>", ":is_admin = 1", 1), nil
	}

	inPlaceholders := make([]string, len(permissions))

	for i, perm := range permissions {
		p, err := webquery.ValidateValue(string(perm))

		if err != nil {
			return "", fmt.Errorf("invalid permission: %s: %w", perm, err)
		}

		ph := fmt.Sprintf("perm%d", i+1)
		inPlaceholders[i] = ":" + ph
		*namedArgs = append(*namedArgs, sql.Named(ph, p))
	}

	// case sensitive match as permissions are precise
	clause := "p.name IN (" + strings.Join(inPlaceholders, ", ") + ")"

	return strings.Replace(query, "<<PERMISSIONS>>", clause, 1), nil

}
