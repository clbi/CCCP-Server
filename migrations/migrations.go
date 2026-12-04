// Package migrations holds the database schema as goose migrations, embedded in the binary.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
