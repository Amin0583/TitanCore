package migrations

import "embed"

// FS embeds all PostgreSQL SQL migration scripts in execution order.
//
//go:embed *.sql
var FS embed.FS
