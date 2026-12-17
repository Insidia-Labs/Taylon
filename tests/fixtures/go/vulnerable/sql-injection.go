package main

import (
	"context"
	"database/sql"
	"fmt"
)

func users(ctx context.Context, db *sql.DB, name, id string) {
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")              // expect: go/sql-injection
	db.ExecContext(ctx, fmt.Sprintf("DELETE FROM users WHERE id = %s", id)) // expect: go/sql-injection
	db.QueryRow(`SELECT id FROM users ORDER BY ` + name)                    // expect: go/sql-injection
}
