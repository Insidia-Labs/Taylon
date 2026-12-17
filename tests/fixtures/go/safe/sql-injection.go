package main

import (
	"context"
	"database/sql"
	"fmt"
)

func users(ctx context.Context, db *sql.DB, cache Cache, name, id string) {
	db.Query("SELECT * FROM users WHERE name = $1", name)
	db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	db.Query(fmt.Sprintf("SELECT * FROM users LIMIT %d", 10))
	cache.Get("user:" + id)
}
