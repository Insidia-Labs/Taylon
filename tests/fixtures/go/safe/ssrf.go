package main

import (
	"context"
	"net/http"
)

func fetch(ctx context.Context, client *http.Client, id string) {
	http.Get("https://api.example.com/users/" + id)
	client.Get("https://api.example.com/status")
	http.NewRequestWithContext(ctx, "GET", "https://api.example.com/"+id, nil)
}
