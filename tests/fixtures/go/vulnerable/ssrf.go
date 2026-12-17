package main

import (
	"context"
	"fmt"
	"net/http"
)

func fetch(ctx context.Context, client *http.Client, host string) {
	http.Get("https://" + host + "/status")                                           // expect: go/ssrf
	client.Get(fmt.Sprintf("http://%s/api", host))                                    // expect: go/ssrf
	http.NewRequestWithContext(ctx, "GET", "https://"+host, nil)                      // expect: go/ssrf
}
