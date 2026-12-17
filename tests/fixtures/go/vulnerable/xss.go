package main

import (
	"fmt"
	"html/template"
	"net/http"
)

func greet(w http.ResponseWriter, r *http.Request, bio string) {
	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.URL.Query().Get("name")) // expect: go/xss
	w.Write([]byte(r.FormValue("msg")))                              // expect: go/xss
	_ = template.HTML(bio)                                           // expect: go/xss
}
