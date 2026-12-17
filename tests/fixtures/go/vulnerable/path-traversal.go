package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func download(w http.ResponseWriter, r *http.Request) {
	os.Open(filepath.Join("uploads", r.URL.Query().Get("file")))   // expect: go/path-traversal
	os.ReadFile("data/" + r.FormValue("name"))                     // expect: go/path-traversal
	http.ServeFile(w, r, filepath.Join("static", r.URL.Path))      // expect: go/path-traversal
}
