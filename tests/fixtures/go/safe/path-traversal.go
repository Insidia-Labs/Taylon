package main

import (
	"net/http"
	"os"
)

func download(w http.ResponseWriter, r *http.Request) {
	os.Open("uploads/report.pdf")
	os.ReadFile(os.Getenv("CONFIG"))
	http.ServeFile(w, r, "static/index.html")
}
