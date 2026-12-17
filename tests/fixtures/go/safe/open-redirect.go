package main

import "net/http"

func login(w http.ResponseWriter, r *http.Request, c Context) {
	http.Redirect(w, r, "/dashboard", http.StatusFound)
	c.Redirect(http.StatusFound, "/home")
}
