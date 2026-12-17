package main

import "net/http"

func login(w http.ResponseWriter, r *http.Request, c Context) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound) // expect: go/open-redirect
	c.Redirect(http.StatusFound, c.Query("return_to"))              // expect: go/open-redirect
}
