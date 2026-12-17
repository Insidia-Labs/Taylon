package main

import "net/http"

func setSession(w http.ResponseWriter, value string) {
	cookie := &http.Cookie{
		Name:     "session",
		Value:    value,
		Secure:   false, // expect: go/cookie-insecure
		HttpOnly: true,
	}
	cookie.HttpOnly = false // expect: go/cookie-insecure
	http.SetCookie(w, cookie)
}
