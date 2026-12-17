package main

import "net/http"

type Options struct{ Secure bool }

func setSession(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    value,
		Secure:   true,
		HttpOnly: true,
	})
	_ = Options{Secure: false}
}
