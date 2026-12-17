package main

import (
	"crypto/tls"
	"net/http"
)

func client() *http.Client {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // expect: go/tls-verify-disabled
	}
	cfg.InsecureSkipVerify = true // expect: go/tls-verify-disabled
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}
