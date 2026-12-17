package main

import (
	"crypto/rand"
	mrand "math/rand"
	"time"
)

func resetToken() []byte {
	token := make([]byte, 32)
	rand.Read(token)
	return token
}

func backoff() time.Duration {
	jitter := mrand.Intn(100)
	return time.Duration(jitter) * time.Millisecond
}
