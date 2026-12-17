package main

import (
	"fmt"
	"math/rand"
)

func resetToken() string {
	return fmt.Sprintf("%x", rand.Int63()) // expect: go/insecure-random
}

func session() int {
	sessionID := rand.Intn(1 << 30) // expect: go/insecure-random
	return sessionID
}
