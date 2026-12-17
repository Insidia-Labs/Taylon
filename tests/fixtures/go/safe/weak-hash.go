package main

import "crypto/sha256"

func digest(data []byte) {
	sha256.Sum256(data)
	sha256.New()
}
