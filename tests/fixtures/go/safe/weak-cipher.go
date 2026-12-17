package main

import (
	"crypto/aes"
	"crypto/cipher"
)

func ciphers(key []byte) {
	block, _ := aes.NewCipher(key)
	cipher.NewGCM(block)
}
