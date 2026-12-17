package main

import (
	"crypto/des"
	"crypto/rc4"
)

func ciphers(key []byte) {
	des.NewCipher(key)          // expect: go/weak-cipher
	des.NewTripleDESCipher(key) // expect: go/weak-cipher
	rc4.NewCipher(key)          // expect: go/weak-cipher
}
