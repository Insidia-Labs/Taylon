package main

import (
	"crypto/md5"
	sha "crypto/sha1"
)

func digest(data []byte) {
	md5.Sum(data) // expect: go/weak-hash
	sha.New()     // expect: go/weak-hash
}
