package main

const DBPassword = "s3cr3t-Pa55word" // expect: go/hardcoded-secret

var apiKey = "k8Jd93LmQp2Zx7v" // expect: go/hardcoded-secret

type Config struct{ AuthToken string }

func load(cfg *Config) {
	clientSecret := "a8f5f167f44f4964"     // expect: go/hardcoded-secret
	cfg.AuthToken = "Zx7vK8jd93LmQp2"     // expect: go/hardcoded-secret
	_ = Config{AuthToken: "hunter22!"}    // expect: go/hardcoded-secret
	_ = clientSecret
}
