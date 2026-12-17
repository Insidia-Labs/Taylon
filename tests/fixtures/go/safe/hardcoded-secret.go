package main

import "os"

const TokenURL = "https://auth.example.com/token"

var apiKey = os.Getenv("API_KEY")

type Config struct{ AuthToken string }

func load(cfg *Config) {
	password := "<set me>"
	cfg.AuthToken = os.Getenv("AUTH_TOKEN")
	_ = Config{AuthToken: "your-token-here"}
	_ = password
}
