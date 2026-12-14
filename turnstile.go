package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var (
	turnstileSecret = strings.TrimSpace(os.Getenv("TURNSTILE_SECRET"))
	turnstileSite   = strings.TrimSpace(os.Getenv("TURNSTILE_SITE_KEY"))
)

func turnstileEnabled() bool { return turnstileSecret != "" && turnstileSite != "" }

func verifyTurnstile(token, ip string) bool {
	if !turnstileEnabled() {
		return true
	}
	if token == "" {
		return false
	}
	form := url.Values{}
	form.Set("secret", turnstileSecret)
	form.Set("response", token)
	form.Set("remoteip", ip)

	c := &http.Client{Timeout: 8 * time.Second}
	resp, err := c.PostForm("https://challenges.cloudflare.com/turnstile/v0/siteverify", form)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	var out struct {
		Success  bool   `json:"success"`
		Hostname string `json:"hostname"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return false
	}
	if !out.Success {
		return false
	}
	return hostnameAllowed(out.Hostname)
}

// hostnameAllowed rejects tokens minted for another site sharing this widget.
func hostnameAllowed(h string) bool {
	h = strings.ToLower(h)
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".onrender.com") {
		return true
	}
	if want := strings.ToLower(os.Getenv("PHISH_DOMAIN")); want != "" && h == want {
		return true
	}
	return false
}

func renderChallenge() []byte {
	if turnstileSite == "" {
		return challengeHTML
	}
	return bytes.ReplaceAll(challengeHTML, []byte("__SITEKEY__"), []byte(turnstileSite))
}
