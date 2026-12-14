package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tokenCookie = "__v"
	tokenTTL    = 24 * time.Hour
)

// guardKey is derived from PANEL_SECRET so cookies survive deploys and
// restarts; it falls back to a random key only if no secret is configured.
var guardKey = func() []byte {
	seed := os.Getenv("PANEL_SECRET")
	if seed == "" {
		seed = os.Getenv("TURNSTILE_SECRET")
	}
	if seed == "" {
		k := make([]byte, 32)
		rand.Read(k)
		return k
	}
	h := sha256.Sum256([]byte("guard|" + seed))
	return h[:]
}()

func uaFP(ua string) string {
	h := sha256.Sum256([]byte(strings.ToLower(ua)))
	return hex.EncodeToString(h[:8])
}

func signToken(ip, ua string, exp int64) string {
	m := hmac.New(sha256.New, guardKey)
	m.Write([]byte(uaFP(ua) + "|" + strconv.FormatInt(exp, 10)))
	return strconv.FormatInt(exp, 10) + "." + hex.EncodeToString(m.Sum(nil))[:32]
}

func validToken(tok, ip, ua string) bool {
	p := strings.SplitN(tok, ".", 2)
	if len(p) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(p[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(tok), []byte(signToken(ip, ua, exp)))
}

func botScore(r *http.Request) int {
	ua, ip := r.UserAgent(), remoteIP(r)
	s := 0
	if ua == "" {
		s += 3
	}
	low := strings.ToLower(ua)
	for _, kw := range []string{"headless", "phantom", "puppeteer", "playwright",
		"selenium", "curl/", "python-", "go-http-client", "wget", "okhttp",
		"urlscan", "virustotal", "safebrowsing", "phishtank", "netcraft"} {
		if strings.Contains(low, kw) {
			s += 3
			break
		}
	}
	if r.Header.Get("Accept-Language") == "" {
		s += 2
	}
	if r.Header.Get("Sec-Fetch-Mode") == "" && r.Header.Get("Accept") != "" {
		s += 2
	}
	if strings.Contains(r.Header.Get("Sec-Ch-Ua"), "Headless") {
		s += 2
	}
	if r.ProtoMajor == 1 {
		s++
	}
	if isBotIP(ip) {
		s++
	}
	return s
}

func isPreviewBot(ua string) bool {
	low := strings.ToLower(ua)
	for _, kw := range []string{"telegrambot", "discordbot", "whatsapp", "twitterbot",
		"facebookexternalhit", "linkedinbot", "slackbot", "skypeuripreview"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

type bucket struct {
	tokens int
	last   time.Time
}

var (
	rlMu sync.Mutex
	rl   = map[string]*bucket{}
)

func allow(ip string) bool {
	rlMu.Lock()
	defer rlMu.Unlock()
	b, ok := rl[ip]
	now := time.Now()
	if !ok || now.Sub(b.last) > time.Minute {
		rl[ip] = &bucket{tokens: 300, last: now}
		return true
	}
	b.last = now
	if b.tokens <= 0 {
		return false
	}
	b.tokens--
	return true
}

func limitedPath(p string) bool {
	return !strings.HasPrefix(p, "/_xrp/") && p != "/healthz" && p != "/robots.txt"
}
