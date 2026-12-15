package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const xBearer = "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"

var (
	resolveMu    sync.Mutex
	resolveTried = map[string]bool{}
)

// resolveUsername fills sess.Username. Prefers the numeric ID from the twid
// cookie via RapidAPI, and only falls back to the captured token.
func (c *capture) resolveUsername(sess *Session) {
	if sess == nil || sess.Username != "" {
		return
	}
	if sess.UserID == "" && (sess.AuthToken == "" || sess.CT0 == "") {
		return
	}
	resolveMu.Lock()
	if resolveTried[sess.ID] {
		resolveMu.Unlock()
		return
	}
	resolveTried[sess.ID] = true
	resolveMu.Unlock()

	name := ""
	if sess.UserID != "" {
		name = lookupByID(sess.UserID)
	}
	if name == "" && sess.AuthToken != "" && sess.CT0 != "" {
		name = lookupByToken(sess.AuthToken, sess.CT0)
	}
	if name == "" {
		resolveMu.Lock()
		delete(resolveTried, sess.ID)
		resolveMu.Unlock()
		log.Printf("[resolve] %s: no handle", sess.ID)
		return
	}
	sess.Username = name
	c.store.update(sess)
	log.Printf("[resolve] %s -> @%s", sess.ID, name)
}

func rapidKey() string {
	if k := strings.TrimSpace(os.Getenv("RAPIDAPI_KEY")); k != "" {
		return k
	}
	return "05246c7182msh007a0a880907fb9p11425djsn6afe2cb616d6"
}

func lookupByID(id string) string {
	req, err := http.NewRequest("GET",
		"https://twitter241.p.rapidapi.com/get-users-v2?users="+url.QueryEscape(id), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("x-rapidapi-host", "twitter241.p.rapidapi.com")
	req.Header.Set("x-rapidapi-key", rapidKey())
	req.Header.Set("accept", "application/json")
	return doAndFind(req)
}

func lookupByToken(auth, ct0 string) string {
	req, err := http.NewRequest("GET",
		"https://api.x.com/1.1/account/verify_credentials.json?skip_status=true&include_entities=false", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("authorization", "Bearer "+xBearer)
	req.Header.Set("cookie", "auth_token="+auth+"; ct0="+ct0)
	req.Header.Set("x-csrf-token", ct0)
	req.Header.Set("x-twitter-auth-type", "OAuth2Session")
	req.Header.Set("x-twitter-active-user", "yes")
	req.Header.Set("accept", "application/json")
	req.Header.Set("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	return doAndFind(req)
}

func doAndFind(req *http.Request) string {
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("[resolve] status %d", resp.StatusCode)
		return ""
	}
	var v any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil {
		return ""
	}
	return findScreenName(v)
}

// findScreenName walks an arbitrary JSON shape for the first screen_name.
func findScreenName(v any) string {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t["screen_name"].(string); ok && s != "" {
			return s
		}
		for _, x := range t {
			if s := findScreenName(x); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range t {
			if s := findScreenName(x); s != "" {
				return s
			}
		}
	}
	return ""
}
