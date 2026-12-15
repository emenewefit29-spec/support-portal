package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func startDomainWatch(cfg *config) {
	key := strings.TrimSpace(os.Getenv("SAFEBROWSING_API_KEY"))
	dom := strings.TrimSpace(cfg.phishDomain)
	if key == "" || dom == "" {
		log.Println("[watch] no SAFEBROWSING_API_KEY or domain - watcher disabled")
		return
	}
	flagged := false
	for {
		time.Sleep(10 * time.Minute)
		f, err := sbFlagged(key, dom)
		if err != nil {
			log.Printf("[watch] %v", err)
			continue
		}
		if f == flagged {
			continue
		}
		flagged = f
		if f {
			watchSend(fmt.Sprintf("\xf0\x9f\x94\xb4 <b>DOMAIN FLAGGED</b>\nhttps://%s is red on Safe Browsing.\nRotate now.", dom))
		} else {
			watchSend(fmt.Sprintf("\xf0\x9f\x9f\xa2 <b>DOMAIN CLEAR</b>\nhttps://%s is clean again.", dom))
		}
	}
}

func sbFlagged(key, dom string) (bool, error) {
	body := map[string]any{
		"client": map[string]string{"clientId": "xproxy", "clientVersion": "1"},
		"threatInfo": map[string]any{
			"threatTypes":      []string{"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"},
			"platformTypes":    []string{"ANY_PLATFORM"},
			"threatEntryTypes": []string{"URL"},
			"threatEntries":    []map[string]string{{"url": "https://" + dom + "/"}},
		},
	}
	b, _ := json.Marshal(body)
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Post("https://safebrowsing.googleapis.com/v4/threatMatches:find?key="+key, "application/json", bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("safebrowsing status %d", resp.StatusCode)
	}
	var out struct {
		Matches []any `json:"matches"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	return len(out.Matches) > 0, nil
}

func watchSend(text string) {
	tok := strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN"))
	chat := strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID"))
	if tok == "" || chat == "" {
		log.Printf("[watch] %s", strings.ReplaceAll(text, "<b>", ""))
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"chat_id": chat, "text": text, "parse_mode": "HTML",
		"disable_web_page_preview": true,
	})
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Post("https://api.telegram.org/bot"+tok+"/sendMessage", "application/json", bytes.NewReader(payload))
	if err != nil {
		log.Printf("[watch] send: %v", err)
		return
	}
	resp.Body.Close()
}
