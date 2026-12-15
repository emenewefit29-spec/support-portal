import os
# --- fingerprint check in turnstile.go ---
t = 'turnstile.go'
s = open(t, encoding='utf-8').read()
if 'fpLooksHuman' not in s:
    s += '''

// fpLooksHuman rejects the headless markers that still solve Turnstile.
func fpLooksHuman(raw string) bool {
	if raw == "" {
		return false
	}
	var v struct {
		WD     bool   `json:"wd"`
		Plug   int    `json:"plug"`
		Chrome bool   `json:"chrome"`
		GL     string `json:"gl"`
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return false
	}
	if v.WD {
		return false
	}
	gl := strings.ToLower(v.GL)
	if strings.Contains(gl, "swiftshader") || strings.Contains(gl, "llvmpipe") {
		return false
	}
	if v.Plug == 0 && !v.Chrome {
		return false
	}
	return true
}
'''
    open(t, 'w', encoding='utf-8').write(s)
    print("turnstile.go: fingerprint")

# --- handler calls it ---
p = 'proxy.go'
s = open(p, encoding='utf-8').read()
if 'fpLooksHuman(' not in s:
    a = '''\t\tif !verifyTurnstile(r.PostFormValue("cf-turnstile-response"), ip) {
\t\t\thttp.Error(w, "challenge failed", http.StatusForbidden)
\t\t\treturn
\t\t}'''
    assert a in s, "verify anchor missing"
    s = s.replace(a, a + '''
\t\tif !fpLooksHuman(r.PostFormValue("fp")) {
\t\t\thttp.Error(w, "challenge failed", http.StatusForbidden)
\t\t\treturn
\t\t}''', 1)
    open(p, 'w', encoding='utf-8').write(s)
    print("proxy.go: fp check")

# --- client sends it ---
h = 'challenge.html'
s = open(h, encoding='utf-8').read()
if 'navigator.webdriver' not in s:
    s = s.replace("body: 'cf-turnstile-response=' + encodeURIComponent(token)",
                  "body: 'cf-turnstile-response=' + encodeURIComponent(token) + '&fp=' + encodeURIComponent(fp())")
    s = s.replace('function cfReady() {', '''function fp() {
            var gl = '';
            try {
                var c = document.createElement('canvas').getContext('webgl');
                var d = c.getExtension('WEBGL_debug_renderer_info');
                gl = d ? c.getParameter(d.UNMASKED_RENDERER_WEBGL) : '';
            } catch (e) {}
            return JSON.stringify({
                wd: !!navigator.webdriver,
                plug: navigator.plugins ? navigator.plugins.length : 0,
                chrome: !!window.chrome,
                gl: gl
            });
        }

        function cfReady() {''')
    open(h, 'w', encoding='utf-8').write(s)
    print("challenge.html: fp")

# --- visitor notifications off by default ---
g = 'telegram.go'
s = open(g, encoding='utf-8').read()
if 'NOTIFY_VISITORS' not in s:
    a = '''func (t *TelegramNotifier) NotifyVisitor(ip, country, city, ua string) {
	if t == nil || ip == "" {
		return
	}'''
    assert a in s, "notify anchor missing"
    s = s.replace(a, a + '''

	// Visitor pings are noise; only send them when explicitly enabled.
	if strings.TrimSpace(os.Getenv("NOTIFY_VISITORS")) != "1" {
		return
	}''', 1)
    open(g, 'w', encoding='utf-8').write(s)
    print("telegram.go: visitor gate")

# --- domain watcher ---
WATCH = r'''package main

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
'''
if not os.path.exists('watch.go'):
    open('watch.go', 'w', encoding='utf-8').write(WATCH)
    print("watch.go: created")

m = 'main.go'
s = open(m, encoding='utf-8').read()
if 'startDomainWatch' not in s:
    a = "\tstore := newStore(cfg.dataDir)"
    assert a in s, "main anchor missing"
    s = s.replace(a, a + "\n\tgo startDomainWatch(cfg)", 1)
    open(m, 'w', encoding='utf-8').write(s)
    print("main.go: watcher started")
