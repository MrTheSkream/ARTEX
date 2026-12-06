package oast

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseTrustedProxies(t *testing.T) {
	got, err := parseTrustedProxies(" 172.18.0.1 , 10.0.0.0/8,::1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].String() != "172.18.0.1/32" || got[1].String() != "10.0.0.0/8" || got[2].String() != "::1/128" {
		t.Fatalf("parsed %v", got)
	}
	if got, err := parseTrustedProxies(""); err != nil || len(got) != 0 {
		t.Fatalf("empty list: %v %v", got, err)
	}
	if _, err := parseTrustedProxies("not-an-ip"); err == nil {
		t.Fatal("expected an invalid entry to be rejected")
	}
	if err := validateConfig(&Config{Bind: "127.0.0.1:0", TrustedProxies: "nope"}); err == nil {
		t.Fatal("validateConfig must reject an invalid trusted proxy list")
	}
}

func TestCallbackPeer(t *testing.T) {
	trusted, _ := parseTrustedProxies("172.18.0.1,10.0.0.0/8")
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"untrusted peer ignores the header", "203.0.113.9:4000", []string{"198.51.100.1"}, "203.0.113.9"},
		{"trusted proxy gives the client", "172.18.0.1:5000", []string{"198.51.100.1"}, "198.51.100.1"},
		{"a forged left entry is skipped", "172.18.0.1:5000", []string{"6.6.6.6, 198.51.100.1"}, "198.51.100.1"},
		{"chained trusted proxies are walked", "172.18.0.1:5000", []string{"198.51.100.1, 10.1.2.3"}, "198.51.100.1"},
		{"no header keeps the proxy", "172.18.0.1:5000", nil, "172.18.0.1"},
		{"garbage keeps the last good hop", "172.18.0.1:5000", []string{"junk, 10.1.2.3"}, "10.1.2.3"},
		{"split header lines are joined", "172.18.0.1:5000", []string{"198.51.100.7", "10.1.2.3"}, "198.51.100.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/t/x", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := callbackPeer(r, trusted); got != tc.want {
				t.Fatalf("callbackPeer=%q want %q", got, tc.want)
			}
		})
	}
}

// End to end: the test client reaches the listener from loopback, so trusting
// 127.0.0.1 makes the listener record the forwarded address; without it the
// header is ignored.
func TestListenerRecordsForwardedPeer(t *testing.T) {
	for _, tc := range []struct {
		trusted, want string
	}{
		{"127.0.0.1", "198.51.100.23"},
		{"", "127.0.0.1"},
	} {
		o, store := openTestOAST(t, Config{TrustedProxies: tc.trusted})
		tok, err := o.Mint(7, "xff", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		cleanupToken(t, store, tok.Token)
		req, _ := http.NewRequest(http.MethodGet, tok.CallbackURL, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.23")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		items, err := o.Poll(7, tok.Token, 0, 10)
		if err != nil || len(items) != 1 {
			t.Fatalf("poll: %v, %d items", err, len(items))
		}
		if got := items[0].Peer; got != tc.want {
			t.Fatalf("trusted=%q: peer=%q want %q", tc.trusted, got, tc.want)
		}
		if !strings.HasPrefix(items[0].Path, "/t/"+tok.Token) {
			t.Fatalf("path=%q", items[0].Path)
		}
	}
}
