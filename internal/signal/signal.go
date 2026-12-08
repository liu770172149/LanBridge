// Package signal exchanges ICE candidates between two peers.
//
// Design choice: long-polling over plain HTTP instead of WebSocket or a custom
// binary protocol. Reasons that actually matter for a self-hosted tool:
//
//   - zero dependencies, both ends speak net/http
//   - survives proxies, CDNs and corporate middleboxes that mangle upgrades
//   - trivially debuggable with curl when a user cannot connect
//
// The volume is tiny (a handful of candidates, then silence), so the polling
// overhead is irrelevant. Once ICE nominates a pair the tunnel is fully
// peer-to-peer and this channel goes idle.
package signal

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/liu770172149/LanBridge/internal/ice"
)

// Message is one signaling exchange payload.
type Message struct {
	// Session identifies the pair of peers. The hub uses its own machine id
	// so a spoke that reconnects with the same session resumes cleanly.
	Session string `json:"session"`
	// Role is "hub" or "spoke".
	Role string `json:"role"`
	// Candidates the sender wants the peer to punch toward.
	Candidates []ice.Candidate `json:"candidates"`
	// NodeName is a display label for the UI.
	NodeName string `json:"node_name"`
	// WantV6First restates the preference so the hub can log mismatches.
	WantV6First bool `json:"want_v6_first"`
	// Version guards against protocol drift between builds.
	Version int `json:"version"`
	// TS is unix seconds, used to drop stale entries.
	TS int64 `json:"ts"`
}

// ProtocolVersion is bumped when the wire shape changes incompatibly.
const ProtocolVersion = 1

// Server holds the hub side of the signaling exchange: one slot per session,
// overwritten on every post. There is no queue and no history — only the
// latest candidate set per peer matters, because candidates are ephemeral.
type Server struct {
	mu       sync.Mutex
	sessions map[string]*sessionSlot
	secret   []byte
	ttl      time.Duration
}

type sessionSlot struct {
	hub   *Message
	spoke *Message
	seen  time.Time
}

// NewServer creates a signaling endpoint. secret authenticates both peers; an
// empty secret disables authentication, which is only sane on loopback.
func NewServer(secret string) *Server {
	s := &Server{
		sessions: map[string]*sessionSlot{},
		ttl:      10 * time.Minute,
	}
	if secret != "" {
		s.secret = []byte(secret)
	}
	go s.reap()
	return s
}

// reap drops stale sessions so a long-running hub does not accumulate memory
// from one-off clients.
func (s *Server) reap() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		s.mu.Lock()
		for k, v := range s.sessions {
			if time.Since(v.seen) > s.ttl {
				delete(s.sessions, k)
			}
		}
		s.mu.Unlock()
	}
}

// Handler returns the HTTP handler for the signaling API.
//
//	POST /signal  {Message}  -> {peer: Message|null}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/signal", s.handleSignal)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	return mux
}

func (s *Server) handleSignal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	if len(s.secret) > 0 {
		sig := r.Header.Get("X-LanBridge-Signature")
		if !s.verify(body, sig) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
	}

	var msg Message
	if err := json.Unmarshal(body, &msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if msg.Session == "" || (msg.Role != "hub" && msg.Role != "spoke") {
		http.Error(w, "missing session or role", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	slot := s.sessions[msg.Session]
	if slot == nil {
		slot = &sessionSlot{}
		s.sessions[msg.Session] = slot
	}
	m := msg
	if msg.Role == "hub" {
		slot.hub = &m
	} else {
		slot.spoke = &m
	}
	slot.seen = time.Now()

	var peer *Message
	if msg.Role == "hub" {
		peer = slot.spoke
	} else {
		peer = slot.hub
	}
	s.mu.Unlock()

	resp := struct {
		Peer *Message `json:"peer"`
	}{Peer: peer}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// Publish stores a message without going through HTTP.
//
// This is how the hub advertises its own candidates: it owns the server, so
// making it loop back over TCP to talk to itself would add a listening socket,
// a signature check and a failure mode for no benefit.
func (s *Server) Publish(msg Message) {
	s.mu.Lock()
	slot := s.sessions[msg.Session]
	if slot == nil {
		slot = &sessionSlot{}
		s.sessions[msg.Session] = slot
	}
	m := msg
	if msg.Role == "hub" {
		slot.hub = &m
	} else {
		slot.spoke = &m
	}
	slot.seen = time.Now()
	s.mu.Unlock()
}

// Peer returns the latest message from the opposite role, or nil.
func (s *Server) Peer(session, role string) *Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := s.sessions[session]
	if slot == nil {
		return nil
	}
	if role == "hub" {
		return slot.spoke
	}
	return slot.hub
}

// verify checks the HMAC-SHA256 of the raw body. Constant-time comparison
// because a timing oracle here would let an attacker forge candidates and
// hijack the tunnel.
func (s *Server) verify(body []byte, got string) bool {
	if got == "" {
		return false
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// Sign produces the header value a client must send.
func Sign(secret string, body []byte) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Client talks to a hub's signaling endpoint.
type Client struct {
	BaseURL string
	Secret  string
	Session string
	Role    string
	Name    string
	HTTP    *http.Client
}

// NewClient builds a client with sane timeouts. The long-poll interval is
// short enough that ICE converges quickly but long enough that an idle spoke
// costs almost nothing.
func NewClient(baseURL, secret, session, role, name string) *Client {
	return &Client{
		BaseURL: baseURL,
		Secret:  secret,
		Session: session,
		Role:    role,
		Name:    name,
		HTTP:    &http.Client{Timeout: 8 * time.Second},
	}
}

// Exchange posts our candidates and returns the peer's latest set.
//
// A nil peer means the other side has not posted yet; the caller polls again.
// Errors are returned rather than retried internally so the UI can show a
// truthful "hub unreachable" state instead of a spinner that never resolves.
func (c *Client) Exchange(cands []ice.Candidate, wantV6First bool) (*Message, error) {
	msg := Message{
		Session:     c.Session,
		Role:        c.Role,
		Candidates:  cands,
		NodeName:    c.Name,
		WantV6First: wantV6First,
		Version:     ProtocolVersion,
		TS:          time.Now().Unix(),
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	url := c.BaseURL
	if len(url) == 0 || url[len(url)-1] != '/' {
		url += "/"
	}
	url += "signal"

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if sig := Sign(c.Secret, body); sig != "" {
		req.Header.Set("X-LanBridge-Signature", sig)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连不上主控端 %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("主控端返回 %s: %s", resp.Status, bytes.TrimSpace(raw))
	}
	var out struct {
		Peer *Message `json:"peer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("解析主控端响应失败: %w", err)
	}
	if out.Peer != nil && out.Peer.Version != ProtocolVersion {
		return nil, fmt.Errorf("主控端协议版本 %d 与本机 %d 不一致，请升级两端", out.Peer.Version, ProtocolVersion)
	}
	return out.Peer, nil
}
