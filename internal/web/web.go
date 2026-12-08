package web

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed static
var staticFS embed.FS

// Server is the admin UI. It is bound to loopback by default because it can
// rewrite routing and re-point the tunnel at a different hub — capabilities
// that must never be reachable from the network.
type Server struct {
	// Provider is how the UI talks to the live node.
	Provider Provider
}

// Provider is the subset of node management the UI needs. Declared as an
// interface so the HTTP layer can be tested without booting a TUN device.
type Provider interface {
	Snapshot() Snapshot
	SetRole(role string, hubURL, secret, session string, routes []string) error
	Restart() error
}

// Snapshot is everything the single-page UI renders.
type Snapshot struct {
	Role      string   `json:"role"`
	NodeName  string   `json:"node_name"`
	State     string   `json:"state"`
	Error     string   `json:"error,omitempty"`
	VirtualIP string   `json:"virtual_ip"`
	LANCIDRs  []string `json:"lan_cidrs"`
	Routes    []string `json:"routes"`
	Interface string   `json:"interface"`
	Secret    string   `json:"secret,omitempty"`
	Session   string   `json:"session,omitempty"`
	HubURL    string   `json:"hub_url,omitempty"`
	MTU       int      `json:"mtu"`
	PreferV6  bool     `json:"prefer_v6"`

	Locals   []CandidateView `json:"locals"`
	Remotes  []CandidateView `json:"remotes"`
	Pairs    []PairView      `json:"pairs"`
	Nominate string          `json:"nominate,omitempty"`
	// Invite is the string this hub hands to the peer. Empty when this node is
	// not a hub: there is nothing to hand out until the operator picks a role.
	Invite     string `json:"invite,omitempty"`
	SignalPort int    `json:"signal_port,omitempty"`
	Stats      struct {
		SentBytes uint64 `json:"sent_bytes"`
		RecvBytes uint64 `json:"recv_bytes"`
		SentPkts  uint64 `json:"sent_pkts"`
		RecvPkts  uint64 `json:"recv_pkts"`
		Dropped   uint64 `json:"dropped"`
		IdleMs    int64  `json:"idle_ms"`
	} `json:"stats"`
}

// CandidateView is the UI projection of an ICE candidate.
type CandidateView struct {
	Type      string `json:"type"`
	Addr      string `json:"addr"`
	Transport string `json:"transport"`
	IfName    string `json:"if_name,omitempty"`
	Priority  uint32 `json:"priority"`
	Reason    string `json:"reason"`
}

// PairView is the UI projection of a candidate pair.
type PairView struct {
	Local     string `json:"local"`
	Remote    string `json:"remote"`
	Transport string `json:"transport"`
	State     string `json:"state"`
	RTTms     int64  `json:"rtt_ms,omitempty"`
	Chosen    bool   `json:"chosen"`
	Error     string `json:"error,omitempty"`
	Priority  uint64 `json:"priority"`
}

// Handler returns the mux with the API and embedded UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.Provider.Snapshot())
	})

	mux.HandleFunc("/api/configure", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Role    string   `json:"role"`
			HubURL  string   `json:"hub_url"`
			Secret  string   `json:"secret"`
			Session string   `json:"session"`
			Routes  []string `json:"routes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.Provider.SetRole(req.Role, req.HubURL, req.Secret, req.Session, req.Routes); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/restart", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := s.Provider.Restart(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// NormalizeHubURL accepts what a user might type ("192.168.41.5:8787",
// "http://[240e::1]:8787", "240e::1") and returns a canonical base URL.
func NormalizeHubURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/")
}
