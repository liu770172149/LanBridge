// Package invite encodes the one string an operator moves from the hub to the
// spoke. It lives outside package main because two callers need it: the CLI
// (lanbridge init / install) and the web UI, which must be able to *show* the
// invite after someone flips this box to hub from the browser. Without that,
// the operator picks "this is the hub" in the UI and then has no way to tell
// the other machine how to join.
package invite

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/liu770172149/LanBridge/internal/config"
)

// Invite is the compact payload. Short keys keep the token pasteable in chat
// windows and shell one-liners, which is how people actually move it between
// two machines.
type Invite struct {
	HubURL  string   `json:"u"`
	Secret  string   `json:"s"`
	Session string   `json:"i"`
	Port    int      `json:"p,omitempty"`
	Routes  []string `json:"r,omitempty"`
}

const prefix = "lb1_"

// FromConfig builds the invite a hub hands out. The hub URL must already be
// reachable by the peer (see cmd's guessOwnIP), so it is not derived here.
func FromConfig(cfg config.Config, hubURL string) Invite {
	return Invite{
		HubURL:  hubURL,
		Secret:  cfg.Secret,
		Session: cfg.Session,
		Port:    cfg.ListenPort,
		Routes:  cfg.RouteCIDRs,
	}
}

// Encode renders an invite as base64url without padding.
//
// Base64url rather than base32 or hex: it survives copy-paste, needs no
// quoting in bash or cmd (no spaces, no plus, no slash), and stays compact.
func Encode(inv Invite) string {
	b, _ := json.Marshal(inv)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Parse accepts either the prefixed token or the bare base64 payload, and
// tolerates the surrounding whitespace and quotes a shell paste brings along.
func Parse(raw string) (Invite, error) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	s = strings.TrimPrefix(s, prefix)
	if s == "" {
		return Invite{}, errors.New("邀请串为空")
	}

	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		// Tolerate the padded variant someone may have copied.
		b, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return Invite{}, errors.New("不是有效的邀请串（base64 解码失败）")
		}
	}

	var inv Invite
	if err := json.Unmarshal(b, &inv); err != nil {
		return Invite{}, fmt.Errorf("邀请串内容损坏: %w", err)
	}
	if inv.HubURL == "" || inv.Secret == "" || inv.Session == "" {
		return Invite{}, errors.New("邀请串缺少地址、密钥或会话标识")
	}
	return inv, nil
}
