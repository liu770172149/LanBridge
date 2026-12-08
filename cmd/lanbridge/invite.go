package main

import (
	"github.com/liu770172149/LanBridge/internal/invite"
)

// Invite is kept as a local alias so the rest of package main (and the UI
// provider) does not need to import the invite package everywhere.
type Invite = invite.Invite

func encodeInvite(inv Invite) string { return invite.Encode(inv) }

func parseInvite(raw string) (Invite, error) { return invite.Parse(raw) }
