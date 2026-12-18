package jwt

import (
	"sync"
	"time"
)

// RevocationChecker is the interface accepted by decode/verify functions. A
// *RevocationList satisfies it.
type RevocationChecker interface {
	IsRevoked(ident string) bool
}

// RevocationList is a thread-safe in-memory revocation list / one-time-use
// (replay) guard with optional automatic expiry.
type RevocationList struct {
	mu    sync.Mutex
	items map[string]*float64 // nil pointer = revoked forever
	clock func() float64
	max   int
	ops   int
}

// RevocationOptions configures NewRevocationList.
type RevocationOptions struct {
	Clock      func() float64
	MaxEntries int
}

// NewRevocationList constructs a revocation list. With no options it uses the
// system clock and a maximum of 1,000,000 entries.
func NewRevocationList(opts ...RevocationOptions) *RevocationList {
	var o RevocationOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	clock := o.Clock
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	max := o.MaxEntries
	if max <= 0 {
		max = 1_000_000
	}
	return &RevocationList{items: map[string]*float64{}, clock: clock, max: max}
}

func (r *RevocationList) purgeLocked(now float64) {
	for k, until := range r.items {
		if until != nil && *until <= now {
			delete(r.items, k)
		}
	}
}

// Revoke revokes ident; until (epoch seconds, e.g. the token's exp) lets it
// be forgotten automatically.
func (r *RevocationList) Revoke(ident string, until *float64) error {
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops++
	if r.ops%256 == 0 || len(r.items) >= r.max {
		r.purgeLocked(now)
	}
	if cur, ok := r.items[ident]; ok {
		if cur == nil || until == nil {
			r.items[ident] = nil
		} else if *until > *cur {
			v := *until
			r.items[ident] = &v
		}
		return nil
	}
	if len(r.items) >= r.max {
		return ErrRevocationListFull
	}
	if until != nil {
		v := *until
		r.items[ident] = &v
	} else {
		r.items[ident] = nil
	}
	return nil
}

// Consume atomically marks ident used. It returns true the first time and
// false on replay.
func (r *RevocationList) Consume(ident string, until *float64) (bool, error) {
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops++
	if r.ops%256 == 0 {
		r.purgeLocked(now)
	}
	if cur, ok := r.items[ident]; ok {
		if cur == nil || *cur > now {
			return false, nil
		}
	} else if len(r.items) >= r.max {
		r.purgeLocked(now)
		if len(r.items) >= r.max {
			return false, ErrRevocationListFull
		}
	}
	if until != nil {
		v := *until
		r.items[ident] = &v
	} else {
		r.items[ident] = nil
	}
	return true, nil
}

// IsRevoked reports whether ident is currently revoked.
func (r *RevocationList) IsRevoked(ident string) bool {
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.items[ident]
	if !ok {
		return false
	}
	if until != nil && *until <= now {
		delete(r.items, ident)
		return false
	}
	return true
}

// Purge removes expired entries and returns how many were removed.
func (r *RevocationList) Purge() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	before := len(r.items)
	r.purgeLocked(r.clock())
	return before - len(r.items)
}

// Len returns the number of stored revocation entries.
func (r *RevocationList) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}
