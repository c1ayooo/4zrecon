package ghintel

import (
	"sync"
	"time"
)

// Token states reported by Pool.Status.
const (
	TokenReady    = "ready"
	TokenCooldown = "cooldown"
	TokenInvalid  = "invalid"
)

// Pool rotates over a set of GitHub tokens. A 401 marks a token invalid for
// the rest of the process; a 403/429 puts it on cooldown until the Retry-After
// deadline. Pick never returns a cooling or invalid token, and Status never
// returns a token value.
type Pool struct {
	mu     sync.Mutex
	tokens []*poolToken
	next   int
}

type poolToken struct {
	token         Token
	invalid       bool
	cooldownUntil time.Time
	lastUsed      time.Time
}

// NewPool builds a pool from the given tokens. The slice is copied.
func NewPool(tokens []Token) *Pool {
	p := &Pool{}
	for _, tok := range tokens {
		p.Add(tok)
	}
	return p
}

// Add appends one token to the rotation.
func (p *Pool) Add(tok Token) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens = append(p.tokens, &poolToken{token: tok})
}

// Len reports how many tokens the pool holds, including cooling and invalid
// ones. Zero means the client falls back to Config.Token.
func (p *Pool) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.tokens)
}

// Pick returns the next usable token in round-robin order. It reports false
// when every token is invalid or cooling down.
func (p *Pool) Pick() (Token, bool) {
	if p == nil {
		return Token{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	n := len(p.tokens)
	for i := 0; i < n; i++ {
		idx := (p.next + i) % n
		tok := p.tokens[idx]
		if tok.invalid || tok.cooldownUntil.After(now) {
			continue
		}
		tok.lastUsed = now
		p.next = (idx + 1) % n
		return tok.token, true
	}
	return Token{}, false
}

// Report records what a request learned about one token: invalid after a 401,
// or cooling down for retryAfter after a 403/429. A zero retryAfter leaves the
// cooldown unchanged; an invalid token is never picked again.
func (p *Pool) Report(label string, invalid bool, retryAfter time.Duration) {
	if p == nil || label == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, tok := range p.tokens {
		if tok.token.Label != label {
			continue
		}
		if invalid {
			tok.invalid = true
		}
		if retryAfter > 0 {
			until := now.Add(retryAfter)
			if until.After(tok.cooldownUntil) {
				tok.cooldownUntil = until
			}
		}
	}
}

// Status returns the masked health of every token in insertion order.
func (p *Pool) Status() []TokenStatus {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	out := make([]TokenStatus, 0, len(p.tokens))
	for _, tok := range p.tokens {
		state := TokenReady
		switch {
		case tok.invalid:
			state = TokenInvalid
		case tok.cooldownUntil.After(now):
			state = TokenCooldown
		}
		out = append(out, TokenStatus{
			Label:         tok.token.Label,
			Masked:        MaskToken(tok.token.Value),
			State:         state,
			LastUsed:      tok.lastUsed,
			CooldownUntil: tok.cooldownUntil,
		})
	}
	return out
}

// MaskToken renders a token for display: first four and last four characters,
// with everything between replaced. A value shorter than eight characters is
// masked whole so a short token never leaks.
func MaskToken(value string) string {
	if value == "" {
		return ""
	}
	if len(value) < 8 {
		return "…"
	}
	return value[:4] + "…" + value[len(value)-4:]
}
