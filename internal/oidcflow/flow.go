package oidcflow

import (
	"crypto/subtle"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

type Transaction struct {
	ClientID     string
	Method       string
	Session      string
	Verifier     string
	Nonce        string
	BindingState string
	Expires      time.Time
}

type Store struct {
	mu      sync.Mutex
	entries map[string]Transaction
}

func (s *Store) Create(clientID, method, bindingState string) (string, Transaction) {
	state := oauth2.GenerateVerifier()
	tx := Transaction{ClientID: clientID, Method: method, Session: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier(), Nonce: oauth2.GenerateVerifier(), BindingState: bindingState, Expires: time.Now().Add(5 * time.Minute)}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]Transaction)
	}
	for key, entry := range s.entries {
		if time.Now().After(entry.Expires) {
			delete(s.entries, key)
		}
	}
	s.entries[state] = tx
	return state, tx
}

func (s *Store) Consume(state, clientID, method, session string) (Transaction, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, ok := s.entries[state]
	if !ok {
		return Transaction{}, false
	}
	if time.Now().After(tx.Expires) {
		delete(s.entries, state)
		return Transaction{}, false
	}
	if tx.ClientID != clientID || tx.Method != method || subtle.ConstantTimeCompare([]byte(tx.Session), []byte(session)) != 1 {
		return Transaction{}, false
	}
	delete(s.entries, state)
	return tx, true
}
