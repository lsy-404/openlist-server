package test

import (
	"sync"
	"testing"

	"github.com/OpenListTeam/OpenList/v4/internal/oidcflow"
	"golang.org/x/oauth2"
)

func TestOIDCTransactions(t *testing.T) {
	var store oidcflow.Store
	state, tx := store.Create("client", "get_sso_id", "binding")
	if state == "" || tx.Session == "" || tx.Nonce == "" || tx.Verifier == "" || state == tx.Session || tx.Nonce == tx.Verifier {
		t.Fatal("invalid random values")
	}
	if challenge := oauth2.S256ChallengeOption(tx.Verifier); challenge == nil {
		t.Fatal("missing challenge")
	}
	for _, input := range [][3]string{{"wrong", "get_sso_id", tx.Session}, {"client", "sso_get_token", tx.Session}, {"client", "get_sso_id", "wrong"}} {
		if _, ok := store.Consume(state, input[0], input[1], input[2]); ok {
			t.Fatal("accepted mismatched transaction")
		}
	}
	got, ok := store.Consume(state, "client", "get_sso_id", tx.Session)
	if !ok || got.BindingState != "binding" || got.Nonce != tx.Nonce || got.Verifier != tx.Verifier {
		t.Fatal("valid transaction rejected or altered")
	}
	if _, ok := store.Consume(state, "client", "get_sso_id", tx.Session); ok {
		t.Fatal("replayed transaction")
	}
}

func TestOIDCTransactionsConcurrent(t *testing.T) {
	var store oidcflow.Store
	state, tx := store.Create("client", "sso_get_token", "")
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := store.Consume(state, "client", "sso_get_token", tx.Session); ok {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("accepted %d callbacks", accepted)
	}
}
