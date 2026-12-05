package object

import "testing"

func TestTokenIntrospectHintDispatchContract(t *testing.T) {
	if _, err := GetTokenByTokenValue("sample", "unknown_hint"); err != nil {
		t.Fatalf("unexpected error for unknown token_type_hint: %v", err)
	}
}
