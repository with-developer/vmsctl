package server

import "testing"

// SerializeStore is the content of an in-memory store, for StoreFrom.
func SerializeStore(s *Store) ([]byte, error) { return serialized(s) }

// StoreFrom is a new in-memory store with a copy of that content.
func StoreFrom(t *testing.T, db []byte) *Store { return storeFrom(t, db) }
