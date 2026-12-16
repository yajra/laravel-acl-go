package acl

import (
	"context"

	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// Only the default connection shares the configured cache key. A tenant on a
// named connection must never read or overwrite another database's catalog.
func (s *Service) cacheable(ctx context.Context) bool {
	if !s.config.CacheEnabled {
		return false
	}
	for _, name := range s.namedConnections {
		if db.From(db.Connection(ctx, name)).Pool() == db.From(ctx).Pool() {
			return false
		}
	}
	return true
}

func queryCatalog(ctx context.Context) ([]Permission, error) {
	return model.Query[Permission]().OrderBy("id").Get(db.Writer(ctx))
}

// Catalog returns permission metadata in registration order. User grants are
// never cached. Open transactions read their own writes directly.
func (s *Service) Catalog(ctx context.Context) ([]Permission, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if db.InTransaction(ctx) || !s.cacheable(ctx) {
		return queryCatalog(ctx)
	}
	s.catalogMu.RLock()
	rows, ok, err := cache.Get[[]Permission](ctx, s.config.CacheKey)
	s.catalogMu.RUnlock()
	if err == nil && ok && rows != nil {
		return rows, nil
	}
	// Only cache misses need to serialize. A concurrent reader or model
	// listener may already have populated the entry while we waited.
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, ok, err = cache.Get[[]Permission](ctx, s.config.CacheKey)
	if err == nil && ok && rows != nil {
		return rows, nil
	}
	if err != nil {
		_ = cache.Forget(ctx, s.config.CacheKey)
	}
	return s.populate(ctx)
}

func (s *Service) populate(ctx context.Context) ([]Permission, error) {
	rows, err := queryCatalog(ctx)
	if err != nil {
		return nil, err
	}
	// A cache outage must not turn a successful database read into a grant
	// failure. The next miss retries the write.
	_ = cache.Put(ctx, s.config.CacheKey, rows, s.config.CacheTTL)
	return rows, nil
}

// RefreshCatalog rebuilds metadata after bulk or raw SQL edits. When called
// inside a transaction, the refresh is discarded on rollback.
func (s *Service) RefreshCatalog(ctx context.Context) error {
	return db.AfterCommit(ctx, s.refresh)
}

func (s *Service) refresh(ctx context.Context) error {
	if !s.config.CacheEnabled {
		return nil
	}
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	// Named pools may point at the same physical database. Invalidate on
	// writes, but only the application's primary pool can refill this key.
	_ = cache.Forget(ctx, s.config.CacheKey)
	if !s.cacheable(ctx) {
		return nil
	}
	_, err := s.populate(ctx)
	return err
}
