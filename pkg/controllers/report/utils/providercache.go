package utils

import (
	"slices"
	"strings"
	"sync"

	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// providerCache caches each CEL policy's compiled provider, reused while the policy resourceVersion and its selected exceptions are unchanged.
type providerCache struct {
	mu        sync.Mutex
	entries   map[types.UID]providerCacheEntry
	forgotten map[types.UID]struct{}
}

type providerCacheEntry struct {
	version  string
	provider any
	err      error
}

func newProviderCache() *providerCache {
	return &providerCache{entries: map[types.UID]providerCacheEntry{}, forgotten: map[types.UID]struct{}{}}
}

// cachedProvider returns the provider cached for policy. matchedExceptions must come from ExceptionScope.Select, which drops expired exceptions, and be what build uses.
// build runs without the lock; concurrent misses may build twice.
func cachedProvider[T any](c *providerCache, policy metav1.Object, matchedExceptions []*policiesv1beta1.PolicyException, build func() (T, error)) (T, error) {
	uid := policy.GetUID()
	if uid == "" || policy.GetResourceVersion() == "" {
		return build()
	}
	version := providerVersion(policy, matchedExceptions)
	c.mu.Lock()
	entry, ok := c.entries[uid]
	c.mu.Unlock()
	if ok && entry.version == version {
		provider, _ := entry.provider.(T)
		return provider, entry.err
	}
	provider, err := build()
	c.mu.Lock()
	if _, gone := c.forgotten[uid]; !gone {
		c.entries[uid] = providerCacheEntry{version: version, provider: provider, err: err}
	}
	c.mu.Unlock()
	return provider, err
}

func (c *providerCache) forget(uid types.UID) {
	c.mu.Lock()
	delete(c.entries, uid)
	c.forgotten[uid] = struct{}{}
	c.mu.Unlock()
}

func providerVersion(policy metav1.Object, exceptions []*policiesv1beta1.PolicyException) string {
	parts := make([]string, 0, len(exceptions))
	for _, polex := range exceptions {
		parts = append(parts, string(polex.GetUID())+"@"+polex.GetResourceVersion())
	}
	slices.Sort(parts)
	return policy.GetResourceVersion() + "|" + strings.Join(parts, ",")
}
