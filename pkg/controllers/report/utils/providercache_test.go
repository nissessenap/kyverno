package utils

import (
	"errors"
	"sync"
	"testing"
	"time"

	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	engineapi "github.com/kyverno/kyverno/pkg/engine/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestCachedProvider(t *testing.T) {
	newPolicy := func(uid types.UID, resourceVersion string) *policiesv1beta1.ValidatingPolicy {
		return &policiesv1beta1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: "pol", UID: uid, ResourceVersion: resourceVersion}}
	}
	newException := func(name, resourceVersion string) *policiesv1beta1.PolicyException {
		return &policiesv1beta1.PolicyException{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: types.UID(name), ResourceVersion: resourceVersion}}
	}
	type call struct {
		policy     *policiesv1beta1.ValidatingPolicy
		exceptions []*policiesv1beta1.PolicyException
		forget     bool
	}
	buildErr := errors.New("compile failed")
	polex1, polex2 := newException("a", "1"), newException("b", "1")
	tests := []struct {
		name       string
		calls      []call
		buildErr   error
		wantBuilds int
	}{{
		name:       "same policy and exceptions build once",
		calls:      []call{{policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{polex1, polex2}}, {policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{polex1, polex2}}},
		wantBuilds: 1,
	}, {
		name:       "exception order does not matter",
		calls:      []call{{policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{polex1, polex2}}, {policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{polex2, polex1}}},
		wantBuilds: 1,
	}, {
		name:       "policy resourceVersion change rebuilds",
		calls:      []call{{policy: newPolicy("u", "1")}, {policy: newPolicy("u", "2")}},
		wantBuilds: 2,
	}, {
		name:       "exception resourceVersion change rebuilds",
		calls:      []call{{policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{polex1}}, {policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{newException("a", "2")}}},
		wantBuilds: 2,
	}, {
		name:       "exception added and removed rebuilds",
		calls:      []call{{policy: newPolicy("u", "1")}, {policy: newPolicy("u", "1"), exceptions: []*policiesv1beta1.PolicyException{polex1}}, {policy: newPolicy("u", "1")}},
		wantBuilds: 3,
	}, {
		name:       "forgotten policy is not cached again",
		calls:      []call{{policy: newPolicy("u", "1")}, {policy: newPolicy("u", "1"), forget: true}, {policy: newPolicy("u", "1")}},
		wantBuilds: 2,
	}, {
		name:       "errors are cached",
		calls:      []call{{policy: newPolicy("u", "1")}, {policy: newPolicy("u", "1")}},
		buildErr:   buildErr,
		wantBuilds: 1,
	}, {
		name:       "policy without UID is never cached",
		calls:      []call{{policy: newPolicy("", "1")}, {policy: newPolicy("", "1")}},
		wantBuilds: 2,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := newProviderCache()
			builds := 0
			for _, c := range tt.calls {
				if c.forget {
					cache.forget(c.policy.GetUID())
					continue
				}
				got, err := cachedProvider(cache, c.policy, c.exceptions, func() (string, error) {
					builds++
					if tt.buildErr != nil {
						return "", tt.buildErr
					}
					return c.policy.GetResourceVersion(), nil
				})
				if tt.buildErr != nil {
					assert.ErrorIs(t, err, tt.buildErr)
					continue
				}
				require.NoError(t, err)
				assert.Equal(t, c.policy.GetResourceVersion(), got)
			}
			assert.Equal(t, tt.wantBuilds, builds)
			if tt.calls[len(tt.calls)-2].forget {
				assert.Empty(t, cache.entries)
			}
		})
	}
}

// TestScanResource_ReusesProviderUntilPolicyOrExceptionsChange scans with one scanner, as the
// background controller does, and checks that a cached provider never hides a policy or
// exception change.
func TestScanResource_ReusesProviderUntilPolicyOrExceptionsChange(t *testing.T) {
	newVP := func(resourceVersion, expression string) engineapi.GenericPolicy {
		return engineapi.NewValidatingPolicy(&policiesv1beta1.ValidatingPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "check", UID: "check-uid", ResourceVersion: resourceVersion},
			Spec: policiesv1beta1.ValidatingPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
						RuleWithOperations: admissionregistrationv1.RuleWithOperations{
							Operations: []admissionregistrationv1.OperationType{"CREATE"},
							Rule:       admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
						},
					}},
				},
				Validations: []admissionregistrationv1.Validation{{Expression: expression, Message: "denied"}},
			},
		})
	}
	exception := &policiesv1beta1.PolicyException{
		ObjectMeta: metav1.ObjectMeta{Name: "exempt", UID: "exempt-uid", ResourceVersion: "1"},
		Spec: policiesv1beta1.PolicyExceptionSpec{
			PolicyRefs: []policiesv1beta1.PolicyRef{{Name: "check", Kind: "ValidatingPolicy"}},
		},
	}
	resource, gvr := newPodResource()
	scanner := newTestScanner(t)
	scan := func(policy engineapi.GenericPolicy, exceptions ...*policiesv1beta1.PolicyException) *engineapi.RuleResponse {
		t.Helper()
		results := scanner.ScanResource(t.Context(), resource, gvr, "", nil, nil, nil, exceptions, policy)
		require.Len(t, results, 1)
		for _, sr := range results {
			require.NoError(t, sr.Error)
			require.NotNil(t, sr.EngineResponse)
			require.Len(t, sr.EngineResponse.PolicyResponse.Rules, 1)
			return &sr.EngineResponse.PolicyResponse.Rules[0]
		}
		return nil
	}

	assert.Equal(t, engineapi.RuleStatusFail, scan(newVP("1", "false")).Status())
	assert.Equal(t, engineapi.RuleStatusFail, scan(newVP("1", "false")).Status())
	assert.NotEmpty(t, scan(newVP("1", "false"), exception).Exceptions(), "an added exception must reach the cached policy")
	expired := exception.DeepCopy()
	expired.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(-time.Hour)}
	rule := scan(newVP("1", "false"), expired)
	assert.Empty(t, rule.Exceptions(), "an expired exception must stop applying")
	assert.Equal(t, engineapi.RuleStatusFail, rule.Status())
	assert.Empty(t, scan(newVP("1", "false")).Exceptions(), "a removed exception must stop applying")
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for _, sr := range scanner.ScanResource(t.Context(), resource, gvr, "", nil, nil, nil, nil, newVP("1", "false")) {
				if assert.NoError(t, sr.Error) && assert.Len(t, sr.EngineResponse.PolicyResponse.Rules, 1) {
					assert.Equal(t, engineapi.RuleStatusFail, sr.EngineResponse.PolicyResponse.Rules[0].Status())
				}
			}
		})
	}
	wg.Wait()
	assert.Equal(t, engineapi.RuleStatusPass, scan(newVP("2", "true")).Status(), "a policy update must be recompiled")
}
