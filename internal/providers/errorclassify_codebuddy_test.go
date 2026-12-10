package providers

import (
	"testing"
)

// CodeBuddy Intl refuses a request with HTTP 400 "request illegal" or
// "conversation id missing". Those are account/IP blocks, so the connection
// must back off instead of falling into the request-scoped 4xx path
// (upstream 3b137aa6, #5024).
func TestClassifyErrorForProvider_CodebuddyIntlBlocks(t *testing.T) {
	for _, msg := range []string{"11128:request illegal", "conversation id missing"} {
		cls := ClassifyErrorForProvider(400, msg, 0, "codebuddy-intl")
		if !cls.ShouldFallback || cls.CooldownMs != BackoffConfig.BaseMs || cls.NewBackoffLevel != 1 {
			t.Errorf("block %q classified %+v, want backoff at base level 1", msg, cls)
		}
	}
}

func TestClassifyErrorForProvider_CodebuddyExponentialCeiling(t *testing.T) {
	for level, want := range map[int]int{0: BackoffConfig.BaseMs, 1: BackoffConfig.BaseMs * 2, 2: BackoffConfig.BaseMs * 4} {
		if got := ClassifyErrorForProvider(400, "request illegal", level, "codebuddy-intl").CooldownMs; got != want {
			t.Errorf("level %d cooldown = %d, want %d", level, got, want)
		}
	}
	cls := ClassifyErrorForProvider(400, "request illegal", BackoffConfig.MaxLevel, "codebuddy-intl")
	if !cls.ShouldFallback || cls.CooldownMs != BackoffConfig.MaxMs || cls.NewBackoffLevel != BackoffConfig.MaxLevel {
		t.Errorf("capped level classified %+v", cls)
	}
}

// The same texts stay request-scoped everywhere else: no cooldown, no
// fallback, and the backoff level does not move.
func TestClassifyErrorForProvider_OtherProvidersStayRequestScoped(t *testing.T) {
	for _, provider := range []string{"openai", "codebuddy-cn", ""} {
		cls := ClassifyErrorForProvider(400, "request illegal", 0, provider)
		if cls.ShouldFallback || cls.CooldownMs != 0 {
			t.Errorf("provider %q classified %+v, want request-scoped", provider, cls)
		}
	}
	// The legacy signature has no provider context, so the scoped rules
	// cannot fire there either.
	if cls := ClassifyError(400, "request illegal", 0); cls.ShouldFallback {
		t.Errorf("provider-agnostic classify fell back: %+v", cls)
	}
}

// Not every 11128 code is a block: a malformed request is the caller's bug.
func TestClassifyErrorForProvider_MalformedCodebuddyRequest(t *testing.T) {
	cls := ClassifyErrorForProvider(400, "first message is not system prompt", 0, "codebuddy-intl")
	if cls.ShouldFallback || cls.CooldownMs != 0 {
		t.Errorf("malformed request classified %+v, want request-scoped", cls)
	}
}

// The combo member id may arrive as the cbai alias; rules still match.
func TestClassifyErrorForProvider_CbaiAliasResolves(t *testing.T) {
	cls := ClassifyErrorForProvider(400, "request illegal", 0, "cbai")
	if !cls.ShouldFallback || cls.CooldownMs != BackoffConfig.BaseMs || cls.NewBackoffLevel != 1 {
		t.Errorf("cbai alias classified %+v", cls)
	}
}

// CodeBuddy's codes are its own vocabulary, so they are read on the CodeBuddy
// lanes only. The unscoped reading they had before the provider split parked
// unrelated accounts: "11158" is a bare number, and a body quoting it was
// enough to park any provider's connection for two minutes.
func TestClassifyError_CodebuddyCodes(t *testing.T) {
	for _, provider := range []string{"codebuddy-cn", "codebuddy-intl", "cbcn", "cbai"} {
		t.Run(provider, func(t *testing.T) {
			cls1 := ClassifyErrorForProvider(400, "11158: model_not_in_plan", 0, provider)
			if !cls1.ShouldFallback {
				t.Error("expected fallback for 11158")
			}
			cls2 := ClassifyErrorForProvider(400, "14018: credits exhausted", 0, provider)
			if !cls2.ShouldFallback || cls2.CooldownMs != cooldownLong {
				t.Errorf("14018 classified %+v, want cooldownLong", cls2)
			}
			cls3 := ClassifyErrorForProvider(400, "11140: account has been restricted due to unusual activity", 0, provider)
			if !cls3.ShouldFallback || cls3.CooldownMs != cooldownAddressRefused {
				t.Errorf("11140 classified %+v, want cooldownAddressRefused", cls3)
			}
		})
	}
}

// The same codes elsewhere are somebody else's prose: they must not park an
// account that has nothing to do with CodeBuddy.
func TestClassifyError_CodebuddyCodesStayOffOtherProviders(t *testing.T) {
	for _, provider := range []string{"openai", "kiro", "gemini", ""} {
		for _, code := range []string{"11158: model_not_in_plan", "14018: credits exhausted", "11140: account has been restricted due to unusual activity"} {
			cls := ClassifyErrorForProvider(400, code, 0, provider)
			if cls.ShouldFallback {
				t.Errorf("provider %q classified CodeBuddy's %q as %+v, want request-scoped", provider, code, cls)
			}
		}
	}
}

// An account-level risk-control block (11140 "request illegal" plus a
// restricted display message) does not clear on a short cooldown, and re-picking
// the banned credential every two minutes is what inflates the block. The
// canonical wording the executor emits decides it, because 11140 also carries
// ordinary model throttling.
func TestClassifyErrorForProvider_CodebuddyIntlAccountBan(t *testing.T) {
	msg := `CodeBuddy Intl account restricted upstream (11140 "request illegal"): Your account has been restricted due to unusual activity.`
	want := 2 * 60 * 60 * 1000
	for _, level := range []int{0, 3, BackoffConfig.MaxLevel} {
		cls := ClassifyErrorForProvider(403, msg, level, "codebuddy-intl")
		if !cls.ShouldFallback || cls.CooldownMs != want {
			t.Errorf("level %d classified %+v, want fallback with a 2h cooldown", level, cls)
		}
	}

	// The 2h park is intl-only. Everywhere else the same display wording must
	// never reach it: CodeBuddy's risk-control vocabulary is provider-scoped,
	// so an unrelated provider keeps the generic 403 verdict.
	if cls := ClassifyErrorForProvider(403, msg, 0, "openai"); cls.CooldownMs == want {
		t.Errorf("openai took the intl ban cooldown: %+v", cls)
	}
	if cls := ClassifyErrorForProvider(403, msg, 0, "codebuddy-cn"); cls.CooldownMs == want {
		t.Errorf("codebuddy-cn took the intl ban cooldown: %+v", cls)
	}

	// Throttling worded without the ban phrase must stay on backoff, never 2h.
	throttle := "CodeBuddy rate limit: The model provider is rate-limiting requests."
	if cls := ClassifyErrorForProvider(429, throttle, 0, "codebuddy-intl"); cls.CooldownMs == want {
		t.Errorf("throttling took the ban cooldown: %+v", cls)
	}
}
