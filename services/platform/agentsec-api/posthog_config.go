package main

import (
	"strconv"

	"github.com/zasp-ai/zasp-sec/services/platform/runtimesecret"
)

func (config *RuntimeConfig) loadPostHog(getenv func(string) string) error {
	setting := getenv("ZASP_POSTHOG_ENABLED")
	if setting != "" {
		enabled, err := strconv.ParseBool(setting)
		if err != nil {
			return errInvalidRuntimeConfig
		}
		if !enabled {
			return nil
		}
	}
	getenv, err := runtimesecret.FromFiles(getenv, "ZASP_POSTHOG_PROJECT_KEY")
	if err != nil {
		return err
	}
	config.PostHogHost, config.PostHogProjectKey = getenv("ZASP_POSTHOG_HOST"), getenv("ZASP_POSTHOG_PROJECT_KEY")
	if setting != "" && config.PostHogHost == "" && config.PostHogProjectKey == "" {
		return errInvalidRuntimeConfig
	}
	config.PostHogErrorTracking, config.PostHogFeatureFlags = true, true
	for _, option := range []struct {
		name   string
		target *bool
	}{
		{"ZASP_POSTHOG_BROWSER_ENABLED", &config.PostHogBrowserEnabled},
		{"ZASP_POSTHOG_ERROR_TRACKING", &config.PostHogErrorTracking},
		{"ZASP_POSTHOG_FEATURE_FLAGS", &config.PostHogFeatureFlags},
	} {
		if val := getenv(option.name); val != "" {
			*option.target, err = strconv.ParseBool(val)
			if err != nil {
				return errInvalidRuntimeConfig
			}
		}
	}
	if config.PostHogBrowserEnabled {
		config.PostHogReplaySampleRate = 0.10
	}
	if value := getenv("ZASP_POSTHOG_REPLAY_SAMPLE_RATE"); value != "" {
		rate, err := strconv.ParseFloat(value, 64)
		if err != nil || !(0 <= rate && rate <= 1) {
			return errInvalidRuntimeConfig
		}
		config.PostHogReplaySampleRate = rate
	}
	return nil
}
